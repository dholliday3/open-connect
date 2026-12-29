import type { AuthMode, CatalogSource } from "./catalog.js";
import type { createChecks } from "./checks.js";
import {
  ADMIN_CAPABILITY,
  type AvailableConnector,
  CONNECTOR_LIMITS,
  type ConnectorDefinition,
  type ConnectorFields,
  type ConnectorInfo,
  type ConnectorPolicy,
  connectorInfo,
  isToolName,
  OPENAPI_TOOL_NAME_MAX,
  type PolicyTool,
  parseConnectorInput,
  type SendAs,
  settingNames,
  storableText,
  toolPolicy,
  toolRules,
} from "./connectors.js";
import { connectorAad, connectorConfigAad, connectorKeyAad, randomToken } from "./crypto.js";
import type { Engine } from "./engine.js";
import { isRefusal, OpenConnectError, Refusal } from "./errors.js";
import { sendAsOf } from "./key-placement.js";
import { type McpProbe, mcpServerUrl } from "./mcp.js";
import type { RemoteToolInfo, RemoteToolList } from "./remote-tools.js";
import { checkSlug, DefinitionsMissingError } from "./storage.js";
import {
  type ToolSource,
  type ToolSourceSummary,
  toolSourceSummary,
  toolSourcesSnapshot,
} from "./tool-sources.js";
import { type Principal, principalKey, validPrincipal } from "./types.js";

type Checks = ReturnType<typeof createChecks>;

/** Who made a request to the admin API, for the audit log. */
export interface AdminCallOptions {
  /** The service caller's name, recorded with the audit event. */
  caller?: string;
}

export interface ListRemoteToolsOptions {
  /** The service caller's name, recorded with the audit event. */
  caller?: string;
  /** Refusals carry a connect link (default true), as token()'s do. */
  refusalLinks?: boolean;
}

export interface ProbeOptions extends AdminCallOptions {
  /** Who asks: an admin, or (with allowUserConnectors) anyone, for a personal connector. */
  actor: Principal;
  /** Probe with a personal connector's URL rules (no allowHosts). Default: org for an admin, user for anyone else. */
  ownerScope?: "org" | "user";
}

function parseUrl(value: unknown): string {
  if (typeof value !== "string" || value === "" || value.length > CONNECTOR_LIMITS.url) {
    throw new OpenConnectError(
      "bad_request",
      `url must be a URL of at most ${CONNECTOR_LIMITS.url} characters.`,
    );
  }
  try {
    return new URL(value).href;
  } catch {
    throw new OpenConnectError("bad_request", "url isn't a valid URL.");
  }
}

export interface SaveConnectorOptions extends AdminCallOptions {
  /**
   * The revision the admin's edit was based on (from listConnectors). When another write landed
   * since, the save is refused with a `conflict` error instead of overwriting it.
   */
  expectedRevision?: number;
}

/**
 * The fields that decide where a connector's tokens come from, whose they are, and which accounts and
 * scopes a credential had to pass at connect. When one changes, the connector gets a new id, so
 * credentials made for the old target, or checked against older rules, are never used again.
 */
function target(def: ConnectorFields): string {
  const identity = def.identity;
  return JSON.stringify([
    def.protocol,
    def.provider ?? null,
    def.url ?? null,
    def.specUrl ?? null,
    def.authMode,
    def.clientId ?? null,
    def.authorizationServer ?? null,
    def.ownerScope,
    def.owner ? principalKey(def.owner) : null,
    identity
      ? [
          [...(identity.emailDomains ?? [])].sort(),
          [...(identity.hostedDomains ?? [])].sort(),
          identity.matchEmail === true,
        ]
      : null,
    def.exactScopes === true,
    // Where tokens come from: the filled catalog templates, the GitHub App and the Slack workspace.
    def.connectionConfig ? Object.entries(def.connectionConfig).sort(([a], [b]) => (a < b ? -1 : 1)) : null,
    def.appId ?? null,
    def.slackTeamId ?? null,
    // Which headers carry a pasted key, or that none is needed. Only when set, so ids made before stay.
    ...(def.mcpAuth
      ? [
          def.mcpAuth.type,
          ...(def.mcpAuth.type === "key"
            ? (def.mcpAuth.headers ?? []).map((h) => [h.name.toLowerCase(), h.prefix ?? ""])
            : []),
        ]
      : []),
  ]);
}

/** The server says the tool only reads. */
function onlyReads(tool: RemoteToolInfo): boolean {
  return tool.readOnly === true || tool.annotations?.readOnlyHint === true;
}

/** The names a connector's settings hold that none of these tools goes by. */
function missingNames(def: ConnectorFields, tools: RemoteToolInfo[]): string[] {
  const listed = new Set<string>();
  for (const own of tools.flatMap((tool) => settingNames(def.protocol, tool).slice(1))) {
    let name = own;
    // As eve does with a name an earlier operation took.
    for (let n = 2; listed.has(name); n++) {
      const suffix = `_${n}`;
      name = `${own.slice(0, OPENAPI_TOOL_NAME_MAX - suffix.length)}${suffix}`;
    }
    listed.add(name);
  }
  for (const { name } of tools) listed.add(name);
  const named = new Set([
    ...(def.toolFilter?.allow ?? []),
    ...(def.toolFilter?.block ?? []),
    ...Object.keys(def.approval.perTool ?? {}),
    ...(def.reviewedTools ?? []),
  ]);
  return [...named].filter((name) => !listed.has(name)).sort();
}

/** A provider an admin can make a connector for, and where tools for it could come from. */
export interface ProviderInfo {
  name: string;
  displayName: string;
  authMode: AuthMode;
  /** Which catalog the entry comes from. */
  source: CatalogSource;
  /** The provider's tool sources: how many of each kind, and the best one's kind. */
  tools: ToolSourceSummary;
}

/** A provider's tool sources, best first, and when the index was built. */
export interface ProviderToolSources {
  provider: string;
  source: CatalogSource;
  toolSources: ToolSource[];
  snapshot: typeof toolSourcesSnapshot;
}

/**
 * Self-serve connectors: the admin API that stores them and the reads a person's app uses. Org
 * connectors need the `open-connect:admin` capability, which only grants written in code can give.
 */
export function createSelfServe(engine: Engine, checks: Checks) {
  const { storage, keyring, options } = engine;

  function isAdmin(actor: Principal): Promise<boolean> {
    return checks.holdsStatic(actor, ADMIN_CAPABILITY);
  }

  function owns(actor: Principal, def: Pick<ConnectorFields, "ownerScope" | "owner">): boolean {
    return def.ownerScope === "user" && !!def.owner && principalKey(def.owner) === principalKey(actor);
  }

  /**
   * Refuses unless the actor may write this connector, as it is now and as it would become (null
   * for a delete). A non-admin may delete only a connector that exists and is theirs, so the
   * answer doesn't tell them whether someone else's slug exists.
   */
  async function authorize(
    actor: Principal,
    next: Pick<ConnectorFields, "ownerScope" | "owner"> | null,
    existing: ConnectorDefinition | null,
  ): Promise<void> {
    if (await isAdmin(actor)) return;
    const mine =
      next === null
        ? existing !== null && owns(actor, existing)
        : owns(actor, next) && (existing === null || owns(actor, existing));
    if (options.allowUserConnectors === true && mine) return;
    throw new Refusal(
      "not_granted",
      options.allowUserConnectors === true
        ? `This ${actor.type} doesn't hold "${ADMIN_CAPABILITY}", so it may only manage its own personal connectors.`
        : `This ${actor.type} doesn't hold "${ADMIN_CAPABILITY}", which managing connectors needs. Ask an operator to grant it in code.`,
    );
  }

  /** A principal storage can record as it is (as createdBy, or in the audit log). */
  function storable(actor: Principal): boolean {
    return validPrincipal(actor) && storableText(actor.id);
  }

  function checkActor(actor: Principal): void {
    if (!storable(actor)) {
      throw new OpenConnectError(
        "bad_request",
        "The actor needs a type (user, agent or app) and an id with no NUL or unpaired surrogate.",
      );
    }
  }

  function infoOf(def: ConnectorDefinition): ConnectorInfo {
    return connectorInfo(
      def,
      engine.connectors().get(def.slug)?.problem,
      def.provider === undefined ? undefined : engine.providerSource(def.provider),
    );
  }

  /**
   * Deletes every principal's credential for a connector (and its MCP client registrations), revoking
   * at the provider where the catalog names a revoke URL. Rows another connector id stamped are
   * removed too: nothing stored under this slug may outlive the connector it was made for.
   */
  async function purge(slug: string, caller: string | undefined): Promise<number> {
    let deleted = 0;
    for (const row of await storage.listCredentials({ connection: slug })) {
      let gone = false;
      if (engine.hasConnection(slug) && engine.rowBelongs(slug, row)) {
        try {
          gone = (await engine.disconnect(slug, row.principal)).deleted;
        } catch (error) {
          // Revoking is best effort; the row goes either way.
          engine.report(error);
        }
      }
      if (!gone) {
        gone = await storage.withCredentialLock(slug, row.principal, () =>
          storage.deleteCredential(slug, row.principal),
        );
        if (gone) {
          await engine.audit({
            action: "disconnect",
            decision: "allowed",
            connection: slug,
            principal: row.principal,
            ...(caller !== undefined ? { caller } : {}),
          });
        }
      }
      if (gone) deleted++;
    }
    for (const registration of await storage.listRegistrations()) {
      if (registration.connection === slug) {
        await storage.deleteRegistration(slug, registration.issuer, registration.clientId);
      }
    }
    return deleted;
  }

  /** Admin calls before migrate has added the connector tables: unavailable, not a config error. */
  function missingAsUnavailable(error: unknown): unknown {
    return error instanceof DefinitionsMissingError
      ? new Refusal("unavailable", "Connectors can't be stored or read until an operator runs migrate.")
      : error;
  }

  async function audited<T>(
    event: {
      action: string;
      connection?: string;
      actor: Principal;
      caller?: string;
      /** Filled in by `run` once the actor is authorized: only then is the host recorded. */
      detail?: { host?: string };
    },
    run: () => Promise<T>,
  ): Promise<T> {
    const fields = {
      action: event.action,
      ...(event.connection !== undefined ? { connection: event.connection } : {}),
      ...(storable(event.actor) ? { principal: event.actor } : {}),
      ...(event.caller !== undefined ? { caller: event.caller } : {}),
    };
    const base = () => ({ ...fields, ...(event.detail?.host ? { host: event.detail.host } : {}) });
    try {
      const result = await run().catch((error: unknown) => {
        throw missingAsUnavailable(error);
      });
      await engine.audit({ ...base(), decision: "allowed" });
      return result;
    } catch (error) {
      // The code only: a message could repeat what the admin sent.
      const code = isRefusal(error)
        ? error.code
        : error instanceof OpenConnectError
          ? error.code
          : "unavailable";
      await engine
        .audit({ ...base(), decision: "refused", code })
        .catch((auditError) => engine.report(auditError));
      throw error;
    }
  }

  /** Every stored connector, with whether the engine uses it. Reads never include a client secret. */
  async function listConnectors(): Promise<{ revision: number; connectors: ConnectorInfo[] }> {
    try {
      await engine.ensureDefinitions(true);
      const revision = await storage.definitionsRevision();
      const rows = await storage.listDefinitions();
      return { revision, connectors: rows.map(infoOf) };
    } catch (error) {
      throw missingAsUnavailable(error);
    }
  }

  async function getConnector(slug: string): Promise<ConnectorInfo | null> {
    checkSlug(slug);
    try {
      await engine.ensureDefinitions();
      const row = await storage.getDefinition(slug);
      return row ? infoOf(row) : null;
    } catch (error) {
      throw missingAsUnavailable(error);
    }
  }

  /**
   * Creates or replaces a connector. The whole connector is sent each time; a clientSecret left out
   * keeps the stored one while the connector points at the same place, and `null` removes it.
   */
  async function saveConnector(
    input: unknown,
    actor: Principal,
    opts: SaveConnectorOptions = {},
  ): Promise<{ revision: number; connector: ConnectorInfo }> {
    const slug =
      input && typeof input === "object" && typeof (input as { slug?: unknown }).slug === "string"
        ? (input as { slug: string }).slug
        : "";
    return audited({ action: "connector_save", connection: slug, actor, caller: opts.caller }, async () => {
      checkActor(actor);
      if (
        opts.expectedRevision !== undefined &&
        (!Number.isSafeInteger(opts.expectedRevision) || opts.expectedRevision < 0)
      ) {
        throw new OpenConnectError("bad_request", "expectedRevision must be a whole number, 0 or more.");
      }
      const { fields: sent, clientSecret, privateKey, removedConfig } = parseConnectorInput(input);
      const existing = await storage.getDefinition(sent.slug);
      await authorize(actor, sent, existing);
      // Secret connectionConfig values are sealed apart from the rest and never returned; only the
      // clear values are part of the target, as the client secret isn't.
      const secretKeys = engine.secretKeysFor(sent.provider ?? "mcp-generic");
      const notSecret = removedConfig.find((key) => !secretKeys.has(key));
      if (notSecret !== undefined) {
        throw new OpenConnectError(
          "bad_request",
          `connectionConfig.${notSecret} is null, which removes a stored secret value, but it isn't a secret: leave it out instead.`,
        );
      }
      const { clear, secret: sentSecrets } = engine.splitConfig(sent);
      const { connectionConfig: _sentConfig, ...rest } = sent;
      const fields: ConnectorFields = {
        ...rest,
        ...(Object.keys(clear).length > 0 ? { connectionConfig: clear } : {}),
      };
      const moved = existing !== null && target(existing) !== target(fields);
      const id = existing && !moved ? existing.id : randomToken();
      const kept = clientSecret === undefined && existing !== null && !moved ? existing.clientSecret : null;
      // Client secrets keep the additional data they had before connector ids, so stored rows still open.
      const secret =
        typeof clientSecret === "string" ? keyring.seal(clientSecret, connectorAad(fields.slug)) : kept;
      // The private key follows the client secret's rule: left out keeps it, null removes it. A key a
      // provider doesn't take (one an older process left behind) is never kept.
      const keptKey =
        privateKey === undefined && existing !== null && !moved && engine.takesPrivateKey(fields.provider)
          ? (existing.privateKey ?? null)
          : null;
      // Secret config values follow it too, key by key: left out keeps the stored value, null removes it.
      const keptSecrets: Record<string, string> = {};
      if (existing !== null && !moved) {
        const keep = (existing.secretConfigKeys ?? []).filter(
          (key) => secretKeys.has(key) && !Object.hasOwn(sentSecrets, key) && !removedConfig.includes(key),
        );
        const stored = keep.length > 0 ? engine.connectorSecrets(existing) : undefined;
        for (const key of keep) {
          if (stored && Object.hasOwn(stored.config, key)) keptSecrets[key] = stored.config[key]!;
        }
      }
      const keyText =
        typeof privateKey === "string"
          ? privateKey
          : keptKey
            ? keyring.open(keptKey, connectorKeyAad(id, fields.slug))
            : undefined;
      const secretValues = { ...keptSecrets, ...sentSecrets };
      const config = { ...secretValues, ...clear };
      const checked: ConnectorFields = {
        ...fields,
        ...(Object.keys(config).length > 0 ? { connectionConfig: config } : {}),
      };
      engine.checkConnector(checked, { clientSecret: secret !== null, privateKey: keyText });
      const addressProblem = await engine.baseAddressProblem(checked);
      if (addressProblem) throw new OpenConnectError("bad_request", addressProblem);
      const sealedKey =
        typeof privateKey === "string" ? keyring.seal(privateKey, connectorKeyAad(id, fields.slug)) : keptKey;
      const secretConfigKeys = Object.keys(secretValues).sort();
      const sealedConfig =
        secretConfigKeys.length > 0
          ? keyring.seal(JSON.stringify(secretValues), connectorConfigAad(id, fields.slug))
          : null;
      const at = engine.now();
      const row: Omit<ConnectorDefinition, "version"> = {
        ...fields,
        id,
        clientSecret: secret,
        ...(sealedKey ? { privateKey: sealedKey } : {}),
        ...(sealedConfig ? { secretConfig: sealedConfig, secretConfigKeys } : {}),
        createdBy: existing?.createdBy ?? actor,
        createdAt: existing?.createdAt ?? at,
        updatedAt: at,
      };
      // Written only while the row is still the one authorized above (or still absent).
      const saved = await storage.saveDefinition(row, {
        expectedVersion: existing?.version ?? null,
        ...(opts.expectedRevision !== undefined ? { expectedRevision: opts.expectedRevision } : {}),
        ...(fields.ownerScope === "user" ? { ownerLimit: engine.maxUserConnectorsPerOwner } : {}),
      });
      if ("refused" in saved) {
        if (saved.refused === "owner_limit") {
          throw new Refusal(
            "not_granted",
            `This owner already has ${engine.maxUserConnectorsPerOwner} personal connectors, the most allowed. Delete one first.`,
          );
        }
        throw new OpenConnectError(
          "conflict",
          "The connectors changed since this edit was loaded. Load them again and redo the edit.",
        );
      }
      const { revision } = saved;
      const def: ConnectorDefinition = { ...row, version: revision };
      await engine.ensureDefinitions(true);
      // A repointed connector's credentials can't be used (their id is the old one); delete them too.
      if (moved) await purge(fields.slug, opts.caller);
      return { revision, connector: infoOf(def) };
    });
  }

  /** Deletes a connector and every credential stored for it. */
  async function deleteConnector(
    slug: string,
    actor: Principal,
    opts: AdminCallOptions = {},
  ): Promise<{ deleted: boolean; credentialsDeleted: number }> {
    return audited(
      { action: "connector_delete", connection: String(slug), actor, caller: opts.caller },
      async () => {
        checkActor(actor);
        checkSlug(slug);
        const existing = await storage.getDefinition(slug);
        await authorize(actor, null, existing);
        if (!existing) return { deleted: false, credentialsDeleted: 0 };
        // Revoke while the connector still exists (the revoke needs its client), then forget it.
        await engine.ensureDefinitions(true);
        const credentialsDeleted = await purge(slug, opts.caller);
        const deleted = await storage.deleteDefinition(slug, { expectedVersion: existing.version });
        if (!deleted && (await storage.getDefinition(slug)) !== null) {
          throw new OpenConnectError(
            "conflict",
            "The connector changed since it was loaded. Load it again before deleting it.",
          );
        }
        await engine.ensureDefinitions(true);
        // A connect that finished between the purge and the delete stamped the old id; remove it too.
        const late = await purge(slug, opts.caller);
        return { deleted, credentialsDeleted: credentialsDeleted + late };
      },
    );
  }

  /**
   * Probes an MCP server's sign-in, for an admin setting up a connector: whether it needs auth, its
   * authorization server, whether it takes dynamic registration or client ID metadata documents, its
   * scopes, and how to shape the connector. Stores nothing. Admins probe with org connectors' URL rules
   * (allowHosts applies) unless `ownerScope` is "user"; anyone else only for a personal connector, and
   * only while allowUserConnectors is on. Audited (action connector_probe), with the URL's host only, once the actor may probe.
   */
  async function probeMcp(url: unknown, opts: ProbeOptions): Promise<McpProbe> {
    const actor = opts?.actor;
    const detail: { host?: string } = {};
    return audited({ action: "connector_probe", actor, caller: opts?.caller, detail }, async () => {
      checkActor(actor);
      if (opts.ownerScope !== undefined && opts.ownerScope !== "org" && opts.ownerScope !== "user") {
        throw new OpenConnectError("bad_request", 'ownerScope must be "org" or "user".');
      }
      const admin = await isAdmin(actor);
      if (!admin && options.allowUserConnectors !== true) {
        throw new Refusal(
          "not_granted",
          `This ${actor.type} doesn't hold "${ADMIN_CAPABILITY}", which probing an MCP server needs. Ask an operator to grant it in code.`,
        );
      }
      if (!admin && opts.ownerScope === "org") {
        throw new Refusal(
          "not_granted",
          `This ${actor.type} doesn't hold "${ADMIN_CAPABILITY}", so it may only probe for a personal connector.`,
        );
      }
      const href = parseUrl(url);
      detail.host = new URL(href).host;
      return engine.probeMcp(href, !admin || opts.ownerScope === "user");
    });
  }

  /**
   * Every provider in the engine's catalog, with whether tools are known for it and from where. Reads
   * the committed index only; nothing is fetched.
   */
  function listProviders(): ProviderInfo[] {
    return engine.providerNames().map((name) => {
      const spec = engine.providerSpec(name)!;
      return {
        name,
        displayName: spec.display_name,
        authMode: spec.auth_mode,
        source: engine.providerSource(name)!,
        tools: toolSourceSummary(engine.toolSources(name)),
      };
    });
  }

  /**
   * A provider's candidate tool sources, best first, for an admin choosing one: each carries the
   * connector fields it fills (`connector`). Nothing is picked or saved; the admin sends the chosen
   * fields in a save, which checks them as it checks any URL. Null for a provider the catalog lacks.
   */
  function toolSources(provider: string): ProviderToolSources | null {
    const source = engine.providerSource(provider);
    if (source === undefined) return null;
    return { provider, source, toolSources: engine.toolSources(provider), snapshot: toolSourcesSnapshot };
  }

  /** The connectors this principal may use, each with where the principal stands with it. */
  async function listAvailableConnectors(principal: Principal): Promise<AvailableConnector[]> {
    try {
      checkActor(principal);
      await engine.ensureDefinitions();
      const keys = await checks.holders(principal);
      const out: AvailableConnector[] = [];
      for (const [slug, loaded] of [...engine.connectors()].sort(([a], [b]) => a.localeCompare(b))) {
        if (loaded.problem !== undefined || !checks.mayUse(keys, slug)) continue;
        const { def } = loaded;
        const { status, row } = await checks.credentialState(slug, principal);
        let url: string | undefined;
        let baseUrl: string | undefined;
        let sendAs: SendAs = "bearer";
        try {
          const provider = engine.providerFor(slug);
          sendAs = sendAsOf(provider);
          if (def.protocol === "mcp") url = mcpServerUrl(provider);
          else baseUrl = provider.proxy?.base_url;
        } catch {
          url = undefined;
          baseUrl = undefined;
        }
        out.push({
          slug,
          name: def.name,
          ...(def.description !== undefined ? { description: def.description } : {}),
          protocol: def.protocol,
          authMode: def.authMode,
          status,
          canConnect: def.authMode === "user" && principal.type !== "app" && engine.hasConnectFlow(slug),
          id: def.id,
          ownerScope: def.ownerScope,
          ...(url !== undefined ? { url } : {}),
          sendAs,
          ...(def.specUrl !== undefined ? { specUrl: def.specUrl } : {}),
          ...(baseUrl ? { baseUrl } : {}),
          ...structuredClone(toolRules(def)),
          ...(def.reviewedTools
            ? { reviewedTools: [...def.reviewedTools], newTools: def.newTools ?? "ask" }
            : {}),
          dmOnly: def.dmOnly,
          ...(row
            ? {
                credential: {
                  scopes: [...row.scopes],
                  connectedAt: row.createdAt,
                  refreshedAt: row.refreshedAt,
                  expiresAt: row.expiresAt,
                },
              }
            : {}),
        });
      }
      return out;
    } catch (error) {
      if (error instanceof OpenConnectError && error.code === "bad_request") throw error;
      throw checks.asRefusal(error);
    }
  }

  /**
   * The remote tools a connector offers, for anyone who may use it (the same refusal whether or not a
   * connector of that name exists). MCP: initialize and tools/list with the principal's own token
   * (grant and scope checks as token(); the token never leaves open-connect). OpenAPI: the operations
   * in its JSON spec, fetched from specUrl with no credential. Every tool is listed, each marked with
   * whether its name is usable, what the caller enforces for it and whether it is new; `missing` has the
   * connector's names the server no longer lists. Audited (list_remote_tools).
   */
  async function listRemoteTools(
    slug: string,
    principal: Principal,
    opts: ListRemoteToolsOptions = {},
  ): Promise<RemoteToolList> {
    return audited(
      {
        action: "list_remote_tools",
        connection: String(slug),
        actor: principal,
        ...(typeof opts.caller === "string" ? { caller: opts.caller } : {}),
      },
      async () => {
        try {
          checkActor(principal);
          await engine.ensureDefinitions();
          const loaded = typeof slug === "string" ? engine.connectors().get(slug) : undefined;
          if (
            !loaded ||
            loaded.problem !== undefined ||
            !checks.mayUse(await checks.holders(principal), slug)
          ) {
            throw new Refusal("not_granted", `This ${principal.type} may not use a connector of that name.`);
          }
          const { def } = loaded;
          let listed: { tools: RemoteToolInfo[]; truncated?: boolean; skipped: number };
          if (def.protocol === "mcp") {
            const access = await checks.connectorAccess({
              connection: slug,
              tool: slug,
              principal,
              ...(opts.refusalLinks === false ? { refusalLinks: false } : {}),
            });
            listed = await engine.remoteMcpTools(slug, access.headers);
          } else {
            listed = await engine.remoteOperations(slug);
          }
          const policy = toolPolicy(def);
          return {
            slug,
            protocol: def.protocol,
            tools: listed.tools.map((tool) => {
              const usable = isToolName(tool.name);
              const { allowed, approval, isNew } = policy({ ...tool, readOnly: onlyReads(tool) });
              return {
                ...tool,
                usable,
                allowed: usable && allowed,
                approval,
                ...(isNew ? { new: true as const } : {}),
              };
            }),
            missing: listed.truncated === true ? [] : missingNames(def, listed.tools),
            truncated: listed.truncated === true,
            skipped: listed.skipped,
          };
        } catch (error) {
          if (error instanceof OpenConnectError && error.code === "bad_request") throw error;
          throw checks.asRefusal(error);
        }
      },
    );
  }

  /**
   * What the caller must enforce for one remote tool of a connector: approval, DM-only and whether it is
   * offered at all. A tool not said to be `readOnly` counts as one that may write. Refused
   * (not_granted) unless the principal may use the connector, with the same answer whether or not
   * one of that name exists. open-connect never runs tools, so it can't enforce these.
   */
  async function connectorPolicy(
    slug: string,
    principal: Principal,
    tool?: PolicyTool,
  ): Promise<ConnectorPolicy> {
    if (tool !== undefined && typeof tool?.name !== "string") {
      throw new OpenConnectError("bad_request", "The tool must be { name, readOnly? }.");
    }
    try {
      checkActor(principal);
      await engine.ensureDefinitions();
      const loaded = typeof slug === "string" ? engine.connectors().get(slug) : undefined;
      if (loaded && loaded.problem === undefined && checks.mayUse(await checks.holders(principal), slug)) {
        const { dmOnly } = loaded.def;
        const { approval, allowed } = toolPolicy(loaded.def)(tool);
        return { approval, dmOnly, allowed: allowed && (tool === undefined || isToolName(tool.name)) };
      }
    } catch (error) {
      if (error instanceof OpenConnectError && error.code === "bad_request") throw error;
      throw checks.asRefusal(error);
    }
    throw new Refusal("not_granted", `This ${principal.type} may not use a connector of that name.`);
  }

  return {
    admin: {
      listConnectors,
      getConnector,
      saveConnector,
      deleteConnector,
      probeMcp,
      listProviders,
      toolSources,
      /** Whether the principal holds open-connect:admin, through a grant in code. */
      isAdmin,
    },
    listAvailableConnectors,
    listRemoteTools,
    connectorPolicy,
  };
}
