import { CREDENTIAL_MODES } from "./catalog.js";
import { CONNECTOR_CAPABILITY_PREFIX, isToolName, remoteToolAllowed } from "./connectors.js";
import type { AccessResult, ConnectSessionInput, Engine } from "./engine.js";
import { OpenConnectError, Refusal } from "./errors.js";
import { createGitHub, isGitHubApp, permissionsOf } from "./github.js";
import type { CredentialRow } from "./storage.js";
import {
  APP_PRINCIPAL,
  type Principal,
  principalKey,
  type TokenRequest,
  type TokenResult,
  type ToolDefinition,
} from "./types.js";

const TOKEN_OWNERS = new Set<unknown>(["user", "bot", "app"]);

function validPrincipal(principal: Principal | undefined): principal is Principal {
  return (
    !!principal &&
    (principal.type === "user" || principal.type === "agent" || principal.type === "app") &&
    typeof principal.id === "string" &&
    principal.id !== ""
  );
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

/** The grant check, the scope check, token() and listTools() (design §3). */
export function createChecks(engine: Engine, github = createGitHub(engine)) {
  const { options } = engine;
  // Checked once here; a connector's tool and grants are built by the engine and need no check.
  const tools = options.tools ?? {};
  const grants = options.grants ?? {};

  // Configs can come from JSON (the service), so check the shape TypeScript can't.
  for (const [name, tool] of Object.entries(tools)) {
    if (typeof tool?.connection !== "string" || !Object.hasOwn(options.connections, tool.connection)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" uses connection "${String(tool?.connection)}", which isn't defined.`,
      );
    }
    if (!TOKEN_OWNERS.has(tool.token)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" has token "${String(tool.token)}"; use "user", "bot" or "app".`,
      );
    }
    if (typeof tool.capability !== "string" || tool.capability === "") {
      throw new OpenConnectError("config_error", `Tool "${name}" needs a capability.`);
    }
    if (tool.capability.startsWith(CONNECTOR_CAPABILITY_PREFIX)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" uses capability "${tool.capability}", but "${CONNECTOR_CAPABILITY_PREFIX}" capabilities belong to self-serve connectors, which grant them. Pick another capability.`,
      );
    }
    if (tool.scopes !== undefined && !isStringList(tool.scopes)) {
      throw new OpenConnectError("config_error", `Tool "${name}" has scopes that aren't a list of strings.`);
    }
    if (appMode(tool.connection) === "github") {
      // A GitHub App tool without permissions would get a token with all of the installation's.
      const permissions = permissionsOf(tool.permissions);
      if (!permissions || Object.keys(permissions).length === 0) {
        throw new OpenConnectError(
          "config_error",
          `Tool "${name}" is on a GitHub App connection, so it must declare permissions, such as { issues: "read" }.`,
        );
      }
      if (tool.token === "user") {
        throw new OpenConnectError(
          "config_error",
          `Tool "${name}" is on a GitHub App connection with token "user"; installation tokens act as the app, not a person, so use token "app" or "bot".`,
        );
      }
      if (tool.allRepositories !== undefined && typeof tool.allRepositories !== "boolean") {
        throw new OpenConnectError(
          "config_error",
          `Tool "${name}" has an allRepositories that isn't true or false.`,
        );
      }
    } else if (tool.permissions !== undefined || tool.allRepositories !== undefined) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" declares permissions or allRepositories, which only GitHub App connections use; declare scopes instead.`,
      );
    }
    const provider = options.connections[tool.connection]?.provider;
    if (provider === "snowflake-jwt" && (tool.token === "user" || (tool.scopes ?? []).length > 0)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}": a Snowflake key-pair connection holds one key for the app, so its tools use token "app" or "bot" and declare no scopes.`,
      );
    }
    if (provider === "google-service-account" && (tool.scopes ?? []).length === 0) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}": a Google service-account token is minted for the tool's scopes, so the tool must declare them.`,
      );
    }
  }
  for (const [capability, holders] of Object.entries(grants)) {
    if (!isStringList(holders)) {
      throw new OpenConnectError("config_error", `Grant "${capability}" isn't a list of strings.`);
    }
    if (capability.startsWith(CONNECTOR_CAPABILITY_PREFIX)) {
      throw new OpenConnectError(
        "config_error",
        `Grant "${capability}": "${CONNECTOR_CAPABILITY_PREFIX}" capabilities belong to self-serve connectors. Grant a connector with its allowedGroups instead.`,
      );
    }
  }

  /** "github" for a github-app connection; the engine refused any other APP one at startup. A connection the catalog can't load fails later, at use. */
  function appMode(connection: string): "github" | "none" {
    try {
      return isGitHubApp(engine.providerFor(connection)) ? "github" : "none";
    } catch {
      return "none";
    }
  }

  function toolNamed(name: string): ToolDefinition | undefined {
    const all = engine.tools();
    return Object.hasOwn(all, name) ? all[name] : undefined;
  }

  async function holders(principal: Principal): Promise<Set<string>> {
    let groups: unknown;
    try {
      groups = options.groups ? await options.groups(principal) : [];
    } catch (error) {
      if (error instanceof Error) report(error);
      throw new Refusal("unavailable", "open-connect couldn't look up this principal's groups. Try again.");
    }
    if (!isStringList(groups)) {
      throw new Refusal("unavailable", "The group lookup didn't return a list of group names.");
    }
    return new Set([principalKey(principal), ...groups.map((group) => `group:${group}`)]);
  }

  function granted(tool: ToolDefinition, keys: Set<string>): boolean {
    const all = engine.grants();
    const allowed = Object.hasOwn(all, tool.capability) ? (all[tool.capability] ?? []) : [];
    return allowed.some((entry) => keys.has(entry));
  }

  /**
   * Whether the principal holds a capability through the grants written in code. Admin rights are
   * checked this way so that nothing stored in the database can grant them.
   */
  async function holdsStatic(principal: Principal, capability: string): Promise<boolean> {
    if (!validPrincipal(principal)) return false;
    const keys = await holders(principal);
    const allowed = Object.hasOwn(grants, capability) ? (grants[capability] ?? []) : [];
    return allowed.some((entry) => keys.has(entry));
  }

  /** Whether holders (from holders()) include one the tool's capability is granted to, in code or by its connector. */
  function mayUse(keys: Set<string>, name: string): boolean {
    const tool = toolNamed(name);
    return !!tool && granted(tool, keys);
  }

  /**
   * A connector's tool filter, checked once the grant check passed. The token reaches the whole MCP
   * server, so the caller must also keep the model to the tools it asked for; this refuses the token
   * to a caller that names a blocked tool, or names none when the connector has a filter.
   */
  function filterCheck(request: TokenRequest): void {
    if (request.remoteTool !== undefined && !isToolName(request.remoteTool)) {
      throw new Refusal(
        "not_granted",
        'remoteTool must be a tool name: 1 to 128 letters, digits, "_", "-" or ".".',
      );
    }
    if (engine.isStatic(request.connection)) return;
    const loaded = engine.connectors().get(request.connection);
    if (!loaded) return;
    if (request.remoteTool === undefined && request.toolFilterEnforced === true) return;
    if (!remoteToolAllowed(loaded.def.toolFilter, request.remoteTool)) {
      throw new Refusal(
        "not_granted",
        request.remoteTool === undefined
          ? `Connector "${request.connection}" allows only some of its tools, so the request must name the remote tool (remoteTool).`
          : `Connector "${request.connection}" doesn't allow the remote tool "${request.remoteTool}". Ask an admin to allow it.`,
      );
    }
  }

  /** Whose credential a tool uses. Anything but these three was refused at startup. */
  function owner(tool: ToolDefinition, principal: Principal): Principal {
    switch (tool.token) {
      case "user":
        return principal;
      case "bot":
      case "app":
        return APP_PRINCIPAL;
      default:
        throw new OpenConnectError("config_error", `A tool has token "${String(tool.token)}".`);
    }
  }

  function missingScopes(tool: ToolDefinition, row: CredentialRow): string[] {
    const have = new Set(row.scopes);
    return (tool.scopes ?? []).filter((scope) => !have.has(scope));
  }

  async function grantCheck(request: TokenRequest): Promise<ToolDefinition> {
    if (!validPrincipal(request.principal)) {
      throw new Refusal(
        "not_granted",
        "The request has no valid principal (a type of user, agent or app, and an id).",
      );
    }
    if (typeof request.tool !== "string" || typeof request.connection !== "string") {
      throw new Refusal("not_granted", "The request needs a tool and a connection, both as strings.");
    }
    const tool = toolNamed(request.tool);
    if (!tool) throw new Refusal("not_granted", `No tool named "${request.tool}" is enabled.`);
    if (tool.connection !== request.connection) {
      throw new Refusal(
        "not_granted",
        `Tool "${request.tool}" uses connection "${tool.connection}", not "${request.connection}".`,
      );
    }
    if (!granted(tool, await holders(request.principal))) {
      throw new Refusal(
        "not_granted",
        `This ${request.principal.type} doesn't hold "${tool.capability}", which "${request.tool}" needs. Ask an admin to grant it.`,
      );
    }
    return tool;
  }

  function report(error: Error): void {
    try {
      options.onError?.(error);
    } catch {
      // A failing error hook must not change the refusal.
    }
  }

  /** Everything token() and listTools() throw is a Refusal; other errors also go to onError. */
  function asRefusal(error: unknown): Refusal {
    if (error instanceof Refusal) return error;
    if (error instanceof Error) report(error);
    if (error instanceof OpenConnectError) {
      return new Refusal(
        "unavailable",
        "open-connect couldn't use this connection's configuration or stored credential. An operator should check it.",
      );
    }
    return new Refusal("unavailable", "open-connect couldn't reach its storage or the provider. Try again.");
  }

  function resultOf(result: Omit<AccessResult, "row">): TokenResult {
    return {
      token: result.token,
      headers: result.headers,
      ...(result.expiresAt !== undefined ? { expiresAt: result.expiresAt } : {}),
      ...(result.baseUrl !== undefined ? { baseUrl: result.baseUrl } : {}),
      metadata: result.metadata,
    };
  }

  /** The token path without its audit event: the grant check, the tool filter (when `filter`), refresh, the scope check. */
  async function issue(request: TokenRequest, filter: boolean): Promise<TokenResult> {
    await engine.ensureDefinitions();
    const tool = await grantCheck(request);
    if (filter) filterCheck(request);
    const links = request.refusalLinks !== false;
    if (appMode(request.connection) === "github") {
      return github.installationToken(request, tool, owner(tool, request.principal));
    }
    if (engine.isSigned(request.connection)) {
      const signed = await engine.signedAccess(
        request.connection,
        owner(tool, request.principal),
        tool.token,
        tool.scopes ?? [],
      );
      return resultOf(signed);
    }
    if (engine.isOpen(request.connection)) return resultOf(engine.openAccess(request.connection));
    const access = async (row: CredentialRow) => {
      const missing = missingScopes(tool, row);
      if (missing.length === 0) return;
      const shared = row.principal.type === "app";
      const hint = !shared
        ? "Connect it again to grant them."
        : engine.hasConnectFlow(request.connection)
          ? "Ask an admin to connect the shared connection again."
          : "Ask an admin to allow them for the connection's client at the provider.";
      throw new Refusal(
        "missing_scope",
        `The connection lacks ${missing.join(", ")}, which "${request.tool}" needs. ${hint}`,
        {
          missingScopes: missing,
          // No link for the shared credential: see refusalLink in engine.ts.
          ...(shared || !links || !engine.hasConnectFlow(request.connection)
            ? {}
            : {
                connectUrl: await engine.connectUrl({
                  connection: request.connection,
                  principal: row.principal,
                }),
              }),
        },
      );
    };
    const result = await engine.access(request.connection, owner(tool, request.principal), access, {
      links,
      request: request.request,
      rejected: typeof request.rejectedToken === "string" ? request.rejectedToken : undefined,
    });
    return resultOf(result);
  }

  /**
   * A connector's token for listing its remote tools: the grant and scope checks as token() makes
   * them, but no tool filter, since listing shows every tool. Not audited here; the caller audits.
   * The token never leaves open-connect.
   */
  async function connectorAccess(request: TokenRequest): Promise<TokenResult> {
    try {
      return await issue(request, false);
    } catch (error) {
      throw asRefusal(error);
    }
  }

  /** Returns a token for exactly this tool, or throws a Refusal. Every decision is audited. */
  async function token(request: TokenRequest): Promise<TokenResult> {
    const event = {
      action: "token",
      connection: String(request?.connection),
      tool: String(request?.tool),
      // Only a well-formed name for a connector, where it decides: the audit log keeps no free text.
      ...(isToolName(request?.remoteTool) && !engine.isStatic(String(request?.connection))
        ? { remoteTool: request.remoteTool }
        : {}),
      ...(request?.toolFilterEnforced === true && !engine.isStatic(String(request?.connection))
        ? { toolFilterEnforced: true as const }
        : {}),
      ...(validPrincipal(request?.principal) ? { principal: request.principal } : {}),
      ...(typeof request?.caller === "string" ? { caller: request.caller } : {}),
    };
    try {
      const result = await issue(request, true);
      await engine.audit({ ...event, decision: "allowed" });
      return result;
    } catch (error) {
      const refusal = asRefusal(error);
      await engine.audit({ ...event, decision: "refused", code: refusal.code }).catch(() => undefined);
      throw refusal;
    }
  }

  /**
   * An expired credential with no refresh token can't produce a token. A refresh token the provider
   * has revoked can't be seen without calling it, so such a tool stays listed until token() finds out.
   */
  function deadEnd(row: CredentialRow): boolean {
    if (row.expiresAt === null || row.expiresAt > engine.now()) return false;
    // A token made from stored fields, or from the connection's client credentials, is made again at use.
    const mode = engine.providerFor(row.connection).auth_mode;
    if (mode === "OAUTH2_CC" || CREDENTIAL_MODES.has(mode)) return false;
    return !engine.openSecret(row).refreshToken;
  }

  /**
   * The tools this principal would get a token for now: granted, connected, with every scope.
   * It calls no provider, so a tool whose refresh token was revoked at the provider stays listed
   * until token() learns that and refuses with reconsent_required.
   */
  async function listTools(principal: Principal): Promise<string[]> {
    try {
      return await usableTools(principal);
    } catch (error) {
      throw asRefusal(error);
    }
  }

  async function usableTools(principal: Principal): Promise<string[]> {
    if (!validPrincipal(principal)) return [];
    await engine.ensureDefinitions();
    const keys = await holders(principal);
    const names: string[] = [];
    for (const [name, tool] of Object.entries(engine.tools()).sort(([a], [b]) => a.localeCompare(b))) {
      if (!granted(tool, keys)) continue;
      // Signed providers have nothing stored: usable when the principal maps to whoever the token acts as.
      if (engine.isSigned(tool.connection)) {
        let usable = false;
        try {
          usable = await engine.signedUsable(tool.connection, owner(tool, principal), tool.token);
        } catch (error) {
          // An impersonate function that throws leaves this tool out; the error goes to onError only.
          if (error instanceof Error) report(error);
        }
        if (usable) names.push(name);
        continue;
      }
      const provider = engine.providerFor(tool.connection);
      if (provider.auth_mode === "NONE") {
        names.push(name);
        continue;
      }
      if (isGitHubApp(provider)) {
        const row = await engine.storage.getCredential(tool.connection, owner(tool, principal));
        if (
          row?.status === "active" &&
          engine.rowBelongs(tool.connection, row) &&
          github.missingPermissions(tool, row).length === 0
        )
          names.push(name);
        continue;
      }
      const credentialOwner = provider.auth_mode === "OAUTH2_CC" ? APP_PRINCIPAL : owner(tool, principal);
      const row = await engine.storage.getCredential(tool.connection, credentialOwner);
      // Client credentials mint a token on demand, with the consent scopes that cover every tool.
      if (
        provider.auth_mode === "OAUTH2_CC" &&
        (!row || !engine.rowBelongs(tool.connection, row) || engine.asksForMore(tool.connection, row))
      ) {
        names.push(name);
        continue;
      }
      if (
        row?.status === "active" &&
        engine.rowBelongs(tool.connection, row) &&
        missingScopes(tool, row).length === 0 &&
        !deadEnd(row)
      )
        names.push(name);
    }
    return names;
  }

  /**
   * Where a principal stands with one tool's credential, the way token() would find it, without
   * calling the provider: connected, not connected, or connected in a way token() refuses (revoked,
   * missing a scope, expired with no refresh token).
   */
  async function credentialStatus(
    name: string,
    principal: Principal,
  ): Promise<"connected" | "not_connected" | "reconsent_required"> {
    return (await credentialState(name, principal)).status;
  }

  /** credentialStatus, with the row it read (none when it counts as not connected). */
  async function credentialState(
    name: string,
    principal: Principal,
  ): Promise<{ status: "connected" | "not_connected" | "reconsent_required"; row?: CredentialRow }> {
    const tool = toolNamed(name);
    if (!tool) return { status: "not_connected" };
    // Signed providers store nothing: connected whenever the token can be signed for this principal.
    if (engine.isSigned(tool.connection)) {
      let usable = false;
      try {
        usable = await engine.signedUsable(tool.connection, owner(tool, principal), tool.token);
      } catch (error) {
        if (error instanceof Error) report(error);
      }
      return { status: usable ? "connected" : "not_connected" };
    }
    const provider = engine.providerFor(tool.connection);
    if (provider.auth_mode === "NONE") return { status: "connected" };
    // Client credentials: the app's row, minted on first use, so none yet still counts as connected.
    const clientCredentials = provider.auth_mode === "OAUTH2_CC";
    const row = await engine.storage.getCredential(
      tool.connection,
      clientCredentials ? APP_PRINCIPAL : owner(tool, principal),
    );
    // A row made for another connector id is deleted on use, so it counts as none.
    if (!row || !engine.rowBelongs(tool.connection, row)) {
      return { status: clientCredentials ? "connected" : "not_connected" };
    }
    const usable =
      row.status === "active" &&
      (isGitHubApp(provider)
        ? github.missingPermissions(tool, row).length === 0
        : (engine.asksForMore(tool.connection, row) || missingScopes(tool, row).length === 0) &&
          !deadEnd(row));
    return { status: usable ? "connected" : "reconsent_required", row };
  }

  /**
   * A connect link. For a self-serve connector, only for a principal that may use it (never for
   * someone else's personal connector, or one not granted to it), or for an org app connector's
   * shared credential, which the app principal holds for everyone granted it.
   */
  async function connectUrl(input: ConnectSessionInput): Promise<string> {
    await engine.ensureDefinitions();
    const connection = input?.connection;
    const loaded =
      typeof connection === "string" && !engine.isStatic(connection)
        ? engine.connectors().get(connection)
        : undefined;
    if (loaded) {
      const principal = input.principal;
      const shared =
        loaded.def.authMode === "app" &&
        loaded.def.ownerScope === "org" &&
        principal?.type === "app" &&
        principal.id === APP_PRINCIPAL.id;
      if (!shared && (!validPrincipal(principal) || !mayUse(await holders(principal), loaded.def.slug))) {
        throw new Refusal(
          "not_granted",
          "This principal may not use this connector, so it gets no link to connect it.",
        );
      }
    }
    return engine.connectUrl(input);
  }

  return {
    token,
    listTools,
    holdsStatic,
    mayUse,
    asRefusal,
    holders,
    credentialStatus,
    credentialState,
    validPrincipal,
    connectUrl,
    connectorAccess,
  };
}
