import { createPrivateKey, type KeyObject, sign } from "node:crypto";
import type { ResolvedProvider } from "./catalog.js";
import { randomToken, safeEqual } from "./crypto.js";
import { type Engine, REJECTED_MIN_AGE_MS } from "./engine.js";
import { isRefusal, OpenConnectError, Refusal } from "./errors.js";
import { type Held, holdOver, holds } from "./outage.js";
import { PROVIDER_TIMEOUT_MS, ProviderCallError } from "./provider-http.js";
import type { CredentialRow } from "./storage.js";
import {
  APP_PRINCIPAL,
  type Principal,
  type TokenRequest,
  type TokenResult,
  type ToolDefinition,
} from "./types.js";

// GitHub: set iat "60 seconds in the past" for clock drift; exp "no more than 10 minutes into the future"
// (docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app).
// exp counts the 10 minutes from the backdated iat, so a clock up to 60 s ahead of GitHub's still passes.
const JWT_BACKDATE_S = 60;
const JWT_MAX_LIFETIME_S = 10 * 60;

// GitHub: "You can list up to 500 repositories." when narrowing an installation token
// (docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).
export const MAX_TOKEN_REPOSITORIES = 500;

export type PermissionLevel = "read" | "write" | "admin";
const RANK: Record<PermissionLevel, number> = { read: 1, write: 2, admin: 3 };

const NAME = /^[A-Za-z0-9._-]+$/;
const ACCOUNT = /^[A-Za-z0-9-]+$/;

export function isPermissionLevel(value: unknown): value is PermissionLevel {
  return value === "read" || value === "write" || value === "admin";
}

/** A permissions object such as `{ issues: "write" }`, or undefined if the shape is wrong. */
export function permissionsOf(value: unknown): Record<string, PermissionLevel> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const out: Record<string, PermissionLevel> = {};
  for (const [name, level] of Object.entries(value)) {
    if (!NAME.test(name) || !isPermissionLevel(level)) return undefined;
    out[name] = level;
  }
  return out;
}

/** Entries of `wanted` that `have` doesn't cover, as `name:level`. Write covers read; admin covers both. */
export function uncovered(
  wanted: Record<string, PermissionLevel>,
  have: Record<string, PermissionLevel>,
): string[] {
  return Object.entries(wanted)
    .filter(([name, level]) => {
      const held = Object.hasOwn(have, name) ? have[name] : undefined;
      return !held || RANK[held] < RANK[level];
    })
    .map(([name, level]) => `${name}:${level}`)
    .sort();
}

export interface InstallationInfo {
  installationId: string;
  account: { login: string; type: string };
  /** What the installation granted the app. A token can never carry more. */
  permissions: Record<string, PermissionLevel>;
  repositorySelection: string;
}

/** Where to find an installation: its id, or the organization or user account it is installed on. */
export type InstallationLookup = { installationId: string | number } | { org: string } | { user: string };

/** GitHub App connections are the catalog's `github-app` provider, in its APP auth mode. */
export function isGitHubApp(provider: ResolvedProvider): boolean {
  return provider.name === "github-app" && provider.auth_mode === "APP";
}

function grantedPermissions(row: CredentialRow): Record<string, PermissionLevel> {
  return permissionsOf(row.metadata.permissions) ?? {};
}

/** A minted installation token, for the cache. */
interface Minted extends Held {
  token: string;
}

/** GitHub App installations linked per principal, and installation tokens narrowed per tool (design §5). */
export function createGitHub(engine: Engine) {
  const { storage } = engine;
  // Installation tokens in memory only, never in storage, keyed by everything that shapes one (design §5).
  const cache = new Map<string, Minted>();
  const inflight = new Map<string, Promise<Minted>>();

  function sweep(now: number): void {
    for (const [k, v] of cache) if (v.expiresAt <= now) cache.delete(k);
  }

  function app(connection: string): {
    provider: ResolvedProvider;
    apiBase: string;
    appId: string;
    key: KeyObject;
  } {
    const def = engine.definition(connection);
    const provider = engine.providerFor(connection);
    if (!isGitHubApp(provider)) {
      throw new OpenConnectError("config_error", `Connection "${connection}" isn't a GitHub App connection.`);
    }
    if (!def.appId || !/^\d+$/.test(def.appId)) {
      throw new OpenConnectError(
        "config_error",
        `Connection "${connection}" needs appId, the GitHub App's numeric id.`,
      );
    }
    let key: KeyObject;
    try {
      // Keys pasted from JSON or an env var often carry literal "\n", as Google and Snowflake keys do.
      const pem = def.privateKey ?? "";
      key = createPrivateKey(pem.replaceAll("\\r\\n", "\n").replaceAll("\\n", "\n"));
    } catch {
      // The parser's error is dropped: it could quote the key.
      throw new OpenConnectError(
        "config_error",
        `Connection "${connection}" needs privateKey, the GitHub App's private key in PEM form.`,
      );
    }
    if (key.asymmetricKeyType !== "rsa") {
      throw new OpenConnectError(
        "config_error",
        `Connection "${connection}" needs an RSA private key: GitHub signs app JWTs with RS256.`,
      );
    }
    const apiBase = provider.proxy?.base_url;
    if (!apiBase)
      throw new OpenConnectError("config_error", `Provider "${provider.name}" has no API base URL.`);
    return { provider, apiBase: apiBase.replace(/\/+$/, ""), appId: def.appId, key };
  }

  /** The app JWT: RS256 over `{ iat, exp, iss }`, signed with node:crypto. */
  function appJwt(appId: string, key: KeyObject): string {
    const iat = Math.floor(engine.now() / 1000) - JWT_BACKDATE_S;
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const input = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({ iat, exp: iat + JWT_MAX_LIFETIME_S, iss: appId })}`;
    return `${input}.${sign("sha256", Buffer.from(input), key).toString("base64url")}`;
  }

  async function call(
    connection: string,
    apiBase: string,
    method: "GET" | "POST",
    path: string,
    bearer: string,
    body?: unknown,
  ): Promise<Record<string, unknown>> {
    let response: Response;
    try {
      // A connector's app calls go through the guarded fetch (engine.fetchFor).
      response = await engine.fetchFor(connection)(`${apiBase}${path}`, {
        method,
        headers: {
          accept: "application/vnd.github+json",
          authorization: `Bearer ${bearer}`,
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        body: body === undefined ? null : JSON.stringify(body),
        redirect: "manual",
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
      });
    } catch (error) {
      // A blocked address is a refusal of its own, not a provider failure.
      if (isRefusal(error)) throw error;
      throw new ProviderCallError(0, undefined);
    }
    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      parsed = undefined;
    }
    // GitHub's error bodies carry a message, never an OAuth code; only the status goes on.
    if (!response.ok) throw new ProviderCallError(response.status, undefined);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
      throw new ProviderCallError(response.status, undefined);
    return parsed as Record<string, unknown>;
  }

  function lookupPath(lookup: InstallationLookup): string {
    if ("installationId" in lookup) {
      const id = String(lookup.installationId);
      if (!/^\d+$/.test(id)) throw new OpenConnectError("bad_request", "installationId must be a number.");
      return `/app/installations/${id}`;
    }
    if ("org" in lookup) {
      if (!ACCOUNT.test(lookup.org))
        throw new OpenConnectError("bad_request", "org must be a GitHub account name.");
      return `/orgs/${lookup.org}/installation`;
    }
    if ("user" in lookup && ACCOUNT.test(lookup.user)) return `/users/${lookup.user}/installation`;
    throw new OpenConnectError("bad_request", "Name an installationId, an org or a user.");
  }

  /**
   * Admin only: finds the app's installation on an account and links it to the app principal, whose
   * tools (token "bot" or "app") then get tokens narrowed from it. Installation tokens act as the app,
   * never as a person, so no other principal can hold a link. Stores no secret. Expose it only to admins:
   * whoever calls it chooses which account's repositories the app's tools reach.
   */
  async function linkInstallation(input: {
    connection: string;
    principal: Principal;
    installation: InstallationLookup;
  }): Promise<InstallationInfo> {
    if (input.principal?.type !== APP_PRINCIPAL.type || input.principal.id !== APP_PRINCIPAL.id) {
      throw new OpenConnectError(
        "bad_request",
        "Link a GitHub App installation to the app principal: installation tokens act as the app, not as a person.",
      );
    }
    const { apiBase, appId, key } = app(input.connection);
    const path = lookupPath(input.installation);
    let body: Record<string, unknown>;
    try {
      body = await call(input.connection, apiBase, "GET", path, appJwt(appId, key));
    } catch (error) {
      if (!(error instanceof ProviderCallError)) throw error;
      await engine.audit({
        action: "connect",
        decision: "refused",
        connection: input.connection,
        principal: input.principal,
        code: "provider_error",
      });
      throw new Refusal(
        "provider_error",
        error.status === 404
          ? "GitHub has no installation of this app there. Install the app on the account first."
          : `GitHub refused the installation lookup. ${error.message}`,
        { providerStatus: error.status },
      );
    }
    const account = body.account as Record<string, unknown> | null | undefined;
    const permissions = permissionsOf(body.permissions);
    const id = body.id;
    if (typeof id !== "number" || !permissions || typeof account?.login !== "string") {
      throw new Refusal(
        "provider_error",
        "GitHub answered the installation lookup without an id, account or permissions.",
      );
    }
    const info: InstallationInfo = {
      installationId: String(id),
      account: { login: account.login, type: typeof account.type === "string" ? account.type : "" },
      permissions,
      repositorySelection: typeof body.repository_selection === "string" ? body.repository_selection : "",
    };
    await storage.withCredentialLock(input.connection, input.principal, async () => {
      const previous = await storage.getCredential(input.connection, input.principal);
      const at = engine.now();
      await storage.saveCredential({
        id: previous?.id ?? randomToken(16),
        connection: input.connection,
        principal: input.principal,
        provider: engine.providerFor(input.connection).name,
        status: "active",
        scopes: Object.entries(permissions)
          .map(([name, level]) => `${name}:${level}`)
          .sort(),
        metadata: {
          // A connector's id, so the link goes with the connector it was made for (engine.rowBelongs).
          ...engine.connectorData(input.connection),
          installation_id: info.installationId,
          account: info.account,
          permissions,
          repository_selection: info.repositorySelection,
        },
        secret: engine.sealSecret(input.connection, input.principal, {}),
        expiresAt: null,
        createdAt: previous?.createdAt ?? at,
        updatedAt: at,
        refreshedAt: null,
      });
    });
    await engine.audit({
      action: "connect",
      decision: "allowed",
      connection: input.connection,
      principal: input.principal,
    });
    return info;
  }

  /** The installation's grant doesn't cover what the tool declares: the scope check for GitHub Apps. */
  function missingPermissions(tool: ToolDefinition, row: CredentialRow): string[] {
    return uncovered(permissionsOf(tool.permissions) ?? {}, grantedPermissions(row));
  }

  function requestedPermissions(
    request: TokenRequest,
    tool: ToolDefinition,
  ): Record<string, PermissionLevel> {
    const declared = permissionsOf(tool.permissions) ?? {};
    if (request.permissions === undefined) return declared;
    const asked = permissionsOf(request.permissions);
    if (!asked || Object.keys(asked).length === 0) {
      throw new Refusal(
        "not_granted",
        "permissions must name at least one permission, each read, write or admin.",
      );
    }
    const outside = uncovered(asked, declared);
    if (outside.length > 0) {
      throw new Refusal(
        "not_granted",
        `Tool "${request.tool}" declares no ${outside.join(", ")}. Ask for its declared permissions or fewer.`,
      );
    }
    return asked;
  }

  function repositoryNames(
    request: TokenRequest,
    tool: ToolDefinition,
    account: string,
  ): string[] | undefined {
    if (request.repositories === undefined) {
      if (tool.allRepositories === true) return undefined;
      throw new Refusal(
        "not_granted",
        `Tool "${request.tool}" must name the repositories its token may reach; it doesn't declare allRepositories.`,
      );
    }
    const list = request.repositories;
    if (!Array.isArray(list) || list.length === 0 || !list.every((item) => typeof item === "string")) {
      throw new Refusal("not_granted", "repositories must be a non-empty list of repository names.");
    }
    if (list.length > MAX_TOKEN_REPOSITORIES) {
      throw new Refusal(
        "not_granted",
        `A GitHub token can name at most ${MAX_TOKEN_REPOSITORIES} repositories; this request names ${list.length}.`,
      );
    }
    const names = new Set<string>();
    for (const entry of list) {
      const [owner, name] = entry.includes("/") ? entry.split("/", 2) : [account, entry];
      if (!name || !NAME.test(name) || entry.split("/").length > 2) {
        throw new Refusal("not_granted", `"${entry}" isn't a repository name.`);
      }
      if (owner?.toLowerCase() !== account.toLowerCase()) {
        throw new Refusal(
          "not_granted",
          `Repository "${entry}" isn't on ${account}, the account this installation is on.`,
        );
      }
      names.add(name);
    }
    return [...names];
  }

  /**
   * An installation token for exactly this tool: its declared permissions (or fewer) and the
   * repositories the request names. Kept in memory per installation, permissions and repositories,
   * and reused while it has half its hour left; a token the caller reports turned down is dropped
   * once it is REJECTED_MIN_AGE_MS old.
   */
  async function installationToken(
    request: TokenRequest,
    tool: ToolDefinition,
    owner: Principal,
  ): Promise<TokenResult> {
    const permissions = requestedPermissions(request, tool);
    const found = await storage.getCredential(request.connection, owner);
    // A link made for a connector that was since re-created or repointed isn't this one's, nor is
    // another provider's credential, left when the connection was switched to GitHub.
    const ours =
      found &&
      engine.rowBelongs(request.connection, found) &&
      !engine.madeForAnother(engine.providerFor(request.connection), found);
    const row = ours ? found : null;
    const shared = owner.type === "app";
    if (!row) {
      throw new Refusal(
        "not_connected",
        shared
          ? "No GitHub App installation is linked for the app. Ask an admin to link one."
          : `No GitHub App installation is linked for this ${owner.type}. Ask an admin to link the installation on your account.`,
      );
    }
    if (row.status === "revoked") {
      throw new Refusal(
        "reconsent_required",
        "The linked GitHub App installation is gone. Ask an admin to install the app again and link it.",
      );
    }
    const missing = uncovered(permissions, grantedPermissions(row));
    if (missing.length > 0) {
      throw new Refusal(
        "missing_scope",
        `The GitHub App installation doesn't grant ${missing.join(", ")}, which "${request.tool}" needs. An owner of the account must accept the app's permissions on GitHub; then link the installation again.`,
        { missingScopes: missing },
      );
    }
    const account = (row.metadata.account as { login?: unknown } | undefined)?.login;
    const repositories = repositoryNames(request, tool, typeof account === "string" ? account : "");
    const installationId = row.metadata.installation_id;
    if (typeof installationId !== "string" || !/^\d+$/.test(installationId)) {
      throw new OpenConnectError("config_error", "A linked GitHub installation has no installation id.");
    }
    const { apiBase, appId, key } = app(request.connection);
    const cacheKey = [
      request.connection,
      `${owner.type}:${owner.id}`,
      row.id,
      installationId,
      appId,
      engine.connectorData(request.connection).connectorId ?? "",
      Object.entries(permissions)
        .map(([name, level]) => `${name}:${level}`)
        .sort()
        .join(","),
      repositories ? [...new Set(repositories.map((name) => name.toLowerCase()))].sort().join(",") : "*",
    ].join("\u0000");
    const now = engine.now();
    sweep(now);
    const cached = cache.get(cacheKey);
    const rejected = typeof request.rejectedToken === "string" ? request.rejectedToken : "";
    if (
      cached &&
      rejected !== "" &&
      safeEqual(cached.token, rejected) &&
      now - cached.issuedAt >= REJECTED_MIN_AGE_MS
    )
      cache.delete(cacheKey);
    else if (cached && holds(cached, now)) return resultOf(cached);
    const running = inflight.get(cacheKey);
    if (running) return resultOf(await running);
    const work = (async () => {
      const minted = await mint(
        request,
        owner,
        installationId,
        apiBase,
        appId,
        key,
        permissions,
        repositories,
      ).catch((error: unknown) => holdOver(error, cache.get(cacheKey), engine.now()));
      sweep(engine.now());
      cache.set(cacheKey, minted);
      return minted;
    })();
    inflight.set(cacheKey, work);
    try {
      return resultOf(await work);
    } finally {
      if (inflight.get(cacheKey) === work) inflight.delete(cacheKey);
    }
  }

  function resultOf(minted: Minted): TokenResult {
    return {
      token: minted.token,
      expiresAt: minted.expiresAt,
      headers: { authorization: `Bearer ${minted.token}` },
    };
  }

  async function mint(
    request: TokenRequest,
    owner: Principal,
    installationId: string,
    apiBase: string,
    appId: string,
    key: KeyObject,
    permissions: Record<string, PermissionLevel>,
    repositories: string[] | undefined,
  ): Promise<Minted> {
    const issuedAt = engine.now();
    let body: Record<string, unknown>;
    try {
      body = await call(
        request.connection,
        apiBase,
        "POST",
        `/app/installations/${installationId}/access_tokens`,
        appJwt(appId, key),
        {
          permissions,
          ...(repositories ? { repositories } : {}),
        },
      );
    } catch (error) {
      if (!(error instanceof ProviderCallError)) throw error;
      if (error.status === 404) {
        const revoked = await storage.withCredentialLock(request.connection, owner, async () => {
          const current = await storage.getCredential(request.connection, owner);
          // An admin may have linked another installation while GitHub answered: leave that one be.
          if (current?.status !== "active" || current.metadata.installation_id !== installationId)
            return false;
          await storage.saveCredential({ ...current, status: "revoked", updatedAt: engine.now() });
          await engine.audit({
            action: "github_installation_gone",
            decision: "allowed",
            connection: request.connection,
            principal: owner,
            code: "reconsent_required",
          });
          return true;
        });
        if (!revoked) {
          throw new Refusal(
            "unavailable",
            "The GitHub installation was linked again while this token was asked for. Try again.",
          );
        }
        throw new Refusal(
          "reconsent_required",
          "GitHub no longer has this installation. Ask an admin to install the app again and link it.",
        );
      }
      throw new Refusal(
        "provider_error",
        error.status === 422
          ? "GitHub refused the narrowed token (422): a named repository or a permission isn't on the installation."
          : `GitHub refused the installation token. ${error.message}`,
        { providerStatus: error.status },
      );
    }
    const token = body.token;
    const expiresAt = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : Number.NaN;
    const granted = permissionsOf(body.permissions);
    if (typeof token !== "string" || token === "" || !Number.isFinite(expiresAt) || !granted) {
      throw new Refusal("provider_error", "GitHub answered without a token, an expiry or its permissions.");
    }
    // Fail closed if GitHub handed back more than was asked for. Repository names are case-insensitive on GitHub.
    const asked = new Set(repositories?.map((name) => name.toLowerCase()));
    const extraRepos =
      repositories !== undefined &&
      (body.repository_selection !== "selected" ||
        !Array.isArray(body.repositories) ||
        body.repositories.some((repo) => {
          const name = (repo as { name?: unknown } | null)?.name;
          return typeof name !== "string" || !asked.has(name.toLowerCase());
        }));
    // Every GitHub App holds read-only metadata, so a narrowed token may carry it unasked.
    const { metadata, ...beyondMetadata } = granted;
    const extraPermissions = uncovered(metadata === "read" ? beyondMetadata : granted, permissions);
    if (extraPermissions.length > 0 || extraRepos) {
      throw new Refusal(
        "provider_error",
        "GitHub returned a token broader than the one asked for, so it wasn't used.",
      );
    }
    return { token, expiresAt, issuedAt };
  }

  return { linkInstallation, installationToken, missingPermissions };
}

export type GitHub = ReturnType<typeof createGitHub>;
