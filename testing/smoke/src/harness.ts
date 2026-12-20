import { randomBytes } from "node:crypto";
import {
  type AuditEvent,
  type CatalogSource,
  type ConnectionDefinition,
  FLOW_TTL_MS,
  type Grants,
  memoryStorage,
  type OpenConnect,
  openConnect,
  PROVIDER_TIMEOUT_MS,
  type Principal,
  principalKey,
  type Storage,
  type TokenResult,
  type ToolDefinition,
} from "@dholliday3/open-connect-core";
import { migrate, postgresStorage } from "@dholliday3/open-connect-postgres";
import { type ServerType, serve } from "@hono/node-server";
import pg from "pg";
import { Redactor } from "./redact.js";

const env = process.env;

/** Live smoke tests run only with OPEN_CONNECT_SMOKE=1 and a provider's own variables. */
export const SMOKE_ENABLED = env.OPEN_CONNECT_SMOKE === "1";
/** Connect through the browser first, instead of starting from a refresh token. */
export const INTERACTIVE = env.OPEN_CONNECT_SMOKE_INTERACTIVE === "1";
/** Replace a stored credential with the refresh token from the environment. */
const RESEED = env.OPEN_CONNECT_SMOKE_RESEED === "1";
const DATABASE_URL = env.OPEN_CONNECT_TEST_DATABASE_URL;
/** With a database and a fixed key, credentials (and rotated refresh tokens) outlive the run. */
const PERSISTENT = Boolean(DATABASE_URL && env.OPEN_CONNECT_SMOKE_KEY);
const PERSISTENT_SCHEMA = "open_connect_smoke";
// Our choice, not a provider's: any free port works; register `${baseUrl}/callback` with the provider.
const DEFAULT_PORT = 8765;

/** Interactive setup waits as long as a connect link lives; each provider call may take its full timeout. */
export const SETUP_TIMEOUT_MS = (INTERACTIVE ? FLOW_TTL_MS : 0) + 4 * PROVIDER_TIMEOUT_MS;
export const TEST_TIMEOUT_MS = 4 * PROVIDER_TIMEOUT_MS;

export const SMOKE_USER: Principal = { type: "user", id: "smoke" };

// Never sent: every run expires the seeded row first, so token() refreshes before any use.
const PLACEHOLDER_ACCESS_TOKEN = "smoke-placeholder-never-sent";

export interface ProviderEnv {
  clientId: string;
  clientSecret: string;
  refreshToken: string | undefined;
  scopes: string[];
}

function list(value: string | undefined): string[] | undefined {
  if (value === undefined || value.trim() === "") return undefined;
  return value.split(/[\s,]+/).filter((item) => item !== "");
}

/**
 * The provider's variables (SMOKE_<NAME>_CLIENT_ID, _CLIENT_SECRET, _REFRESH_TOKEN, _SCOPES), or
 * undefined when its suite should skip: smoke tests are off, or there is no client, or nothing to
 * start from (no refresh token, no stored credential to reuse, and no interactive connect).
 */
export function providerEnv(name: string, defaultScopes: string[]): ProviderEnv | undefined {
  if (!SMOKE_ENABLED) return undefined;
  const clientId = env[`SMOKE_${name}_CLIENT_ID`];
  const clientSecret = env[`SMOKE_${name}_CLIENT_SECRET`];
  const refreshToken = env[`SMOKE_${name}_REFRESH_TOKEN`] || undefined;
  if (!clientId || !clientSecret) return undefined;
  if (!refreshToken && !INTERACTIVE && !PERSISTENT) return undefined;
  return { clientId, clientSecret, refreshToken, scopes: list(env[`SMOKE_${name}_SCOPES`]) ?? defaultScopes };
}

/** One tool per scope, so a second token() call checks every recorded scope on its own. */
export function toolsPerScope(
  connection: string,
  scopes: string[],
  token: ToolDefinition["token"] = "user",
): Record<string, ToolDefinition> {
  const tools: Record<string, ToolDefinition> = {};
  for (const scope of scopes)
    tools[`${connection}:${scope}`] = { connection, scopes: [scope], token, capability: "smoke" };
  if (scopes.length === 0) tools[`${connection}:any`] = { connection, token, capability: "smoke" };
  return tools;
}

export interface Smoke {
  connect: OpenConnect;
  storage: Storage;
  redactor: Redactor;
  /** Where the connect routes live; register `${baseUrl}/callback` with the provider for interactive mode. */
  baseUrl: string;
  /** The local port the interactive server listens on. */
  port: number;
  /** Connection → the catalog its provider resolved from (open-connect's own or Nango's fallback). */
  catalogSources: Record<string, CatalogSource | undefined>;
  close(): Promise<void>;
}

/**
 * OPEN_CONNECT_NANGO_FALLBACK=false runs the smoke tests against open-connect's own catalog only.
 * Like the server, only "true" and "false" are read; any other value stops the run.
 */
const NANGO_FALLBACK = nangoFallback(env.OPEN_CONNECT_NANGO_FALLBACK);

export function nangoFallback(raw: string | undefined): boolean {
  if (raw === undefined || raw === "") return true;
  if (raw !== "true" && raw !== "false") {
    throw new Error(`OPEN_CONNECT_NANGO_FALLBACK must be "true" or "false", not "${raw}".`);
  }
  return raw === "true";
}

export async function startSmoke(input: {
  connections: Record<string, ConnectionDefinition>;
  tools: Record<string, ToolDefinition>;
  grants?: Grants;
  /** Keep credentials in the shared schema between runs. Default: when the database URL and key are set. */
  persist?: boolean;
  /** The interactive server's port. Default OPEN_CONNECT_SMOKE_PORT, else 8765. */
  port?: number;
}): Promise<Smoke> {
  const redactor = new Redactor();
  for (const def of Object.values(input.connections)) {
    redactor.add(def.clientSecret);
    redactor.addBasic(def.clientId, def.clientSecret);
  }
  const persist = (input.persist ?? true) && PERSISTENT;
  const key = (persist ? env.OPEN_CONNECT_SMOKE_KEY : undefined) ?? randomBytes(32).toString("base64");
  redactor.add(key);
  let storage: Storage = memoryStorage();
  let pool: pg.Pool | undefined;
  let dropSchema: string | undefined;
  async function release(): Promise<void> {
    try {
      if (pool && dropSchema) await pool.query(`DROP SCHEMA IF EXISTS "${dropSchema}" CASCADE`);
    } finally {
      await pool?.end();
    }
  }
  try {
    if (DATABASE_URL) {
      pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
      const schema = persist ? PERSISTENT_SCHEMA : `oc_smoke_${randomBytes(6).toString("hex")}`;
      if (!persist) dropSchema = schema;
      await migrate(pool, { schema });
      storage = postgresStorage(pool, { schema });
    }
    const port = input.port ?? Number(env.OPEN_CONNECT_SMOKE_PORT ?? DEFAULT_PORT);
    const baseUrl = (env.OPEN_CONNECT_SMOKE_BASE_URL ?? `http://localhost:${port}/connect`).replace(
      /\/+$/,
      "",
    );
    const connect = openConnect({
      storage,
      encryptionKeys: { current: "smoke", keys: { smoke: key } },
      baseUrl,
      // The interactive server listens on loopback only, and each link is opened by the person running it.
      allowBearerLinks: true,
      connections: input.connections,
      tools: input.tools,
      grants: input.grants ?? { smoke: ["user:smoke", "app:app"] },
      catalog: { nangoFallback: NANGO_FALLBACK },
    });
    const catalogSources: Record<string, CatalogSource | undefined> = {};
    for (const [name, def] of Object.entries(input.connections)) {
      const source = connect.engine.providerSource(def.provider);
      catalogSources[name] = source;
      redactor.say(`[${name}] provider ${def.provider} resolved from the ${source ?? "no"} catalog`);
    }
    return { connect, storage, redactor, baseUrl, port, catalogSources, close: release };
  } catch (error) {
    await release().catch(() => undefined);
    throw error;
  }
}

/** Adds every secret a stored credential holds to the redactor. */
async function learnSecrets(smoke: Smoke, connection: string, principal: Principal): Promise<void> {
  const row = await smoke.storage.getCredential(connection, principal);
  if (!row) return;
  const secret = smoke.connect.engine.openSecret(row);
  smoke.redactor.add(secret.accessToken, secret.refreshToken, secret.apiKey, secret.clientSecret);
}

export type CredentialSource = "interactive" | "stored" | "environment";

/**
 * Makes sure (connection, principal) has a credential: a browser connect in interactive mode, else
 * a stored one from an earlier run (it holds the latest rotated refresh token), else one seeded
 * from the refresh token in the environment.
 */
export async function ensureCredential(
  smoke: Smoke,
  input: { connection: string; principal: Principal; refreshToken: string | undefined; scopes: string[] },
): Promise<CredentialSource> {
  const { connection, principal } = input;
  smoke.redactor.add(input.refreshToken);
  if (INTERACTIVE) {
    await interactiveConnect(smoke, connection, principal);
    await learnSecrets(smoke, connection, principal);
    return "interactive";
  }
  const stored = await smoke.storage.getCredential(connection, principal);
  if (stored?.status === "active" && !(RESEED && input.refreshToken)) {
    await learnSecrets(smoke, connection, principal);
    return "stored";
  }
  if (!input.refreshToken) {
    throw new Error(
      `No ${connection} credential to start from. Set its refresh token variable, or run once with OPEN_CONNECT_SMOKE_INTERACTIVE=1.`,
    );
  }
  await seedCredential(smoke, { ...input, refreshToken: input.refreshToken });
  return "environment";
}

/** Stores a credential holding only a refresh token, already expired, through open-connect's own sealing. */
export async function seedCredential(
  smoke: Smoke,
  input: { connection: string; principal: Principal; refreshToken: string; scopes: string[] },
): Promise<void> {
  smoke.redactor.add(input.refreshToken);
  const at = Date.now();
  const provider = smoke.connect.engine.providerFor(input.connection);
  await smoke.storage.saveCredential({
    id: randomBytes(16).toString("hex"),
    connection: input.connection,
    principal: input.principal,
    provider: provider.name,
    status: "active",
    scopes: input.scopes,
    metadata: {},
    secret: smoke.connect.engine.sealSecret(input.connection, input.principal, {
      accessToken: PLACEHOLDER_ACCESS_TOKEN,
      refreshToken: input.refreshToken,
    }),
    expiresAt: at - 1,
    createdAt: at,
    updatedAt: at,
    refreshedAt: null,
  });
}

/** The stored refresh token, for seeding a second connection from the same grant. Never print it. */
export async function storedRefreshToken(
  smoke: Smoke,
  connection: string,
  principal: Principal,
): Promise<string | undefined> {
  const row = await smoke.storage.getCredential(connection, principal);
  return row ? smoke.connect.engine.openSecret(row).refreshToken : undefined;
}

export interface Refreshed {
  result: TokenResult;
  scopesBefore: string[];
  scopesAfter: string[];
  /** The refresh answer carried scopes; false means open-connect kept the stored ones. */
  answerHadScopes: boolean;
  /** A refresh was audited as allowed for this connection and principal during this call. */
  refreshAudited: boolean;
  accessTokenChanged: boolean;
  hasRefreshToken: boolean;
  refreshTokenRotated: boolean;
  expiresAt: number | null;
}

// Added to the stored scopes before a refresh: it survives only when the answer carries no scope.
const SCOPE_SENTINEL = "open-connect-smoke:no-scope-in-answer";

/** True when the events hold an allowed refresh of this connection for this principal at or after `since`. */
export function refreshAuditedSince(
  events: AuditEvent[],
  input: { connection: string; principal: Principal; since: number },
): boolean {
  const key = principalKey(input.principal);
  return events.some(
    (event) =>
      event.action === "refresh" &&
      event.decision === "allowed" &&
      event.connection === input.connection &&
      event.principal !== undefined &&
      principalKey(event.principal) === key &&
      event.at >= input.since,
  );
}

/** Marks the credential expired, then asks token() for a tool, so open-connect's own refresh runs. */
export async function forceRefresh(
  smoke: Smoke,
  input: { connection: string; principal: Principal; tool: string },
): Promise<Refreshed> {
  const { connection, principal } = input;
  const before = await smoke.storage.getCredential(connection, principal);
  if (!before) throw new Error(`No stored ${connection} credential to refresh.`);
  const beforeSecret = smoke.connect.engine.openSecret(before);
  smoke.redactor.add(beforeSecret.accessToken, beforeSecret.refreshToken);
  const since = Date.now();
  await smoke.storage.saveCredential({
    ...before,
    scopes: [...before.scopes, SCOPE_SENTINEL],
    expiresAt: since - 1,
  });
  let result: TokenResult;
  let answerHadScopes = false;
  try {
    result = await token(smoke, input);
  } finally {
    const current = await smoke.storage.getCredential(connection, principal);
    answerHadScopes = current !== null && !current.scopes.includes(SCOPE_SENTINEL);
    if (current && !answerHadScopes) {
      await smoke.storage.saveCredential({
        ...current,
        scopes: current.scopes.filter((scope) => scope !== SCOPE_SENTINEL),
      });
    }
  }
  const after = await smoke.storage.getCredential(connection, principal);
  if (!after) throw new Error(`The ${connection} credential disappeared during the refresh.`);
  const afterSecret = smoke.connect.engine.openSecret(after);
  smoke.redactor.add(afterSecret.accessToken, afterSecret.refreshToken);
  const audit = await smoke.connect.audit.list({ limit: 20 });
  return {
    result,
    scopesBefore: before.scopes,
    scopesAfter: after.scopes,
    answerHadScopes,
    refreshAudited: refreshAuditedSince(audit, { connection, principal, since }),
    accessTokenChanged: afterSecret.accessToken !== beforeSecret.accessToken,
    hasRefreshToken: Boolean(afterSecret.refreshToken),
    refreshTokenRotated:
      Boolean(afterSecret.refreshToken) && afterSecret.refreshToken !== beforeSecret.refreshToken,
    expiresAt: after.expiresAt,
  };
}

/** token() with no connect links in refusals; any refusal comes back redacted. */
export async function token(
  smoke: Smoke,
  input: { connection: string; principal: Principal; tool: string },
): Promise<TokenResult> {
  let result: TokenResult;
  try {
    result = await smoke.connect.token({ ...input, refusalLinks: false });
  } catch (error) {
    throw smoke.redactor.safeError(error, `token() for ${input.tool}`);
  }
  smoke.redactor.add(result.token, result.headers.authorization);
  return result;
}

/** One read-only provider call. A failure reports the status only, never the body or the request. */
export async function readJson(
  smoke: Smoke,
  what: string,
  url: string,
  init: RequestInit = {},
): Promise<Record<string, unknown>> {
  let response: Response;
  try {
    response = await fetch(url, { ...init, signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
  } catch (error) {
    throw smoke.redactor.safeError(error, what);
  }
  const text = await response.text().catch(() => "");
  if (!response.ok) throw new Error(`${what} answered ${response.status}.`);
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
      return parsed as Record<string, unknown>;
  } catch {
    // Reported below without the body.
  }
  throw new Error(`${what} answered ${response.status} without a JSON object.`);
}

/** Scope names from a provider answer: a space or comma separated string, or a list. */
export function scopeNames(value: unknown): string[] {
  if (typeof value === "string") return value.split(/[\s,]+/).filter((item) => item !== "");
  if (Array.isArray(value)) return value.filter((item): item is string => typeof item === "string");
  return [];
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/**
 * Serves open-connect's connect routes on loopback, prints a local start URL (it mints a fresh
 * single-use link when opened, so no link is ever printed), and waits until a credential is saved.
 */
export async function interactiveConnect(
  smoke: Smoke,
  connection: string,
  principal: Principal,
  options: { timeoutMs?: number } = {},
): Promise<void> {
  const base = new URL(smoke.baseUrl);
  const port = smoke.port;
  const startUrl = `http://localhost:${port}/start`;
  // Only the person at this machine may mint a link: not a tunnel, and not a rebound DNS name.
  const localHosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`]);
  const startedAt = Date.now();
  let finish: (outcome: { error?: string }) => void = () => {};
  const finished = new Promise<{ error?: string }>((resolve) => {
    finish = resolve;
  });
  const page = (status: number, note: string) =>
    new Response(`<!doctype html><p>${escapeHtml(note)}</p>`, {
      status,
      headers: { "content-type": "text/html" },
    });
  const saved = async () => {
    const row = await smoke.storage.getCredential(connection, principal);
    return row?.status === "active" && row.updatedAt >= startedAt;
  };
  const server: ServerType = serve({
    hostname: "127.0.0.1",
    port,
    fetch: async (request) => {
      const path = new URL(request.url).pathname;
      if (path === "/start") {
        if (!localHosts.has(request.headers.get("host") ?? "")) {
          return page(403, `Open ${startUrl} on the machine running the smoke tests.`);
        }
        try {
          const link = await smoke.connect.connectUrl({
            connection,
            principal,
            returnTo: `${base.origin}/done`,
          });
          return new Response(null, {
            status: 303,
            headers: { location: link, "referrer-policy": "no-referrer" },
          });
        } catch (error) {
          const message = smoke.redactor.safeError(error, "/start").message;
          finish({ error: message });
          return page(500, `Couldn't start: ${message}`);
        }
      }
      if (path === "/done") {
        const error = new URL(request.url).searchParams.get("connect_error");
        if (error) {
          finish({ error });
          return page(200, `Couldn't connect: ${error}.`);
        }
        if (!(await saved())) return page(409, `No ${connection} credential was saved. Open ${startUrl}.`);
        finish({});
        return page(200, "Connected. You can close this tab.");
      }
      if (path === base.pathname || path.startsWith(`${base.pathname}/`))
        return smoke.connect.handler(request);
      return new Response("Not found", { status: 404 });
    },
  });
  try {
    smoke.redactor.say(
      `[${connection}] Register this redirect URI with the provider: ${smoke.connect.engine.callbackUrl}`,
    );
    const waitMs = options.timeoutMs ?? FLOW_TTL_MS;
    smoke.redactor.say(
      `[${connection}] Open ${startUrl} in a browser on this machine and approve. Waiting up to ${Math.round(waitMs / 1000)} s.`,
    );
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<{ error: string }>((resolve) => {
      timer = setTimeout(() => resolve({ error: "timed out waiting for the callback" }), waitMs);
    });
    const outcome = await Promise.race([finished, timeout]);
    clearTimeout(timer);
    if (outcome.error) throw new Error(`Interactive connect for ${connection} failed: ${outcome.error}.`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
