import { checkAuditOptions } from "./audit.js";
import {
  type AuthMode,
  CREDENTIAL_MODES,
  catalogMcpUrl,
  createCatalog,
  type DeferredField,
  type FieldSchema,
  mergeOverrides,
  type ProviderSpec,
  type ResolvedProvider,
  SUPPORTED_AUTH_MODES,
  UNBUILT_MODES,
  catalog as withFallback,
} from "./catalog.js";
import {
  connectionConfigProblem,
  deferredProblem,
  FILLED_URL_FIELDS,
  filledHostProblem,
  filledUrlProblem,
  hostFromValues,
  learnedValueProblem,
  secretConfigKeys,
  unfilledProblem,
} from "./connection-config.js";
import {
  type ConnectorDefinition,
  type ConnectorFields,
  checkStoredRules,
  connectorCapability,
  openApiAuthProblem,
  RESERVED_NAMES,
  synthesize,
} from "./connectors.js";
import {
  credentialedHeaders,
  credentialedProblem,
  derive,
  enteredFields,
  headersPerRequest,
} from "./credentialed.js";
import {
  connectorAad,
  connectorConfigAad,
  connectorKeyAad,
  credentialAad,
  Keyring,
  pkceChallenge,
  randomToken,
  type Sealed,
  safeEqual,
  sha256,
} from "./crypto.js";
import { isRefusal, OpenConnectError, Refusal } from "./errors.js";
import { loadRsaKey } from "./jwt.js";
import { checkKey, judgeKey, KEY_CHECK_TIMEOUT_MS, type KeyCheck } from "./key-check.js";
import { misplacedKeyProblem } from "./key-placement.js";
import {
  createMcp,
  MCP_MODES,
  type McpBinding,
  type McpProbe,
  mcpBinding,
  mcpServerMatches,
  mcpServerUrl,
  sameUrl,
} from "./mcp.js";
import {
  checkedFetch,
  type HostAllowance,
  hostAllowance,
  NO_ALLOWANCE,
  pinnedFetch,
  unsafeAddress,
  unsafeUrl,
} from "./net.js";
import { type OAuth1Keys, oauth1Header, oauth1Method, oauth1TokenCall } from "./oauth1.js";
import { isPassing, REFRESH_RETRY_MS, TRANSIENT_ERRORS } from "./outage.js";
import {
  type ClientSecrets,
  type ParsedTokens,
  ProviderCallError,
  parseTokenResponse,
  postTokenEndpoint,
  SECRET_METADATA,
} from "./provider-http.js";
import {
  GOOGLE_ACCOUNT_KEY,
  GOOGLE_EMAIL_SCOPE,
  GOOGLE_OPENID_SCOPE,
  GOOGLE_TOKEN_URL,
  type GoogleClaims,
  googleAuthorizationParams,
  googleClaims,
  IDENTITY_SCOPES,
  isGoogleOAuth,
} from "./providers/google.js";
import { hubIdFrom, introspectUrl } from "./providers/hubspot.js";
import { OPENAPI_MAX_BYTES, openApiOperations } from "./remote-tools.js";
import { createSigned, isSignedProvider, SIGNED_PROVIDERS } from "./signed.js";
import {
  checkSlackWorkspace,
  isSlack,
  parseSlackInstall,
  slackScopeParam,
  slackToolScopes,
} from "./slack-scopes.js";
import { type AuditEvent, type CredentialRow, DefinitionsMissingError, type FlowRow } from "./storage.js";
import { fillRecord, fillTemplate, type TemplateVars } from "./template.js";
import { toolSourcesFor } from "./tool-sources.js";
import {
  APP_PRINCIPAL,
  type ConnectionDefinition,
  type Grants,
  type OpenConnectOptions,
  type Principal,
  principalKey,
  type TokenOwner,
  type ToolDefinition,
  validPrincipal,
} from "./types.js";

/** The secret part of a credential. Stored only as ciphertext. */
export interface CredentialSecret {
  accessToken?: string;
  refreshToken?: string;
  apiKey?: string;
  username?: string;
  password?: string;
  /** Other secret fields a provider's credentials schema asks for. */
  fields?: Record<string, string>;
  /** MCP: the secret of the OAuth client that holds this grant, so refresh doesn't depend on a later registration. */
  clientSecret?: string;
  /**
   * OAUTH2: the client this refresh token was issued to; only that client can use it (RFC 6749 §6).
   * An MCP credential keeps it in its binding, and one stored by 0.1.0 has none until its next refresh.
   */
  clientId?: string;
  /** Token-response metadata that is itself a secret, such as Slack's incoming webhook URL. */
  metadata?: Record<string, unknown>;
  /** OAUTH1: the access token's secret, which signs each request. */
  tokenSecret?: string;
  /** TWO_STEP: values from the token answer's headers that API calls send back (`_cookies`). */
  saved?: Record<string, string>;
}

/** A request a per-request signature is made for (OAUTH1, TBA, catalog headers that read `${endpoint}`). */
export interface SignRequest {
  method: string;
  url: string;
  /** Form-encoded body parameters, which an OAuth 1.0a signature covers. */
  form?: Record<string, string>;
}

/** RFC 9110 §5.5: a header value is visible characters, spaces and tabs; fetch takes Latin-1 and no more. */
const UNSENDABLE = /[^\t\x20-\x7E\x80-\xFF]/;

/**
 * An API key as pasted: without the spaces and line breaks around it, and without the scheme the
 * catalog's header already adds ("Bearer abc" copied whole from a provider's example).
 */
function pastedKey(provider: ProviderSpec, field: string, value: string): string {
  const key = value.trim();
  for (const template of Object.values(provider.proxy?.headers ?? {})) {
    const prefix = [`\${${field}}`, `\${credentials.${field}}`]
      .filter((placeholder) => typeof template === "string" && template.endsWith(placeholder))
      .map((placeholder) => template.slice(0, -placeholder.length))[0];
    // Only a prefix that ends apart from the key: "sk_" could be part of the key itself.
    if (prefix && !prefix.includes("${") && /[\s=:]$/.test(prefix)) {
      if (key.toLowerCase().startsWith(prefix.toLowerCase())) return key.slice(prefix.length).trim();
    }
  }
  return key;
}

/** RFC 9110 §9: the methods a signed request may name. */
const SIGN_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const LONE_SURROGATE = /\p{Cs}/u;

// RFC 6749 §4.1.2 recommends an authorization code live at most 10 minutes; the state and the link that starts it live as long.
export const FLOW_TTL_MS = 10 * 60 * 1000;

/**
 * Our choice (design.md §4): a token made less than a minute ago that a caller reports turned down
 * isn't stale, so another login wouldn't help; it's handed back as is. A caller retrying a 401 in a
 * loop then costs at most one login, refresh or mint a minute per credential.
 */
export const REJECTED_MIN_AGE_MS = 60_000;

// RFC 6749 §5.2 names invalid_grant for a refresh token that is revoked or expired; Slack's token rotation uses invalid_refresh_token,
// and GitHub bad_refresh_token (docs.github.com, "Generating a user access token for a GitHub App").
const REVOKED_REFRESH_ERRORS = new Set(["invalid_grant", "invalid_refresh_token", "bad_refresh_token"]);
// RFC 6749 §5.2: invalid_client means the server no longer knows the client; for an MCP registration that is for good.
const DEAD_CLIENT_ERROR = "invalid_client";

/**
 * Our choice (design.md §4): the waits before a fresh token's write is tried again, long enough for a
 * pooler to reconnect. A provider that rotates refresh tokens has already dropped the stored one.
 */
const SAVE_RETRY_MS = [100, 500, 2000];

/** OAUTH2_CC: the metadata key that holds the scopes the stored token was asked with. */
const ASKED_SCOPES_KEY = "askedScopes";

const CONSENT_MODES: ReadonlySet<AuthMode> = new Set(["OAUTH2", "OAUTH1"]);
/** Auth modes whose connect flow is a form the person fills in. */
export const FORM_MODES: ReadonlySet<AuthMode> = new Set([
  "API_KEY",
  "BASIC",
  "TWO_STEP",
  "JWT",
  "SIGNATURE",
  "BILL",
  "TBA",
]);
const CONNECTOR_CHANGED =
  "This connector was changed or removed since the link was made. Ask the app for a new link.";
/** Form modes whose credential nothing has tried yet when it is saved (a TWO_STEP or BILL one just logged in). */
const CHECKED_MODES: ReadonlySet<AuthMode> = new Set(["API_KEY", "BASIC", "JWT", "SIGNATURE"]);
/** Auth modes whose every request is signed (OAuth 1.0a), so token() needs the request. */
const SIGNING_MODES: ReadonlySet<AuthMode> = new Set(["OAUTH1", "TBA"]);

/** Our choice (OpenConnectOptions.definitionsRefreshMs): an admin's change reaches other processes within about five seconds. */
export const DEFAULT_DEFINITIONS_REFRESH_MS = 5000;

/** Our choice (OpenConnectOptions.maxUserConnectorsPerOwner): room for one person's services, not a flood. */
export const DEFAULT_MAX_USER_CONNECTORS_PER_OWNER = 20;

/** The revision the engine's copy holds while storage has no connector tables; no real revision is negative. */
const NO_DEFINITIONS = -1;

/** A stored connector as the engine sees it: in use, or ignored with the reason. */
export interface LoadedConnector {
  def: ConnectorDefinition;
  problem?: string;
}

/** Static config merged with the self-serve connectors read at `revision`. */
interface DefinitionsState {
  revision: number | undefined;
  connections: Record<string, ConnectionDefinition>;
  tools: Record<string, ToolDefinition>;
  grants: Grants;
  connectors: Map<string, LoadedConnector>;
}

export interface ConnectSessionInput {
  connection: string;
  principal: Principal;
  /** Where to send the person when the connect flow ends. Must be on an allowed origin. */
  returnTo?: string;
  /** Ask for fewer scopes than the enabled tools need. Must be a subset of them. */
  scopes?: string[];
}

export type BeginConnectResult =
  | {
      kind: "redirect";
      url: string;
      browserNonce: string;
      /** Names the cookie that carries browserNonce; the callback finds it from the state. */
      cookieKey: string;
      connection: string;
    }
  | { kind: "form"; formToken: string; connection: string; fields: FormField[] };

export interface FormField {
  name: string;
  title: string;
  secret: boolean;
  optional: boolean;
  pattern?: string;
}

export interface FinishConnectResult {
  connection: string;
  principal: Principal;
  returnTo?: string;
}

export interface AccessResult {
  token: string;
  expiresAt?: number;
  headers: Record<string, string>;
  /** The provider's API base URL from the catalog, with this connection's host filled in. */
  baseUrl?: string;
  /** Only the metadata keys in PUBLIC_METADATA, such as HubSpot's portalId. */
  metadata: Record<string, unknown>;
  row: CredentialRow;
}

function checkPrincipal(principal: Principal): void {
  if (!validPrincipal(principal))
    throw new OpenConnectError("bad_request", "A principal needs a type (user, agent or app) and an id.");
}

function stringList(value: unknown): string[] | undefined {
  return Array.isArray(value) && value.every((item) => typeof item === "string") ? value : undefined;
}

function sealedValue(value: unknown): Sealed | undefined {
  if (!value || typeof value !== "object") return undefined;
  const { ciphertext, keyId } = value as Record<string, unknown>;
  return typeof ciphertext === "string" && typeof keyId === "string" ? { ciphertext, keyId } : undefined;
}

/** A connection's name is a path segment of the connect routes. */
const CONNECTION_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;

/** Names the browser cookie that ties an OAuth state to the browser that started it. */
export function stateCookieKey(state: string): string {
  return sha256(state).slice(0, 16);
}

/**
 * Set on an error thrown after a callback's state was checked: where to send the person, and for
 * which connection. Before the state is checked the return URL can't be trusted, so it isn't set.
 */
export const FLOW_TARGET = Symbol("open-connect flow target");
export interface FlowTarget {
  connection: string;
  returnTo?: string;
  /** The provider's error code when it sent the person back with one, such as access_denied. */
  reason?: string;
}

function withTarget(error: unknown, target: FlowTarget): unknown {
  if (error && typeof error === "object") {
    const holder = error as { [FLOW_TARGET]?: FlowTarget };
    // A reason set where the error was made (identity_mismatch, say) survives the outer wrap.
    const reason = target.reason ?? holder[FLOW_TARGET]?.reason;
    holder[FLOW_TARGET] = { ...target, ...(reason !== undefined ? { reason } : {}) };
  }
  return error;
}

function flowExpired(row: FlowRow, now: number): boolean {
  return row.expiresAt <= now;
}

/**
 * The metadata keys token() returns. Catalog token_response_metadata can hold secrets (Slack's
 * incoming_webhook.url, an id_token), so a key is added here only with a reason.
 */
const PUBLIC_METADATA = [
  // HubSpot's hub id, which every HubSpot API URL for the account needs (hubspotPostConnection).
  "portalId",
] as const;

function publicMetadata(metadata: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of PUBLIC_METADATA) if (Object.hasOwn(metadata, key)) out[key] = metadata[key];
  return out;
}

const IDENTITY_KEYS = new Set(["emailDomains", "hostedDomains", "matchEmail"]);

function isDomainList(value: unknown): boolean {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every((item) => typeof item === "string" && /^[a-z0-9.-]{1,253}$/.test(item))
  );
}

/**
 * Why a connection's identity rule or exactScopes can't be enforced, or undefined. Only Google's ID
 * token gives open-connect a verified email and `hd`; no other catalog provider has a source it reads.
 */
function connectRuleProblem(
  def: Pick<ConnectionDefinition, "identity" | "exactScopes">,
  provider: ResolvedProvider | undefined,
  hasEmailOf: boolean,
  /** The credential is shared (`bot` or `app` tokens), not one person's. */
  shared: boolean,
): string | undefined {
  if (def.exactScopes !== undefined && typeof def.exactScopes !== "boolean") {
    return "exactScopes must be true or false.";
  }
  if (
    def.exactScopes === true &&
    (provider === undefined || !(CONSENT_MODES.has(provider.auth_mode) || MCP_MODES.has(provider.auth_mode)))
  ) {
    return "exactScopes works with OAuth and MCP providers only: other credentials carry no granted scopes.";
  }
  const identity = def.identity as unknown;
  if (identity === undefined) return undefined;
  if (typeof identity !== "object" || identity === null || Array.isArray(identity)) {
    return "identity must be { emailDomains?, hostedDomains?, matchEmail? }.";
  }
  const rule = identity as Record<string, unknown>;
  if (Object.keys(rule).some((key) => !IDENTITY_KEYS.has(key))) {
    return "identity has a field other than emailDomains, hostedDomains and matchEmail.";
  }
  for (const key of ["emailDomains", "hostedDomains"]) {
    if (rule[key] !== undefined && !isDomainList(rule[key])) {
      return `identity.${key} must be a non-empty list of lower-case domain names.`;
    }
  }
  if (rule.matchEmail !== undefined && typeof rule.matchEmail !== "boolean") {
    return "identity.matchEmail must be true or false.";
  }
  if (rule.emailDomains === undefined && rule.hostedDomains === undefined && rule.matchEmail !== true) {
    return "identity sets no rule: set emailDomains, hostedDomains or matchEmail.";
  }
  if (provider === undefined || !isGoogleOAuth(provider)) {
    return "identity can be checked only on Google OAuth providers, whose ID token says the account's verified email and Workspace domain. open-connect has no identity source for this provider, so it won't pretend to check one.";
  }
  if (provider.token_url !== GOOGLE_TOKEN_URL) {
    return `identity reads the ID token in the token response, trusted because it comes straight from Google's token endpoint (${GOOGLE_TOKEN_URL}) over TLS. This connection's token URL is another, so its ID token proves nothing.`;
  }
  if (rule.matchEmail === true && shared) {
    return "identity.matchEmail compares the account with the email of the person connecting, but this credential is shared (bot or app tokens), so no one person's email applies. Use emailDomains or hostedDomains.";
  }
  if (rule.matchEmail === true && !hasEmailOf) {
    return "identity.matchEmail needs the emailOf option, which says each principal's email.";
  }
  return undefined;
}

/** Why an OAuth 2.0 entry's sign-in or token request can't run as declared, or undefined. */
function oauth2Problem(spec: ProviderSpec): string | undefined {
  const method = spec.token_request_auth_method;
  if (method === "custom" || method === "private_key_jwt") {
    return `its token_request_auth_method ${method} isn't supported: open-connect authenticates an OAuth client with its secret, or not at all.`;
  }
  if (spec.require_client_certificate === true) {
    return "it sets require_client_certificate, and open-connect makes no mutual TLS calls.";
  }
  if (spec.authorization_code_param_in_callback === "tenant") {
    return "its authorization_code_param_in_callback is a tenant id, not a code open-connect could exchange for a token.";
  }
  if (Object.hasOwn(spec.authorization_url_replacements ?? {}, "state=")) {
    return "its authorization_url_replacements rename state, so the callback couldn't be matched to the sign-in that started it.";
  }
  return undefined;
}

/**
 * Why open-connect can't run this entry's auth as declared, or undefined: the credentialed modes'
 * shapes (credentialed.ts), OAuth 2.0's variations and OAuth 1.0a's signature method. Signed
 * providers run their own code.
 */
function authShapeProblem(
  spec: ProviderSpec,
  provider: string,
  config: Record<string, string>,
): string | undefined {
  if (isSignedProvider(provider)) return undefined;
  if (CREDENTIAL_MODES.has(spec.auth_mode)) return credentialedProblem(spec, config);
  const misplaced = misplacedKeyProblem(spec);
  if (misplaced) return misplaced;
  if (spec.auth_mode === "OAUTH2" || spec.auth_mode === "OAUTH2_CC") return oauth2Problem(spec);
  if (spec.auth_mode === "OAUTH1") {
    try {
      oauth1Method(provider, spec.signature_method);
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
    for (const field of ["request_url", "authorization_url", "token_url"] as const) {
      if (typeof spec[field] !== "string")
        return `the catalog gives provider "${provider}" no ${field}, so open-connect can't run its OAuth 1.0a sign-in.`;
    }
  }
  if (spec.auth_mode === "TBA" && typeof config.accountId !== "string") {
    return "connectionConfig needs accountId: NetSuite's signatures carry it as the realm.";
  }
  return undefined;
}

/** An absolute http(s) URL's origin, or a config_error naming the option (often an env var that isn't set). */
function originOf(value: unknown, option: string): string {
  if (typeof value !== "string" || value === "") {
    throw new OpenConnectError(
      "config_error",
      `${option} is required: the public URL, like https://agent.example.com.`,
    );
  }
  let url: URL | undefined;
  try {
    url = new URL(value);
  } catch {
    url = undefined;
  }
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:")) {
    throw new OpenConnectError(
      "config_error",
      // The value isn't echoed: a swapped env var could hold a password, and this message can reach a model.
      `${option} must be an absolute http(s) URL, like https://agent.example.com.`,
    );
  }
  return url.origin;
}

/** The engine behind every entry point. The library, the service and the adapters call it. */
export function createEngine(options: OpenConnectOptions) {
  if (!options.storage) {
    throw new OpenConnectError("config_error", "storage is required, for example postgresStorage(pool).");
  }
  originOf(options.baseUrl, "baseUrl");
  const catalog = createCatalog(options.catalog);
  const keyring = new Keyring(options.encryptionKeys);
  const storage = options.storage;
  const fetchImpl = options.fetch ?? fetch;
  const now = () => (options.now ? options.now() : new Date()).getTime();
  const base = options.baseUrl.replace(/\/+$/, "");
  const callbackUrl = `${base}/callback`;
  const allowedOrigins = new Set(
    (options.allowedReturnOrigins ?? [base]).map((origin) => originOf(origin, "allowedReturnOrigins")),
  );

  for (const [name, def] of Object.entries(options.connections)) {
    if (!CONNECTION_NAME.test(name) || RESERVED_NAMES.has(name)) {
      throw new OpenConnectError(
        "config_error",
        `Connection name "${name}" must be letters, digits, "-", "_" or "." (at most 64), and not one of ${[...RESERVED_NAMES].join(", ")}: the connect routes use those paths.`,
      );
    }
    if (def.clientMetadataUrl !== undefined && !/^https:\/\/[^/]+\/./.test(def.clientMetadataUrl)) {
      throw new OpenConnectError(
        "config_error",
        `Connection "${name}": clientMetadataUrl must be an https URL with a path, where your client ID metadata document is served.`,
      );
    }
    const mode = catalog.authMode(def.provider, def.overrides);
    if (mode !== undefined && !SUPPORTED_AUTH_MODES.includes(mode)) {
      throw new OpenConnectError(
        "config_error",
        `Connection "${name}": provider "${def.provider}" uses auth mode ${String(mode).slice(0, 32)}, which open-connect doesn't run. ${UNBUILT_MODES[String(mode)] ?? ""}`.trim(),
      );
    }
    if (catalog.source(def.provider) === undefined && withFallback.source(def.provider) === "nango") {
      throw new OpenConnectError(
        "config_error",
        `Connection "${name}": provider "${def.provider}" is only in Nango's catalog, and catalog.nangoFallback is off.`,
      );
    }
    if (def.connectionConfig !== undefined && mode !== undefined) {
      try {
        catalog.checkConfigKeys(def.provider, def.connectionConfig, def.overrides);
      } catch (error) {
        throw new OpenConnectError(
          "config_error",
          `Connection "${name}": ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    const rawSpec = catalog.spec(def.provider);
    if (rawSpec && mode !== undefined) {
      const why = authShapeProblem(
        // An override set to undefined (an env var that isn't there) counts as a missing field here.
        {
          ...rawSpec,
          ...def.overrides,
          proxy: mergeOverrides(rawSpec, def.overrides).proxy,
          auth_mode: mode,
        } as ProviderSpec,
        def.provider,
        def.connectionConfig ?? {},
      );
      if (why) throw new OpenConnectError("config_error", `Connection "${name}": ${why}`);
    }
    if (def.provider === "github-app" ? mode !== "APP" : mode === "APP") {
      throw new OpenConnectError(
        "config_error",
        `Connection "${name}": auth mode APP is supported only for provider "github-app", with its catalog auth mode.`,
      );
    }
    let provider: ResolvedProvider | undefined;
    try {
      provider = catalog.get(def.provider, {
        ...(def.connectionConfig ? { connectionConfig: def.connectionConfig } : {}),
        ...(def.overrides ? { overrides: def.overrides } : {}),
      });
    } catch {
      // Reported where the connection is used, as before.
      provider = undefined;
    }
    // A URL the catalog builds from a value the provider learns per credential is filled at use; one
    // built from a value open-connect never learns would only fail at use, so it fails here.
    const spec = catalog.spec(def.provider);
    const neverLearned =
      provider && spec
        ? deferredProblem(mergeOverrides(spec, def.overrides), provider, def.connectionConfig ?? {})
        : undefined;
    if (neverLearned) throw new OpenConnectError("config_error", `Connection "${name}": ${neverLearned}`);
    if (def.identity !== undefined || def.exactScopes !== undefined) {
      const shared = Object.values(options.tools ?? {}).some(
        (tool) => tool.connection === name && tool.token !== "user",
      );
      const problem = connectRuleProblem(def, provider, typeof options.emailOf === "function", shared);
      if (problem) throw new OpenConnectError("config_error", `Connection "${name}": ${problem}`);
    }
  }
  checkAuditOptions(options.audit, options.storage);
  if (options.checkKeys !== undefined && typeof options.checkKeys !== "boolean") {
    throw new OpenConnectError("config_error", "checkKeys must be true or false.");
  }
  const refreshMs = options.definitionsRefreshMs ?? DEFAULT_DEFINITIONS_REFRESH_MS;
  if (!Number.isSafeInteger(refreshMs) || refreshMs < 0) {
    throw new OpenConnectError(
      "config_error",
      "definitionsRefreshMs must be a whole number of milliseconds, 0 or more.",
    );
  }
  const maxUserConnectorsPerOwner =
    options.maxUserConnectorsPerOwner ?? DEFAULT_MAX_USER_CONNECTORS_PER_OWNER;
  if (!Number.isSafeInteger(maxUserConnectorsPerOwner) || maxUserConnectorsPerOwner < 1) {
    throw new OpenConnectError(
      "config_error",
      "maxUserConnectorsPerOwner must be a whole number, 1 or more.",
    );
  }
  const allowance = hostAllowance(options.allowHosts ?? []);
  const staticTools = options.tools ?? {};
  const staticGrants = options.grants ?? {};
  // Dev mode is decided per connection: MCP server URLs written in code may use it, connectors' never.
  const codeMcp = createMcp({
    fetch: options.fetch,
    keyring,
    storage,
    now,
    callbackUrl,
    loopbackDevMode: true,
    allowance,
  });
  const connectorMcp = createMcp({
    fetch: options.fetch,
    keyring,
    storage,
    now,
    callbackUrl,
    loopbackDevMode: false,
    allowance,
  });
  // allowHosts is for the operator's org connectors: a person's own connector never gets it.
  const personalMcp = createMcp({
    fetch: options.fetch,
    keyring,
    storage,
    now,
    callbackUrl,
    loopbackDevMode: false,
    allowance: NO_ALLOWANCE,
  });
  const isStatic = (connection: string) => Object.hasOwn(options.connections, connection);
  const mcpFor = (connection: string) => {
    if (isStatic(connection)) return codeMcp;
    return snapshot.connectors.get(connection)?.def.ownerScope === "org" ? connectorMcp : personalMcp;
  };

  let snapshot: DefinitionsState = {
    revision: undefined,
    connections: options.connections,
    tools: staticTools,
    grants: staticGrants,
    connectors: new Map(),
  };
  let checkedAt = Number.NEGATIVE_INFINITY;
  let loading: Promise<void> | undefined;
  // Reported once while the connector tables are missing, again if they go missing after a load.
  let missingReported = false;

  function report(error: unknown): void {
    if (!(error instanceof Error)) return;
    try {
      options.onError?.(error);
    } catch {
      // A failing error hook must not change the answer.
    }
  }

  /**
   * Checks a connector against what only the engine knows: the catalog, the URL rules and the
   * options. Throws a bad_request naming the field, never its value.
   */
  function checkConnector(
    fields: ConnectorFields,
    secrets: { clientSecret: boolean; privateKey?: string | undefined },
  ): void {
    const hasSecret = secrets.clientSecret;
    const fail = (why: string) => new OpenConnectError("bad_request", `Connector "${fields.slug}": ${why}`);
    if (isStatic(fields.slug) || Object.hasOwn(staticTools, fields.slug)) {
      throw fail("a connection or tool in code has this name, and code wins. Pick another slug.");
    }
    if (fields.ownerScope === "user" && options.allowUserConnectors !== true) {
      throw fail("personal connectors are off. An operator turns them on with allowUserConnectors.");
    }
    const personal = fields.ownerScope !== "org";
    const unsafe = (field: string, value: string | undefined) => {
      const why = value === undefined ? undefined : unsafeUrl(value, personal ? NO_ALLOWANCE : allowance);
      if (why) {
        throw fail(
          personal
            ? `${field} ${why}. Personal connectors reach only https URLs on public addresses; allowHosts doesn't apply to them.`
            : `${field} ${why}. Connectors reach only https URLs on public addresses; an operator can list exceptions in allowHosts.`,
        );
      }
    };
    // The admin's own URLs first, so the reason names them rather than a catalog pattern they fail.
    unsafe("url", fields.url);
    unsafe("specUrl", fields.specUrl);
    unsafe("authorizationServer", fields.authorizationServer);
    const providerName = fields.provider ?? "mcp-generic";
    const overrides = synthesize(fields).connection.overrides;
    const mode = catalog.authMode(providerName, overrides);
    const spec = catalog.spec(providerName);
    if (mode === undefined || spec === undefined) {
      throw fail(
        withFallback.source(providerName) === "nango"
          ? "provider is only in Nango's catalog, and catalog.nangoFallback is off. An operator can turn the fallback on, or add an entry to open-connect's catalog."
          : "provider isn't in the catalog.",
      );
    }
    if (fields.protocol === "mcp" && !MCP_MODES.has(mode) && !fields.mcpAuth) {
      // Meta's and Google's MCP entries sign in with the provider's own OAuth endpoints, not the server's.
      const signsIn = mode === "API_KEY" || mode === "OAUTH2";
      if (!signsIn || catalogMcpUrl(spec) === undefined) {
        throw fail(
          "provider must be a catalog MCP entry (OAuth, or a pasted API key). For any other server, leave provider out and set its url, with mcpAuth when it takes a key or no sign-in.",
        );
      }
      if (fields.url !== undefined) {
        throw fail(
          mode === "OAUTH2"
            ? "this provider's token goes to the MCP server the catalog names. Leave url out, or leave provider out to sign in through your own url's OAuth discovery."
            : "this provider's key goes to the MCP server the catalog names. Leave url out, or leave provider out and set mcpAuth for your own url.",
        );
      }
      if (mode === "OAUTH2" && fields.authorizationServer !== undefined) {
        throw fail(
          "this provider signs in at the endpoints the catalog names, so leave authorizationServer out.",
        );
      }
      // No server lists scopes to ask for here, so without any the token would connect and reach no tool.
      if (mode === "OAUTH2" && fields.scopes.length === 0 && !spec.default_scopes?.length) {
        throw fail("this provider needs scopes: the ones its MCP server's tools use, from its own docs.");
      }
    }
    // Signed providers run code written per provider, as for a connection in code.
    const signedMode = (mode === "JWT" || mode === "TWO_STEP") && isSignedProvider(providerName);
    const authProblem = fields.protocol === "openapi" ? openApiAuthProblem(providerName, mode) : undefined;
    if (authProblem) throw fail(authProblem);
    // The entry as catalog.get sees it: an MCP connector's url replaces the catalog's server URL.
    const merged = mergeOverrides(spec, overrides);
    const config = fields.connectionConfig ?? {};
    const configProblem =
      misplacedKeyProblem(merged) ??
      connectionConfigProblem(merged, providerName, config) ??
      (CREDENTIAL_MODES.has(mode) && !signedMode ? undefined : unfilledProblem(merged)) ??
      authShapeProblem(merged, providerName, config);
    if (configProblem) throw fail(configProblem);
    let provider: ResolvedProvider;
    try {
      provider = catalog.get(providerName, {
        ...(fields.connectionConfig ? { connectionConfig: fields.connectionConfig } : {}),
        ...(overrides ? { overrides } : {}),
      });
    } catch (error) {
      // The catalog's messages name fields and patterns, never the value.
      throw fail(
        error instanceof OpenConnectError
          ? error.message
          : "the provider's templates couldn't be filled from connectionConfig.",
      );
    }
    // Every URL filled from the row: on the host its template fixes, https, and a public address
    // (checked again at every DNS answer when it is fetched, by the guarded fetch).
    const hostProblem =
      filledHostProblem(merged, provider, config) ?? deferredProblem(merged, provider, config);
    if (hostProblem) throw fail(hostProblem);
    for (const field of FILLED_URL_FIELDS) {
      const value =
        field === "proxy.base_url"
          ? provider.proxy?.base_url
          : (provider as unknown as Record<string, unknown>)[field];
      if (typeof value === "string") unsafe(`the provider's ${field}`, value);
    }
    // A token URL built from a value learned per credential (Sentry's installation id) was dropped.
    const needed =
      mode === "OAUTH2"
        ? ["authorization_url", "token_url"]
        : mode === "OAUTH2_CC"
          ? ["token_url"]
          : mode === "OAUTH1"
            ? ["request_url", "authorization_url", "token_url"]
            : [];
    const dropped = needed.find(
      (field) => typeof (provider as unknown as Record<string, unknown>)[field] !== "string",
    );
    if (dropped) {
      throw fail(
        typeof (merged as unknown as Record<string, unknown>)[dropped] === "string"
          ? `the catalog's ${dropped} needs a value the provider learns per credential, which a connector can't set, so this provider needs a connection in code.`
          : `the catalog gives this provider no ${dropped}, so open-connect can't run its sign-in.`,
      );
    }
    const appToken = fields.authMode === "app";
    if (mode === "OAUTH2_CC") {
      if (!appToken) {
        throw fail(
          "this provider uses the client credentials grant: the token is the app's, not a person's, so set authMode \"app\".",
        );
      }
      if (fields.clientId === undefined || !hasSecret) {
        throw fail("this provider needs clientId and clientSecret, the app's client credentials.");
      }
    }
    if (signedMode || mode === "APP") {
      if (!appToken) {
        throw fail(
          mode === "APP"
            ? 'GitHub App installation tokens act as the app, not a person, so set authMode "app".'
            : 'this provider signs the app\'s own tokens from its private key, so set authMode "app". Acting as each person (impersonate) needs a connection in code.',
        );
      }
      if (fields.clientId !== undefined || hasSecret) {
        throw fail(
          "this provider signs with privateKey and takes no OAuth client; leave clientId and clientSecret out.",
        );
      }
      if (secrets.privateKey === undefined)
        throw fail("this provider needs privateKey, its PEM private key.");
      try {
        loadRsaKey(secrets.privateKey, "privateKey");
      } catch {
        // loadRsaKey's message never quotes the key; this one doesn't either.
        throw fail("privateKey must be a readable RSA private key in PEM form.");
      }
    } else if (secrets.privateKey !== undefined) {
      throw fail(
        `privateKey is only for GitHub App and signed providers (github-app, ${[...SIGNED_PROVIDERS].join(", ")}); leave it out.`,
      );
    }
    if (mode === "APP") {
      if (fields.appId === undefined) throw fail("a GitHub App connector needs appId, the app's numeric id.");
      if (fields.permissions === undefined) {
        throw fail(
          'a GitHub App connector needs permissions, such as { issues: "read" }: its tokens are narrowed to them.',
        );
      }
      if (fields.scopes.length > 0) {
        throw fail("GitHub App tokens carry permissions, not scopes; leave scopes empty.");
      }
    } else if (
      fields.appId !== undefined ||
      fields.permissions !== undefined ||
      fields.allRepositories !== undefined
    ) {
      throw fail(
        'appId, permissions and allRepositories are only for a GitHub App connector (provider "github-app").',
      );
    }
    if (providerName === "snowflake-jwt" && fields.scopes.length > 0) {
      throw fail("a Snowflake key-pair token carries no scopes; leave scopes empty.");
    }
    if (providerName === "google-service-account" && fields.scopes.length === 0) {
      throw fail("a Google service-account token is minted for the connector's scopes, so set them.");
    }
    if (isSlack(provider)) {
      if (!appToken && fields.slackTeamId === undefined) {
        throw fail(
          "a Slack connector for people needs slackTeamId, the workspace their consent must come from: each person's token is checked against it.",
        );
      }
    } else if (fields.slackTeamId !== undefined) {
      throw fail("slackTeamId is only for Slack.");
    }
    if (mode === "OAUTH2" && fields.clientId === undefined)
      throw fail("this provider needs clientId and clientSecret.");
    if (SIGNING_MODES.has(mode) && (fields.clientId === undefined || !hasSecret)) {
      throw fail(
        mode === "TBA"
          ? "NetSuite token-based auth needs clientId and clientSecret: the integration record's consumer key and secret."
          : "OAuth 1.0a needs clientId and clientSecret: the app's consumer key and secret.",
      );
    }
    // Signed providers (Google service accounts, Snowflake key pairs) keep their own rules above.
    const formMode = FORM_MODES.has(mode) && !isSignedProvider(providerName);
    if ((formMode && mode !== "TBA") || mode === "NONE") {
      if (fields.clientId !== undefined || hasSecret) {
        throw fail(
          mode === "NONE"
            ? "this provider needs no credential; leave clientId and clientSecret out."
            : "providers whose credential is entered in a form take no OAuth client; leave clientId and clientSecret out.",
        );
      }
    }
    if ((formMode || mode === "NONE") && fields.scopes.length > 0) {
      throw fail("this provider's credentials carry no scopes; leave scopes empty.");
    }
    if (hasSecret && fields.clientId === undefined) throw fail("clientSecret needs clientId.");
    // Only a server found by discovery can name an issuer; an OAUTH2 entry's token URL is the catalog's.
    const discovers = fields.protocol === "mcp" && MCP_MODES.has(mode);
    if (discovers && hasSecret && fields.authorizationServer === undefined) {
      throw fail(
        "an MCP client secret needs authorizationServer: the issuer the client is registered with, so the secret never goes to another the MCP server names.",
      );
    }
    if (fields.protocol === "mcp") unsafe("the provider's MCP server URL", mcpServerUrl(provider));
    if (fields.exactScopes === true && discovers && fields.scopes.length === 0) {
      throw fail(
        "exactScopes compares what is granted with the connector's scopes, and this MCP connector names none (connect would ask for whatever the server lists). Set scopes, or leave exactScopes out.",
      );
    }
    const rules = connectRuleProblem(
      fields,
      provider,
      typeof options.emailOf === "function",
      fields.authMode === "app",
    );
    if (rules) throw fail(rules);
  }

  /**
   * Probes an MCP server's sign-in for an admin. Org connectors' rules (allowHosts applies) unless
   * `personal`, where only public https addresses pass. Never dev mode: the URL comes from a person.
   */
  async function probeMcp(url: string, personal: boolean): Promise<McpProbe> {
    const why = unsafeUrl(url, personal ? NO_ALLOWANCE : allowance);
    if (why) {
      throw new OpenConnectError(
        "bad_request",
        personal
          ? `url ${why}. Personal connectors reach only https URLs on public addresses; allowHosts doesn't apply to them.`
          : `url ${why}. Connectors reach only https URLs on public addresses; an operator can list exceptions in allowHosts.`,
      );
    }
    return (personal ? personalMcp : connectorMcp).probe(url);
  }

  /** An MCP connection's tools, asked with the principal's headers through the connection's guarded fetch. */
  function remoteMcpTools(connection: string, headers: Record<string, string>) {
    return mcpFor(connection).listTools(providerFor(connection), headers);
  }

  /**
   * An openapi connector's operations, from its specUrl through the guarded fetch: allowHosts for an
   * org connector, public addresses only for a personal one. No credential is sent. `id`: refuse unless it is
   * still the connector with this id.
   */
  async function remoteOperations(connection: string, id?: string) {
    await ensureDefinitions();
    const loaded = snapshot.connectors.get(connection);
    const specUrl = loaded?.def.specUrl;
    if (!loaded || specUrl === undefined) {
      throw new OpenConnectError("config_error", `Connection "${connection}" has no OpenAPI spec.`);
    }
    if (id !== undefined && loaded.def.id !== id) {
      throw new OpenConnectError("config_error", `Connector "${connection}" points somewhere else now.`);
    }
    const allow = loaded.def.ownerScope === "org" ? allowance : NO_ALLOWANCE;
    const specFetch = options.fetch
      ? checkedFetch(options.fetch, allow, true, OPENAPI_MAX_BYTES)
      : pinnedFetch(allow, OPENAPI_MAX_BYTES);
    let text: string;
    try {
      const response = await specFetch(specUrl, { headers: { accept: "application/json" } });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new Refusal(
          "provider_error",
          `The connector's OpenAPI spec answered HTTP ${response.status}.`,
          { providerStatus: response.status },
        );
      }
      text = await response.text();
    } catch (error) {
      if (isRefusal(error)) throw error;
      throw new Refusal(
        "provider_error",
        "open-connect couldn't fetch the connector's OpenAPI spec. Try again.",
      );
    }
    return openApiOperations(text);
  }

  /**
   * Splits a connector's connectionConfig into the values kept in the clear and the secret ones,
   * which are sealed and never returned (connection-config.ts, secretConfigKeys).
   */
  function splitConfig(fields: ConnectorFields): {
    clear: Record<string, string>;
    secret: Record<string, string>;
  } {
    const secretKeys = secretKeysFor(fields.provider ?? "mcp-generic");
    const clear: Record<string, string> = {};
    const secret: Record<string, string> = {};
    for (const [key, value] of Object.entries(fields.connectionConfig ?? {})) {
      if (secretKeys.has(key)) secret[key] = value;
      else clear[key] = value;
    }
    return { clear, secret };
  }

  /** The connectionConfig keys of a provider that are secrets: sealed, never returned. */
  function secretKeysFor(providerName: string): Set<string> {
    const spec = catalog.spec(providerName);
    return spec ? secretConfigKeys(spec, providerName) : new Set<string>();
  }

  /** Whether the provider's code reads a private key: GitHub Apps and the signed providers. */
  function takesPrivateKey(provider: string | undefined): boolean {
    return provider === "github-app" || (provider !== undefined && isSignedProvider(provider));
  }

  /** Opens a connector's sealed field, saying which one failed and what to do; never the value. */
  function openSealed(def: ConnectorDefinition, sealed: Sealed, aad: string, field: string): string {
    try {
      return keyring.open(sealed, aad);
    } catch {
      throw new OpenConnectError(
        "config_error",
        `Connector "${def.slug}": its ${field} can't be decrypted: the key isn't in encryptionKeys, or it was sealed for another version of this connector (another id). Save the connector again with ${field}.`,
      );
    }
  }

  /** A stored connector's secrets, opened: the client secret, its private key and its secret connectionConfig. */
  function connectorSecrets(def: ConnectorDefinition): {
    clientSecret: string | undefined;
    privateKey: string | undefined;
    config: Record<string, string>;
  } {
    // Client secrets sealed before connector ids existed keep their slug-only additional data.
    const clientSecret = def.clientSecret
      ? openSealed(def, def.clientSecret, connectorAad(def.slug), "clientSecret")
      : undefined;
    // A key left by a process that predates private keys, under a provider that takes none, is ignored.
    const privateKey =
      def.privateKey && takesPrivateKey(def.provider)
        ? openSealed(def, def.privateKey, connectorKeyAad(def.id, def.slug), "privateKey")
        : undefined;
    const config: Record<string, string> = {};
    const keys = def.secretConfigKeys ?? [];
    if (keys.length > 0 && def.secretConfig) {
      const opened: unknown = JSON.parse(
        openSealed(def, def.secretConfig, connectorConfigAad(def.id, def.slug), "connectionConfig"),
      );
      const values = (opened && typeof opened === "object" ? opened : {}) as Record<string, unknown>;
      for (const key of keys) {
        if (typeof values[key] === "string") config[key] = values[key];
      }
    }
    return { clientSecret, privateKey, config };
  }

  function loadConnector(def: ConnectorDefinition) {
    checkStoredRules(def);
    const { clientSecret, privateKey, config: secretConfig } = connectorSecrets(def);
    const connectionConfig = { ...secretConfig, ...def.connectionConfig };
    const fields: ConnectorFields = {
      ...def,
      ...(Object.keys(connectionConfig).length > 0 ? { connectionConfig } : {}),
    };
    checkConnector(fields, { clientSecret: clientSecret !== undefined, privateKey });
    const built = synthesize(fields, { clientSecret, privateKey });
    // Reads the key and identity now, so a connector that can't sign is ignored with the reason.
    if (isSignedProvider(built.connection.provider)) {
      signed.prepare(def.slug, built.connection, `Connector "${def.slug}"`);
    }
    return built;
  }

  /** The URL rules for a connection's provider calls: allowHosts for code and org connectors only. */
  function allowanceFor(connection: string): HostAllowance {
    if (isStatic(connection)) return allowance;
    return snapshot.connectors.get(connection)?.def.ownerScope === "org" ? allowance : NO_ALLOWANCE;
  }

  /**
   * Why a connector's API base, when its host comes from a connectionConfig value, resolves to an
   * internal address, or undefined. The base is handed to callers, who fetch it themselves, so it is
   * checked at save and at every load as well as by the URL rules. A name that doesn't resolve is left
   * to the caller's fetch: a reload happens only when a connector changes, so a passing DNS failure
   * mustn't switch one off until then.
   */
  async function baseAddressProblem(fields: ConnectorFields): Promise<string | undefined> {
    const providerName = fields.provider ?? "mcp-generic";
    const template = catalog.spec(providerName)?.proxy?.base_url;
    const config = fields.connectionConfig ?? {};
    if (template === undefined || !hostFromValues(template, config)) return undefined;
    let base: string | undefined;
    try {
      base = catalog.get(providerName, { connectionConfig: config }).proxy?.base_url;
    } catch {
      return undefined;
    }
    if (base === undefined) return undefined;
    const why = await unsafeAddress(base, fields.ownerScope === "org" ? allowance : NO_ALLOWANCE);
    if (why === undefined || why === "didn't resolve") return undefined;
    return `Connector "${fields.slug}": the provider's proxy.base_url ${why}. Connectors hand out API bases only on public addresses; callers should still fetch them through their own guard.`;
  }

  function build(
    revision: number,
    rows: ConnectorDefinition[],
    problems: ReadonlyMap<string, string> = new Map(),
  ): DefinitionsState {
    const connections: Record<string, ConnectionDefinition> = { ...options.connections };
    const tools: Record<string, ToolDefinition> = { ...staticTools };
    const grants: Grants = {};
    for (const [capability, holders] of Object.entries(staticGrants)) grants[capability] = [...holders];
    const connectors = new Map<string, LoadedConnector>();
    // A connector's signing key and the tokens minted with it go with the copy they were read for.
    signed.forget((connection) => !isStatic(connection));
    for (const def of rows) {
      try {
        const addressProblem = problems.get(def.slug);
        if (addressProblem) throw new OpenConnectError("bad_request", addressProblem);
        const { connection, tool, holders } = loadConnector(def);
        connections[def.slug] = connection;
        tools[def.slug] = tool;
        // Grants in code never name a connector capability (refused at startup), so nothing merges here.
        grants[connectorCapability(def.slug)] = holders;
        connectors.set(def.slug, { def });
      } catch (error) {
        const problem =
          error instanceof OpenConnectError
            ? error.message
            : "It couldn't be loaded; the operator's log says why.";
        connectors.set(def.slug, { def, problem });
        report(
          new OpenConnectError("config_error", `Self-serve connector "${def.slug}" is ignored. ${problem}`),
        );
        if (!(error instanceof OpenConnectError)) report(error);
      }
    }
    return { revision, connections, tools, grants, connectors };
  }

  /**
   * Brings the self-serve connectors up to date: at most once per definitionsRefreshMs (or now, with
   * `force`) it reads the revision counter, and reads the connectors again only when it moved.
   * Every entry point calls it; the rest of the engine reads the copy it leaves.
   */
  async function ensureDefinitions(force = false): Promise<void> {
    if (!force && snapshot.revision !== undefined && now() - checkedAt < refreshMs) return;
    if (loading && !force) return loading;
    // Reloads run one after another, so one that read earlier never replaces one that read later.
    const previous = loading;
    const run = (async () => {
      await previous?.catch(() => undefined);
      // The revision is read before the rows, so a write in between only causes one more reload.
      let revision: number;
      let rows: ConnectorDefinition[] | undefined;
      try {
        revision = await storage.definitionsRevision();
        if (revision !== snapshot.revision) rows = await storage.listDefinitions();
      } catch (error) {
        if (!(error instanceof DefinitionsMissingError)) throw error;
        // No connector tables yet (or a column a newer migration adds): no stored connectors, and
        // the connections in code keep working.
        if (!missingReported) report(error);
        missingReported = true;
        if (snapshot.revision !== NO_DEFINITIONS) snapshot = build(NO_DEFINITIONS, []);
        checkedAt = now();
        return;
      }
      missingReported = false;
      if (rows) {
        // API bases on a host a value names are checked against DNS here, before the synchronous build.
        const problems = new Map<string, string>();
        await Promise.all(
          rows.map(async (def) => {
            const why = await baseAddressProblem(def).catch(() => undefined);
            if (why) problems.set(def.slug, why);
          }),
        );
        snapshot = build(revision, rows, problems);
      }
      checkedAt = now();
    })();
    loading = run;
    try {
      await run;
    } finally {
      if (loading === run) loading = undefined;
    }
  }

  /** The connector's id, for a self-serve connection; undefined for one in code. */
  function connectorIdOf(connection: string): string | undefined {
    if (isStatic(connection)) return undefined;
    const loaded = snapshot.connectors.get(connection);
    return loaded && loaded.problem === undefined ? loaded.def.id : undefined;
  }

  /** A credential belongs to the connection as it is now: a re-created or repointed connector's old rows don't. */
  function rowBelongs(connection: string, row: CredentialRow): boolean {
    const id = row.metadata.connectorId;
    return (typeof id === "string" ? id : undefined) === connectorIdOf(connection);
  }

  function checkFlowConnector(flow: FlowRow): void {
    const id = typeof flow.data.connectorId === "string" ? flow.data.connectorId : undefined;
    if (id !== connectorIdOf(flow.connection)) {
      throw new OpenConnectError("flow_error", CONNECTOR_CHANGED);
    }
  }

  function connectorData(connection: string): { connectorId?: string } {
    const id = connectorIdOf(connection);
    return id !== undefined ? { connectorId: id } : {};
  }
  // One of each, made once: a pinned fetch holds its own connection pool.
  const guardedProviderFetch = (allow: typeof allowance) =>
    options.fetch ? checkedFetch(options.fetch, allow, true) : pinnedFetch(allow);
  const orgProviderFetch = guardedProviderFetch(allowance);
  const personalProviderFetch = guardedProviderFetch(NO_ALLOWANCE);
  const signed = createSigned({ fetch: fetchFor, now, definition, providerFor });
  for (const [name, def] of Object.entries(options.connections)) {
    if (isSignedProvider(def.provider)) signed.prepare(name, def);
  }

  /**
   * The fetch for a provider call on this connection. A connection in code uses the configured fetch:
   * its URLs come from code. A connector's token, refresh, revoke and app calls go through the
   * guarded fetch, as its MCP and OpenAPI calls do: https only, public addresses (checked again on
   * every DNS answer), and allowHosts only for an org connector. Its URLs come from a database row.
   */
  function fetchFor(connection: string): typeof fetch {
    if (isStatic(connection)) return fetchImpl;
    return snapshot.connectors.get(connection)?.def.ownerScope === "org"
      ? orgProviderFetch
      : personalProviderFetch;
  }

  function definition(connection: string): ConnectionDefinition {
    const def = Object.hasOwn(snapshot.connections, connection)
      ? snapshot.connections[connection]
      : undefined;
    if (!def) throw new OpenConnectError("config_error", `There is no connection named "${connection}".`);
    return def;
  }

  function providerFor(connection: string): ResolvedProvider {
    const def = definition(connection);
    return catalog.get(def.provider, {
      ...(def.connectionConfig ? { connectionConfig: def.connectionConfig } : {}),
      ...(def.overrides ? { overrides: def.overrides } : {}),
    });
  }

  function client(def: ConnectionDefinition): ClientSecrets {
    return { clientId: def.clientId, clientSecret: def.clientSecret };
  }

  function sealSecret(connection: string, principal: Principal, secret: CredentialSecret) {
    return keyring.seal(JSON.stringify(secret), credentialAad(connection, principal));
  }

  function openSecret(row: CredentialRow): CredentialSecret {
    return JSON.parse(
      keyring.open(row.secret, credentialAad(row.connection, row.principal)),
    ) as CredentialSecret;
  }

  /** openSecret for a caller that can go on without it: a row whose key was dropped is reported. */
  function secretIfReadable(row: CredentialRow): CredentialSecret | undefined {
    try {
      return openSecret(row);
    } catch (error) {
      report(error);
      return undefined;
    }
  }

  async function audit(event: Omit<AuditEvent, "at">): Promise<void> {
    await storage.appendAudit({ at: now(), ...event });
  }

  /** The audit row of a change already stored: a failed write is reported, not turned into a failed call. */
  async function auditDone(event: Omit<AuditEvent, "at" | "decision">): Promise<void> {
    await audit({ ...event, decision: "allowed" }).catch(report);
  }

  /** Stores a token the provider just issued. Trying again is safe: an upsert only the lock's holder can make. */
  async function saveIssued(row: CredentialRow): Promise<void> {
    for (const wait of SAVE_RETRY_MS) {
      try {
        return await storage.saveCredential(row);
      } catch (error) {
        report(error);
        await new Promise((resolve) => setTimeout(resolve, wait));
      }
    }
    await storage.saveCredential(row);
  }

  function checkReturnTo(returnTo: string | undefined): string | undefined {
    if (returnTo === undefined) return undefined;
    let url: URL;
    try {
      url = new URL(returnTo, `${new URL(base).origin}/`);
    } catch {
      throw new OpenConnectError("bad_request", "return_to isn't a valid URL.");
    }
    if (!allowedOrigins.has(url.origin) || (url.protocol !== "https:" && url.protocol !== "http:")) {
      throw new OpenConnectError(
        "bad_request",
        `return_to must be on an allowed origin (${[...allowedOrigins].join(", ")}). Add the origin to allowedReturnOrigins.`,
      );
    }
    return url.toString();
  }

  /**
   * Scopes asked for at consent: the connection's own, the catalog defaults, and every enabled tool's.
   * Slack keeps bot and user scopes apart: an app install asks for the bot tools' scopes, a person's
   * consent for the user tools' scopes only.
   */
  function consentScopes(
    connection: string,
    provider: ResolvedProvider,
    requested?: string[],
    principal?: Principal,
  ): string[] {
    const slackUser = isSlack(provider) && principal !== undefined && principal.type !== "app";
    const all = new Set<string>(
      slackUser ? [] : [...(provider.default_scopes ?? []), ...(definition(connection).scopes ?? [])],
    );
    if (isSlack(provider) && principal !== undefined) {
      for (const scope of slackToolScopes(snapshot.tools, connection, slackUser ? "user" : "bot"))
        all.add(scope);
    } else {
      for (const tool of Object.values(snapshot.tools)) {
        if (tool.connection === connection) for (const scope of tool.scopes ?? []) all.add(scope);
      }
    }
    if (requested === undefined) return [...all];
    const extra = requested.filter((scope) => !all.has(scope));
    if (extra.length > 0) {
      throw new OpenConnectError(
        "bad_request",
        `Scopes ${extra.join(", ")} aren't used by any enabled tool on "${connection}".`,
      );
    }
    return [...new Set(requested)];
  }

  /**
   * Whether a person connects this connection through the connect routes: the modes beginConnect
   * handles, so a new mode has no link until it gets a flow. Signed providers have nothing to connect.
   */
  function hasConnectFlow(connection: string, provider: ResolvedProvider = providerFor(connection)): boolean {
    const mode = provider.auth_mode;
    return (
      (CONSENT_MODES.has(mode) || MCP_MODES.has(mode) || FORM_MODES.has(mode)) &&
      !isSignedProvider(definition(connection).provider)
    );
  }

  async function connectUrl(input: ConnectSessionInput): Promise<string> {
    checkPrincipal(input.principal);
    await ensureDefinitions();
    const provider = providerFor(input.connection);
    if (!hasConnectFlow(input.connection, provider)) {
      throw new OpenConnectError(
        "bad_request",
        `Connection "${input.connection}" has no connect link: ${
          provider.auth_mode === "APP"
            ? "link the GitHub App installation with github.linkInstallation"
            : "its credential comes from the config, not from a person"
        }.`,
      );
    }
    const returnTo = checkReturnTo(input.returnTo);
    if (input.scopes) consentScopes(input.connection, provider, input.scopes, input.principal);
    const token = randomToken();
    await storage.deleteExpiredFlows(now());
    await storage.saveFlow({
      id: sha256(token),
      kind: "connect_session",
      connection: input.connection,
      principal: input.principal,
      expiresAt: now() + FLOW_TTL_MS,
      data: {
        ...(returnTo ? { returnTo } : {}),
        ...(input.scopes ? { scopes: input.scopes } : {}),
        ...connectorData(input.connection),
      },
    });
    return `${base}/${encodeURIComponent(input.connection)}?session=${token}`;
  }

  function authorizeUrl(
    provider: ResolvedProvider,
    def: ConnectionDefinition,
    scopes: string[],
    state: string,
    challenge: string | undefined,
    principal: Principal,
  ): string {
    if (!provider.authorization_url) {
      throw new OpenConnectError("config_error", `Provider "${provider.name}" has no authorization_url.`);
    }
    if (!def.clientId) {
      throw new OpenConnectError("config_error", `Connection for "${provider.name}" needs a clientId.`);
    }
    const params = new URLSearchParams({
      response_type: "code",
      client_id: def.clientId,
      redirect_uri: callbackUrl,
      state,
    });
    if (scopes.length > 0) {
      // An unescaped `+` between scopes is a form-encoded space, which is how URLSearchParams writes one.
      const raw = provider.authorization_url_skip_encode?.includes("scopes");
      const separator = raw && provider.scope_separator === "+" ? " " : (provider.scope_separator ?? " ");
      params.set(slackScopeParam(provider, principal), scopes.join(separator));
    }
    if (challenge) {
      params.set("code_challenge", challenge);
      params.set("code_challenge_method", "S256");
    }
    for (const [key, value] of Object.entries(provider.authorization_params ?? {})) params.set(key, value);
    for (const [from, to] of Object.entries(provider.authorization_url_replacements ?? {})) {
      if (from.endsWith("=")) continue;
      const value = params.get(from);
      if (value !== null) {
        params.delete(from);
        if (to !== "") params.set(to, value);
      }
    }
    let query = params.toString();
    for (const [from, to] of Object.entries(provider.authorization_url_replacements ?? {})) {
      if (from.endsWith("=")) query = query.replace(new RegExp(`(^|&)${from}`), `$1${to}`);
    }
    const url = new URL(provider.authorization_url);
    const fragment = provider.authorization_url_fragment;
    const route = fragment ? `#/${fragment.replace(/^\//, "")}` : "";
    return `${url.origin}${url.pathname}${route}?${url.search ? `${url.search.slice(1)}&` : ""}${query}`;
  }

  /** The credential fields a person fills in, from the catalog's credentials schema. */
  function credentialSchema(provider: ProviderSpec): [string, FieldSchema][] {
    if (CREDENTIAL_MODES.has(provider.auth_mode) || provider.auth_mode === "TBA") {
      return Object.entries(enteredFields(provider));
    }
    const fallback: Record<string, FieldSchema> =
      provider.auth_mode === "BASIC"
        ? { username: { title: "Username", secret: false }, password: { title: "Password", secret: true } }
        : { apiKey: { title: "API key", secret: true } };
    return Object.entries(provider.credentials ?? fallback);
  }

  function formFields(provider: ProviderSpec): FormField[] {
    return credentialSchema(provider)
      .filter(([, schema]) => !schema.hidden)
      .map(([name, schema]) => ({
        name,
        title: schema.title || name,
        secret: schema.secret ?? name !== "username",
        optional: schema.optional === true,
        ...(schema.pattern ? { pattern: schema.pattern } : {}),
      }));
  }

  /**
   * Starts a connect flow from the single-use session in a connect URL. With `signedIn` (the
   * routes pass it when there is an authenticate hook) only the principal the link names may use
   * it; with `connection`, only under that connection's path. A link that fails either check is
   * put back unused, so the right person can still open it.
   */
  async function beginConnect(
    sessionToken: string,
    signedIn?: { principal: Principal | null },
    connection?: string,
  ): Promise<BeginConnectResult> {
    await ensureDefinitions();
    const session = await storage.takeFlow(sha256(sessionToken), "connect_session");
    if (!session || flowExpired(session, now())) {
      throw new OpenConnectError(
        "flow_error",
        "This connect link has expired or was already used. Go back to the app and start again.",
      );
    }
    if (connection !== undefined && connection !== session.connection) {
      await storage.saveFlow(session);
      throw new OpenConnectError(
        "flow_error",
        "This link doesn't match its connection. Open the link exactly as the app gave it.",
      );
    }
    if (signedIn && !signedIn.principal) {
      await storage.saveFlow(session);
      throw new OpenConnectError("flow_error", "Sign in to the app first, then open this link again.");
    }
    if (signedIn?.principal && principalKey(signedIn.principal) !== principalKey(session.principal)) {
      await storage.saveFlow(session);
      throw new OpenConnectError(
        "flow_error",
        "This connect link was made for someone else. Sign in as that person, or ask the app for a new link.",
      );
    }
    checkFlowConnector(session);
    const provider = providerFor(session.connection);
    const def = definition(session.connection);
    const returnTo = typeof session.data.returnTo === "string" ? session.data.returnTo : undefined;
    if (FORM_MODES.has(provider.auth_mode)) {
      const formToken = randomToken();
      await storage.saveFlow({
        id: sha256(formToken),
        kind: "form_session",
        connection: session.connection,
        principal: session.principal,
        expiresAt: now() + FLOW_TTL_MS,
        data: { ...(returnTo ? { returnTo } : {}), ...connectorData(session.connection) },
      });
      return { kind: "form", formToken, connection: session.connection, fields: formFields(provider) };
    }
    if (!CONSENT_MODES.has(provider.auth_mode) && !MCP_MODES.has(provider.auth_mode)) {
      throw new OpenConnectError(
        "config_error",
        `Connection "${session.connection}" uses ${provider.auth_mode}, which has no connect flow.`,
      );
    }
    if (provider.auth_mode === "OAUTH1") {
      try {
        return await beginOAuth1(session, provider, def, returnTo);
      } catch (error) {
        // The request token failed before the person left: the link still works for a retry.
        await storage.saveFlow(session);
        throw error;
      }
    }
    const requested = stringList(session.data.scopes);
    let scopes = consentScopes(session.connection, provider, requested, session.principal);
    const state = randomToken();
    const browserNonce = randomToken();
    const stateId = sha256(state);
    let url: string;
    let verifier: string | undefined;
    let mcpData: Record<string, unknown> = {};
    let incremental = false;
    if (MCP_MODES.has(provider.auth_mode)) {
      try {
        const mcp = mcpFor(session.connection);
        const server = await mcp.discover(provider);
        // With no scope from the tools or the config, ask for what the server lists (MCP scope selection).
        if (scopes.length === 0 && requested === undefined) scopes = server.scopesSupported ?? [];
        const client = await mcp.client(session.connection, def, provider, server);
        ({ url, verifier } = await mcp.authorize(provider, server, client, scopes, state));
        const binding: McpBinding = {
          serverUrl: server.serverUrl,
          resource: server.resource,
          issuer: server.issuer,
          clientId: client.clientId,
          authMethod: client.authMethod,
          ...(client.preRegistered ? { preRegistered: true } : {}),
        };
        mcpData = {
          mcp: binding,
          ...(server.issParameter ? { issRequired: true } : {}),
          // Only a dynamic registration's secret: one registered ahead of time stays in the connection.
          ...(client.clientSecret && !client.preRegistered
            ? { clientSecret: keyring.seal(client.clientSecret, `state-client\u0000${stateId}`) }
            : {}),
        };
      } catch (error) {
        // Discovery or registration failed before the person left: the link still works for a retry.
        await storage.saveFlow(session);
        throw error;
      }
    } else {
      verifier = provider.disable_pkce ? undefined : randomToken(48);
      // Google: openid names the account; a top-up (we hold a refresh token) hints that account and skips prompt=consent.
      let consentProvider = provider;
      if (isGoogleOAuth(provider)) {
        const existing = await storage.getCredential(session.connection, session.principal);
        const held = existing ? secretIfReadable(existing) : undefined;
        // Another client's refresh token can't cover this client's grant, so Google is asked for a new one.
        const account =
          existing?.status === "active" &&
          !madeForAnother(provider, existing) &&
          held?.refreshToken &&
          !otherClient(session.connection, held)
            ? googleAccountOf(existing)
            : undefined;
        incremental = account !== undefined;
        if (!scopes.includes(GOOGLE_OPENID_SCOPE)) scopes = [...scopes, GOOGLE_OPENID_SCOPE];
        // An identity rule reads the ID token's email and email_verified, which only the email scope adds.
        if (def.identity && !scopes.includes(GOOGLE_EMAIL_SCOPE)) scopes = [...scopes, GOOGLE_EMAIL_SCOPE];
        consentProvider = {
          ...provider,
          authorization_params: googleAuthorizationParams(
            provider.authorization_params,
            account,
            def.exactScopes === true,
          ),
        };
      }
      url = authorizeUrl(
        consentProvider,
        def,
        scopes,
        state,
        verifier ? pkceChallenge(verifier) : undefined,
        session.principal,
      );
    }
    await storage.saveFlow({
      id: stateId,
      kind: "oauth_state",
      connection: session.connection,
      principal: session.principal,
      expiresAt: now() + FLOW_TTL_MS,
      data: {
        scopes,
        browser: sha256(browserNonce),
        ...(returnTo ? { returnTo } : {}),
        ...(verifier ? { verifier: keyring.seal(verifier, `state\u0000${stateId}`) } : {}),
        ...mcpData,
        ...(incremental ? { incremental: true } : {}),
        ...connectorData(session.connection),
      },
    });
    return {
      kind: "redirect",
      url,
      browserNonce,
      cookieKey: stateCookieKey(state),
      connection: session.connection,
    };
  }

  /** OAUTH1: the consumer key pair the connection holds, signing with the catalog's method. */
  function consumerOf(provider: ResolvedProvider, def: ConnectionDefinition): OAuth1Keys {
    if (!def.clientId || !def.clientSecret) {
      throw new OpenConnectError(
        "config_error",
        `Connection for "${provider.name}" needs clientId and clientSecret, the consumer key and secret.`,
      );
    }
    const method =
      provider.auth_mode === "TBA" ? "HMAC-SHA256" : oauth1Method(provider.name, provider.signature_method);
    return { consumerKey: def.clientId, consumerSecret: def.clientSecret, method };
  }

  /**
   * OAuth 1.0a (RFC 5849 §2.1-2.2): gets a request token, keeps its secret sealed in the state, and
   * sends the person to authorize it. The state rides in the callback URL and is checked like OAuth
   * 2.0 state: random, used once, short-lived, bound to this browser and principal.
   */
  async function beginOAuth1(
    session: FlowRow,
    provider: ResolvedProvider,
    def: ConnectionDefinition,
    returnTo: string | undefined,
  ): Promise<BeginConnectResult> {
    if (!provider.request_url || !provider.authorization_url || !provider.token_url) {
      throw new OpenConnectError("config_error", `Provider "${provider.name}" has no OAuth 1.0a endpoints.`);
    }
    const scopes = consentScopes(
      session.connection,
      provider,
      stringList(session.data.scopes),
      session.principal,
    );
    const state = randomToken();
    const browserNonce = randomToken();
    const stateId = sha256(state);
    let answer: Record<string, string>;
    try {
      answer = await oauth1TokenCall(
        fetchFor(session.connection),
        provider.request_url,
        { ...consumerOf(provider, def), extra: { oauth_callback: `${callbackUrl}?state=${state}` } },
        fillRecord(
          provider.request_params,
          tokenVars(def),
          `Provider "${provider.name}" field request_params`,
        ),
        now(),
      );
    } catch (error) {
      if (error instanceof ProviderCallError) {
        throw new Refusal(
          "provider_error",
          `${provider.display_name} refused the request token. ${error.message}`,
          {
            providerStatus: error.status,
          },
        );
      }
      throw error;
    }
    const requestToken = answer.oauth_token;
    const requestSecret = answer.oauth_token_secret;
    if (!requestToken || requestSecret === undefined) {
      throw new Refusal("provider_error", `${provider.display_name} answered the request token without one.`);
    }
    // RFC 5849 §2.1: the answer "MUST" carry oauth_callback_confirmed=true, so a provider that ignored our callback is caught here.
    if (provider.oauth_callback_confirmed !== false && answer.oauth_callback_confirmed !== "true") {
      throw new Refusal(
        "provider_error",
        `${provider.display_name} didn't confirm the callback with its request token (oauth_callback_confirmed). If the provider never sends it, set overrides.oauth_callback_confirmed to false.`,
      );
    }
    await storage.saveFlow({
      id: stateId,
      kind: "oauth_state",
      connection: session.connection,
      principal: session.principal,
      expiresAt: now() + FLOW_TTL_MS,
      data: {
        scopes,
        browser: sha256(browserNonce),
        ...(returnTo ? { returnTo } : {}),
        oauth1: {
          token: sha256(requestToken),
          secret: keyring.seal(`${requestToken}\u0000${requestSecret}`, `state\u0000${stateId}`),
        },
        ...connectorData(session.connection),
      },
    });
    const params = new URLSearchParams({ oauth_token: requestToken });
    if (scopes.length > 0) params.set("scope", scopes.join(provider.scope_separator ?? " "));
    for (const [key, value] of Object.entries(provider.authorization_params ?? {})) params.set(key, value);
    const url = new URL(provider.authorization_url);
    return {
      kind: "redirect",
      url: `${url.origin}${url.pathname}?${url.search ? `${url.search.slice(1)}&` : ""}${params.toString()}`,
      browserNonce,
      cookieKey: stateCookieKey(state),
      connection: session.connection,
    };
  }

  /** OAUTH1: trades the authorized request token for the access token pair (RFC 5849 §2.3). */
  async function finishOAuth1(
    flow: FlowRow,
    query: URLSearchParams,
    provider: ResolvedProvider,
    def: ConnectionDefinition,
  ): Promise<{ tokens: ParsedTokens; tokenSecret: string }> {
    const stored = flow.data.oauth1 as { token?: unknown; secret?: unknown } | undefined;
    const sealed = sealedValue(stored?.secret);
    const verifier = query.get("oauth_verifier");
    const returned = query.get("oauth_token");
    if (!sealed || typeof stored?.token !== "string" || !verifier || !returned) {
      throw new OpenConnectError(
        "flow_error",
        "The callback has no authorized token. Start the connect flow again.",
      );
    }
    // The token the provider sends back must be the one this sign-in asked it to authorize.
    if (!safeEqual(sha256(returned), stored.token)) {
      throw new OpenConnectError(
        "flow_error",
        "The callback names another sign-in's token. Start the connect flow again.",
      );
    }
    const [requestToken, requestSecret] = keyring.open(sealed, `state\u0000${flow.id}`).split("\u0000");
    let answer: Record<string, string>;
    try {
      answer = await oauth1TokenCall(
        fetchFor(flow.connection),
        provider.token_url!,
        {
          ...consumerOf(provider, def),
          token: requestToken!,
          tokenSecret: requestSecret!,
          extra: { oauth_verifier: verifier },
        },
        {},
        now(),
      );
    } catch (error) {
      if (error instanceof ProviderCallError) {
        await audit({
          action: "connect",
          decision: "refused",
          connection: flow.connection,
          principal: flow.principal,
          code: "provider_error",
        });
        throw new Refusal(
          "provider_error",
          `${provider.display_name} refused the token exchange. ${error.message}`,
          {
            providerStatus: error.status,
          },
        );
      }
      throw error;
    }
    if (!answer.oauth_token || answer.oauth_token_secret === undefined) {
      throw new Refusal(
        "provider_error",
        `${provider.display_name} answered the token exchange without a token.`,
      );
    }
    return {
      tokens: { accessToken: answer.oauth_token, expiresAt: null, metadata: {}, secretMetadata: {} },
      tokenSecret: answer.oauth_token_secret,
    };
  }

  function tokenVars(def: ConnectionDefinition): TemplateVars {
    return {
      connectionConfig: def.connectionConfig ?? {},
      credentials: { clientId: def.clientId, clientSecret: def.clientSecret },
    };
  }

  function googleAccountOf(row: CredentialRow): string | undefined {
    const value = row.metadata[GOOGLE_ACCOUNT_KEY];
    return typeof value === "string" && value !== "" ? value : undefined;
  }

  async function storeTokens(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    tokens: ParsedTokens,
    requestedScopes: string[],
    previous: CredentialRow | null,
    keepRefresh?: string,
    extra: {
      clientSecret?: string | undefined;
      metadata?: Record<string, unknown>;
      tokenSecret?: string;
    } = {},
  ): Promise<CredentialRow> {
    const at = now();
    // Client credentials are asked for again with the client itself: a refresh token has no use, and would tie the row to that client.
    const refreshToken =
      provider.auth_mode === "OAUTH2_CC" ? undefined : (tokens.refreshToken ?? keepRefresh);
    // A refresh keeps the metadata (its response often has none); a reconnect, maybe of another account, replaces it.
    const kept = keepRefresh !== undefined ? previous : null;
    const metadata: Record<string, unknown> = { ...kept?.metadata, ...tokens.metadata };
    for (const key of SECRET_METADATA) delete metadata[key];
    const secretMetadata = { ...(kept ? openSecret(kept).metadata : undefined), ...tokens.secretMetadata };
    const clientId = MCP_MODES.has(provider.auth_mode) ? undefined : definition(connection).clientId;
    // A refresh answer may leave the lifetime out (RFC 6749 §5.1): the new token is then taken to live as long as the last.
    const before = kept ?? (provider.auth_mode === "OAUTH2_CC" ? previous : null);
    const lifetime = before?.expiresAt ? before.expiresAt - issuedAt(before) : 0;
    const row: CredentialRow = {
      id: previous?.id ?? randomToken(16),
      connection,
      principal,
      provider: provider.name,
      status: "active",
      // A code exchange records what was asked for; a refresh passes the row's own scopes.
      scopes: tokens.scopes ?? requestedScopes,
      metadata: { ...metadata, ...extra.metadata, ...connectorData(connection) },
      secret: sealSecret(connection, principal, {
        accessToken: tokens.accessToken,
        ...(refreshToken ? { refreshToken } : {}),
        ...(refreshToken && clientId !== undefined ? { clientId } : {}),
        ...(extra.clientSecret ? { clientSecret: extra.clientSecret } : {}),
        ...(extra.tokenSecret !== undefined ? { tokenSecret: extra.tokenSecret } : {}),
        ...(Object.keys(secretMetadata).length > 0 ? { metadata: secretMetadata } : {}),
      }),
      expiresAt: tokens.expiresAt ?? (lifetime > 0 ? at + lifetime : null),
      createdAt: previous?.createdAt ?? at,
      updatedAt: at,
      refreshedAt: previous ? at : null,
    };
    await saveIssued(row);
    return row;
  }

  /** HubSpot's post-connection hook: the hub id (portalId) from the token response, else from introspection. */
  async function hubspotPortalId(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    body: Record<string, unknown>,
    tokens: ParsedTokens,
  ): Promise<number> {
    const fromToken = hubIdFrom(body);
    if (fromToken !== undefined) return fromToken;
    const def = definition(connection);
    let info: Record<string, unknown> | undefined;
    try {
      if (provider.token_url) {
        info = await postTokenEndpoint(
          fetchFor(connection),
          provider,
          introspectUrl(provider.token_url),
          { token: tokens.accessToken, token_type_hint: "access_token" },
          client(def),
          tokenVars(def),
        );
      }
    } catch (error) {
      if (!(error instanceof ProviderCallError)) throw error;
      await audit({ action: "connect", decision: "refused", connection, principal, code: "provider_error" });
      throw new Refusal(
        "provider_error",
        `${provider.display_name} didn't say which account was connected. ${error.message} Try connecting again.`,
        { providerStatus: error.status, ...(error.errorCode ? { providerError: error.errorCode } : {}) },
      );
    }
    const hubId = info ? hubIdFrom(info) : undefined;
    if (hubId === undefined) {
      await audit({ action: "connect", decision: "refused", connection, principal, code: "provider_error" });
      throw new Refusal(
        "provider_error",
        `${provider.display_name} didn't say which account (hub id) was connected. Try connecting again.`,
      );
    }
    return hubId;
  }

  /** A connection's token endpoint; undefined for one that can't be resolved, or that fills it per credential. */
  function tokenUrlOf(connection: string): string | undefined {
    try {
      return providerFor(connection).token_url;
    } catch {
      return undefined;
    }
  }

  /**
   * Whether the principal holds a stored credential, on another connection than `except`, for the
   * same OAuth client at the same provider: by name, or by token endpoint, since google-drive and
   * google-calendar are one Google. Some providers revoke the whole grant a client holds for
   * an account (Google ends every scope), and many hand back the same grant on a second consent, so
   * revoking a token there would end that working credential too.
   */
  async function holdsSharedGrant(
    def: ConnectionDefinition,
    tokenUrl: string | undefined,
    principal: Principal,
    except?: string,
  ): Promise<boolean> {
    const rows = await storage.listCredentials({ principal });
    return rows.some((row) => {
      if (row.status !== "active" || row.connection === except) return false;
      if (!Object.hasOwn(snapshot.connections, row.connection)) return false;
      const other = snapshot.connections[row.connection];
      if (!other || other.clientId !== def.clientId) return false;
      if (row.provider !== other.provider || !rowBelongs(row.connection, row)) return false;
      return (
        other.provider === def.provider || (tokenUrl !== undefined && tokenUrl === tokenUrlOf(row.connection))
      );
    });
  }

  /**
   * Best effort: revokes a token that was just issued and won't be stored, where the catalog names a
   * revoke URL. Skipped when the principal holds a credential on the same provider and client (on
   * any connection but `except`): the revoke could end that grant too.
   */
  async function revokeIssued(
    connection: string,
    provider: ResolvedProvider,
    def: ConnectionDefinition,
    tokens: ParsedTokens,
    principal: Principal,
    except?: string,
  ): Promise<void> {
    const token = tokens.refreshToken ?? tokens.accessToken;
    if (!provider.revoke_url || !token) return;
    try {
      if (await holdsSharedGrant(def, provider.token_url, principal, except)) return;
    } catch (error) {
      // Can't tell whether a grant is shared: leave the token rather than risk a working credential.
      report(error);
      return;
    }
    try {
      await postTokenEndpoint(
        fetchFor(connection),
        provider,
        provider.revoke_url,
        { token, token_type_hint: tokens.refreshToken ? "refresh_token" : "access_token" },
        client(def),
        tokenVars(def),
      );
    } catch (error) {
      if (!(error instanceof ProviderCallError)) report(error);
    }
  }

  /** Scopes a token carries beyond what exactScopes allows: `allowed` plus the identity scopes. */
  function extraScopes(granted: string[] | undefined, allowed: Iterable<string>): string[] {
    // RFC 6749 §5.1: a response without scope means "identical to the scope requested".
    if (granted === undefined) return [];
    const ok = new Set([...allowed, ...IDENTITY_SCOPES]);
    return granted.filter((scope) => !ok.has(scope));
  }

  /** Which identity rule the connected account fails, or undefined when every rule holds. Never the email. */
  async function identityProblem(
    rule: NonNullable<ConnectionDefinition["identity"]>,
    claims: GoogleClaims | undefined,
    principal: Principal,
  ): Promise<string | undefined> {
    if (!claims) return "The provider didn't say which account was signed in.";
    const needsEmail = rule.emailDomains !== undefined || rule.matchEmail === true;
    const email = claims.email?.toLowerCase();
    if (needsEmail && (email === undefined || claims.emailVerified !== true)) {
      return "The provider didn't confirm that the account's email address is verified.";
    }
    if (
      rule.hostedDomains !== undefined &&
      (claims.hd === undefined || !rule.hostedDomains.includes(claims.hd.toLowerCase()))
    ) {
      return "The account isn't in a Google Workspace organization this connection accepts.";
    }
    if (rule.emailDomains !== undefined) {
      const domain = email!.slice(email!.lastIndexOf("@") + 1);
      if (!email!.includes("@") || !rule.emailDomains.includes(domain)) {
        return "The account's email isn't at a domain this connection accepts.";
      }
    }
    if (rule.matchEmail === true) {
      let known: unknown;
      try {
        known = options.emailOf ? await options.emailOf(principal) : null;
      } catch (error) {
        report(error);
        throw new Refusal(
          "unavailable",
          "open-connect couldn't look up your email to check the account. Try again.",
        );
      }
      if (typeof known !== "string" || known === "") {
        return "The app doesn't know your email address, which this connection needs to check the account.";
      }
      if (known.toLowerCase() !== email) {
        return "The account's email isn't the one the app knows for you.";
      }
    }
    return undefined;
  }

  /**
   * The checks a callback makes before anything is stored: exactScopes, the identity rule, then the
   * host's verifyConnect. A refusal revokes the new token where the catalog can and is audited.
   */
  async function admit(
    flow: FlowRow,
    def: ConnectionDefinition,
    provider: ResolvedProvider,
    tokens: ParsedTokens,
    claims: GoogleClaims | undefined,
  ): Promise<void> {
    const requested = stringList(flow.data.scopes) ?? [];
    const refuse = async (code: string, error: Error): Promise<never> => {
      await revokeIssued(flow.connection, provider, def, tokens, flow.principal);
      await audit({
        action: "connect",
        decision: "refused",
        connection: flow.connection,
        principal: flow.principal,
        code,
      });
      throw error;
    };
    if (def.exactScopes === true) {
      const extra = extraScopes(tokens.scopes, requested);
      if (extra.length > 0) {
        await refuse(
          "unexpected_scopes",
          withTarget(
            new OpenConnectError(
              "flow_error",
              `${provider.display_name} granted more access than this connection asks for (${extra.join(", ")}), so nothing was stored. An operator can give this connection its own OAuth client.`,
            ),
            { connection: flow.connection, reason: "unexpected_scopes" },
          ) as Error,
        );
      }
    }
    if (def.identity) {
      let problem: string | undefined;
      try {
        problem = await identityProblem(def.identity, claims, flow.principal);
      } catch (error) {
        await refuse("unavailable", error as Error);
      }
      if (problem !== undefined) {
        await refuse(
          "identity_mismatch",
          withTarget(
            new OpenConnectError(
              "flow_error",
              `${problem} Nothing was stored. Connect again with the account this connection is for.`,
            ),
            { connection: flow.connection, reason: "identity_mismatch" },
          ) as Error,
        );
      }
    }
    if (options.verifyConnect) {
      let verdict: unknown;
      try {
        verdict = await options.verifyConnect({
          connection: flow.connection,
          principal: flow.principal,
          provider: provider.name,
          scopes: tokens.scopes ?? requested,
          ...(claims
            ? {
                identity: {
                  subject: claims.sub,
                  ...(claims.email !== undefined ? { email: claims.email } : {}),
                  ...(claims.emailVerified !== undefined ? { emailVerified: claims.emailVerified } : {}),
                  ...(claims.hd !== undefined ? { hostedDomain: claims.hd } : {}),
                },
              }
            : {}),
        });
      } catch (error) {
        report(error);
        await refuse(
          "unavailable",
          new Refusal(
            "unavailable",
            "The app couldn't check this connection. Nothing was stored; try again.",
          ),
        );
      }
      if (verdict !== true) {
        const said = (verdict as { refuse?: unknown } | null)?.refuse;
        const message =
          // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what it refuses.
          typeof said === "string" && said !== "" && said.length <= 500 && !/[\u0000-\u001F\u007F]/.test(said)
            ? said
            : "The app refused this connection.";
        await refuse(
          "connect_refused",
          withTarget(new OpenConnectError("flow_error", `${message} Nothing was stored.`), {
            connection: flow.connection,
            reason: "connect_refused",
          }) as Error,
        );
      }
    }
  }

  /** Finishes an OAuth flow: checks the state against this browser, exchanges the code, stores the tokens. */
  async function finishConnect(
    query: URLSearchParams,
    browserNonce: string | undefined,
    signedIn?: { principal: Principal | null },
  ): Promise<FinishConnectResult> {
    const stateParam = query.get("state");
    if (!stateParam)
      throw new OpenConnectError("flow_error", "The callback has no state. Start the connect flow again.");
    await ensureDefinitions();
    const flow = await storage.takeFlow(sha256(stateParam), "oauth_state");
    if (!flow) {
      throw new OpenConnectError(
        "flow_error",
        "This sign-in was already finished or never started here. Start the connect flow again.",
      );
    }
    if (flowExpired(flow, now())) {
      throw new OpenConnectError(
        "flow_error",
        "This sign-in took too long and expired. Start the connect flow again.",
      );
    }
    if (
      !browserNonce ||
      typeof flow.data.browser !== "string" ||
      !safeEqual(sha256(browserNonce), flow.data.browser)
    ) {
      throw new OpenConnectError(
        "flow_error",
        "This sign-in was started in a different browser. Start the connect flow again from this browser.",
      );
    }
    // With an authenticate hook, the person finishing must still be the one who started: a browser
    // cookie planted from another subdomain or over plain http must not bind their account to someone else.
    if (signedIn && !signedIn.principal) {
      throw new OpenConnectError(
        "flow_error",
        "The app didn't see you signed in when the provider sent you back. Sign in and start again. (If you are signed in, the app's session cookie needs SameSite=Lax: Strict cookies aren't sent on the provider's redirect.)",
      );
    }
    if (signedIn?.principal && principalKey(signedIn.principal) !== principalKey(flow.principal)) {
      throw new OpenConnectError(
        "flow_error",
        "You're signed in to the app as someone other than who started this connect. Sign in as that person and start again.",
      );
    }
    const returnTo = typeof flow.data.returnTo === "string" ? flow.data.returnTo : undefined;
    // Twitter and other OAuth 1.0a providers send `denied` when the person refuses.
    const providerError = query.get("error") ?? (query.has("denied") ? "access_denied" : null);
    // The provider's own error code, such as access_denied when the person clicked Deny (RFC 6749 §4.1.2.1).
    const denial = providerError
      ? /^[A-Za-z0-9_.-]{1,64}$/.test(providerError)
        ? providerError
        : "error"
      : undefined;
    try {
      // RFC 9207: an `iss` that isn't the issuer we sent the person to is a mix-up; so is a missing one the server promised.
      const flowBinding = mcpBinding(flow.data);
      if (flowBinding) {
        const iss = query.get("iss");
        if (iss === null ? flow.data.issRequired === true : iss !== flowBinding.issuer) {
          throw new OpenConnectError(
            "flow_error",
            "The answer to this sign-in didn't come from the authorization server it was sent to. Start the connect flow again.",
          );
        }
      }
      if (denial) {
        const code = denial;
        await audit({
          action: "connect",
          decision: "refused",
          connection: flow.connection,
          principal: flow.principal,
          code,
        });
        throw new OpenConnectError(
          "flow_error",
          `The provider didn't grant access (${code}). Try connecting again.`,
        );
      }
      checkFlowConnector(flow);
      if (flow.data.oauth1 !== undefined) {
        const def = definition(flow.connection);
        const provider = providerFor(flow.connection);
        if (provider.auth_mode !== "OAUTH1") {
          throw new OpenConnectError(
            "flow_error",
            "This connection changed while you signed in. Start the connect flow again.",
          );
        }
        const { tokens, tokenSecret } = await finishOAuth1(flow, query, provider, def);
        const scopes = stringList(flow.data.scopes) ?? [];
        await admit(flow, def, provider, tokens, undefined);
        await storage.withCredentialLock(flow.connection, flow.principal, async () => {
          const previous = await storage.getCredential(flow.connection, flow.principal);
          await storeTokens(
            flow.connection,
            flow.principal,
            provider,
            tokens,
            scopes,
            previous?.status === "active" ? previous : null,
            undefined,
            {
              tokenSecret,
            },
          );
        });
        await auditDone({ action: "connect", connection: flow.connection, principal: flow.principal });
        return { connection: flow.connection, principal: flow.principal, ...(returnTo ? { returnTo } : {}) };
      }
      const def = definition(flow.connection);
      const provider = providerFor(flow.connection);
      const code = query.get(provider.authorization_code_param_in_callback ?? "code");
      if (!code)
        throw new OpenConnectError("flow_error", "The callback has no code. Start the connect flow again.");
      const sealedVerifier = sealedValue(flow.data.verifier);
      const verifier = sealedVerifier ? keyring.open(sealedVerifier, `state\u0000${flow.id}`) : undefined;
      const flowMcp = MCP_MODES.has(provider.auth_mode) ? mcpBinding(flow.data) : undefined;
      const sealedClient = sealedValue(flow.data.clientSecret);
      const flowSecret = sealedClient
        ? keyring.open(sealedClient, `state-client\u0000${flow.id}`)
        : undefined;
      const { binding, clientSecret } = flowMcp
        ? mcpClient(flow.connection, flowMcp, flowSecret)
        : { binding: undefined, clientSecret: undefined };
      let body: Record<string, unknown>;
      try {
        if (MCP_MODES.has(provider.auth_mode)) {
          if (!binding || !verifier) {
            throw new OpenConnectError(
              "flow_error",
              "This sign-in lost its details. Start the connect flow again.",
            );
          }
          body = await mcpFor(flow.connection).exchange(provider, binding, clientSecret, code, verifier);
        } else {
          if (!provider.token_url) {
            throw new OpenConnectError("config_error", `Provider "${provider.name}" has no token_url.`);
          }
          const params: Record<string, string> = {
            grant_type: "authorization_code",
            ...fillRecord(
              provider.token_params,
              tokenVars(def),
              `Provider "${provider.name}" field token_params`,
            ),
            code,
            redirect_uri: callbackUrl,
          };
          if (verifier) params.code_verifier = verifier;
          body = await postTokenEndpoint(
            fetchFor(flow.connection),
            provider,
            provider.token_url,
            params,
            client(def),
            tokenVars(def),
          );
        }
      } catch (error) {
        if (error instanceof ProviderCallError || isRefusal(error)) {
          await audit({
            action: "connect",
            decision: "refused",
            connection: flow.connection,
            principal: flow.principal,
            code: "provider_error",
          });
        }
        // The server no longer knows this client: drop the registration so the next connect registers again.
        if (
          binding &&
          !binding.preRegistered &&
          error instanceof ProviderCallError &&
          error.errorCode === DEAD_CLIENT_ERROR
        ) {
          await storage.deleteRegistration(flow.connection, binding.issuer, binding.clientId);
        }
        if (error instanceof ProviderCallError) {
          throw new Refusal(
            "provider_error",
            `${provider.display_name} refused the code exchange. ${error.message}`,
            {
              providerStatus: error.status,
              ...(error.errorCode ? { providerError: error.errorCode } : {}),
            },
          );
        }
        throw error;
      }
      const tokens = isSlack(provider)
        ? parseSlackInstall(provider, body, flow.principal, now())
        : parseTokenResponse(provider, body, now());
      if (!tokens) {
        throw new Refusal(
          "provider_error",
          `${provider.display_name} answered the code exchange without a token.`,
        );
      }
      if (provider.post_connection_script === "hubspotPostConnection") {
        tokens.metadata.portalId = await hubspotPortalId(
          flow.connection,
          flow.principal,
          provider,
          body,
          tokens,
        );
      }
      const google = isGoogleOAuth(provider);
      const claims = google ? googleClaims(body, def.clientId, now()) : undefined;
      const account = claims?.sub;
      if (google && account === undefined) {
        await audit({
          action: "connect",
          decision: "refused",
          connection: flow.connection,
          principal: flow.principal,
          code: "provider_error",
        });
        throw new Refusal(
          "provider_error",
          `${provider.display_name} didn't say which Google account was signed in. Try connecting again.`,
        );
      }
      // Google reports the scopes it granted, which may be fewer than asked for: record only those.
      const scopes = google ? [] : (stringList(flow.data.scopes) ?? []);
      await admit(flow, def, provider, tokens, claims);
      // A reconnect replaces the old tokens whole: the new grant may be another provider account.
      await storage.withCredentialLock(flow.connection, flow.principal, async () => {
        const previous = await storage.getCredential(flow.connection, flow.principal);
        if (isSlack(provider)) {
          try {
            checkSlackWorkspace({
              connection: flow.connection,
              principal: flow.principal,
              slackTeamId: def.slackTeamId,
              install: tokens.metadata,
              bot: await storage.getCredential(flow.connection, APP_PRINCIPAL),
            });
          } catch (error) {
            if (isRefusal(error)) {
              await audit({
                action: "connect",
                decision: "refused",
                connection: flow.connection,
                principal: flow.principal,
                code: error.code,
              });
            }
            throw error;
          }
        }
        const active = previous?.status === "active" ? previous : null;
        let keepRefresh: string | undefined;
        if (google && flow.data.incremental === true && active) {
          // A top-up must be the same Google account, or the credential would mix two accounts.
          if (googleAccountOf(active) !== account) {
            await audit({
              action: "connect",
              decision: "refused",
              connection: flow.connection,
              principal: flow.principal,
              code: "other_account",
            });
            throw new OpenConnectError(
              "flow_error",
              "You signed in with a different Google account than the one already connected, so nothing changed. Connect again with the same account, or disconnect first to switch accounts.",
            );
          }
          // Google returns a refresh token only on the first authorization; the one we hold covers the combined grant.
          const held = openSecret(active);
          if (!tokens.refreshToken && !otherClient(flow.connection, held)) keepRefresh = held.refreshToken;
        }
        const metadata = {
          ...(binding ? { mcp: binding } : {}),
          ...(account !== undefined ? { [GOOGLE_ACCOUNT_KEY]: account } : {}),
        };
        await storeTokens(
          flow.connection,
          flow.principal,
          provider,
          tokens,
          scopes,
          active,
          keepRefresh,
          binding && !binding.preRegistered ? { clientSecret, metadata } : { metadata },
        );
      });
    } catch (error) {
      throw withTarget(error, {
        connection: flow.connection,
        ...(returnTo ? { returnTo } : {}),
        ...(denial ? { reason: denial } : {}),
      });
    }
    await auditDone({ action: "connect", connection: flow.connection, principal: flow.principal });
    return { connection: flow.connection, principal: flow.principal, ...(returnTo ? { returnTo } : {}) };
  }

  function checkFields(provider: ResolvedProvider, values: Record<string, string>): CredentialSecret {
    const secret: CredentialSecret = {};
    for (const [name, schema] of credentialSchema(provider)) {
      const title = schema.title || name;
      // A hidden field takes the catalog's default, which may be empty (for example a key sent as the username).
      const typed = schema.hidden ? (schema.default_value ?? "") : (values[name] ?? "");
      if (typeof typed !== "string") throw new OpenConnectError("bad_request", `${title} must be text.`);
      const value = provider.auth_mode === "API_KEY" ? pastedKey(provider, name, typed) : typed;
      if (value === "" && !schema.hidden && !schema.optional) {
        throw new OpenConnectError("bad_request", `${title} is required.`);
      }
      if (value !== "" && schema.pattern && !new RegExp(schema.pattern).test(value)) {
        throw new OpenConnectError("bad_request", `${title} doesn't look right. Check it and try again.`);
      }
      if (CREDENTIAL_MODES.has(provider.auth_mode) || provider.auth_mode === "TBA") {
        if (value !== "") secret.fields = { ...secret.fields, [name]: value };
      } else if (name === "apiKey") secret.apiKey = value;
      else if (name === "username") secret.username = value;
      else if (name === "password") secret.password = value;
      else secret.fields = { ...secret.fields, [name]: value };
    }
    if (provider.auth_mode === "BASIC") {
      secret.username ??= "";
      secret.password ??= "";
    }
    return secret;
  }

  /** Checks a URL a credentialed token request builds from a typed value or an earlier answer. */
  async function credentialUrlCheck(connection: string, url: string, field: string): Promise<void> {
    const allow = allowanceFor(connection);
    const why = unsafeUrl(url, allow) ?? (await unsafeAddress(url, allow));
    if (why !== undefined && why !== "didn't resolve") {
      throw new Refusal("provider_error", `The ${field} this credential builds can't be used: it ${why}.`);
    }
  }

  /** Makes a credentialed token (credentialed.ts) from the typed fields; the secret to store. */
  async function derived(
    connection: string,
    provider: ResolvedProvider,
    fields: Record<string, string>,
    refreshToken: string | undefined,
  ): Promise<{ secret: CredentialSecret; expiresAt: number | null; metadata: Record<string, unknown> }> {
    const def = definition(connection);
    const made = await derive({
      provider,
      fields,
      connectionConfig: def.connectionConfig ?? {},
      refreshToken,
      fetch: fetchFor(connection),
      guardedFetch: isStatic(connection) ? orgProviderFetch : fetchFor(connection),
      now: now(),
      checkUrl: (url, field) => credentialUrlCheck(connection, url, field),
    });
    return {
      secret: {
        fields,
        accessToken: made.accessToken,
        ...(made.refreshToken ? { refreshToken: made.refreshToken } : {}),
        ...(Object.keys(made.saved).length > 0 ? { saved: made.saved } : {}),
        ...(Object.keys(made.secretMetadata).length > 0 ? { metadata: made.secretMetadata } : {}),
      },
      expiresAt: made.expiresAt,
      metadata: made.metadata,
    };
  }

  /**
   * TWO_STEP, JWT, SIGNATURE, BILL: makes the token again from the stored fields, with the refresh
   * token where the catalog declares a refresh request. The provider turning the stored values down
   * (400, 401 or 403 without a passing error code, or invalid_grant/invalid_client) marks the
   * credential revoked, so a stale password isn't sent again on every call.
   */
  async function rederive(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    row: CredentialRow,
    links: boolean,
  ): Promise<CredentialRow> {
    const secret = openSecret(row);
    let made: Awaited<ReturnType<typeof derived>>;
    try {
      try {
        made = await derived(connection, provider, secret.fields ?? {}, secret.refreshToken);
      } catch (error) {
        // A refused refresh token: the stored values can still make a new one from the start.
        const refreshes =
          provider.refresh_token_params !== undefined || provider.refresh_token_headers !== undefined;
        if (
          !(error instanceof ProviderCallError) ||
          !secret.refreshToken ||
          !refreshes ||
          error.status >= 500 ||
          error.status === 0
        )
          throw error;
        made = await derived(connection, provider, secret.fields ?? {}, undefined);
      }
    } catch (error) {
      if (isRefusal(error)) {
        await audit({ action: "refresh", decision: "refused", connection, principal, code: error.code });
        throw error;
      }
      if (!(error instanceof ProviderCallError)) throw error;
      // A 400 too: repeating a login the provider turned down can lock the account at providers that
      // lock after failed logins, so only an answer that says it's passing is tried again.
      const dead =
        ((error.status === 400 || error.status === 401 || error.status === 403) &&
          !(error.errorCode !== undefined && TRANSIENT_ERRORS.has(error.errorCode))) ||
        (error.status < 500 &&
          error.errorCode !== undefined &&
          (REVOKED_REFRESH_ERRORS.has(error.errorCode) || error.errorCode === DEAD_CLIENT_ERROR));
      if (dead) {
        await storage.saveCredential({ ...row, status: "revoked", updatedAt: now() });
        await audit({
          action: "refresh",
          decision: "refused",
          connection,
          principal,
          code: "reconsent_required",
        });
        throw await reconsentRefusal(
          connection,
          principal,
          `${provider.display_name} no longer accepts the stored credentials.`,
          links,
        );
      }
      await audit({ action: "refresh", decision: "refused", connection, principal, code: "provider_error" });
      throw new Refusal(
        "provider_error",
        `${provider.display_name} failed to make a new token. ${error.message} Try again.`,
        {
          providerStatus: error.status,
          ...(error.errorCode ? { providerError: error.errorCode } : {}),
        },
      );
    }
    const at = now();
    const saved: CredentialRow = {
      ...row,
      status: "active",
      metadata: { ...row.metadata, ...made.metadata, ...connectorData(connection) },
      secret: sealSecret(connection, principal, made.secret),
      expiresAt: made.expiresAt,
      updatedAt: at,
      refreshedAt: at,
    };
    await saveIssued(saved);
    await audit({ action: "refresh", decision: "allowed", connection, principal });
    return saved;
  }

  /** The same credential with every secret in it replaced by one that can't be right. */
  function madeUpSecret(provider: ResolvedProvider, secret: CredentialSecret): CredentialSecret {
    const wrong = "0".repeat(16);
    const schema = Object.fromEntries(credentialSchema(provider));
    const fields = Object.entries(secret.fields ?? {}).map(([name, value]) => [
      name,
      schema[name]?.secret === false ? value : wrong,
    ]);
    return {
      ...secret,
      ...(secret.apiKey !== undefined ? { apiKey: wrong } : {}),
      ...(secret.username !== undefined ? { username: wrong, password: wrong } : {}),
      ...(secret.accessToken !== undefined ? { accessToken: wrong } : {}),
      ...(secret.fields ? { fields: Object.fromEntries(fields) } : {}),
    };
  }

  /**
   * Asks the provider whether a typed credential works, before it is stored: an MCP connector lists its
   * server's tools with it; anything else makes the catalog's check request. Undefined when nothing can
   * be asked: no check is declared, the credential isn't in a header open-connect fills (so the request
   * would go out without it), or a login already proved it (TWO_STEP, BILL).
   */
  async function tryKey(
    connection: string,
    provider: ResolvedProvider,
    secret: CredentialSecret,
  ): Promise<KeyCheck | undefined> {
    if (options.checkKeys === false || !CHECKED_MODES.has(provider.auth_mode)) return undefined;
    const def = definition(connection);
    const headers = headersFor(provider, secret, def);
    const madeUp = headersFor(provider, madeUpSecret(provider, secret), def);
    if (JSON.stringify(headers) === JSON.stringify(madeUp)) return undefined;
    // One limit for every request of the check: a person waits on the form meanwhile.
    const signal = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
    if (snapshot.connectors.get(connection)?.def.protocol === "mcp") {
      const list = (sent: Record<string, string>) =>
        mcpFor(connection)
          .listTools(provider, sent, 1, signal)
          .then(
            () => ({ ok: true, status: 200 }),
            (error: unknown) => ({ ok: false, status: isRefusal(error) ? (error.providerStatus ?? 0) : 0 }),
          );
      return judgeKey(await list(headers), () => list(madeUp), "listing the MCP server's tools");
    }
    const verification = provider.proxy?.verification;
    // A check on a host of the catalog's own isn't for a key that belongs to a host set in code.
    if (verification?.base_url_override && def.overrides?.proxy?.base_url) return undefined;
    return checkKey(
      isStatic(connection) ? orgProviderFetch : fetchFor(connection),
      verification,
      provider.proxy?.base_url,
      { connectionConfig: def.connectionConfig ?? {} },
      headers,
      madeUp,
      signal,
    );
  }

  /** Stores an API key or basic-auth credential, checked against the catalog's credentials schema. */
  async function saveCredentials(
    input: { connection: string; principal: Principal; credentials: Record<string, string> },
    /** The connector the form was made for (connectorData); without it, the one configured now. */
    formFor?: { connectorId?: string },
  ): Promise<void> {
    checkPrincipal(input.principal);
    await ensureDefinitions();
    const provider = providerFor(input.connection);
    // The connector these credentials were typed for. An admin can repoint it while the lock or the check
    // is waited for, and a key typed for one host must never be stored for another.
    const typedFor = formFor ?? connectorData(input.connection);
    const checkUnchanged = () => {
      if (Object.hasOwn(snapshot.connections, input.connection)) {
        if (connectorIdOf(input.connection) === typedFor.connectorId) return;
      }
      throw new OpenConnectError("flow_error", CONNECTOR_CHANGED);
    };
    checkUnchanged();
    if (!FORM_MODES.has(provider.auth_mode) || isSignedProvider(definition(input.connection).provider)) {
      throw new OpenConnectError(
        "bad_request",
        `Connection "${input.connection}" uses ${provider.auth_mode}; it takes no credentials typed in a form.`,
      );
    }
    const secret = checkFields(provider, input.credentials);
    // fetch throws on such a value and quotes it in the error, which a model could read.
    if (
      Object.values(headersFor(provider, secret, definition(input.connection))).some((value) =>
        UNSENDABLE.test(value),
      )
    ) {
      throw new OpenConnectError(
        "bad_request",
        "This has a character a request header can't carry, such as a line break. Copy it again and paste only the key.",
      );
    }
    await storage.withCredentialLock(input.connection, input.principal, async () => {
      checkUnchanged();
      const previous = await storage.getCredential(input.connection, input.principal);
      const at = now();
      let made: { secret: CredentialSecret; expiresAt: number | null; metadata: Record<string, unknown> } = {
        secret,
        expiresAt: null,
        metadata: {},
      };
      if (CREDENTIAL_MODES.has(provider.auth_mode)) {
        try {
          made = await derived(input.connection, provider, secret.fields ?? {}, undefined);
        } catch (error) {
          if (!(error instanceof ProviderCallError)) throw error;
          await audit({
            action: "connect",
            decision: "refused",
            connection: input.connection,
            principal: input.principal,
            code: "provider_error",
          });
          // The person gets another try: the provider turned these values down (status only, never its body).
          throw new OpenConnectError(
            "bad_request",
            `${provider.display_name} didn't accept these credentials (${error.message.replace(/\.$/, "")}). Check them and try again.`,
          );
        }
      }
      const checked = await tryKey(input.connection, provider, made.secret);
      if (checked?.result === "refused") {
        await audit({
          action: "connect",
          decision: "refused",
          connection: input.connection,
          principal: input.principal,
          code: "provider_error",
        });
        const name = snapshot.connectors.get(input.connection)?.def.name ?? provider.display_name;
        throw new OpenConnectError(
          "bad_request",
          `${name} turned this down (${checked.why}), so it wasn't saved. Check that you copied all of it and that it hasn't been revoked, then try again.`,
        );
      }
      if (checked?.result === "unknown") {
        report(
          new Error(
            `open-connect saved the credential typed for "${input.connection}" without knowing whether it works: ${checked.why}.`,
          ),
        );
      }
      await ensureDefinitions();
      checkUnchanged();
      await storage.saveCredential({
        id: previous?.id ?? randomToken(16),
        connection: input.connection,
        principal: input.principal,
        provider: provider.name,
        status: "active",
        scopes: [],
        metadata: { ...made.metadata, ...typedFor },
        secret: sealSecret(input.connection, input.principal, made.secret),
        expiresAt: made.expiresAt,
        createdAt: previous?.createdAt ?? at,
        updatedAt: at,
        // A token made just now: its lifetime counts from here, not from the first connect.
        refreshedAt: made.expiresAt !== null ? at : null,
      });
    });
    await auditDone({ action: "connect", connection: input.connection, principal: input.principal });
  }

  /** Stores the credentials a connect form posted, using its single-use form session. */
  async function submitForm(formToken: string, values: Record<string, string>): Promise<FinishConnectResult> {
    await ensureDefinitions();
    const flow = await storage.takeFlow(sha256(formToken), "form_session");
    if (!flow || flowExpired(flow, now())) {
      throw new OpenConnectError(
        "flow_error",
        "This form has expired or was already sent. Start the connect flow again.",
      );
    }
    checkFlowConnector(flow);
    try {
      await saveCredentials(
        { connection: flow.connection, principal: flow.principal, credentials: values },
        typeof flow.data.connectorId === "string" ? { connectorId: flow.data.connectorId } : {},
      );
    } catch (error) {
      // Give the person another try with the same form while it is still valid.
      if (error instanceof OpenConnectError && error.code === "bad_request") await storage.saveFlow(flow);
      throw withTarget(error, { connection: flow.connection });
    }
    const returnTo = typeof flow.data.returnTo === "string" ? flow.data.returnTo : undefined;
    return { connection: flow.connection, principal: flow.principal, ...(returnTo ? { returnTo } : {}) };
  }

  const issuedAt = (row: CredentialRow) => row.refreshedAt ?? row.createdAt;

  /**
   * When a stored token may end: what its answer said, or else what the catalog guesses for a provider
   * whose answers never say. A guess (`row.expiresAt` is null) is only a reason to refresh early: past it,
   * the token stays in use until the provider turns it down.
   */
  function endsAt(provider: ResolvedProvider, row: CredentialRow): number | null {
    // A login's token (CREDENTIAL_MODES) got its catalog lifetime when it was made: there it is no guess.
    if (row.expiresAt !== null || !provider.token_expires_in_ms || CREDENTIAL_MODES.has(provider.auth_mode)) {
      return row.expiresAt;
    }
    return issuedAt(row) + provider.token_expires_in_ms;
  }

  /**
   * Whether a credential's refresh token was issued to another OAuth client than the one its connection
   * names now. Sending it would get invalid_grant and read as the person having revoked it, so it isn't
   * sent: naming the first client again brings the credential back.
   */
  function otherClient(connection: string, secret: CredentialSecret | undefined): boolean {
    return secret?.clientId !== undefined && secret.clientId !== definition(connection).clientId;
  }

  /** How long before expiry a token is refreshed: the catalog's buffer, or else half the token's lifetime (design §4). */
  function needsRefresh(provider: ResolvedProvider, row: CredentialRow, at: number): boolean {
    const expiresAt = endsAt(provider, row);
    if (expiresAt === null) return false;
    const buffer =
      provider.token_expiration_buffer !== undefined
        ? provider.token_expiration_buffer * 1000
        : Math.max(0, (expiresAt - issuedAt(row)) / 2);
    return expiresAt - at <= buffer;
  }

  /**
   * Whether the caller reports this row's token as turned down by the provider, and open-connect can
   * make another: a credentialed login or signature, client credentials, or a refresh token. A token
   * saved less than REJECTED_MIN_AGE_MS ago isn't made again.
   */
  function turnedDown(provider: ResolvedProvider, row: CredentialRow, rejected: string | undefined): boolean {
    if (rejected === undefined || rejected === "") return false;
    if (now() - row.updatedAt < REJECTED_MIN_AGE_MS) return false;
    const secret = openSecret(row);
    if (secret.accessToken === undefined || !safeEqual(secret.accessToken, rejected)) return false;
    return (
      CREDENTIAL_MODES.has(provider.auth_mode) ||
      provider.auth_mode === "OAUTH2_CC" ||
      secret.refreshToken !== undefined
    );
  }

  function headersFor(
    provider: ResolvedProvider,
    secret: CredentialSecret,
    def: ConnectionDefinition,
    request?: SignRequest,
    baseUrl?: string,
  ) {
    if (
      CREDENTIAL_MODES.has(provider.auth_mode) &&
      secret.accessToken !== undefined &&
      !isSignedProvider(def.provider)
    ) {
      return credentialedHeaders(
        provider,
        secret.fields ?? {},
        secret.saved ?? {},
        secret.accessToken,
        def.connectionConfig ?? {},
        now(),
        request && baseUrl ? endpointOf(request.url, baseUrl) : undefined,
      );
    }
    if (SIGNING_MODES.has(provider.auth_mode) && request) {
      const consumer = consumerOf(provider, def);
      const keys: OAuth1Keys =
        provider.auth_mode === "TBA"
          ? {
              ...consumer,
              token: secret.fields?.tokenId ?? "",
              tokenSecret: secret.fields?.tokenSecret ?? "",
              // NetSuite's realm is the account id, upper case, with "_" for "-".
              realm: (def.connectionConfig?.accountId ?? "").replaceAll("-", "_").toUpperCase(),
            }
          : { ...consumer, token: secret.accessToken ?? "", tokenSecret: secret.tokenSecret ?? "" };
      const plain: Record<string, string> = {};
      for (const [name, template] of Object.entries(provider.proxy?.headers ?? {})) {
        try {
          plain[name.toLowerCase()] = fillTemplate(
            template,
            { connectionConfig: def.connectionConfig ?? {} },
            name,
          );
        } catch {
          // As below: a header that needs a value we don't hold is left to the caller.
        }
      }
      return { ...plain, authorization: oauth1Header(request, keys, now()) };
    }
    const headers: Record<string, string> = {};
    const vars: TemplateVars = {
      connectionConfig: def.connectionConfig ?? {},
      credentials: {
        ...secret.fields,
        apiKey: secret.apiKey,
        username: secret.username,
        password: secret.password,
      },
      ...(secret.apiKey ? { apiKey: secret.apiKey } : {}),
      ...(secret.accessToken ? { accessToken: secret.accessToken } : {}),
    };
    for (const [name, template] of Object.entries(provider.proxy?.headers ?? {})) {
      try {
        headers[name.toLowerCase()] = fillTemplate(
          template,
          vars,
          `Provider "${provider.name}" header ${name}`,
        );
      } catch {
        // A header that needs a value we don't hold (or a catalog function) is left to the caller.
      }
    }
    if (secret.accessToken && provider.auth_mode !== "NONE")
      headers.authorization = `Bearer ${secret.accessToken}`;
    if (secret.username !== undefined && secret.password !== undefined && provider.auth_mode === "BASIC") {
      headers.authorization = `Basic ${Buffer.from(`${secret.username}:${secret.password}`).toString("base64")}`;
    }
    return headers;
  }

  /** The request's path and query under the API base: what `${endpoint}` in the catalog's headers reads. */
  function endpointOf(url: string, baseUrl: string): string {
    const target = new URL(url);
    const base = new URL(baseUrl);
    const prefix = base.pathname.replace(/\/+$/, "");
    const path = target.pathname.startsWith(prefix) ? target.pathname.slice(prefix.length) : target.pathname;
    return `${path || "/"}${target.search}`;
  }

  /**
   * A request a signature is made for must go to the provider's own API: same origin as its API base,
   * under its path. Anything else is refused, so a signature is never made for another host.
   */
  function checkSignRequest(
    connection: string,
    provider: ResolvedProvider,
    request: unknown,
    baseUrl: string | undefined,
    early = false,
  ): SignRequest {
    const refuse = (why: string) =>
      new Refusal(
        "not_granted",
        `Connection "${connection}" signs each request for ${provider.display_name}: ${why}`,
      );
    if (!request || typeof request !== "object") {
      throw refuse(
        "pass request: { method, url } for the call you will make, and send it with the headers you get back.",
      );
    }
    const { method, url, form } = request as Record<string, unknown>;
    if (typeof method !== "string" || !SIGN_METHODS.has(method.toUpperCase())) {
      throw refuse(`request.method must be one of ${[...SIGN_METHODS].join(", ")}.`);
    }
    // A lone surrogate has no UTF-8 form, so it can't be percent-encoded into the signature.
    if (
      form !== undefined &&
      (!form ||
        typeof form !== "object" ||
        Array.isArray(form) ||
        Object.entries(form).some(
          ([name, value]) => typeof value !== "string" || LONE_SURROGATE.test(name + value),
        ))
    ) {
      throw refuse("request.form must map names to text.");
    }
    // Before a refresh, an API base learned per credential isn't known yet: the URL is checked after.
    if (early && baseUrl === undefined) return { method: method.toUpperCase(), url: String(url) };
    if (!baseUrl) throw refuse("the provider has no API base URL to check the request against.");
    let target: URL;
    try {
      target = new URL(String(url));
    } catch {
      throw refuse("request.url must be an absolute URL.");
    }
    const base = new URL(baseUrl);
    const prefix = base.pathname.replace(/\/+$/, "");
    if (
      target.origin !== base.origin ||
      (prefix !== "" && target.pathname !== prefix && !target.pathname.startsWith(`${prefix}/`)) ||
      target.username !== "" ||
      target.password !== ""
    ) {
      throw refuse("request.url must be on the provider's API base URL.");
    }
    return {
      method: method.toUpperCase(),
      url: target.toString(),
      ...(form ? { form: form as Record<string, string> } : {}),
    };
  }

  function tokenOf(
    provider: ResolvedProvider,
    secret: CredentialSecret,
    headers: Record<string, string>,
  ): string {
    // A signed request's token is its Authorization header: the token alone signs nothing.
    if (SIGNING_MODES.has(provider.auth_mode) && headers.authorization) return headers.authorization;
    if (secret.accessToken) return secret.accessToken;
    if (secret.apiKey) return secret.apiKey;
    const basic = headers.authorization;
    if (basic?.startsWith("Basic ")) return basic.slice("Basic ".length);
    throw new OpenConnectError("config_error", "The stored credential holds no token.");
  }

  /**
   * A connect link to put in a refusal. Never for the shared app credential: a refusal goes back
   * to the model and the user, and whoever opens a link for `app:app` would bind their own account
   * as everyone's credential. Admins connect the app credential with an explicit connectUrl call.
   */
  async function refusalLink(
    connection: string,
    principal: Principal,
    links: boolean,
  ): Promise<{ connectUrl?: string }> {
    if (!links || principal.type === "app") return {};
    if (!hasConnectFlow(connection)) return {};
    return { connectUrl: await connectUrl({ connection, principal }) };
  }

  function reconnectHint(principal: Principal, again: boolean): string {
    if (principal.type === "app") return "Ask an admin to connect the shared connection again.";
    return again ? "Connect it again." : "Connect it first.";
  }

  async function reconsentRefusal(
    connection: string,
    principal: Principal,
    why: string,
    links: boolean,
  ): Promise<Refusal> {
    return new Refusal(
      "reconsent_required",
      `${why} ${reconnectHint(principal, true)}`,
      await refusalLink(connection, principal, links),
    );
  }

  async function notConnectedRefusal(
    connection: string,
    provider: ResolvedProvider,
    principal: Principal,
    links: boolean,
  ): Promise<Refusal> {
    return new Refusal(
      "not_connected",
      `${provider.display_name} isn't connected for this ${principal.type}. ${reconnectHint(principal, false)}`,
      await refusalLink(connection, principal, links),
    );
  }

  /**
   * A credential stamped with another connector id: left by a deleted or repointed connector (a
   * process that hadn't reloaded yet can store one after the delete), or by a connector a connection
   * in code replaced. It can't be used, so it is deleted here, never revoked: the connector it was
   * made for is gone. The connectors are read again first, so a row made for a connector this
   * process hasn't loaded yet is kept. `held`: the caller holds the credential's lock.
   */
  async function orphanRefusal(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    links: boolean,
    held: boolean,
  ): Promise<Refusal> {
    const drop = async (): Promise<boolean> => {
      const current = await storage.getCredential(connection, principal);
      if (!current) return true;
      await ensureDefinitions(true);
      if (Object.hasOwn(snapshot.connections, connection) && rowBelongs(connection, current)) return false;
      await storage.deleteCredential(connection, principal);
      return true;
    };
    const dropped = held ? await drop() : await storage.withCredentialLock(connection, principal, drop);
    if (!dropped) {
      return new Refusal("unavailable", "This connector changed while the request ran. Try again.");
    }
    return new Refusal(
      "not_connected",
      `${provider.display_name} isn't connected for this ${principal.type}. ${reconnectHint(principal, false)}`,
      Object.hasOwn(snapshot.connections, connection) ? await refusalLink(connection, principal, links) : {},
    );
  }

  /**
   * The client secret for an MCP token call. A dynamic registration's travels with the flow and the
   * credential. One registered ahead of time is read from the connection as it is now, so rotating
   * or removing it reaches every credential, and it goes only to the issuer the connection pins.
   * Rows made before the binding recorded `preRegistered` are recognised by their client id.
   */
  function mcpClient(
    connection: string,
    binding: McpBinding,
    stored: string | undefined,
  ): { binding: McpBinding; clientSecret: string | undefined } {
    const def = definition(connection);
    const pre =
      binding.preRegistered === true || (def.clientId !== undefined && binding.clientId === def.clientId);
    if (!pre) return { binding, clientSecret: stored };
    const current = { ...binding, preRegistered: true };
    if (def.clientId !== binding.clientId || def.clientSecret === undefined) {
      return { binding: current, clientSecret: undefined };
    }
    if (def.authorizationServer !== undefined && !sameUrl(def.authorizationServer, binding.issuer)) {
      throw new Refusal(
        "provider_error",
        `This ${providerFor(connection).display_name} credential was made with another authorization server than the one the connection's client is registered with, so its client secret isn't sent there. Connect again.`,
      );
    }
    return { binding: current, clientSecret: def.clientSecret };
  }

  /**
   * Why a credential isn't for the provider its connection names now, or undefined when it is. A
   * connection in code can since name another provider, or another MCP server URL; the credential's
   * tokens must never go there. The row is kept: naming the first one again brings it back. An MCP
   * credential is bound to its server and issuer, so another catalog name for that server still fits.
   */
  function madeForAnother(provider: ResolvedProvider, row: CredentialRow): string | undefined {
    const binding = MCP_MODES.has(provider.auth_mode) ? mcpBinding(row.metadata) : undefined;
    if (binding && mcpServerMatches(binding, provider)) return undefined;
    if (row.provider !== provider.name)
      return `The credential stored for this connection was made for another provider than ${provider.display_name}, which it names now.`;
    return MCP_MODES.has(provider.auth_mode)
      ? `The ${provider.display_name} connection was made for another MCP server URL than the one configured now.`
      : undefined;
  }

  /** Whether a stored row is for the provider its connection names now; false when that can't be resolved. */
  function fits(row: CredentialRow): boolean {
    try {
      return madeForAnother(providerFor(row.connection), row) === undefined;
    } catch {
      return false;
    }
  }

  async function refresh(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    row: CredentialRow,
    links: boolean,
  ): Promise<CredentialRow> {
    if (CREDENTIAL_MODES.has(provider.auth_mode))
      return rederive(connection, principal, provider, row, links);
    const def = definition(connection);
    const secret = openSecret(row);
    const rowMcp = MCP_MODES.has(provider.auth_mode) ? mcpBinding(row.metadata) : undefined;
    const { binding, clientSecret } = rowMcp
      ? mcpClient(connection, rowMcp, secret.clientSecret)
      : { binding: undefined, clientSecret: undefined };
    // A refresh_url built from a learned value is filled from this credential, never swapped for token_url.
    const url = MCP_MODES.has(provider.auth_mode)
      ? binding?.issuer
      : provider.deferred?.refresh_url !== undefined && secret.refreshToken
        ? await learnedUrl(connection, principal, provider, row, "refresh_url", links)
        : (provider.refresh_url ?? provider.token_url);
    if (provider.auth_mode === "OAUTH2_CC") return clientCredentials(connection, provider, row);
    // Without a refresh token, use the token until it actually expires.
    if ((!secret.refreshToken || !url) && row.expiresAt !== null && row.expiresAt > now()) return row;
    if (!secret.refreshToken || !url) {
      throw await reconsentRefusal(
        connection,
        principal,
        `The ${provider.display_name} token expired and can't be refreshed.`,
        links,
      );
    }
    const params = {
      grant_type: "refresh_token",
      ...fillRecord(
        provider.refresh_params,
        tokenVars(def),
        `Provider "${provider.name}" field refresh_params`,
      ),
      refresh_token: secret.refreshToken,
    };
    let body: Record<string, unknown>;
    try {
      body = binding
        ? await mcpFor(connection).refresh(provider, binding, clientSecret, secret.refreshToken)
        : await postTokenEndpoint(fetchFor(connection), provider, url, params, client(def), tokenVars(def));
    } catch (error) {
      if (isRefusal(error)) {
        await audit({ action: "refresh", decision: "refused", connection, principal, code: error.code });
        throw error;
      }
      if (!(error instanceof ProviderCallError)) throw error;
      const unknownClient = error.errorCode === DEAD_CLIENT_ERROR;
      const deadClient = binding !== undefined && !binding.preRegistered && unknownClient;
      if (
        error.errorCode &&
        (REVOKED_REFRESH_ERRORS.has(error.errorCode) || deadClient) &&
        error.status < 500
      ) {
        if (deadClient) await storage.deleteRegistration(connection, binding.issuer, binding.clientId);
        await storage.saveCredential({ ...row, status: "revoked", updatedAt: now() });
        await audit({
          action: "refresh",
          decision: "refused",
          connection,
          principal,
          code: "reconsent_required",
        });
        throw await reconsentRefusal(
          connection,
          principal,
          `${provider.display_name} revoked this connection.`,
          links,
        );
      }
      // A client registered ahead of time is the operator's to fix, and the grant is still good: the row stays.
      if (binding?.preRegistered && unknownClient && binding.clientId !== def.clientId) {
        await audit({
          action: "refresh",
          decision: "refused",
          connection,
          principal,
          code: "reconsent_required",
        });
        throw await reconsentRefusal(
          connection,
          principal,
          `The ${provider.display_name} connection was made with another OAuth client than the one configured now.`,
          links,
        );
      }
      await audit({ action: "refresh", decision: "refused", connection, principal, code: "provider_error" });
      const next = unknownClient
        ? "Ask an admin to check the connection's clientId and clientSecret."
        : "Try again.";
      throw new Refusal(
        "provider_error",
        `${provider.display_name} failed to refresh the token. ${error.message} ${next}`,
        {
          providerStatus: error.status,
          ...(error.errorCode ? { providerError: error.errorCode } : {}),
        },
      );
    }
    const tokens = parseTokenResponse(provider, body, now());
    if (!tokens) {
      await audit({ action: "refresh", decision: "refused", connection, principal, code: "provider_error" });
      throw new Refusal("provider_error", `${provider.display_name} answered the refresh without a token.`, {
        providerStatus: 200,
      });
    }
    if (def.exactScopes === true) {
      // What the connection asks for now, and what it was granted at connect (which passed this check).
      const extra = extraScopes(tokens.scopes, [...consentScopes(connection, provider), ...row.scopes]);
      if (extra.length > 0) {
        await revokeIssued(connection, provider, def, tokens, principal, connection);
        await storage.saveCredential({ ...row, status: "revoked", updatedAt: now() });
        await audit({
          action: "refresh",
          decision: "refused",
          connection,
          principal,
          code: "unexpected_scopes",
        });
        throw await reconsentRefusal(
          connection,
          principal,
          `${provider.display_name} refreshed the token with more access than this connection asks for (${extra.join(", ")}), so it wasn't kept.`,
          links,
        );
      }
    }
    const saved = await storeTokens(
      connection,
      principal,
      provider,
      tokens,
      row.scopes,
      row,
      secret.refreshToken,
      // A secret registered ahead of time is never kept, and one an older row kept is dropped here.
      binding && !binding.preRegistered ? { clientSecret } : {},
    );
    await audit({ action: "refresh", decision: "allowed", connection, principal });
    return saved;
  }

  // When each credential's refresh last failed for a passing reason.
  const failedRefreshes = new Map<string, number>();
  const refreshKey = (row: CredentialRow) => `${row.connection}\u0000${principalKey(row.principal)}`;

  /** The token is due for a refresh, and one hasn't just failed while it still works. */
  function dueForRefresh(provider: ResolvedProvider, row: CredentialRow): boolean {
    if (!needsRefresh(provider, row, now())) return false;
    const failedAt = failedRefreshes.get(refreshKey(row)) ?? Number.NEGATIVE_INFINITY;
    return (row.expiresAt !== null && row.expiresAt <= now()) || now() - failedAt >= REFRESH_RETRY_MS;
  }

  /** refresh(), but a passing failure leaves the token in hand in use while it is valid (design §4). */
  async function renew(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    row: CredentialRow,
    links: boolean,
    rejected: string | undefined,
  ): Promise<CredentialRow> {
    const usable = (row.expiresAt === null || row.expiresAt > now()) && !turnedDown(provider, row, rejected);
    /** Goes on with the token in hand; the next try waits REFRESH_RETRY_MS. */
    const keep = (): CredentialRow => {
      for (const [key, at] of failedRefreshes)
        if (now() - at >= REFRESH_RETRY_MS) failedRefreshes.delete(key);
      failedRefreshes.set(refreshKey(row), now());
      return row;
    };
    const secret = openSecret(row);
    // Due by the catalog's guess, with nothing to refresh it with.
    if (
      row.expiresAt === null &&
      usable &&
      !secret.refreshToken &&
      provider.auth_mode !== "OAUTH2_CC" &&
      !CREDENTIAL_MODES.has(provider.auth_mode)
    ) {
      return keep();
    }
    if (otherClient(connection, secret)) {
      if (usable) return keep();
      const code = "reconsent_required";
      await audit({ action: "refresh", decision: "refused", connection, principal, code });
      const why = `The ${provider.display_name} connection was made with another OAuth client than the one configured now.`;
      throw await reconsentRefusal(connection, principal, why, links);
    }
    try {
      const renewed = await refresh(connection, principal, provider, row, links);
      failedRefreshes.delete(refreshKey(row));
      return renewed;
    } catch (error) {
      // A guess never ends a token: whatever stops its refresh but the grant's own end, it stays in use.
      const guessed = row.expiresAt === null && isRefusal(error) && error.code === "provider_error";
      if (!usable || !(isPassing(error) || guessed)) throw error;
      return keep();
    }
  }

  /**
   * OAUTH2_CC: whether another token may carry a scope this one lacks: the connection asks for one now
   * that it didn't when this token was minted (a tool gained one), or the token is due for another anyway.
   * Asked, not granted: a provider that grants fewer isn't asked again on every call.
   */
  function asksForMore(connection: string, row: CredentialRow): boolean {
    const provider = providerFor(connection);
    if (provider.auth_mode !== "OAUTH2_CC") return false;
    if (needsRefresh(provider, row, now())) return true;
    const asked = stringList(row.metadata[ASKED_SCOPES_KEY]) ?? row.scopes;
    return consentScopes(connection, provider).some((scope) => !asked.includes(scope));
  }

  /** OAUTH2_CC: fetches a token with the client credentials grant and keeps it as the app's credential. */
  async function clientCredentials(
    connection: string,
    provider: ResolvedProvider,
    previous: CredentialRow | null,
  ): Promise<CredentialRow> {
    const def = definition(connection);
    if (!provider.token_url)
      throw new OpenConnectError("config_error", `Provider "${provider.name}" has no token_url.`);
    const scopes = consentScopes(connection, provider);
    const params: Record<string, string> = {
      grant_type: "client_credentials",
      ...fillRecord(provider.token_params, tokenVars(def), `Provider "${provider.name}" field token_params`),
    };
    if (scopes.length > 0 && params.scope === undefined)
      params.scope = scopes.join(provider.scope_separator ?? " ");
    let body: Record<string, unknown>;
    try {
      body = await postTokenEndpoint(
        fetchFor(connection),
        provider,
        provider.token_url,
        params,
        client(def),
        tokenVars(def),
      );
    } catch (error) {
      if (!(error instanceof ProviderCallError)) throw error;
      await audit({
        action: "refresh",
        decision: "refused",
        connection,
        principal: APP_PRINCIPAL,
        code: "provider_error",
      });
      throw new Refusal(
        "provider_error",
        `${provider.display_name} refused the client credentials. ${error.message}`,
        {
          providerStatus: error.status,
          ...(error.errorCode ? { providerError: error.errorCode } : {}),
        },
      );
    }
    const tokens = parseTokenResponse(provider, body, now());
    if (!tokens) throw new Refusal("provider_error", `${provider.display_name} answered without a token.`);
    return storeTokens(connection, APP_PRINCIPAL, provider, tokens, scopes, previous, undefined, {
      metadata: { [ASKED_SCOPES_KEY]: scopes },
    });
  }

  /**
   * Fills a URL field the catalog builds from a value the provider learns per credential (Salesforce's
   * instance_url as proxy.base_url, Deputy's endpoint in refresh_url), from the connection's config and
   * what this credential's token response said. The filled URL meets the same rules as one filled from
   * a connector's config (the template's host suffix, the catalog's allowed_hosts), https on a public
   * address, checked against DNS too. Refuses with the reason, naming keys and never values; undefined
   * when the catalog doesn't defer the field.
   */
  async function learnedUrl(
    connection: string,
    principal: Principal,
    provider: ResolvedProvider,
    row: CredentialRow,
    field: DeferredField,
    links: boolean,
  ): Promise<string | undefined> {
    const template = provider.deferred?.[field];
    if (template === undefined) return undefined;
    const spec = catalog.spec(provider.name);
    const def = definition(connection);
    const sealed = provider.token_response_metadata?.some((key) => SECRET_METADATA.has(key))
      ? (openSecret(row).metadata ?? {})
      : {};
    const learned: Record<string, string> = {};
    for (const key of provider.token_response_metadata ?? []) {
      const value = Object.hasOwn(row.metadata, key) ? row.metadata[key] : sealed[key];
      if (typeof value === "string" && value !== "") learned[key] = value;
      else if (typeof value === "number" && Number.isFinite(value)) learned[key] = String(value);
    }
    const values = { ...learned, ...def.connectionConfig };
    const refuse = (why: string) =>
      new Refusal(
        "provider_error",
        `${provider.display_name}: the ${field} this credential's sign-in gave can't be used: ${why} Connect again, or ask an admin to check the connection.`,
      );
    // The first alternative whose keys are all there is the one filled (Gong's falls back to a fixed URL).
    const alternatives = template.split(" || ");
    const keysOf = (alternative: string) =>
      [...alternative.matchAll(/\$\{connectionConfig\.([A-Za-z0-9_.-]+)\}/g)].map(([, key]) => key!);
    const chosen = alternatives.find((alternative) =>
      keysOf(alternative).every((key) => Object.hasOwn(values, key)),
    );
    if (chosen === undefined) {
      const missing = keysOf(alternatives[0]!).find((key) => !Object.hasOwn(values, key));
      throw await reconsentRefusal(
        connection,
        principal,
        `The ${provider.display_name} credential doesn't hold ${missing ?? "the value"} its ${field} is built from (credentials stored before open-connect kept it don't).`,
        links,
      );
    }
    // A value the provider sent meets the rule for where it lands, as a connector's own value would.
    if (spec) {
      for (const key of keysOf(chosen)) {
        if (!Object.hasOwn(learned, key) || Object.hasOwn(def.connectionConfig ?? {}, key)) continue;
        const why = learnedValueProblem(spec, provider.name, key, learned[key]!);
        if (why) throw refuse(why);
      }
    }
    let filled: string;
    try {
      filled = catalog.fillDeferred(provider, field, values);
    } catch (error) {
      // The catalog's messages name fields and patterns, never the value.
      throw refuse(error instanceof OpenConnectError ? error.message : "it couldn't be filled in.");
    }
    if (spec) {
      const why = filledUrlProblem(spec, field, template, filled, values);
      if (why) throw refuse(why);
    }
    const allow = allowanceFor(connection);
    const unsafe = unsafeUrl(filled, allow);
    if (unsafe) throw refuse(`it ${unsafe}.`);
    if (hostFromValues(template, values)) {
      const why = await unsafeAddress(filled, allow);
      if (why !== undefined && why !== "didn't resolve") throw refuse(`it ${why}.`);
    }
    return filled;
  }

  /**
   * Loads (connection, principal)'s credential and refreshes it if it is about to expire.
   * Callers must run the grant and scope checks first; this only fetches.
   */
  async function access(
    connection: string,
    principal: Principal,
    beforeUse?: (row: CredentialRow) => void | Promise<void>,
    { links = true, request, rejected }: { links?: boolean; request?: unknown; rejected?: string } = {},
  ): Promise<AccessResult> {
    checkPrincipal(principal);
    const def = definition(connection);
    const provider = providerFor(connection);
    const perRequest =
      SIGNING_MODES.has(provider.auth_mode) ||
      (CREDENTIAL_MODES.has(provider.auth_mode) && headersPerRequest(provider));
    const owner = provider.auth_mode === "OAUTH2_CC" ? APP_PRINCIPAL : principal;
    /** The stored row, or null when there is none to use and client credentials can mint one. */
    const load = async (): Promise<CredentialRow | null> => {
      const found = await storage.getCredential(connection, owner);
      if (provider.auth_mode === "OAUTH2_CC") {
        return found && !madeForAnother(provider, found) && secretIfReadable(found) ? found : null;
      }
      if (!found) throw await notConnectedRefusal(connection, provider, owner, links);
      return found;
    };
    let row = await load();
    if (row?.status === "revoked") {
      throw await reconsentRefusal(
        connection,
        owner,
        `The ${provider.display_name} connection was revoked.`,
        links,
      );
    }
    if (row && !rowBelongs(connection, row)) {
      throw await orphanRefusal(connection, owner, provider, links, false);
    }
    const another = row ? madeForAnother(provider, row) : undefined;
    if (another) throw await reconsentRefusal(connection, owner, another, links);
    /** Runs the caller's check; true when only another client-credentials token could pass it. */
    const needsMint = async (found: CredentialRow): Promise<boolean> => {
      try {
        await beforeUse?.(found);
        return false;
      } catch (error) {
        if (isRefusal(error) && error.code === "missing_scope" && asksForMore(connection, found)) return true;
        throw error;
      }
    };
    // The check runs before any refresh, so a refusal never spends one.
    const mint = row !== null && (await needsMint(row));
    // So does the signed request's: a call without one never spends a refresh or a login.
    if (perRequest) checkSignRequest(connection, provider, request, provider.proxy?.base_url, true);
    if (!row || mint || dueForRefresh(provider, row) || turnedDown(provider, row, rejected)) {
      row = await storage.withCredentialLock(connection, owner, async () => {
        // Disconnected while we waited for the lock: load() refuses, or only client credentials go on.
        const current = await load();
        if (current?.status === "revoked") {
          throw await reconsentRefusal(
            connection,
            owner,
            `The ${provider.display_name} connection was revoked.`,
            links,
          );
        }
        if (current && !rowBelongs(connection, current)) {
          throw await orphanRefusal(connection, owner, provider, links, true);
        }
        const replaced = current ? madeForAnother(provider, current) : undefined;
        if (replaced) throw await reconsentRefusal(connection, owner, replaced, links);
        if (!current) {
          const fresh = await clientCredentials(connection, provider, null);
          if (beforeUse) await beforeUse(fresh);
          return fresh;
        }
        // The row may have changed while we waited (a reconnect with other scopes), so check it again.
        if (await needsMint(current)) {
          const minted = await clientCredentials(connection, provider, current);
          await beforeUse?.(minted);
          return minted;
        }
        // Checked again on the row as it is now: if another caller already replaced the token, it's used.
        if (!dueForRefresh(provider, current) && !turnedDown(provider, current, rejected)) return current;
        return renew(connection, owner, provider, current, links, rejected);
      });
    }
    const secret = openSecret(row);
    // An API base learned per credential is filled from it, or the token is refused: never handed out without one.
    const baseUrl =
      provider.proxy?.base_url ??
      (await learnedUrl(connection, owner, provider, row, "proxy.base_url", links));
    const signFor = perRequest ? checkSignRequest(connection, provider, request, baseUrl) : undefined;
    const headers = headersFor(provider, secret, def, signFor, baseUrl);
    return {
      token: tokenOf(provider, secret, headers),
      ...(row.expiresAt !== null ? { expiresAt: row.expiresAt } : {}),
      headers,
      ...(baseUrl ? { baseUrl } : {}),
      metadata: publicMetadata(row.metadata),
      row,
    };
  }

  /** Google service accounts and Snowflake key pairs: a token signed from config, never stored. */
  async function signedAccess(
    connection: string,
    owner: Principal,
    kind: TokenOwner,
    scopes: string[],
  ): Promise<Omit<AccessResult, "row">> {
    checkPrincipal(owner);
    const def = definition(connection);
    const provider = providerFor(connection);
    const minted = await signed.token(connection, owner, kind, scopes);
    const headers = headersFor(provider, { accessToken: minted.accessToken }, def);
    return {
      token: minted.accessToken,
      expiresAt: minted.expiresAt,
      headers,
      ...(provider.proxy?.base_url ? { baseUrl: provider.proxy.base_url } : {}),
      metadata: {},
    };
  }

  /** NONE: nothing to store or sign; the catalog's headers and API base, and an empty token. */
  function openAccess(connection: string): Omit<AccessResult, "row"> {
    const def = definition(connection);
    const provider = providerFor(connection);
    const headers = headersFor(provider, {}, def);
    return {
      token: "",
      headers,
      ...(provider.proxy?.base_url ? { baseUrl: provider.proxy.base_url } : {}),
      metadata: {},
    };
  }

  /** Deletes a credential, revoking it at the provider first where the connection names a revoke_url. */
  async function disconnect(
    connection: string,
    principal: Principal,
  ): Promise<{ deleted: boolean; revokedAtProvider: boolean }> {
    checkPrincipal(principal);
    await ensureDefinitions();
    const def = definition(connection);
    const provider = providerFor(connection);
    const result = await storage.withCredentialLock(connection, principal, async () => {
      const row = await storage.getCredential(connection, principal);
      if (!row) return { deleted: false, revokedAtProvider: false };
      let revokedAtProvider = false;
      const ours = rowBelongs(connection, row) && !madeForAnother(provider, row);
      // A row made for another connector id or provider is only deleted: this connection's client and
      // revoke URL may belong to another provider than the one that issued its token. Nor is a token revoked
      // while the principal holds another credential on the same provider and client, whose grant the
      // revoke could end (Google revokes every scope the account gave the client).
      // A revoke URL built from a learned value is filled from this row; one that can't be is skipped.
      const revokeUrl =
        provider.revoke_url ??
        (ours
          ? await learnedUrl(connection, principal, provider, row, "revoke_url", false).catch(() => undefined)
          : undefined);
      if (revokeUrl && ours && !(await holdsSharedGrant(def, provider.token_url, principal, connection))) {
        const secret = secretIfReadable(row);
        const token = secret?.refreshToken ?? secret?.accessToken;
        // Nor can this client revoke a token another one was given (RFC 7009 §2.1).
        if (token && !otherClient(connection, secret)) {
          try {
            await postTokenEndpoint(
              fetchFor(connection),
              provider,
              revokeUrl,
              { token, token_type_hint: secret?.refreshToken ? "refresh_token" : "access_token" },
              client(def),
              tokenVars(def),
            );
            revokedAtProvider = true;
          } catch (error) {
            // Whatever stopped the revoke (an address that no longer resolves too), the delete goes on.
            if (!(error instanceof ProviderCallError)) report(error);
          }
        }
      }
      const deleted = await storage.deleteCredential(connection, principal);
      return { deleted, revokedAtProvider };
    });
    if (result.deleted) await auditDone({ action: "disconnect", connection, principal });
    return result;
  }

  return {
    options,
    storage,
    keyring,
    now,
    fetch: fetchImpl,
    fetchFor,
    connectorData,
    callbackUrl,
    audit,
    definition,
    providerFor,
    connectUrl,
    beginConnect,
    finishConnect,
    formFieldsFor: (connection: string) => formFields(providerFor(connection)),
    saveCredentials,
    submitForm,
    access,
    hasConnectFlow: (connection: string) => hasConnectFlow(connection),
    isSigned: (connection: string) => isSignedProvider(definition(connection).provider),
    /** NONE: the provider takes no credential, so every granted principal can use it. */
    isOpen: (connection: string) => providerFor(connection).auth_mode === "NONE",
    openAccess,
    signedAccess,
    signedUsable: signed.usable,
    disconnect,
    openSecret,
    sealSecret,
    report,
    ensureDefinitions,
    checkConnector,
    splitConfig,
    secretKeysFor,
    connectorSecrets,
    takesPrivateKey,
    baseAddressProblem,
    probeMcp,
    remoteMcpTools,
    remoteOperations,
    connectorIdOf,
    rowBelongs,
    madeForAnother,
    fits,
    isStatic,
    asksForMore,
    /** Connections in code and active connectors, as of the last ensureDefinitions. */
    connectionNames: () => Object.keys(snapshot.connections),
    hasConnection: (connection: string) => Object.hasOwn(snapshot.connections, connection),
    tools: () => snapshot.tools,
    grants: () => snapshot.grants,
    staticGrants,
    maxUserConnectorsPerOwner,
    /** Every stored connector, active or ignored, as of the last ensureDefinitions. */
    connectors: () => snapshot.connectors,
    /** Which catalog a provider resolves from (open-connect's own or Nango's fallback). */
    providerSource: (name: string) => catalog.source(name),
    /** Every provider name in this engine's catalog (Nango's too, unless the fallback is off). */
    providerNames: () => catalog.names(),
    /** A provider's own catalog entry, templates unfilled; undefined when this engine's catalog lacks it. */
    providerSpec: (name: string) => catalog.spec(name),
    /** The fields people type for this entry in a connect form; none for a provider that has no form. */
    providerFormFields: (name: string): FormField[] => {
      const spec = catalog.spec(name);
      return spec && FORM_MODES.has(spec.auth_mode) ? formFields(spec) : [];
    },
    /**
     * The MCP servers and OpenAPI specs a connector for this provider could use, best first, from the
     * committed tool-source index (docs/self-serve.md, "Tool sources"). Empty for an unknown provider.
     */
    toolSources: (name: string) =>
      toolSourcesFor(name, catalog.spec(name), (entry) => catalog.spec(entry) !== undefined),
  };
}

export type Engine = ReturnType<typeof createEngine>;
