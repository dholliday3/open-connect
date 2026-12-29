import type { AuthMode, CatalogSource, ProviderOverrides } from "./catalog.js";
import type { Sealed } from "./crypto.js";
import { OpenConnectError } from "./errors.js";
import { type PermissionLevel, permissionsOf } from "./github.js";
import type { ConnectionDefinition, IdentityRule, Principal, ToolDefinition } from "./types.js";
import { principalKey } from "./types.js";

/** A self-serve connector's name: a path segment of the connect routes, and its tool's name. */
export const CONNECTOR_SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** The capability that lets a principal add, change and delete org connectors. Only static grants give it. */
export const ADMIN_CAPABILITY = "open-connect:admin";

/**
 * Every connector capability starts with this. Only connectors grant such a capability: tools and
 * grants in code may not use the prefix, so a stored connector can never unlock a tool in code.
 */
export const CONNECTOR_CAPABILITY_PREFIX = "connector:";

/** The capability a connector's tool requires. */
export function connectorCapability(slug: string): string {
  return `${CONNECTOR_CAPABILITY_PREFIX}${slug}`;
}

export type ConnectorProtocol = "mcp" | "openapi";

/** The catalog auth modes an openapi connector may use: every mode a connection in code runs but MCP (its own protocol). */
export const OPENAPI_CONNECTOR_MODES: ReadonlySet<AuthMode> = new Set([
  "OAUTH2",
  "API_KEY",
  "BASIC",
  "OAUTH2_CC",
  "JWT",
  "TWO_STEP",
  "APP",
  "OAUTH1",
  "TBA",
  "SIGNATURE",
  "BILL",
  "NONE",
]);

/** Why an openapi connector can't sign in to this provider, or undefined when it can. */
export function openApiAuthProblem(provider: string, mode: AuthMode): string | undefined {
  if (!OPENAPI_CONNECTOR_MODES.has(mode)) {
    return `provider uses auth mode ${mode}, which open-connect can't run for a connector (${[...OPENAPI_CONNECTOR_MODES].join(", ")} only).`;
  }
  if (mode === "APP" && provider !== "github-app")
    return 'auth mode APP is supported only for provider "github-app".';
  return undefined;
}
/** Whose credential the connector's tool uses: each person's own, or the app's one shared credential. */
export type ConnectorAuthMode = "user" | "app";
/**
 * When the caller must ask a person before running a remote tool. `writes`: before every call to a tool
 * that isn't marked read-only (MCP's `readOnlyHint: true`, or an OpenAPI GET or HEAD).
 */
export type ApprovalMode = "always" | "once" | "writes" | "never";
/** An approval mode once it's known whether the tool only reads. */
export type SettledApproval = Exclude<ApprovalMode, "writes">;
/** What happens to a remote tool that isn't in `reviewedTools`: as any other, asked about unless read-only, or not offered. */
export type NewToolsMode = "allow" | "ask" | "block";
export type ConnectorOwnerScope = "org" | "user";

export interface ToolFilter {
  /** Only these remote tools. */
  allow?: string[];
  /** Never these remote tools. */
  block?: string[];
}

export interface ApprovalPolicy {
  default: ApprovalMode;
  perTool?: Record<string, ApprovalMode>;
}

export type { IdentityRule } from "./types.js";

/** One header an MCP server reads a pasted key from. */
export interface McpKeyHeader {
  /** The header's name, such as `Authorization` or `X-Api-Key`. */
  name: string;
  /** What goes before the key, its space included (`"Bearer "`). Left out, the header is the key alone. */
  prefix?: string;
  /** The key's label on the connect form. Default "API key", or the header's name when there are several. */
  title?: string;
}

/**
 * How an MCP server at the connector's own `url` is called when it isn't through OAuth: with a key a
 * person (or, for an `app` connector, an admin) pastes in the connect form, or with no credential.
 */
export type McpAuth =
  | {
      type: "key";
      /** Default: one key, sent as `Authorization: Bearer <key>`. Several headers take a key each. */
      headers?: McpKeyHeader[];
    }
  | { type: "none" };

/** The headers of a `key` server that names none. */
export const DEFAULT_KEY_HEADERS: readonly McpKeyHeader[] = [{ name: "Authorization", prefix: "Bearer " }];

/** The credential field that holds the key for the header at this place: `apiKey`, then `key2`, `key3`… */
export function keyField(index: number): string {
  return index === 0 ? "apiKey" : `key${index + 1}`;
}

/** Every field an admin sets on a connector, after defaults. */
export interface ConnectorFields {
  slug: string;
  name: string;
  description?: string;
  protocol: ConnectorProtocol;
  /** MCP: the server URL. */
  url?: string;
  /** OpenAPI: where the spec is. open-connect fetches it only to list the operations, with no credential. */
  specUrl?: string;
  /** A catalog provider whose auth the connector reuses (an MCP entry, or an OAuth or API-key provider). */
  provider?: string;
  /** MCP servers that don't sign in with OAuth. Left out, open-connect signs in with the server's OAuth. */
  mcpAuth?: McpAuth;
  authMode: ConnectorAuthMode;
  clientId?: string;
  /**
   * MCP with a client secret: the authorization server (its issuer URL) the client is registered
   * with. The secret goes to this issuer only, whatever the MCP server's metadata names later.
   */
  authorizationServer?: string;
  scopes: string[];
  toolFilter?: ToolFilter;
  approval: ApprovalPolicy;
  /**
   * The remote tools someone has seen and set the rules above for. Any other tool, such as one the vendor
   * renamed, is new, whatever else names it. Left out, no tool counts as new.
   */
  reviewedTools?: string[];
  /** What happens to a new tool. Only with `reviewedTools`, where it defaults to `ask`. */
  newTools?: NewToolsMode;
  dmOnly: boolean;
  allowedGroups: string[];
  ownerScope: ConnectorOwnerScope;
  /** The one principal a personal (`ownerScope: "user"`) connector is for. */
  owner?: Principal;
  /** Which account may connect, checked at the callback (Google providers only). */
  identity?: IdentityRule;
  /** Refuse tokens carrying scopes the connector doesn't ask for (OAuth and MCP providers). */
  exactScopes?: boolean;
  /**
   * Values for the catalog's `${connectionConfig.*}` templates (a subdomain, a region), fixed for the
   * connector. Only keys the provider's templates use; each value is checked for where it lands.
   */
  connectionConfig?: Record<string, string>;
  /** GitHub App: the numeric app id. */
  appId?: string;
  /** GitHub App: the installation permissions the connector's tokens carry, such as `{ issues: "write" }`. */
  permissions?: Record<string, PermissionLevel>;
  /** GitHub App: a token request may name no repositories and reach every one the installation does. */
  allRepositories?: boolean;
  /** Slack: the workspace (team id) every install must come from. Required for a `user` connector. */
  slackTeamId?: string;
}

/** A connector as storage keeps it. The client secret is ciphertext. */
export interface ConnectorDefinition extends ConnectorFields {
  /**
   * A random id, new whenever the connector is created, points somewhere else, or changes its identity
   * or exactScopes. Credentials and connect flows record it, so a re-created slug never inherits an
   * old connector's tokens.
   */
  id: string;
  clientSecret: Sealed | null;
  /**
   * GitHub App or a signed provider (Google service account, Snowflake key pair): the sealed PEM
   * private key, bound to the connector's id and slug.
   */
  privateKey?: Sealed | null;
  /** The secret connectionConfig values (`secretConfigKeys`), sealed as one JSON object, bound like the private key. */
  secretConfig?: Sealed | null;
  /** Which connectionConfig keys are secrets held in `secretConfig`; their values are never in `connectionConfig`. */
  secretConfigKeys?: string[];
  createdBy: Principal;
  createdAt: number;
  updatedAt: number;
  /**
   * The revision of the write that last stored this row. Storage sets it; a save names the version
   * it read, so a write made meanwhile is never overwritten.
   */
  version: number;
}

/** A connector as every read returns it: never the client secret. */
export interface ConnectorInfo extends ConnectorFields {
  id: string;
  version: number;
  hasClientSecret: boolean;
  hasPrivateKey: boolean;
  /** The secret connectionConfig keys that are set. Their values are never returned. */
  secretConfigKeys?: string[];
  createdBy: Principal;
  createdAt: number;
  updatedAt: number;
  /** False when the engine ignores it; `problem` says why. */
  active: boolean;
  problem?: string;
  /** Which catalog `provider` resolves from: open-connect's own or Nango's fallback. */
  providerSource?: CatalogSource;
}

/** What an admin sends to create or change a connector. */
export interface ConnectorInput
  extends Omit<
    ConnectorFields,
    "scopes" | "approval" | "dmOnly" | "allowedGroups" | "ownerScope" | "connectionConfig"
  > {
  /**
   * Values for the catalog's `${connectionConfig.*}` templates. A secret key (an API key, a password,
   * a value sent as a credential header) is sealed and never returned: left out, it keeps the stored
   * value; `null` removes it.
   */
  connectionConfig?: Record<string, string | null>;
  scopes?: string[];
  approval?: ApprovalPolicy;
  /** Default: true when `authMode` is `user`. */
  dmOnly?: boolean;
  allowedGroups?: string[];
  /** Default `org`. */
  ownerScope?: ConnectorOwnerScope;
  /** A new secret; `null` removes the stored one; leaving it out keeps it. */
  clientSecret?: string | null;
  /** A PEM private key (GitHub App, Google service account, Snowflake key pair); `null` removes it, leaving it out keeps it. */
  privateKey?: string | null;
}

/**
 * How a request carries the credential token() returns: `bearer`, as `Authorization: Bearer <token>`;
 * `authorization`, in the result's `authorization` header with another scheme; `headers`, in other
 * headers of the result (a key in `X-Api-Key`, say); `none`, there is no credential.
 */
export type SendAs = "bearer" | "authorization" | "headers" | "none";

export type ConnectorStatus = "connected" | "not_connected" | "reconsent_required";

/** A connector one principal may use, as listAvailableConnectors returns it. */
export interface AvailableConnector {
  slug: string;
  name: string;
  description?: string;
  protocol: ConnectorProtocol;
  authMode: ConnectorAuthMode;
  /** For `app` connectors, the shared credential's status. */
  status: ConnectorStatus;
  /** Whether connectUrl can make a link for this principal (never for an `app` connector). */
  canConnect: boolean;
  /** The connector's id: new whenever it is re-created, points somewhere else or changes its connect rules (an eve instanceKey). */
  id: string;
  ownerScope: ConnectorOwnerScope;
  /** MCP: the server URL the token is for. */
  url?: string;
  /** How a request carries the credential. */
  sendAs: SendAs;
  /** OpenAPI: where the spec is. */
  specUrl?: string;
  /**
   * OpenAPI: the API the token is for, the provider's catalog `proxy.base_url` (the same base URL
   * token() returns). A caller sends the token here, never to a URL the spec names.
   */
  baseUrl?: string;
  /** What the caller enforces, with `newTools` worked in: open-connect never runs a tool. */
  toolFilter?: ToolFilter;
  approval: ApprovalPolicy;
  /** As the admin set them, for telling a new tool from a reviewed one. */
  reviewedTools?: string[];
  newTools?: NewToolsMode;
  dmOnly: boolean;
  /** The credential this principal (or, for an `app` connector, the app) holds for it, if any. Never a token. */
  credential?: {
    scopes: string[];
    connectedAt: number;
    /** When it was last refreshed; null if never. */
    refreshedAt: number | null;
    /** When the access token expires; null if it doesn't say. */
    expiresAt: number | null;
  };
}

/** The settings that say which of a connector's tools may run, and when to ask. */
export type ToolSettings = Pick<
  ConnectorFields,
  "protocol" | "toolFilter" | "approval" | "reviewedTools" | "newTools"
>;

/** What {@link ToolSettings} say of one tool. */
export interface ToolVerdict {
  approval: SettledApproval;
  /** The filter and `newTools` let it through. */
  allowed: boolean;
  /** The filter blocks it by name, or it is new and `newTools` is `block`. Not allowed then, allow list or not. */
  blocked: boolean;
  /** There are `reviewedTools` and this isn't one of them. */
  isNew: boolean;
}

/** What the caller (the eve bridge, a web UI) must enforce, since open-connect never runs a tool. */
export interface ConnectorPolicy {
  approval: SettledApproval;
  dmOnly: boolean;
  /** Whether the tool filter lets this remote tool through; true when no remote tool was named and there is no filter. */
  allowed: boolean;
}

/** The remote tool a policy is asked for. */
export interface PolicyTool {
  /** The MCP tool's name, or the OpenAPI operationId. */
  name: string;
  /** The tool only reads: MCP's `readOnlyHint: true`, or an OpenAPI GET or HEAD. Left out, it may write. */
  readOnly?: boolean;
  /** OpenAPI: what eve calls the operation, as listRemoteTools says. A setting can use that name too. */
  eveName?: string;
}

/**
 * Limits on what a connector may hold. They bound the service's request bodies (design §7), so each
 * says where it comes from; "our choice" marks a number no spec gives.
 */
export const CONNECTOR_LIMITS = {
  /** Our choice: a label for a list. */
  name: 100,
  /** Our choice: a sentence or two for a picker. */
  description: 1000,
  /** RFC 9110 §4.1: senders and recipients should support URIs of at least 8000 octets. */
  url: 8000,
  /** Our choice, above the pinned catalog's longest provider name (48 characters). */
  provider: 64,
  /** Node's http.maxHeaderSize default (16 KiB): client credentials go to the provider in a header. */
  clientCredential: 16 * 1024,
  /** Scopes go into the authorize URL, so together they fit the RFC 9110 §4.1 bound. */
  scopesJoined: 8000,
  /** The MCP spec (2025-11-25, Tools): tool names SHOULD be 1 to 128 characters. */
  toolName: 128,
  /** Our choice: a bound on the list, not a measurement of any server. */
  toolNames: 1000,
  /** Our choice. */
  groups: 100,
  /** Our choice. */
  groupName: 255,
  /** RFC 1035 §2.3.4: 255 octets on the wire, 253 characters as text. */
  domain: 253,
  /** Our choice. */
  domains: 100,
  /** OpenID Connect Core 1.0 §2: a `sub` is at most 255 ASCII characters. */
  principalId: 255,
  /** Our choice: four times the most keys any pinned catalog entry's templates use (4, amazon-selling-partner). */
  configKeys: 16,
  /** Our choice, above the pinned catalog's longest connectionConfig key (25 characters). */
  configKey: 64,
  /** RFC 9110 §4.1, as url: a value lands in a URL, a token request or a header. */
  configValue: 8000,
  /** Our choice: twice an RSA 8192-bit PKCS#8 PEM (6,392 characters, measured), rounded up to 16 KiB. */
  privateKey: 16 * 1024,
  /** GitHub app ids are 64-bit integers: at most 20 decimal digits. */
  appId: 20,
  /** Our choice: a bound on the list of GitHub App permission names. */
  permissions: 100,
  /** Our choice: more keys than any server we know of asks for (Datadog's takes two). */
  keyHeaders: 5,
  /** Our choice: longer than any header name in the pinned catalog. */
  headerName: 64,
  /** Our choice: room for an auth scheme and its punctuation, `Token token=`. */
  keyPrefix: 64,
  /** Our choice: Slack team ids are a "T" and a few letters and digits. */
  slackTeamId: 64,
} as const;

/** Paths the connect routes use under baseUrl, so no connection or connector may take them. */
export const RESERVED_NAMES: ReadonlySet<string> = new Set(["callback", "form", "connections"]);
const PROTOCOLS = new Set<unknown>(["mcp", "openapi"]);
const AUTH_MODES = new Set<unknown>(["user", "app"]);
const APPROVALS = new Set<unknown>(["always", "once", "writes", "never"]);
const NEW_TOOLS = new Set<unknown>(["allow", "ask", "block"]);
const OWNER_SCOPES = new Set<unknown>(["org", "user"]);
const INPUT_KEYS = new Set([
  "slug",
  "name",
  "description",
  "protocol",
  "url",
  "specUrl",
  "provider",
  "mcpAuth",
  "authMode",
  "clientId",
  "clientSecret",
  "authorizationServer",
  "scopes",
  "toolFilter",
  "approval",
  "reviewedTools",
  "newTools",
  "dmOnly",
  "allowedGroups",
  "ownerScope",
  "owner",
  "identity",
  "exactScopes",
  "connectionConfig",
  "privateKey",
  "appId",
  "permissions",
  "allRepositories",
  "slackTeamId",
]);
// RFC 6749 §3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ).
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
// The MCP spec (2025-11-25, Tools): letters, digits, "_", "-" and "." only.
const TOOL_NAME = new RegExp(`^[A-Za-z0-9_.-]{1,${CONNECTOR_LIMITS.toolName}}$`);
const PRINTABLE_ASCII = /^[\x20-\x7E]+$/;
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
// A connectionConfig key: one path segment of a `${connectionConfig.key}` placeholder.
const CONFIG_KEY = new RegExp(`^[A-Za-z0-9_-]{1,${CONNECTOR_LIMITS.configKey}}$`);
// PEM is printable ASCII in lines (RFC 7468 §3).
const PEM_TEXT = /^[\x20-\x7E\r\n]+$/;
// RFC 9110 §5.6.2: a header name is a token.
const HEADER_NAME = new RegExp(`^[A-Za-z0-9!#$%&'*+.^_\`|~-]{1,${CONNECTOR_LIMITS.headerName}}$`);
/** Headers the MCP transport or HTTP itself sets, so a key in one would break the call or be dropped. */
const TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  "accept",
  "accept-encoding",
  "connection",
  "content-encoding",
  "content-length",
  "content-type",
  "cookie",
  "expect",
  "host",
  "keep-alive",
  "last-event-id",
  "mcp-protocol-version",
  "mcp-session-id",
  "origin",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
/** Printable ASCII but "$", "{", "}" and "|", which mean something in a catalog template. */
const KEY_PREFIX = new RegExp(`^[\\x20-\\x23\\x25-\\x7A~]{1,${CONNECTOR_LIMITS.keyPrefix}}$`);
const SLACK_TEAM = new RegExp(`^T[A-Z0-9]{1,${CONNECTOR_LIMITS.slackTeamId - 1}}$`);
// biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what it refuses.
const CONTROL = /[\u0000-\u001F\u007F]/;
// A surrogate without its pair: not Unicode, so Postgres's jsonb refuses it.
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** Whether storage can keep this text as it is: well-formed UTF-16 with no NUL. */
export function storableText(value: string): boolean {
  return !value.includes("\u0000") && !LONE_SURROGATE.test(value);
}

function bad(message: string): OpenConnectError {
  return new OpenConnectError("bad_request", message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown, field: string, max: number, optional = false): string | undefined {
  if (value === undefined && optional) return undefined;
  if (
    typeof value !== "string" ||
    value === "" ||
    value.length > max ||
    CONTROL.test(value) ||
    !storableText(value)
  ) {
    throw bad(
      `${field} must be text of 1 to ${max} characters, with no control characters or unpaired surrogates.`,
    );
  }
  return value;
}

function ascii(value: unknown, field: string, max: number): string {
  if (typeof value !== "string" || value.length > max || !PRINTABLE_ASCII.test(value)) {
    throw bad(`${field} must be 1 to ${max} printable ASCII characters.`);
  }
  return value;
}

function url(value: unknown, field: string): string {
  const raw = ascii(value, field, CONNECTOR_LIMITS.url);
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw bad(`${field} isn't a valid URL.`);
  }
  if (parsed.href.length > CONNECTOR_LIMITS.url)
    throw bad(`${field} is longer than ${CONNECTOR_LIMITS.url}.`);
  return parsed.href;
}

function list(value: unknown, field: string, max: number, check: (item: unknown, at: string) => string) {
  if (!Array.isArray(value) || value.length > max) throw bad(`${field} must be a list of at most ${max}.`);
  const items = value.map((item, i) => check(item, `${field}[${i}]`));
  if (new Set(items).size !== items.length) throw bad(`${field} lists a value twice.`);
  return items;
}

/** Whether a value is a remote tool name as the MCP spec shapes it (and a tool filter can name). */
export function isToolName(value: unknown): value is string {
  return typeof value === "string" && TOOL_NAME.test(value);
}

/** eve 1.9.0 cuts an OpenAPI tool name at this length (`sanitizeToolName` in its openapi-operations). */
export const OPENAPI_TOOL_NAME_MAX = 64;

/**
 * The name eve 1.9.0 gives an OpenAPI operation with this operationId (`sanitizeToolName`): each run
 * of characters other than letters, digits, "_" and "-" becomes "_", leading and trailing "_" and
 * "-" go, and it is cut at 64. Empty means eve names the operation by method and path instead. eve
 * then adds "_2", "_3"… to a name an earlier operation in the spec already took.
 */
export function openApiToolName(operationId: string): string {
  return operationId
    .replace(/[^a-zA-Z0-9_-]+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "")
    .slice(0, OPENAPI_TOOL_NAME_MAX);
}

/**
 * Gives each operation the name eve gives it, in the spec's order: from its operationId, else from its method
 * and path, with "_2", "_3"… when an earlier one took the name (`operationName` and `uniqueName` in eve 1.0.0
 * to 1.30.0; a test compares the two).
 */
export function eveOperationNames(operations: { id?: string; method: string; path: string }[]): string[] {
  const taken = new Set<string>();
  return operations.map(({ id = "", method, path }) => {
    const words = path
      .replace(/[{}]/g, "")
      .replace(/[^a-zA-Z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "");
    const own = openApiToolName(id) || openApiToolName(`${method.toLowerCase()}_${words}`);
    let name = own;
    for (let n = 2; taken.has(name); n++) {
      const suffix = `_${n}`;
      name = `${own.slice(0, OPENAPI_TOOL_NAME_MAX - suffix.length)}${suffix}`;
    }
    taken.add(name);
    return name;
  });
}

/** Refuses OpenAPI per-tool modes eve couldn't tell apart, or couldn't find, by its own tool names. */
function checkOpenApiPerTool(perTool: Record<string, ApprovalMode>): void {
  const seen = new Map<string, string>();
  for (const name of Object.keys(perTool)) {
    const renamed = openApiToolName(name);
    if (renamed === "") {
      throw bad(
        `approval.perTool names "${name}", which eve can't use as an OpenAPI tool name: it keeps only letters, digits, "_" and "-".`,
      );
    }
    const other = seen.get(renamed);
    if (other !== undefined) {
      throw bad(
        `approval.perTool names "${other}" and "${name}", which eve calls the same OpenAPI tool ("${renamed}"). Keep one.`,
      );
    }
    seen.set(renamed, name);
  }
}

function toolName(value: unknown, at: string): string {
  if (typeof value !== "string" || !TOOL_NAME.test(value)) {
    throw bad(
      `${at} must be a tool name of 1 to ${CONNECTOR_LIMITS.toolName} letters, digits, "_", "-" or ".".`,
    );
  }
  return value;
}

function approvalMode(value: unknown, at: string): ApprovalMode {
  if (!APPROVALS.has(value)) throw bad(`${at} must be "always", "once", "writes" or "never".`);
  return value as ApprovalMode;
}

function onlyKeys(value: Record<string, unknown>, keys: string[], field: string): void {
  if (Object.keys(value).some((key) => !keys.includes(key))) {
    throw bad(`${field} has a field other than ${keys.join(", ")}.`);
  }
}

function principalOf(value: unknown, field: string): Principal {
  if (!isRecord(value)) throw bad(`${field} must be a principal: { type, id }.`);
  onlyKeys(value, ["type", "id"], field);
  const { type, id } = value;
  if (type !== "user" && type !== "agent" && type !== "app") {
    throw bad(`${field}.type must be user, agent or app.`);
  }
  return { type, id: ascii(id, `${field}.id`, CONNECTOR_LIMITS.principalId) };
}

/** mcpAuth with its defaults filled in. */
function mcpAuthOf(value: unknown): McpAuth {
  if (!isRecord(value) || (value.type !== "key" && value.type !== "none")) {
    throw bad('mcpAuth must be { type: "key", headers? } or { type: "none" }. Leave it out for OAuth.');
  }
  if (value.type === "none") {
    onlyKeys(value, ["type"], 'mcpAuth of type "none"');
    return { type: "none" };
  }
  onlyKeys(value, ["type", "headers"], 'mcpAuth of type "key"');
  if (value.headers === undefined)
    return { type: "key", headers: DEFAULT_KEY_HEADERS.map((h) => ({ ...h })) };
  if (
    !Array.isArray(value.headers) ||
    value.headers.length === 0 ||
    value.headers.length > CONNECTOR_LIMITS.keyHeaders
  ) {
    throw bad(`mcpAuth.headers must be a list of 1 to ${CONNECTOR_LIMITS.keyHeaders} headers.`);
  }
  const seen = new Set<string>();
  const headers = value.headers.map((item: unknown, i): McpKeyHeader => {
    const at = `mcpAuth.headers[${i}]`;
    if (!isRecord(item)) throw bad(`${at} must be { name, prefix?, title? }.`);
    onlyKeys(item, ["name", "prefix", "title"], at);
    const { name, prefix } = item;
    if (typeof name !== "string" || !HEADER_NAME.test(name)) {
      throw bad(`${at}.name must be a header name of at most ${CONNECTOR_LIMITS.headerName} characters.`);
    }
    if (TRANSPORT_HEADERS.has(name.toLowerCase())) {
      throw bad(`${at}.name is a header the MCP connection sets itself, so it can't carry a key.`);
    }
    if (seen.has(name.toLowerCase())) throw bad("mcpAuth.headers names a header twice.");
    seen.add(name.toLowerCase());
    if (prefix !== undefined && prefix !== "") {
      if (typeof prefix !== "string" || !KEY_PREFIX.test(prefix)) {
        throw bad(
          `${at}.prefix must be at most ${CONNECTOR_LIMITS.keyPrefix} printable ASCII characters, without "$", "{", "}" or "|".`,
        );
      }
      // "Bearer" with no space would send "Bearer<key>", which no server reads.
      if (/[A-Za-z0-9]$/.test(prefix)) {
        throw bad(`${at}.prefix runs into the key. End it with a space, as in "Bearer ".`);
      }
    }
    const title = text(item.title, `${at}.title`, CONNECTOR_LIMITS.name, true);
    return {
      name,
      ...(prefix !== undefined && prefix !== "" ? { prefix: prefix as string } : {}),
      ...(title !== undefined ? { title } : {}),
    };
  });
  return { type: "key", headers };
}

/**
 * Checks the shape of an admin's connector and fills in its defaults. What depends on the engine
 * (the catalog, the URL rules, names taken in code) is checked by the engine. Messages never repeat
 * a value the admin sent, since a value can be a secret.
 */
export function parseConnectorInput(value: unknown): {
  fields: ConnectorFields;
  clientSecret: string | null | undefined;
  privateKey: string | null | undefined;
  /** connectionConfig keys sent as null: remove a stored secret value. */
  removedConfig: string[];
} {
  if (!isRecord(value)) throw bad("A connector must be an object.");
  if (Object.keys(value).some((key) => !INPUT_KEYS.has(key))) {
    throw bad(`A connector has an unknown field. The fields are ${[...INPUT_KEYS].join(", ")}.`);
  }
  const v = value;
  if (typeof v.slug !== "string" || !CONNECTOR_SLUG.test(v.slug) || RESERVED_NAMES.has(v.slug)) {
    throw bad(
      `slug must be 1 to 63 lower-case letters, digits or "-", starting with a letter or digit, and not one of ${[...RESERVED_NAMES].join(", ")}.`,
    );
  }
  if (!PROTOCOLS.has(v.protocol)) throw bad('protocol must be "mcp" or "openapi".');
  if (!AUTH_MODES.has(v.authMode)) throw bad('authMode must be "user" or "app".');
  const protocol = v.protocol as ConnectorProtocol;
  const authMode = v.authMode as ConnectorAuthMode;
  if (protocol === "mcp" && v.specUrl !== undefined) throw bad("specUrl is for openapi connectors.");
  if (protocol === "openapi" && v.url !== undefined) throw bad("url is for mcp connectors; use specUrl.");
  if (protocol === "openapi" && v.specUrl === undefined) throw bad("An openapi connector needs specUrl.");
  if (protocol === "openapi" && v.authorizationServer !== undefined) {
    throw bad(
      "authorizationServer is for mcp connectors; an openapi connector uses the catalog's endpoints.",
    );
  }
  if (protocol === "openapi" && v.provider === undefined) {
    throw bad("An openapi connector needs provider: the catalog provider whose sign-in it uses.");
  }
  if (protocol === "mcp" && v.url === undefined && v.provider === undefined) {
    throw bad("An mcp connector needs url, or provider naming a catalog MCP entry.");
  }
  let mcpAuth: McpAuth | undefined;
  if (v.mcpAuth !== undefined) {
    if (protocol !== "mcp") throw bad("mcpAuth is for mcp connectors.");
    if (v.url === undefined || v.provider !== undefined) {
      throw bad(
        "mcpAuth needs the server's own url, and no provider: a catalog provider says how it signs in.",
      );
    }
    mcpAuth = mcpAuthOf(v.mcpAuth);
    for (const field of ["clientId", "clientSecret", "authorizationServer", "exactScopes"]) {
      if (v[field] !== undefined && v[field] !== null && v[field] !== false) {
        throw bad(`${field} is for OAuth; leave it out with mcpAuth.`);
      }
    }
  }
  if (
    v.provider !== undefined &&
    (typeof v.provider !== "string" ||
      v.provider.length > CONNECTOR_LIMITS.provider ||
      !/^[a-z0-9][a-z0-9._-]*$/.test(v.provider))
  ) {
    throw bad(`provider must be a catalog provider name of at most ${CONNECTOR_LIMITS.provider} characters.`);
  }
  const clientId =
    v.clientId === undefined ? undefined : ascii(v.clientId, "clientId", CONNECTOR_LIMITS.clientCredential);
  const clientSecret =
    v.clientSecret === undefined || v.clientSecret === null
      ? v.clientSecret
      : ascii(v.clientSecret, "clientSecret", CONNECTOR_LIMITS.clientCredential);
  const scopes =
    v.scopes === undefined
      ? []
      : list(v.scopes, "scopes", CONNECTOR_LIMITS.scopesJoined, (item, at) => {
          if (typeof item !== "string" || !SCOPE_TOKEN.test(item)) {
            throw bad(`${at} must be a scope: printable ASCII with no space, '"' or "\\" (RFC 6749 §3.3).`);
          }
          return item;
        });
  if (scopes.join(" ").length > CONNECTOR_LIMITS.scopesJoined) {
    throw bad(`scopes together must fit in ${CONNECTOR_LIMITS.scopesJoined} characters.`);
  }
  let toolFilter: ToolFilter | undefined;
  if (v.toolFilter !== undefined) {
    if (!isRecord(v.toolFilter)) throw bad("toolFilter must be { allow?, block? }.");
    onlyKeys(v.toolFilter, ["allow", "block"], "toolFilter");
    toolFilter = {
      ...(v.toolFilter.allow !== undefined
        ? { allow: list(v.toolFilter.allow, "toolFilter.allow", CONNECTOR_LIMITS.toolNames, toolName) }
        : {}),
      ...(v.toolFilter.block !== undefined
        ? { block: list(v.toolFilter.block, "toolFilter.block", CONNECTOR_LIMITS.toolNames, toolName) }
        : {}),
    };
  }
  let approval: ApprovalPolicy = { default: "always" };
  if (v.approval !== undefined) {
    if (!isRecord(v.approval)) throw bad("approval must be { default, perTool? }.");
    onlyKeys(v.approval, ["default", "perTool"], "approval");
    approval = { default: approvalMode(v.approval.default, "approval.default") };
    if (v.approval.perTool !== undefined) {
      const perTool = v.approval.perTool;
      if (!isRecord(perTool) || Object.keys(perTool).length > CONNECTOR_LIMITS.toolNames) {
        throw bad(`approval.perTool must map at most ${CONNECTOR_LIMITS.toolNames} tool names to a mode.`);
      }
      approval.perTool = Object.fromEntries(
        Object.entries(perTool).map(([name, mode]) => [
          toolName(name, "approval.perTool"),
          approvalMode(mode, `approval.perTool.${name}`),
        ]),
      );
      if (protocol === "openapi") checkOpenApiPerTool(approval.perTool);
    }
  }
  const reviewedTools =
    v.reviewedTools === undefined
      ? undefined
      : list(v.reviewedTools, "reviewedTools", CONNECTOR_LIMITS.toolNames, toolName);
  if (v.newTools !== undefined && !NEW_TOOLS.has(v.newTools)) {
    throw bad('newTools must be "allow", "ask" or "block".');
  }
  if (v.newTools !== undefined && !reviewedTools) {
    throw bad("newTools needs reviewedTools, the tools that aren't new. An empty list makes every tool new.");
  }
  if (v.dmOnly !== undefined && typeof v.dmOnly !== "boolean") throw bad("dmOnly must be true or false.");
  const allowedGroups =
    v.allowedGroups === undefined
      ? []
      : list(v.allowedGroups, "allowedGroups", CONNECTOR_LIMITS.groups, (item, at) =>
          ascii(item, at, CONNECTOR_LIMITS.groupName),
        );
  if (v.ownerScope !== undefined && !OWNER_SCOPES.has(v.ownerScope))
    throw bad('ownerScope must be "org" or "user".');
  const ownerScope = (v.ownerScope ?? "org") as ConnectorOwnerScope;
  let owner: Principal | undefined;
  if (ownerScope === "user") {
    owner = principalOf(v.owner, "owner");
    if (owner.type !== "user") throw bad("A personal connector's owner must be a user.");
    if (allowedGroups.length > 0)
      throw bad("A personal connector is for its owner only; leave allowedGroups empty.");
    if (authMode !== "user") throw bad('A personal connector uses authMode "user".');
  } else if (v.owner !== undefined) {
    throw bad('owner is for ownerScope "user" only.');
  }
  let identity: IdentityRule | undefined;
  if (v.identity !== undefined) {
    if (!isRecord(v.identity)) throw bad("identity must be { emailDomains?, hostedDomains?, matchEmail? }.");
    onlyKeys(v.identity, ["emailDomains", "hostedDomains", "matchEmail"], "identity");
    if (v.identity.matchEmail !== undefined && typeof v.identity.matchEmail !== "boolean") {
      throw bad("identity.matchEmail must be true or false.");
    }
    const domains = (key: "emailDomains" | "hostedDomains") => {
      const value = (v.identity as Record<string, unknown>)[key];
      if (value === undefined) return {};
      const items = list(value, `identity.${key}`, CONNECTOR_LIMITS.domains, (d, at) => {
        if (typeof d !== "string" || !HOSTNAME.test(d)) throw bad(`${at} must be a lower-case domain name.`);
        return d;
      });
      if (items.length === 0)
        throw bad(`identity.${key} must name at least one domain; leave it out instead.`);
      return { [key]: items };
    };
    identity = {
      ...domains("emailDomains"),
      ...domains("hostedDomains"),
      ...(v.identity.matchEmail === true ? { matchEmail: true } : {}),
    };
    if (Object.keys(identity).length === 0) {
      throw bad("identity sets no rule; leave it out, or set emailDomains, hostedDomains or matchEmail.");
    }
  }
  if (v.exactScopes !== undefined && typeof v.exactScopes !== "boolean") {
    throw bad("exactScopes must be true or false.");
  }
  let connectionConfig: Record<string, string> | undefined;
  const removedConfig: string[] = [];
  if (v.connectionConfig !== undefined) {
    const config = v.connectionConfig;
    if (!isRecord(config) || Object.keys(config).length > CONNECTOR_LIMITS.configKeys) {
      throw bad(`connectionConfig must map at most ${CONNECTOR_LIMITS.configKeys} keys to text.`);
    }
    if (Object.keys(config).length === 0) throw bad("connectionConfig sets no key; leave it out instead.");
    connectionConfig = {};
    for (const [key, item] of Object.entries(config)) {
      if (!CONFIG_KEY.test(key)) {
        throw bad(
          `connectionConfig keys must be 1 to ${CONNECTOR_LIMITS.configKey} letters, digits, "_" or "-".`,
        );
      }
      if (item === null) removedConfig.push(key);
      else connectionConfig[key] = ascii(item, `connectionConfig.${key}`, CONNECTOR_LIMITS.configValue);
    }
    if (Object.keys(connectionConfig).length === 0) connectionConfig = undefined;
  }
  let privateKey: string | null | undefined;
  if (v.privateKey !== undefined && v.privateKey !== null) {
    if (
      typeof v.privateKey !== "string" ||
      v.privateKey.length > CONNECTOR_LIMITS.privateKey ||
      !PEM_TEXT.test(v.privateKey)
    ) {
      throw bad(`privateKey must be a PEM private key of at most ${CONNECTOR_LIMITS.privateKey} characters.`);
    }
    privateKey = v.privateKey;
  } else {
    privateKey = v.privateKey as null | undefined;
  }
  if (
    v.appId !== undefined &&
    (typeof v.appId !== "string" || !new RegExp(`^[0-9]{1,${CONNECTOR_LIMITS.appId}}$`).test(v.appId))
  ) {
    throw bad("appId must be the GitHub App's numeric id, as text.");
  }
  let permissions: Record<string, PermissionLevel> | undefined;
  if (v.permissions !== undefined) {
    permissions = permissionsOf(v.permissions);
    if (
      !permissions ||
      Object.keys(permissions).length === 0 ||
      Object.keys(permissions).length > CONNECTOR_LIMITS.permissions ||
      Object.keys(permissions).some((name) => name.length > CONNECTOR_LIMITS.toolName)
    ) {
      throw bad(
        `permissions must map 1 to ${CONNECTOR_LIMITS.permissions} GitHub permission names to "read", "write" or "admin".`,
      );
    }
  }
  if (v.allRepositories !== undefined && typeof v.allRepositories !== "boolean") {
    throw bad("allRepositories must be true or false.");
  }
  if (v.slackTeamId !== undefined && (typeof v.slackTeamId !== "string" || !SLACK_TEAM.test(v.slackTeamId))) {
    throw bad("slackTeamId must be a Slack team id: a T and upper-case letters or digits.");
  }
  const fields: ConnectorFields = {
    slug: v.slug,
    name: text(v.name, "name", CONNECTOR_LIMITS.name)!,
    ...(v.description !== undefined
      ? { description: text(v.description, "description", CONNECTOR_LIMITS.description)! }
      : {}),
    protocol,
    ...(v.url !== undefined ? { url: url(v.url, "url") } : {}),
    ...(v.specUrl !== undefined ? { specUrl: url(v.specUrl, "specUrl") } : {}),
    ...(v.provider !== undefined ? { provider: v.provider as string } : {}),
    ...(mcpAuth ? { mcpAuth } : {}),
    authMode,
    ...(clientId !== undefined ? { clientId } : {}),
    ...(v.authorizationServer !== undefined
      ? { authorizationServer: url(v.authorizationServer, "authorizationServer") }
      : {}),
    scopes,
    ...(toolFilter ? { toolFilter } : {}),
    approval,
    ...(reviewedTools ? { reviewedTools, newTools: (v.newTools as NewToolsMode | undefined) ?? "ask" } : {}),
    dmOnly: (v.dmOnly as boolean | undefined) ?? authMode === "user",
    allowedGroups,
    ownerScope,
    ...(owner ? { owner } : {}),
    ...(identity ? { identity } : {}),
    ...(v.exactScopes === true ? { exactScopes: true } : {}),
    ...(connectionConfig ? { connectionConfig } : {}),
    ...(v.appId !== undefined ? { appId: v.appId as string } : {}),
    ...(permissions ? { permissions } : {}),
    ...(v.allRepositories === true ? { allRepositories: true } : {}),
    ...(v.slackTeamId !== undefined ? { slackTeamId: v.slackTeamId as string } : {}),
  };
  return { fields, clientSecret, privateKey, removedConfig };
}

/**
 * A server that takes a pasted key, or nothing, as overrides of the generic MCP entry: the same form,
 * storage and header templates as a catalog API-key provider, with the server as its own API base.
 */
function mcpAuthOverrides(url: string, auth: McpAuth): ProviderOverrides {
  if (auth.type === "none") return { auth_mode: "NONE", proxy: { base_url: url } };
  const headers = auth.headers ?? DEFAULT_KEY_HEADERS;
  return {
    auth_mode: "API_KEY",
    proxy: {
      base_url: url,
      headers: Object.fromEntries(
        headers.map(({ name, prefix }, i) => [name, `${prefix ?? ""}\${credentials.${keyField(i)}}`]),
      ),
    },
    credentials: Object.fromEntries(
      headers.map(({ name, title }, i) => [
        keyField(i),
        { title: title ?? (headers.length > 1 ? name : "API key"), secret: true },
      ]),
    ),
  };
}

/** The connection, tool and grant holders a connector stands for. */
export function synthesize(
  def: ConnectorFields,
  secrets: { clientSecret?: string | undefined; privateKey?: string | undefined } = {},
): { connection: ConnectionDefinition; tool: ToolDefinition; holders: string[] } {
  const { clientSecret, privateKey } = secrets;
  const provider = def.provider ?? "mcp-generic";
  const overrides =
    def.protocol === "mcp" && def.url
      ? {
          mcp_server_url: def.url,
          // mcp-generic builds its base URL from connectionConfig, which connectors never set.
          ...(provider === "mcp-generic" ? { proxy: { base_url: def.url } } : {}),
          ...(def.mcpAuth ? mcpAuthOverrides(def.url, def.mcpAuth) : {}),
        }
      : undefined;
  return {
    connection: {
      provider,
      ...(overrides ? { overrides } : {}),
      ...(def.clientId !== undefined ? { clientId: def.clientId } : {}),
      ...(def.authorizationServer !== undefined ? { authorizationServer: def.authorizationServer } : {}),
      ...(clientSecret !== undefined ? { clientSecret } : {}),
      ...(def.identity ? { identity: def.identity } : {}),
      ...(def.exactScopes ? { exactScopes: true } : {}),
      ...(def.connectionConfig ? { connectionConfig: { ...def.connectionConfig } } : {}),
      ...(def.appId !== undefined ? { appId: def.appId } : {}),
      ...(privateKey !== undefined ? { privateKey } : {}),
      ...(def.slackTeamId !== undefined ? { slackTeamId: def.slackTeamId } : {}),
    },
    tool: {
      connection: def.slug,
      scopes: def.scopes,
      token: def.authMode === "user" ? "user" : "app",
      capability: connectorCapability(def.slug),
      ...(def.permissions ? { permissions: { ...def.permissions } } : {}),
      ...(def.allRepositories ? { allRepositories: true } : {}),
    },
    holders:
      def.ownerScope === "user" && def.owner
        ? [principalKey(def.owner)]
        : def.allowedGroups.map((group) => `group:${group}`),
  };
}

const STRICTNESS: Record<ApprovalMode, number> = { never: 0, once: 1, writes: 1, always: 2 };

/**
 * A mode that asks whenever one of these would. `once` and `writes` each ask where the other doesn't, so
 * together they are `always`, and so is a mode this version doesn't know.
 */
export function strictestApproval<M extends ApprovalMode>(...modes: M[]): M | "never" | "always" {
  let out: M | "never" | "always" = "never";
  for (const mode of modes) {
    if (!Object.hasOwn(STRICTNESS, mode)) return "always";
    if (STRICTNESS[mode] > STRICTNESS[out]) out = mode;
    else if (STRICTNESS[mode] === STRICTNESS[out] && mode !== out) out = "always";
  }
  return out;
}

/** What a mode comes to for a tool that only reads, or for one that may write. */
export function settleApproval(mode: ApprovalMode, readOnly: boolean): SettledApproval {
  if (mode === "writes") return readOnly ? "never" : "always";
  return mode === "never" || mode === "once" ? mode : "always";
}

/** The mode an approval policy gives a remote tool. */
function approvalModeOf({ default: other, perTool }: ApprovalPolicy, remoteTool: string): ApprovalMode {
  return perTool && Object.hasOwn(perTool, remoteTool) ? perTool[remoteTool]! : other;
}

/**
 * The names a connector's settings may use for a tool: for an OpenAPI operation, eve's name counts too. Where
 * only the operationId is known, that is the name eve gives it unless another took it first.
 */
export function settingNames(protocol: ConnectorProtocol, { name, eveName }: PolicyTool): string[] {
  return protocol === "openapi" ? [name, eveName ?? openApiToolName(name)] : [name];
}

/** What a new tool asks for on top of its own mode, unless new tools are treated as any other. */
const FOR_NEW_TOOLS: ApprovalMode = "writes";

/**
 * What a connector's settings say of each of its tools: the one place that is decided. It answers the same
 * for the admin's own settings as for those listAvailableConnectors returns, unless eve's name for an
 * operation is another reviewed one's own: then the returned ones may ask more often. `operations`: all of an
 * OpenAPI connector's, where they are known.
 */
export function toolPolicy(
  settings: ToolSettings,
  operations?: PolicyTool[],
): (tool: PolicyTool | undefined) => ToolVerdict {
  const { protocol, approval, reviewedTools, newTools } = settings;
  const { allow, block = [] } = settings.toolFilter ?? {};
  const reviewed = reviewedTools && new Set(reviewedTools);
  const ids = operations && new Set(operations.map((operation) => operation.name));
  const perTool = approval.perTool ?? {};
  const limited = allow !== undefined || settings.toolFilter?.block !== undefined || newTools === "block";
  const modeOf = (mode: ApprovalMode, isNew: boolean) =>
    isNew && newTools !== "allow" ? strictestApproval(mode, FOR_NEW_TOOLS) : mode;
  return (tool) => {
    if (!tool) {
      const mode = modeOf(approval.default, reviewed !== undefined);
      return { approval: settleApproval(mode, false), allowed: !limited, blocked: false, isNew: false };
    }
    const isNew = reviewed !== undefined && !reviewed.has(tool.name);
    const names = settingNames(protocol, tool);
    const modes = names.filter((name) => Object.hasOwn(perTool, name)).map((name) => perTool[name]!);
    // eve's name for an operation can be another's operationId. Unless it's known not to be, a mode under it
    // only makes approval stricter.
    const ownName = ids && tool.eveName && !ids.has(tool.eveName);
    if (modes.length === 0 || !(ownName || Object.hasOwn(perTool, tool.name))) modes.push(approval.default);
    const blocked = (isNew && newTools === "block") || names.some((name) => block.includes(name));
    // A name eve would only probably give it is enough to block it, not to allow it.
    const known = tool.eveName === undefined ? [tool.name] : names;
    return {
      approval: settleApproval(modeOf(strictestApproval(...modes), isNew), tool.readOnly === true),
      allowed: !blocked && (allow === undefined || known.some((name) => allow.includes(name))),
      blocked,
      isNew,
    };
  };
}

/**
 * The connector's filter and approval with `newTools` worked in, so that a caller that enforces those two by
 * name enforces it as well. The admin's own settings stay as they are on the connector.
 */
export function toolRules(def: ToolSettings): Pick<ToolSettings, "toolFilter" | "approval"> {
  const { protocol, toolFilter, approval, reviewedTools, newTools } = def;
  const filter = toolFilter ? { toolFilter } : {};
  if (!reviewedTools || newTools === "allow") return { ...filter, approval };
  if (newTools === "block") {
    const policy = toolPolicy(def);
    const kept = reviewedTools.filter((name) => !policy({ name }).blocked);
    // The admin's own allow list, less what isn't reviewed: another name for the same operation could be a
    // second operation's too.
    const names = new Set(kept.flatMap((name) => settingNames(protocol, { name })));
    const allow = toolFilter?.allow ? toolFilter.allow.filter((name) => names.has(name)) : kept;
    return { toolFilter: { ...toolFilter, allow }, approval };
  }
  const reviewed = new Set(reviewedTools.flatMap((name) => settingNames(protocol, { name })));
  const perTool = approval.perTool ?? {};
  // A reviewed tool keeps the default by name, unless its mode is set under eve's name for it, and that
  // isn't another reviewed tool's own name.
  const byDefault = reviewedTools.filter(
    (name) =>
      !settingNames(protocol, { name }).some(
        (other) => Object.hasOwn(perTool, other) && !reviewedTools.includes(other),
      ),
  );
  const names = new Set([...byDefault, ...Object.keys(perTool)]);
  return {
    ...filter,
    approval: {
      default: strictestApproval(approval.default, FOR_NEW_TOOLS),
      perTool: Object.fromEntries(
        [...names].map((name) => {
          const mode = approvalModeOf(approval, name);
          return [name, reviewed.has(name) ? mode : strictestApproval(mode, FOR_NEW_TOOLS)];
        }),
      ),
    },
  };
}

/** Refuses a stored row whose tool rules this version can't read (a newer one wrote it, say). */
export function checkStoredRules(def: ConnectorFields): void {
  const { toolFilter, approval, reviewedTools, newTools } = def as unknown as Record<string, unknown>;
  const optional = (value: unknown, check: (value: unknown) => boolean) =>
    value === undefined || check(value);
  const names = (value: unknown) => Array.isArray(value) && value.every((name) => typeof name === "string");
  const readable =
    isRecord(approval) &&
    optional(approval.perTool, isRecord) &&
    optional(toolFilter, (f) => isRecord(f) && optional(f.allow, names) && optional(f.block, names)) &&
    optional(reviewedTools, names) &&
    optional(newTools, (mode) => NEW_TOOLS.has(mode) && reviewedTools !== undefined);
  if (!readable) {
    throw bad(
      `Connector "${def.slug}": this version can't read its toolFilter, approval, reviewedTools or newTools. Save it again.`,
    );
  }
}

/** A read of a connector: everything but the secret. */
export function connectorInfo(
  def: ConnectorDefinition,
  problem: string | undefined,
  providerSource?: CatalogSource,
): ConnectorInfo {
  const { clientSecret, privateKey, secretConfig: _sealed, ...rest } = def;
  return {
    ...structuredClone(rest),
    hasClientSecret: clientSecret !== null,
    hasPrivateKey: privateKey !== undefined && privateKey !== null,
    active: problem === undefined,
    ...(problem !== undefined ? { problem } : {}),
    ...(providerSource !== undefined ? { providerSource } : {}),
  };
}

/**
 * The largest JSON a legitimate connector input can be, in bytes, for the service's body limit.
 * Free text counts 3 bytes per character (UTF-8 of a UTF-16 unit); ASCII fields count '"', which
 * JSON escapes to 2 bytes.
 */
export function largestConnectorInput(): Required<ConnectorInput> {
  const L = CONNECTOR_LIMITS;
  const quoted = (n: number) => '"'.repeat(n);
  const names = (n: number) => Array.from({ length: n }, (_, i) => `${i}`.padEnd(L.toolName, "x"));
  return {
    slug: "x".repeat(63),
    name: "€".repeat(L.name),
    description: "€".repeat(L.description),
    protocol: "openapi",
    url: quoted(L.url),
    specUrl: quoted(L.url),
    provider: "x".repeat(L.provider),
    mcpAuth: {
      type: "key",
      headers: Array.from({ length: L.keyHeaders }, () => ({
        name: "x".repeat(L.headerName),
        prefix: quoted(L.keyPrefix),
        title: "€".repeat(L.name),
      })),
    },
    authMode: "user",
    clientId: quoted(L.clientCredential),
    authorizationServer: quoted(L.url),
    clientSecret: quoted(L.clientCredential),
    // One-character scopes are the most array overhead the joined bound allows.
    scopes: Array.from({ length: Math.ceil(L.scopesJoined / 2) }, () => "x"),
    toolFilter: { allow: names(L.toolNames), block: names(L.toolNames) },
    approval: {
      default: "always",
      perTool: Object.fromEntries(names(L.toolNames).map((name) => [name, "always"])),
    },
    reviewedTools: names(L.toolNames),
    newTools: "allow",
    dmOnly: false,
    allowedGroups: Array.from({ length: L.groups }, () => quoted(L.groupName)),
    ownerScope: "user",
    owner: { type: "agent", id: quoted(L.principalId) },
    identity: {
      emailDomains: Array.from({ length: L.domains }, () => "x".repeat(L.domain)),
      hostedDomains: Array.from({ length: L.domains }, () => "x".repeat(L.domain)),
      matchEmail: false,
    },
    exactScopes: false,
    connectionConfig: Object.fromEntries(
      Array.from({ length: L.configKeys }, (_, i) => [
        `${i}`.padEnd(L.configKey, "x"),
        quoted(L.configValue),
      ]),
    ),
    // PEM line breaks are escaped as \n, two bytes each: count every character as a newline.
    privateKey: "\n".repeat(L.privateKey),
    appId: "9".repeat(L.appId),
    permissions: Object.fromEntries(
      Array.from({ length: L.permissions }, (_, i) => [`${i}`.padEnd(L.toolName, "x"), "admin"]),
    ),
    allRepositories: false,
    slackTeamId: `T${"X".repeat(L.slackTeamId - 1)}`,
  };
}
