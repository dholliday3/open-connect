import {
  CONNECTOR_LIMITS,
  FORM_MODES,
  largestConnectorInput,
  type OpenConnect,
} from "@dholliday3/open-connect";
import type { ServiceConfig } from "./config.ts";

// Every number here is derived in docs/design.md §7, "Request size limits".

/** The secret in a connect link and in a connect form: core's randomToken(), 32 bytes as base64url. */
export const FLOW_TOKEN_CHARS = Buffer.alloc(32).toString("base64url").length;
/** OpenID Connect Core 1.0 §2: a `sub` is at most 255 ASCII characters. */
export const PRINCIPAL_ID_MAX = 255;
/** RFC 9110 §4.1: senders and recipients should support URIs of at least 8000 octets. */
export const RETURN_TO_MAX = 8000;
export const REQUEST_URL_MAX = RETURN_TO_MAX;
/** GitHub's REST docs for creating an installation access token: "Up to 500 repositories can be listed in this manner." */
export const GITHUB_REPOSITORIES_MAX = 500;
/**
 * GitHub documents no maximum repository name length; 100 is the limit GitHub enforces in practice, as
 * recorded by the community-maintained github.com/dead-claudia/github-limits. Not from GitHub's own docs.
 */
export const GITHUB_REPOSITORY_NAME_MAX = 100;
/**
 * Node's http.maxHeaderSize default, 16 KiB: the most Node accepts in received headers. A credential goes out
 * to a provider in a header, so this is Node's limit rather than the provider's; it serves as a generous cap.
 */
export const CREDENTIAL_VALUE_MAX = 16 * 1024;

const longest = (names: string[]): string => names.reduce((a, b) => (b.length > a.length ? b : a), "");

/** A connector's slug: CONNECTOR_SLUG allows 63 characters. */
export const CONNECTOR_SLUG_MAX = 63;
/** The largest revision a client can send and JSON can carry exactly: Number.MAX_SAFE_INTEGER. */
const REVISION_MAX = Number.MAX_SAFE_INTEGER;

/**
 * The largest legitimate /v1 body, in bytes: every field of /v1/token, /v1/connect-url,
 * /v1/tools/list, /v1/connectors/available, /v1/connectors/probe and /v1/connectors/:slug/tools at
 * its largest, as @dholliday3/open-connect/client sends it
 * (compact JSON). A self-serve connector can be any slug and hold any scopes within
 * CONNECTOR_LIMITS, so those bound its connection, tool and scopes.
 */
export function jsonBodyLimit(
  config: Pick<ServiceConfig, "connections" | "tools">,
  connect: OpenConnect,
): number {
  const connections = Object.keys(config.connections);
  const scopes = new Set<string>();
  for (const name of connections) {
    for (const scope of connect.engine.providerFor(name).default_scopes ?? []) scopes.add(scope);
    for (const scope of config.connections[name]?.scopes ?? []) scopes.add(scope);
  }
  for (const tool of Object.values(config.tools ?? {}))
    for (const scope of tool.scopes ?? []) scopes.add(scope);
  // A GitHub narrowing must sit within one tool's declared permissions, so all of them together bound it.
  const permissions: Record<string, string> = {};
  for (const tool of Object.values(config.tools ?? {}))
    for (const name of Object.keys(tool.permissions ?? {})) permissions[name] = "admin";
  // One-character scopes are the most array overhead the joined bound allows.
  const connectorScopes = Array.from({ length: Math.ceil(CONNECTOR_LIMITS.scopesJoined / 2) }, () => "x");
  const staticScopes = [...scopes];
  const largest = {
    connection: longest([...connections, "x".repeat(CONNECTOR_SLUG_MAX)]),
    // An ASCII control character becomes a six-byte \u escape in JSON, the most an ASCII character grows.
    principal: { type: "agent", id: "\u0001".repeat(PRINCIPAL_ID_MAX) },
    // The probe's: its actor, the URL (any string may arrive) and ownerScope.
    actor: { type: "agent", id: "\u0001".repeat(PRINCIPAL_ID_MAX) },
    url: "\u0001".repeat(CONNECTOR_LIMITS.url),
    ownerScope: "user",
    tool: longest([...Object.keys(config.tools ?? {}), "x".repeat(CONNECTOR_SLUG_MAX)]),
    // Any string may arrive as remoteTool (only the filter's names pass), so count control characters.
    remoteTool: "\u0001".repeat(CONNECTOR_LIMITS.toolName),
    repositories: Array.from({ length: GITHUB_REPOSITORIES_MAX }, () =>
      "x".repeat(GITHUB_REPOSITORY_NAME_MAX),
    ),
    permissions,
    // A token the provider turned down: it went out in a request header, so printable and within Node's limit.
    rejectedToken: "x".repeat(CREDENTIAL_VALUE_MAX),
    returnTo: "x".repeat(RETURN_TO_MAX),
    // The call an OAuth 1.0a signature is asked for. Its form has no bound of its own: it fits in what the rest leaves.
    request: { method: "OPTIONS", url: "x".repeat(REQUEST_URL_MAX), form: {} },
    scopes:
      Buffer.byteLength(JSON.stringify(staticScopes)) > Buffer.byteLength(JSON.stringify(connectorScopes))
        ? staticScopes
        : connectorScopes,
  };
  return Buffer.byteLength(JSON.stringify(largest));
}

/** The largest legitimate PUT /v1/connectors/:slug body: the largest connector, its actor and a revision. */
export function adminBodyLimit(): number {
  return Buffer.byteLength(
    JSON.stringify({
      actor: { type: "agent", id: "\u0001".repeat(PRINCIPAL_ID_MAX) },
      connector: largestConnectorInput(),
      expectedRevision: REVISION_MAX,
    }),
  );
}

/**
 * The largest legitimate /connect body, in bytes: the Continue form (`session`) or the credentials
 * form (`form` and one `field.<name>` per credential field), URL-encoded as our pages post them.
 * A percent-encoded byte takes 3. A self-serve connector can name any provider in the catalog, so the
 * largest form there bounds it; a connection in the config can have more fields through its overrides.
 */
export function formBodyLimit(config: Pick<ServiceConfig, "connections">, { engine }: OpenConnect): number {
  let limit = "session=".length + FLOW_TOKEN_CHARS;
  const count = (fields: { name: string }[]) => {
    let size = "form=".length + FLOW_TOKEN_CHARS;
    for (const field of fields)
      size += `&${encodeURIComponent(`field.${field.name}`)}=`.length + 3 * CREDENTIAL_VALUE_MAX;
    limit = Math.max(limit, size);
  };
  for (const name of engine.providerNames()) count(engine.providerFormFields(name));
  for (const name of Object.keys(config.connections)) {
    if (FORM_MODES.has(engine.providerFor(name).auth_mode)) count(engine.formFieldsFor(name));
  }
  return limit;
}
