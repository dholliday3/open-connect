import { FORM_MODES, type OpenConnect } from "@open-connect/core";
import type { ServiceConfig } from "./config.ts";

// Every number here is derived in docs/design.md §7, "Request size limits".

/** The secret in a connect link and in a connect form: core's randomToken(), 32 bytes as base64url. */
export const FLOW_TOKEN_CHARS = Buffer.alloc(32).toString("base64url").length;
/** OpenID Connect Core 1.0 §2: a `sub` is at most 255 ASCII characters. */
export const PRINCIPAL_ID_MAX = 255;
/** RFC 9110 §4.1: senders and recipients should support URIs of at least 8000 octets. */
export const RETURN_TO_MAX = 8000;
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

/**
 * The largest legitimate /v1 body, in bytes: every field of /v1/token, /v1/connect-url and
 * /v1/tools/list at its largest, as @open-connect/client sends it (compact JSON).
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
  const largest = {
    connection: longest(connections),
    // An ASCII control character becomes a six-byte \u escape in JSON, the most an ASCII character grows.
    principal: { type: "agent", id: "\u0001".repeat(PRINCIPAL_ID_MAX) },
    tool: longest(Object.keys(config.tools ?? {})),
    repositories: Array.from({ length: GITHUB_REPOSITORIES_MAX }, () =>
      "x".repeat(GITHUB_REPOSITORY_NAME_MAX),
    ),
    permissions,
    returnTo: "x".repeat(RETURN_TO_MAX),
    scopes: [...scopes],
  };
  return Buffer.byteLength(JSON.stringify(largest));
}

/**
 * The largest legitimate /connect body, in bytes: the Continue form (`session`) or the credentials
 * form (`form` and one `field.<name>` per credential field), URL-encoded as our pages post them.
 * A percent-encoded byte takes 3.
 */
export function formBodyLimit(config: Pick<ServiceConfig, "connections">, connect: OpenConnect): number {
  const start = "session=".length + FLOW_TOKEN_CHARS;
  let form = 0;
  for (const name of Object.keys(config.connections)) {
    if (!FORM_MODES.has(connect.engine.providerFor(name).auth_mode)) continue;
    let size = "form=".length + FLOW_TOKEN_CHARS;
    for (const field of connect.engine.formFieldsFor(name)) {
      size += `&${encodeURIComponent(`field.${field.name}`)}=`.length + 3 * CREDENTIAL_VALUE_MAX;
    }
    form = Math.max(form, size);
  }
  return Math.max(start, form);
}
