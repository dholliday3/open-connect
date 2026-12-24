import type { ResolvedProvider } from "./catalog.js";
import { isRefusal, OpenConnectError } from "./errors.js";
import { fillRecord, type TemplateVars } from "./template.js";

/** A failed call to a provider. Holds only the status and the OAuth error code, never the body. */
export class ProviderCallError extends Error {
  constructor(
    readonly status: number,
    readonly errorCode: string | undefined,
  ) {
    const said = errorCode ? ` (${errorCode})` : status >= 200 && status < 300 ? " with an error" : "";
    super(`The provider answered ${status}${said}.`);
    this.name = "ProviderCallError";
  }
}

// RFC 6749 §2.3.1: the client id and secret are form-encoded before Basic encoding.
function formEncode(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice(2);
}

/** Every call to a provider times out (design §4, "Provider calls"). */
export const PROVIDER_TIMEOUT_MS = 30_000;

export interface ClientSecrets {
  clientId?: string | undefined;
  clientSecret?: string | undefined;
}

const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

function parseBody(text: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
      return parsed as Record<string, unknown>;
  } catch {
    // Some providers (GitHub without an Accept header) answer form-encoded.
  }
  return Object.fromEntries(new URLSearchParams(text));
}

function errorCode(body: Record<string, unknown>): string | undefined {
  const code = body.error;
  return typeof code === "string" && ERROR_CODE.test(code) ? code : undefined;
}

/**
 * Posts to a provider's token endpoint, applying the catalog's client authentication and body format.
 * Errors carry the status and the OAuth `error` code only.
 */
export async function postTokenEndpoint(
  fetchImpl: typeof fetch,
  provider: ResolvedProvider,
  url: string,
  params: Record<string, string>,
  client: ClientSecrets,
  vars: TemplateVars,
): Promise<Record<string, unknown>> {
  if (provider.body_format === "xml") {
    throw new OpenConnectError(
      "config_error",
      `Provider "${provider.name}" sends XML to its token endpoint, which open-connect doesn't support.`,
    );
  }
  const method = provider.token_request_auth_method;
  if (method === "custom" || method === "private_key_jwt") {
    throw new OpenConnectError(
      "config_error",
      `Provider "${provider.name}" authenticates the client with ${method}, which open-connect doesn't support.`,
    );
  }
  const body: Record<string, string> = { ...params };
  const headers: Record<string, string> = {
    accept: "application/json",
    ...fillRecord(provider.token_headers, vars, `Provider "${provider.name}" field token_headers`),
  };
  // `authorization_method: header` and `token_request_auth_method: basic` both send the client in a Basic header (RFC 6749 §2.3.1).
  const basic = provider.token_request_auth_method === "basic" || provider.authorization_method === "header";
  if (basic && client.clientId) {
    const pair = `${formEncode(client.clientId)}:${formEncode(client.clientSecret ?? "")}`;
    headers.authorization = `Basic ${Buffer.from(pair).toString("base64")}`;
  } else {
    if (client.clientId && body.client_id === undefined) body.client_id = client.clientId;
    if (
      client.clientSecret &&
      provider.token_request_auth_method !== "none" &&
      body.client_secret === undefined
    ) {
      body.client_secret = client.clientSecret;
    }
  }
  let target = url;
  let payload: string | undefined;
  if (provider.body_format === "json") {
    headers["content-type"] ??= "application/json";
    payload = JSON.stringify(body);
  } else if (provider.body_format === "query") {
    const withQuery = new URL(url);
    for (const [key, value] of Object.entries(body)) withQuery.searchParams.set(key, value);
    target = withQuery.toString();
  } else {
    headers["content-type"] ??= "application/x-www-form-urlencoded";
    payload = new URLSearchParams(body).toString();
  }
  let response: Response;
  try {
    response = await fetchImpl(target, {
      method: "POST",
      headers,
      body: payload ?? null,
      redirect: "manual",
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
  } catch (error) {
    // The guarded fetch refusing an address (a connector's) is its own answer, not a provider failure.
    if (isRefusal(error)) throw error;
    throw new ProviderCallError(0, undefined);
  }
  const text = await response.text().catch(() => undefined);
  // An answer cut off before its end is no answer; a failure keeps its status.
  if (text === undefined && response.ok) throw new ProviderCallError(0, undefined);
  const parsed = parseBody(text ?? "");
  // Slack answers 200 with `ok: false` for a failed exchange.
  if (!response.ok || parsed.ok === false) throw new ProviderCallError(response.status, errorCode(parsed));
  // GitHub, for one, answers 200 with an `error` and no token. Some answer a token beside an empty `error`.
  if (typeof parsed.error === "string" && parsed.error !== "" && !parseTokenResponse(provider, parsed, 0)) {
    throw new ProviderCallError(response.status, errorCode(parsed));
  }
  return parsed;
}

export function readPath(source: unknown, path: string): unknown {
  let value = source;
  for (const part of path.split(".")) {
    if (value === null || typeof value !== "object" || !Object.hasOwn(value, part)) return undefined;
    value = (value as Record<string, unknown>)[part];
  }
  return value;
}

export interface ParsedTokens {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number | null;
  scopes?: string[];
  /** Catalog metadata that is safe to list. */
  metadata: Record<string, unknown>;
  /** Catalog metadata that is itself a credential; stored only inside the sealed secret. */
  secretMetadata: Record<string, unknown>;
}

/**
 * token_response_metadata keys whose values work as credentials, so they are sealed with the token.
 * Checked against every key in the pinned catalog: the rest are ids, names and API base URLs.
 * - incoming_webhook.url: Slack says "Your webhook URL contains a secret" (docs.slack.dev/messaging/sending-messages-using-incoming-webhooks).
 * - id_token: an OpenID Connect ID token is a signed bearer assertion of the user's identity.
 */
export const SECRET_METADATA: ReadonlySet<string> = new Set(["incoming_webhook.url", "id_token"]);

/** Reads the catalog's token_response_metadata paths from a token response, split into listable and sealed. */
export function readMetadata(
  provider: ResolvedProvider,
  body: Record<string, unknown>,
): { metadata: Record<string, unknown>; secretMetadata: Record<string, unknown> } {
  const metadata: Record<string, unknown> = {};
  const secretMetadata: Record<string, unknown> = {};
  for (const path of provider.token_response_metadata ?? []) {
    const value = readPath(body, path);
    if (value === undefined) continue;
    if (SECRET_METADATA.has(path)) secretMetadata[path] = value;
    else metadata[path] = value;
  }
  return { metadata, secretMetadata };
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

function expiryFrom(provider: ResolvedProvider, body: Record<string, unknown>, now: number): number | null {
  const field = provider.token_response?.token_expiration ?? "expires_in";
  const raw = readPath(body, field);
  if (provider.token_response?.token_expiration_strategy === "expireAt") {
    const at = typeof raw === "number" ? raw * 1000 : Date.parse(String(raw));
    return Number.isFinite(at) ? at : null;
  }
  const seconds = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : Number.NaN;
  const unit = provider.expires_in_unit === "milliseconds" ? 1 : 1000;
  if (Number.isFinite(seconds) && seconds > 0) return now + seconds * unit;
  // Some catalog entries give a fixed lifetime instead of an expires_in.
  return provider.token_expires_in_ms ? now + provider.token_expires_in_ms : null;
}

/**
 * Reads a token answer's `scope`. RFC 6749 §3.3 makes it space-delimited, so split on whitespace first,
 * then on the catalog separator, since some providers answer with theirs (Slack uses commas).
 * Linear apps made before Dec 2023 get an array.
 */
export function splitScopes(value: unknown, separator: string | undefined): string[] | undefined {
  const parts = Array.isArray(value) && value.every((item) => typeof item === "string") ? value : undefined;
  if (typeof value !== "string" && !parts) return undefined;
  return (parts ?? [value as string])
    .flatMap((part) => part.split(/\s+/))
    .flatMap((part) => (separator ? part.split(separator) : part.split(",")))
    .map((scope) => scope.trim())
    .filter((scope) => scope !== "");
}

/** Reads a token response with the catalog's token_response, alternate path and metadata fields. */
export function parseTokenResponse(
  provider: ResolvedProvider,
  body: Record<string, unknown>,
  now: number,
): ParsedTokens | null {
  const tokenField = provider.token_response?.token ?? "access_token";
  let source = body;
  if (!asString(readPath(body, tokenField)) && provider.alternate_access_token_response_path) {
    const alternate = readPath(body, provider.alternate_access_token_response_path);
    if (alternate && typeof alternate === "object") source = alternate as Record<string, unknown>;
  }
  const accessToken = asString(readPath(source, tokenField));
  if (!accessToken) return null;
  const { metadata, secretMetadata } = readMetadata(provider, body);
  const refreshToken = asString(readPath(source, provider.token_response?.refresh_token ?? "refresh_token"));
  // HubSpot reports a `scopes` array instead of a `scope` string.
  const listed = source.scopes ?? body.scopes;
  const scopes =
    splitScopes(source.scope ?? body.scope, provider.scope_separator) ??
    (Array.isArray(listed) && listed.every((item) => typeof item === "string") ? listed : undefined);
  return {
    accessToken,
    expiresAt: expiryFrom(provider, source, now),
    metadata,
    secretMetadata,
    ...(refreshToken ? { refreshToken } : {}),
    ...(scopes ? { scopes } : {}),
  };
}
