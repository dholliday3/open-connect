import { createHmac, randomBytes } from "node:crypto";
import { isRefusal, OpenConnectError } from "./errors.js";
import { PROVIDER_TIMEOUT_MS, ProviderCallError } from "./provider-http.js";

/** The OAuth 1.0a signature methods open-connect signs with (RFC 5849 §3.4). */
export type OAuth1Method = "HMAC-SHA1" | "HMAC-SHA256";

/** RFC 5849 §3.6: percent-encode everything but the unreserved characters. */
export function percentEncode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export interface OAuth1Request {
  method: string;
  url: string;
  /** Form-encoded body parameters, which RFC 5849 §3.4.1.3.1 puts in the signature base string. */
  form?: Record<string, string>;
}

export interface OAuth1Keys {
  consumerKey: string;
  consumerSecret: string;
  token?: string;
  tokenSecret?: string;
  method: OAuth1Method;
  /** Extra `oauth_*` protocol parameters, such as oauth_callback or oauth_verifier. */
  extra?: Record<string, string>;
  /** RFC 5849 §3.5.1: a realm, which is not signed. */
  realm?: string;
}

/** RFC 5849 §3.4.1.2: scheme and host lowercased, the default port dropped, no query. */
function baseUri(url: URL): string {
  const port =
    url.port === "" ||
    (url.protocol === "https:" && url.port === "443") ||
    (url.protocol === "http:" && url.port === "80")
      ? ""
      : `:${url.port}`;
  return `${url.protocol.toLowerCase()}//${url.hostname.toLowerCase()}${port}${url.pathname}`;
}

/**
 * The Authorization header for one request (RFC 5849 §3.5.1). A fresh nonce and timestamp each time,
 * so a header is only good for the request it was made for.
 */
export function oauth1Header(
  request: OAuth1Request,
  keys: OAuth1Keys,
  at: number,
  nonce = randomBytes(16).toString("hex"),
): string {
  const protocol: Record<string, string> = {
    oauth_consumer_key: keys.consumerKey,
    oauth_nonce: nonce,
    oauth_signature_method: keys.method,
    oauth_timestamp: String(Math.floor(at / 1000)),
    oauth_version: "1.0",
    ...(keys.token !== undefined ? { oauth_token: keys.token } : {}),
    ...keys.extra,
  };
  const key = `${percentEncode(keys.consumerSecret)}&${percentEncode(keys.tokenSecret ?? "")}`;
  const url = new URL(request.url);
  const pairs: [string, string][] = [
    ...Object.entries(protocol),
    ...[...url.searchParams.entries()],
    ...Object.entries(request.form ?? {}),
  ].map(([name, value]) => [percentEncode(name), percentEncode(value)]);
  pairs.sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0));
  const normalized = pairs.map(([name, value]) => `${name}=${value}`).join("&");
  const base = [request.method.toUpperCase(), baseUri(url), normalized].map(percentEncode).join("&");
  const signature = createHmac(keys.method === "HMAC-SHA256" ? "sha256" : "sha1", key)
    .update(base)
    .digest("base64");
  const fields = Object.entries({ ...protocol, oauth_signature: signature }).map(
    ([name, value]) => `${percentEncode(name)}="${percentEncode(value)}"`,
  );
  if (keys.realm !== undefined) fields.unshift(`realm="${percentEncode(keys.realm)}"`);
  return `OAuth ${fields.join(", ")}`;
}

/**
 * Calls an OAuth 1.0a token endpoint (request token or access token) and reads its form-encoded
 * answer. Errors carry the status only, never the body.
 */
export async function oauth1TokenCall(
  fetchImpl: typeof fetch,
  url: string,
  keys: OAuth1Keys,
  form: Record<string, string>,
  at: number,
): Promise<Record<string, string>> {
  const authorization = oauth1Header({ method: "POST", url, form }, keys, at);
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: {
        authorization,
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/x-www-form-urlencoded, application/json",
      },
      body: new URLSearchParams(form).toString(),
      redirect: "manual",
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
  } catch (error) {
    if (isRefusal(error)) throw error;
    throw new ProviderCallError(0, undefined);
  }
  const text = await response.text().catch(() => "");
  if (!response.ok) throw new ProviderCallError(response.status, undefined);
  let parsed: Record<string, string>;
  try {
    const json = JSON.parse(text) as unknown;
    parsed =
      json && typeof json === "object" && !Array.isArray(json)
        ? Object.fromEntries(
            Object.entries(json).flatMap(([name, value]) =>
              typeof value === "string" || typeof value === "number" ? [[name, String(value)]] : [],
            ),
          )
        : {};
  } catch {
    parsed = Object.fromEntries(new URLSearchParams(text));
  }
  return parsed;
}

/**
 * The catalog's signature_method, or a config_error naming it. PLAINTEXT is refused: it puts the client
 * secret and token secret in every request's header, and token() hands that header to the caller.
 */
export function oauth1Method(provider: string, value: unknown): OAuth1Method {
  if (value === "HMAC-SHA1" || value === "HMAC-SHA256") return value;
  if (value === "PLAINTEXT") {
    throw new OpenConnectError(
      "config_error",
      `Provider "${provider}" signs with PLAINTEXT, which puts the client secret and token secret in every request's header, and open-connect never hands those to a caller. If the provider takes HMAC-SHA1, set overrides.signature_method to "HMAC-SHA1".`,
    );
  }
  throw new OpenConnectError(
    "config_error",
    `Provider "${provider}" field signature_method is ${typeof value === "string" ? value.slice(0, 32) : "missing"}; open-connect signs OAuth 1.0a requests with HMAC-SHA1 or HMAC-SHA256.`,
  );
}
