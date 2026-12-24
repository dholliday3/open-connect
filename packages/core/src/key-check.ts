import type { KeyVerification } from "./catalog.js";
import { fillTemplate, fillUrl, type TemplateVars } from "./template.js";

/** Our choice: a person waits on the form while this runs, so it gives up sooner than a token call does. */
export const KEY_CHECK_TIMEOUT_MS = 10_000;

/**
 * What a check request said about a typed key. `refused`: the provider answered 401, or 403 as it does
 * for a made-up key. `unknown`: anything that doesn't say either way (a timeout, a 500, a 404), with why;
 * `why` is ours and holds no URL, header or answer.
 */
export type KeyCheck =
  { result: "accepted" } | { result: "refused" | "unknown"; status: number; why: string };

/** One catalog check request, filled in; undefined when a template needs a value open-connect doesn't hold. */
function checkRequests(
  verification: KeyVerification,
  baseUrl: string,
  vars: TemplateVars,
  headers: Record<string, string>,
): { url: string; init: RequestInit }[] | undefined {
  try {
    const base = verification.base_url_override
      ? fillUrl(verification.base_url_override, vars, "proxy.verification.base_url_override")
      : baseUrl;
    const extra: Record<string, string> = {};
    for (const [name, value] of Object.entries(verification.headers ?? {})) {
      extra[name.toLowerCase()] = fillTemplate(value, vars, `proxy.verification.headers.${name}`);
    }
    const data =
      verification.data === undefined
        ? undefined
        : fillTemplate(JSON.stringify(verification.data), {}, "proxy.verification.data");
    return verification.endpoints.map((endpoint) => ({
      url: fillUrl(
        `${base.replace(/\/+$/, "")}/${endpoint.replace(/^\/+/, "")}`,
        vars,
        "proxy.verification.endpoints",
      ),
      init: {
        method: verification.method ?? "GET",
        // The credential's own headers last: a check never replaces them.
        headers: {
          ...extra,
          ...(data !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        ...(data !== undefined ? { body: data } : {}),
        signal: AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS),
      },
    }));
  } catch {
    return undefined;
  }
}

/**
 * Asks the provider whether a typed key is good, with the request its catalog entry declares
 * (`proxy.verification`), through a guarded fetch: any endpoint that answers 2xx accepts it. Undefined
 * when there is nothing to ask. `madeUp` are the same headers around a key that can't be right: a
 * provider that answers it 401 and this key 403 knows the key, which only lacks a permission.
 */
export async function checkKey(
  fetchFn: typeof fetch,
  verification: KeyVerification | undefined,
  baseUrl: string | undefined,
  vars: TemplateVars,
  headers: Record<string, string>,
  madeUp: Record<string, string>,
): Promise<KeyCheck | undefined> {
  if (!verification?.endpoints?.length || baseUrl === undefined) return undefined;
  const requests = checkRequests(verification, baseUrl, vars, headers);
  if (!requests) return undefined;
  /** The answer's status, or 0 for none. Its body is never read: it can hold more keys. */
  const ask = async (url: string, init: RequestInit): Promise<number> => {
    try {
      const response = await fetchFn(url, init);
      await response.body?.cancel().catch(() => undefined);
      return response.status;
    } catch {
      return 0;
    }
  };
  let refused: number | undefined;
  let unknown: number | undefined;
  for (const { url, init } of requests) {
    const status = await ask(url, init);
    if (status >= 200 && status < 300) return { result: "accepted" };
    if (status === 401) refused = status;
    else if (status === 403) {
      const control = await ask(url, {
        ...init,
        headers: { ...(init.headers as Record<string, string>), ...madeUp },
        signal: AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS),
      });
      if (control === 401) return { result: "accepted" };
      if (control === 403) refused = status;
      else unknown = status;
    } else unknown = status;
  }
  if (unknown !== undefined || refused === undefined) {
    const status = unknown ?? 0;
    return {
      result: "unknown",
      status,
      why: status === 0 ? "the check request got no answer" : `the check request got HTTP ${status}`,
    };
  }
  return { result: "refused", status: refused, why: `HTTP ${refused}` };
}
