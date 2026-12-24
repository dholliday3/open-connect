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

/**
 * One answer to a check: `ok` when it did what was asked, which an MCP server's 200 alone doesn't say (its
 * body can hold an error). `status` 0 is no answer.
 */
export interface CheckAnswer {
  ok: boolean;
  status: number;
}

/**
 * What one answer to a check request says of the key. A 403 alone doesn't say: `control` asks the same
 * with a made-up key, and a provider that answers that one 401 knows this key, which only lacks a
 * permission.
 */
export async function judgeKey(
  { ok, status }: CheckAnswer,
  control: () => Promise<CheckAnswer>,
  what: string,
): Promise<KeyCheck> {
  if (ok) return { result: "accepted" };
  if (status === 401) return { result: "refused", status, why: `HTTP ${status}` };
  if (status === 403) {
    const other = (await control()).status;
    if (other === 401) return { result: "accepted" };
    if (other === 403) return { result: "refused", status, why: `HTTP ${status}` };
  }
  return { result: "unknown", status, why: `${what} got ${status === 0 ? "no answer" : `HTTP ${status}`}` };
}

/** One catalog check request, filled in; undefined when a template needs a value open-connect doesn't hold. */
function checkRequests(
  verification: KeyVerification,
  baseUrl: string,
  vars: TemplateVars,
  headers: Record<string, string>,
  signal: AbortSignal,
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
        signal,
      },
    }));
  } catch {
    return undefined;
  }
}

/**
 * Asks the provider whether a typed key is good, with the request its catalog entry declares
 * (`proxy.verification`), through a guarded fetch: any endpoint that answers 2xx accepts it. Undefined
 * when there is nothing to ask. `madeUp` are the same headers around a key that can't be right (see
 * judgeKey); `signal` ends the whole check.
 */
export async function checkKey(
  fetchFn: typeof fetch,
  verification: KeyVerification | undefined,
  baseUrl: string | undefined,
  vars: TemplateVars,
  headers: Record<string, string>,
  madeUp: Record<string, string>,
  signal: AbortSignal,
): Promise<KeyCheck | undefined> {
  if (!verification?.endpoints?.length || baseUrl === undefined) return undefined;
  const requests = checkRequests(verification, baseUrl, vars, headers, signal);
  if (!requests) return undefined;
  /** Only the status: the answer's body is never read, since it can hold more keys. */
  const ask = async (url: string, init: RequestInit): Promise<CheckAnswer> => {
    try {
      const response = await fetchFn(url, init);
      await response.body?.cancel().catch(() => undefined);
      return { ok: response.ok, status: response.status };
    } catch {
      return { ok: false, status: 0 };
    }
  };
  const answers: KeyCheck[] = [];
  for (const { url, init } of requests) {
    const answer = await judgeKey(
      await ask(url, init),
      () => ask(url, { ...init, headers: { ...(init.headers as Record<string, string>), ...madeUp } }),
      "the check request",
    );
    if (answer.result === "accepted") return answer;
    answers.push(answer);
  }
  // Refused only when nothing else was said: one endpoint that couldn't be asked might have accepted it.
  return answers.find((answer) => answer.result === "unknown") ?? answers[0];
}
