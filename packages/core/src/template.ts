import { OpenConnectError } from "./errors.js";

const PLACEHOLDER = /\$\{([^}]+)\}/g;

export type TemplateVars = Record<string, unknown>;

/** Checks a value before it goes into a template. Return an error message to refuse it. */
export type ValueCheck = (path: string, value: string) => string | undefined;

function lookup(vars: TemplateVars, path: string): string | undefined {
  let value: unknown = vars;
  for (const part of path.split(".")) {
    if (value === null || typeof value !== "object" || !Object.hasOwn(value, part)) return undefined;
    value = (value as Record<string, unknown>)[part];
  }
  if (typeof value === "string" && value !== "") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

function fillOne(
  alternative: string,
  vars: TemplateVars,
  encode: (value: string, prefix: string, rest: string, path: string) => string,
  check: ValueCheck | undefined,
): { filled: string; missing?: string } {
  let missing: string | undefined;
  let out = "";
  let last = 0;
  for (const match of alternative.matchAll(PLACEHOLDER)) {
    const path = match[1]!;
    const start = match.index;
    const prefix = alternative.slice(0, start);
    const rest = alternative.slice(start + match[0].length);
    out += alternative.slice(last, start);
    last = start + match[0].length;
    const value = lookup(vars, path);
    if (value === undefined) {
      missing ??= path;
      out += match[0];
      continue;
    }
    const problem = check?.(path, value);
    if (problem) throw new OpenConnectError("config_error", problem);
    out += encode(value, prefix, rest, path);
  }
  out += alternative.slice(last);
  return missing === undefined ? { filled: out } : { filled: out, missing };
}

function fail(where: string, path: string): never {
  throw new OpenConnectError(
    "config_error",
    `${where} needs \`${path}\`. ${
      path.startsWith("connectionConfig.")
        ? "Set it in the connection's connectionConfig."
        : "open-connect doesn't fill this value, so this provider can't be used as is; replace the field with overrides."
    }`,
  );
}

/** Fills `${path}` placeholders in plain text. Tries each ` || ` alternative in turn. */
export function fillTemplate(
  template: string,
  vars: TemplateVars,
  where: string,
  check?: ValueCheck,
): string {
  let firstMissing: string | undefined;
  for (const alternative of template.split(" || ")) {
    const { filled, missing } = fillOne(alternative, vars, (value) => value, check);
    if (missing === undefined) return filled;
    firstMissing ??= missing;
  }
  return fail(where, firstMissing!);
}

const HOST_LABELS = /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$/;
const HOST_AND_PATH = /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(:\d{1,5})?(\/[A-Za-z0-9._~-]+)*\/?$/;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function checkUrl(url: string, where: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new OpenConnectError("config_error", `${where} isn't a valid URL after filling in values.`);
  }
  const localHttp = parsed.protocol === "http:" && LOCAL_HOSTS.has(parsed.hostname);
  if ((parsed.protocol !== "https:" && !localHttp) || parsed.username !== "" || parsed.password !== "") {
    throw new OpenConnectError("config_error", `${where} must be an https URL.`);
  }
  return url;
}

/**
 * Fills a URL template. A value is checked against where it lands: a whole base URL must be https,
 * a host part may hold only host characters, and path or query values are percent-encoded.
 * The result must parse as an https URL (http only for localhost).
 */
export function fillUrl(template: string, vars: TemplateVars, where: string, check?: ValueCheck): string {
  let firstMissing: string | undefined;
  for (const alternative of template.split(" || ")) {
    const { filled, missing } = fillOne(
      alternative,
      vars,
      (value, prefix, rest, path) => {
        const bad = (kind: string) =>
          new OpenConnectError("config_error", `${where}: \`${path}\` must be ${kind}.`);
        if (prefix === "") {
          // The value is the start of the URL, such as an accounts server.
          checkUrl(value, where);
          const parsed = new URL(value);
          if (parsed.search !== "" || parsed.hash !== "") throw bad("a base URL with no query");
          return value.replace(/\/+$/, "");
        }
        const scheme = prefix.indexOf("://");
        const inHost = scheme >= 0 && !prefix.slice(scheme + 3).includes("/");
        if (inHost) {
          // A whole host may carry a port and a path; part of a host may only be labels.
          const wholeHost = /^[/?#]|^$/.test(rest) && prefix.endsWith("://");
          if (!(wholeHost ? HOST_AND_PATH : HOST_LABELS).test(value)) throw bad("a host name");
          return value;
        }
        return encodeURIComponent(value);
      },
      check,
    );
    if (missing === undefined) return checkUrl(filled, where);
    firstMissing ??= missing;
  }
  return fail(where, firstMissing!);
}

export function fillRecord(
  record: Record<string, string> | undefined,
  vars: TemplateVars,
  where: string,
  check?: ValueCheck,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(record ?? {})) {
    // The catalog has a few non-string values (twitch's force_verify: false); numbers and booleans go
    // as text. Anything else (an object, a list) has no one text form, so it is refused, not sent as
    // "[object Object]".
    const raw: unknown = value;
    if (typeof raw === "string") out[key] = fillTemplate(raw, vars, `${where}.${key}`, check);
    else if (typeof raw === "number" || typeof raw === "boolean") out[key] = String(raw);
    else {
      throw new OpenConnectError(
        "config_error",
        `${where}.${key} is ${raw === null ? "null" : Array.isArray(raw) ? "a list" : typeof raw === "object" ? "an object" : `a ${typeof raw}`}; only text, numbers and true/false can be sent.`,
      );
    }
  }
  return out;
}
