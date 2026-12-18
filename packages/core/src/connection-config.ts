import { type FieldSchema, learnedKeys, type ProviderSpec, type ResolvedProvider } from "./catalog.js";
import { hostOf } from "./net.js";

/**
 * Where a `${connectionConfig.key}` value lands in a catalog template. Each has its own rule, and a
 * key used in several places must pass every one (docs/self-serve.md, "connectionConfig").
 */
export type ConfigPosition = "url" | "host" | "host-end" | "host-part" | "path" | "query" | "text";

/** The catalog URL fields the engine fills, and proxy.base_url. Each must come out https and public. */
export const FILLED_URL_FIELDS = [
  "authorization_url",
  "token_url",
  "refresh_url",
  "registration_url",
  "mcp_server_url",
  "revoke_url",
  "proxy.base_url",
] as const;

/** Text templates filled before a token call; a key one of them needs is required. */
const PARAM_FIELDS = ["authorization_params", "token_params", "refresh_params", "token_headers"] as const;

/** RFC 1035 §2.3.4: a label is at most 63 octets; letters, digits and "-" (RFC 952, RFC 1123). */
const LABEL = "[A-Za-z0-9-]{1,63}";
const ONE_LABEL = new RegExp(`^${LABEL}$`);
/** RFC 1035 §2.3.4: a name is at most 253 characters as text. */
export const HOSTNAME_MAX = 253;
const HOSTNAME = new RegExp(`^(?=.{1,${HOSTNAME_MAX}}$)${LABEL}(\\.${LABEL})*$`);
/** RFC 3986 §2.3 unreserved characters: a path segment that needs no encoding and can't change the path. */
const SEGMENT = /^[A-Za-z0-9._~-]+$/;
const TEXT = /^[\x20-\x7E]+$/;
/** RFC 6335 §6: ports are 0 to 65535; 0 isn't one a server listens on. */
const PORT_MAX = 65535;
/**
 * Catalog fields a connector can't hold: connectionConfig is stored in the clear and returned by
 * reads, so a value the catalog marks secret, or one whose name says it is a credential, is refused.
 * Our choice of names, from the catalog's own (a password, an API key, a token).
 */
const SECRET_NAME = /pass(word)?|secret|api_?key|app_?key|private_?key|token$/i;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
// The same pragmatic check signed.ts uses: one @, no spaces, a dot in the domain.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PLACEHOLDER = /\$\{([^}]+)\}/g;
const CONFIG_PREFIX = "connectionConfig.";

/** Keys a signed provider's code reads from connectionConfig, with the rule each must pass. */
const SIGNED_KEYS: Record<string, Record<string, { required: boolean; pattern: RegExp; what: string }>> = {
  "google-service-account": {
    // The catalog's own pattern for a service account address (its credentials schema).
    serviceAccountEmailAddress: {
      required: true,
      pattern: /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.iam\.gserviceaccount\.com$/,
      what: "a service account email (…@….iam.gserviceaccount.com)",
    },
    delegatedAccessEmailAddress: { required: false, pattern: EMAIL, what: "an email address" },
  },
  "snowflake-jwt": {
    // providers/snowflake.ts: the org-account form or a locator without its region; no period.
    accountIdentifier: {
      required: true,
      pattern: /^[A-Za-z0-9_-]+$/,
      what: "an account identifier such as MYORG-MYACCOUNT (letters, digits, - and _)",
    },
    userName: { required: true, pattern: /^[\x21-\x7E]+$/, what: "a Snowflake user name with no spaces" },
  },
};

interface Template {
  field: string;
  template: string;
  url: boolean;
  /** A key it needs is required: the engine can't use the provider without it. */
  required: boolean;
  /** catalog.get drops this URL when it needs a key learned per credential that isn't set. */
  droppable: boolean;
}

function templatesOf(spec: ProviderSpec): Template[] {
  const out: Template[] = [];
  for (const field of FILLED_URL_FIELDS) {
    const value =
      field === "proxy.base_url" ? spec.proxy?.base_url : (spec as unknown as Record<string, unknown>)[field];
    if (typeof value === "string") {
      out.push({ field, template: value, url: true, required: true, droppable: true });
    }
  }
  for (const field of PARAM_FIELDS) {
    for (const [name, value] of Object.entries(spec[field] ?? {})) {
      if (typeof value === "string") {
        out.push({
          field: `${field}.${name}`,
          template: value,
          url: false,
          required: true,
          droppable: false,
        });
      }
    }
  }
  // A proxy header that can't be filled is left out (engine headersFor), so its keys are optional.
  for (const [name, value] of Object.entries(spec.proxy?.headers ?? {})) {
    if (typeof value === "string") {
      out.push({
        field: `proxy.headers.${name}`,
        template: value,
        url: false,
        required: false,
        droppable: false,
      });
    }
  }
  return out;
}

function placeholders(alternative: string): { key: string | undefined; index: number; length: number }[] {
  return [...alternative.matchAll(PLACEHOLDER)].map((match) => ({
    key: match[1]!.startsWith(CONFIG_PREFIX) ? match[1]!.slice(CONFIG_PREFIX.length) : undefined,
    index: match.index,
    length: match[0].length,
  }));
}

/** Where a placeholder at `index` of a URL template lands, by the text around it. */
function urlPosition(alternative: string, index: number, end: number): ConfigPosition {
  const prefix = alternative.slice(0, index);
  if (prefix === "") return "url";
  const scheme = prefix.indexOf("://");
  const afterScheme = scheme >= 0 ? prefix.slice(scheme + 3) : prefix;
  if (scheme >= 0 && !/[/?#]/.test(afterScheme)) {
    const rest = alternative.slice(end);
    // The end of the host (nothing fixed after it but a port or the path): the value names the domain.
    const endsHost = /^(:\d+)?([/?#]|$)/.test(rest);
    if (prefix.endsWith("://") && /^([/?#]|$)/.test(rest)) return "host";
    return endsHost ? "host-end" : "host-part";
  }
  return /[?#]/.test(afterScheme) ? "query" : "path";
}

export interface ConfigKey {
  positions: Set<ConfigPosition>;
  schema?: FieldSchema;
}

/** Every connectionConfig key the provider's templates (or, for a signed provider, its code) read. */
export function configKeys(spec: ProviderSpec, provider: string): Map<string, ConfigKey> {
  const keys = new Map<string, ConfigKey>();
  const add = (key: string, position: ConfigPosition) => {
    const entry = keys.get(key) ?? {
      positions: new Set<ConfigPosition>(),
      ...(spec.connection_config && Object.hasOwn(spec.connection_config, key)
        ? { schema: spec.connection_config[key] }
        : {}),
    };
    entry.positions.add(position);
    keys.set(key, entry);
  };
  for (const { template, url } of templatesOf(spec)) {
    for (const alternative of template.split(" || ")) {
      for (const { key, index, length } of placeholders(alternative)) {
        if (key !== undefined) add(key, url ? urlPosition(alternative, index, index + length) : "text");
      }
    }
  }
  for (const key of Object.keys(SIGNED_KEYS[provider] ?? {})) add(key, "text");
  return keys;
}

function given(config: Record<string, string>, key: string): boolean {
  return Object.hasOwn(config, key) && config[key] !== "";
}

/** Why the key can't be set on a connector, or undefined: learned per credential, or a secret. */
function unsettable(spec: ProviderSpec, key: string): string | undefined {
  if (learnedKeys(spec).has(key)) return "the provider learns it per credential";
  if (spec.connection_config?.[key]?.secret === true || SECRET_NAME.test(key)) {
    return "it is a secret, and connectionConfig is stored in the clear and shown in reads";
  }
  return undefined;
}

/** host[:port] then optional unreserved path segments: the engine's whole-host rule (template.ts). */
function hostAndPath(value: string): boolean {
  const match = /^([^:/]+)(?::(\d{1,5}))?((?:\/[^/]+)*)\/?$/.exec(value);
  if (!match || !HOSTNAME.test(match[1]!)) return false;
  if (match[2] !== undefined && (Number(match[2]) < 1 || Number(match[2]) > PORT_MAX)) return false;
  const segments = (match[3] ?? "").split("/").slice(1);
  return segments.every((segment) => SEGMENT.test(segment) && segment !== "." && segment !== "..");
}

/** The catalog shows this key's values as dotted names (its example is one, or its format says so). */
function dottedInCatalog(schema: FieldSchema | undefined): boolean {
  if (schema?.format === "hostname" || schema?.format === "uri") return true;
  return typeof schema?.example === "string" && schema.example.includes(".") && HOSTNAME.test(schema.example);
}

/** Why a value can't go where the catalog puts it, or undefined. Never repeats the value. */
function valueProblem(key: string, value: string, rule: ConfigKey, provider: string): string | undefined {
  const at = `connectionConfig.${key}`;
  const { positions, schema } = rule;
  if (!TEXT.test(value)) return `${at} must be printable ASCII text.`;
  // A catalog enum is a fixed list from the package, never from the row: a value on it may go
  // anywhere the template puts it (datadog's "us5.datadoghq.com"). The filled URLs are still checked.
  if (schema?.enum) {
    return schema.enum.includes(value) ? undefined : `${at} must be one of ${schema.enum.join(", ")}.`;
  }
  if (positions.has("host-part") && !(dottedInCatalog(schema) ? HOSTNAME : ONE_LABEL).test(value)) {
    return dottedInCatalog(schema)
      ? `${at} goes into a host name, so it must be letters, digits, "-" and "." (a host name, at most ${HOSTNAME_MAX} characters).`
      : `${at} goes into a host name, so it must be one label: 1 to 63 letters, digits or "-", with no ".".`;
  }
  if (positions.has("host-end") && !HOSTNAME.test(value)) {
    return `${at} ends a host name, so it must be letters, digits, "-" and "." only (no scheme, port or path), at most ${HOSTNAME_MAX} characters.`;
  }
  if (positions.has("host") && !hostAndPath(value)) {
    return `${at} is the host name, so it must be a host name of letters, digits, "-" and ".", an optional port, and an optional path of letters, digits, "-", ".", "_" and "~" (no scheme, user, query or fragment).`;
  }
  if (positions.has("url")) {
    const match = /^https:\/\/(.+)$/.exec(value);
    if (!match || !hostAndPath(match[1]!)) {
      return `${at} is the start of a URL, so it must be https://, a host name, an optional port, and an optional path of letters, digits, "-", ".", "_" and "~" (no user, query or fragment).`;
    }
  }
  if (positions.has("path") && (!SEGMENT.test(value) || value === "." || value === "..")) {
    return `${at} goes into a URL path, so it must be letters, digits, "-", ".", "_" and "~", and not "." or "..".`;
  }
  const signed = SIGNED_KEYS[provider]?.[key];
  if (signed && !signed.pattern.test(value)) return `${at} must be ${signed.what}.`;
  if (schema?.pattern) {
    let pattern: RegExp;
    try {
      pattern = new RegExp(schema.pattern);
    } catch {
      return `${at} can't be checked: the catalog's pattern for it isn't a JavaScript regular expression.`;
    }
    if (!pattern.test(value)) return `${at} doesn't match the catalog's pattern ${schema.pattern}.`;
  }
  if (schema?.format === "hostname" && !HOSTNAME.test(value)) return `${at} must be a host name.`;
  if (schema?.format === "uuid" && !UUID.test(value)) return `${at} must be a UUID.`;
  if (schema?.format === "email" && !EMAIL.test(value)) return `${at} must be an email address.`;
  return undefined;
}

/**
 * Why a connector's connectionConfig can't be used with this provider, or undefined. Only keys the
 * catalog's templates (or a signed provider's code) read are accepted; each value must pass the rule
 * for every place it lands and the catalog's enum, pattern and format; and every template the engine
 * fills must have an alternative whose keys are all set. Messages name keys, never values.
 */
export function connectionConfigProblem(
  spec: ProviderSpec,
  provider: string,
  config: Record<string, string>,
): string | undefined {
  const keys = configKeys(spec, provider);
  const unknown = Object.keys(config).filter((key) => !keys.has(key));
  if (unknown.length > 0) {
    return keys.size === 0
      ? `provider "${provider}" takes no connectionConfig; leave it out.`
      : `connectionConfig has ${unknown.map((key) => `"${key}"`).join(", ")}, which provider "${provider}" doesn't use. It uses ${[...keys.keys()].join(", ")}.`;
  }
  for (const key of Object.keys(config)) {
    const why = unsettable(spec, key);
    if (why) return `connectionConfig.${key} can't be set on a connector: ${why}.`;
  }
  for (const [key, value] of Object.entries(config)) {
    const problem = valueProblem(key, value, keys.get(key)!, provider);
    if (problem) return problem;
  }
  for (const [key, rule] of Object.entries(SIGNED_KEYS[provider] ?? {})) {
    if (rule.required && !given(config, key)) return `connectionConfig needs ${key}.`;
  }
  const learned = learnedKeys(spec);
  for (const { field, template, required, droppable } of templatesOf(spec)) {
    if (!required) continue;
    const alternatives = template.split(" || ").map((alternative) => placeholders(alternative));
    const configOf = (found: ReturnType<typeof placeholders>) =>
      found.flatMap(({ key }) => (key === undefined ? [] : [key]));
    if (alternatives.some((found) => configOf(found).every((key) => given(config, key)))) continue;
    // catalog.get leaves out a URL built from a value learned per credential (a GitHub installation id).
    if (droppable && alternatives.flatMap(configOf).some((key) => learned.has(key) && !given(config, key)))
      continue;
    const missing = [...new Set(configOf(alternatives[0] ?? []).filter((key) => !given(config, key)))];
    const blocked = missing.find((key) => unsettable(spec, key) !== undefined);
    if (blocked !== undefined) {
      return `the catalog's ${field} needs connectionConfig.${blocked}, which a connector can't set (${unsettable(spec, blocked)}), so this provider needs a connection in code.`;
    }
    if (missing.length > 0) return `connectionConfig needs ${missing.join(", ")} (for ${field}).`;
  }
  return undefined;
}

/** The placeholders the engine fills in each template, besides `connectionConfig.*`. */
const FILLED_VARS: Record<string, ReadonlySet<string>> = {
  authorization_params: new Set(["random"]),
  token_params: new Set(["credentials.clientId", "credentials.clientSecret", "token"]),
  refresh_params: new Set(["credentials.clientId", "credentials.clientSecret"]),
  token_headers: new Set(["credentials.clientId", "credentials.clientSecret"]),
};

/**
 * Why the provider's templates need a value open-connect never fills (a person's password in a token
 * request, a function such as base64(...)), or undefined. Code can replace such a field with
 * overrides; a connector can't, so it would only fail at use.
 */
export function unfilledProblem(spec: ProviderSpec): string | undefined {
  for (const { field, template, required } of templatesOf(spec)) {
    if (!required) continue;
    const group = field.split(".")[0]!;
    const filled = FILLED_VARS[group] ?? new Set<string>();
    // Each alternative is tried in turn; one whose every placeholder can be filled is enough.
    const usable = template
      .split(" || ")
      .some((alternative) =>
        [...alternative.matchAll(PLACEHOLDER)].every(
          (match) => match[1]!.startsWith(CONFIG_PREFIX) || filled.has(match[1]!),
        ),
      );
    if (!usable) {
      return `the catalog's ${field} needs a value open-connect doesn't fill, so this provider needs a connection in code (with overrides).`;
    }
  }
  return undefined;
}

/**
 * Why a URL the catalog filled from connectionConfig escapes the host its template fixes, or
 * undefined. For a template such as `https://${connectionConfig.subdomain}.zendesk.com/oauth/tokens`
 * the filled host must end with `.zendesk.com`. A template whose host is all placeholder
 * (`https://${connectionConfig.hostname}/…`, or a URL that starts with one) fixes no host: the admin
 * names it, and only the URL rules (https, a public address) apply.
 */
export function filledHostProblem(
  spec: ProviderSpec,
  resolved: ResolvedProvider,
  config: Record<string, string>,
): string | undefined {
  for (const field of FILLED_URL_FIELDS) {
    const template =
      field === "proxy.base_url" ? spec.proxy?.base_url : (spec as unknown as Record<string, unknown>)[field];
    const filled =
      field === "proxy.base_url"
        ? resolved.proxy?.base_url
        : (resolved as unknown as Record<string, unknown>)[field];
    if (typeof template !== "string" || typeof filled !== "string") continue;
    // The alternative fillUrl chose: the first whose placeholders are all set connectionConfig values.
    const chosen = template
      .split(" || ")
      .find((alternative) =>
        placeholders(alternative).every(({ key }) => key !== undefined && given(config, key)),
      );
    if (chosen === undefined) continue;
    const scheme = chosen.indexOf("://");
    if (scheme < 0) continue;
    const afterScheme = chosen.slice(scheme + 3);
    const hostEnd = afterScheme.search(/[/?#]/);
    const hostTemplate = hostEnd < 0 ? afterScheme : afterScheme.slice(0, hostEnd);
    const inHost = placeholders(hostTemplate);
    const last = inHost.at(-1);
    if (!last) continue;
    const suffix = hostTemplate
      .slice(last.index + last.length)
      .replace(/:\d+$/, "")
      .toLowerCase();
    if (suffix === "") continue;
    // The fixed tail must hold a whole domain (".zendesk.com", "-api.centrastage.net"), or a value
    // could join its first label and make another one ("evil" + "example.com").
    if (!/\.[a-z0-9-]/.test(suffix)) {
      return `${field}'s template fixes no domain after its connectionConfig placeholder, so a connector can't fill it.`;
    }
    let host: string;
    try {
      host = hostOf(new URL(filled));
    } catch {
      return `${field} isn't a valid URL once connectionConfig is filled in.`;
    }
    if (!host.endsWith(suffix)) {
      return `${field} must stay on a host ending in "${suffix}", as the catalog's template fixes it.`;
    }
  }
  return undefined;
}
