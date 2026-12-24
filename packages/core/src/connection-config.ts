import {
  CREDENTIAL_MODES,
  type DeferredField,
  type FieldSchema,
  learnedKeys,
  type ProviderSpec,
  type ResolvedProvider,
} from "./catalog.js";
import { strings } from "./credentialed.js";
import { hostOf } from "./net.js";
import { SNOWFLAKE_ACCOUNT } from "./providers/snowflake.js";

/**
 * Where a `${connectionConfig.key}` value lands in a catalog template. Each has its own rule, and a
 * key used in several places must pass every one (docs/self-serve.md, "connectionConfig").
 */
export type ConfigPosition = "url" | "host" | "host-end" | "host-part" | "port" | "path" | "query" | "text";

/** The catalog URL fields the engine fills, and proxy.base_url. Each must come out https and public. */
export const FILLED_URL_FIELDS = [
  "request_url",
  "authorization_url",
  "token_url",
  "refresh_url",
  "registration_url",
  "mcp_server_url",
  "revoke_url",
  "proxy.base_url",
] as const;

/** Text templates filled before a token call; a key one of them needs is required. */
const PARAM_FIELDS = [
  "authorization_params",
  "token_params",
  "refresh_params",
  "token_headers",
  "request_params",
] as const;

/** Credentialed entries' other templates: filled at each token request, a value that isn't there left out. */
const OPTIONAL_TEXT = [
  "refresh_token_params",
  "refresh_token_headers",
  "assertion",
  "token",
  "additional_steps",
] as const;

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
 * connectionConfig keys whose names say they are credentials, so they are sealed like the client
 * secret. Our choice of names, from the catalog's own (a password, an API key, a token, a JWT).
 */
export const SECRET_NAME = /pass(word)?|secret|api_?key|app_?key|application_?key|private_?key|token$|jwt/i;
/**
 * Header and parameter names that carry a credential: a value placed straight into one is sealed.
 * Our choice, from the catalog's own (authorization, dd-application-key, x-api-key, client-auth-token).
 */
export const CREDENTIAL_NAME =
  /auth|secret|passw|signature|jwt|(^|[-_])(key|token)$|(api|access|app)[-_]?key/i;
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
    // providers/snowflake.ts: the org-account form, or a locator with its region and cloud segments.
    accountIdentifier: {
      required: true,
      pattern: SNOWFLAKE_ACCOUNT,
      what: "an account identifier such as MYORG-MYACCOUNT or the locator XY12345.US-EAST-2.AWS",
    },
    userName: { required: true, pattern: /^[\x21-\x7E]+$/, what: "a Snowflake user name with no spaces" },
  },
};

interface Template {
  field: string;
  template: string;
  url: boolean;
  /** For a parameter or header: its name, which may say the value is a credential. */
  name?: string;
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
    for (const [name, value] of Object.entries((spec[field] ?? {}) as Record<string, unknown>)) {
      if (typeof value === "string") {
        out.push({
          field: `${field}.${name}`,
          template: value,
          url: false,
          name,
          required: true,
          droppable: false,
        });
      }
    }
  }
  if (CREDENTIAL_MODES.has(spec.auth_mode)) {
    for (const field of OPTIONAL_TEXT) {
      for (const [where, template] of strings(spec[field], field)) {
        out.push({ field: where, template, url: false, required: false, droppable: false });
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
        name,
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

/**
 * The connectionConfig keys placed straight into a text template, not inside a function such as
 * `${base64(${connectionConfig.tenant}:…)}`, whose output is another value.
 */
function directKeys(text: string): string[] {
  const out: string[] = [];
  const open: number[] = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "$" && text[i + 1] === "{") {
      open.push(i);
      i++;
    } else if (text[i] === "}" && open.length > 0) {
      const start = open.pop()!;
      const inner = text.slice(start + 2, i);
      if (open.length === 0 && !inner.includes("${") && inner.startsWith(CONFIG_PREFIX)) {
        out.push(inner.slice(CONFIG_PREFIX.length));
      }
    }
  }
  return out;
}

/** Where a placeholder at `index` of a URL template lands, by the text around it. */
function urlPosition(alternative: string, index: number, end: number): ConfigPosition {
  const prefix = alternative.slice(0, index);
  if (prefix === "") return "url";
  const scheme = prefix.indexOf("://");
  const afterScheme = scheme >= 0 ? prefix.slice(scheme + 3) : prefix;
  if (scheme >= 0 && !/[/?#]/.test(afterScheme)) {
    // Right after a ":" in the authority: the port (Unipile's `….unipile.com:${connectionConfig.port}`).
    if (afterScheme.endsWith(":")) return "port";
    const rest = alternative.slice(end);
    // The end of the host (nothing fixed after it but a port or the path): the value names the domain.
    const endsHost = /^(:(\d+|\$\{[^}]+\}))?([/?#]|$)/.test(rest);
    if (prefix.endsWith("://") && /^([/?#]|$)/.test(rest)) return "host";
    return endsHost ? "host-end" : "host-part";
  }
  return /[?#]/.test(afterScheme) ? "query" : "path";
}

export interface ConfigKey {
  positions: Set<ConfigPosition>;
  /** The catalog fields it lands in (`token_url`, `proxy.headers.dd-application-key`). */
  fields: Set<string>;
  schema?: FieldSchema;
  /** Where it lands as a credential (a header or parameter whose name says so), if anywhere. */
  credentialUse?: string;
}

/** Every connectionConfig key the provider's templates (or, for a signed provider, its code) read. */
export function configKeyUses(spec: ProviderSpec, provider: string): Map<string, ConfigKey> {
  const keys = new Map<string, ConfigKey>();
  const add = (key: string, position: ConfigPosition, field: string, credentialUse?: string) => {
    const entry = keys.get(key) ?? {
      positions: new Set<ConfigPosition>(),
      fields: new Set<string>(),
      ...(spec.connection_config && Object.hasOwn(spec.connection_config, key)
        ? { schema: spec.connection_config[key] }
        : {}),
    };
    entry.positions.add(position);
    entry.fields.add(field);
    if (credentialUse !== undefined) entry.credentialUse ??= credentialUse;
    keys.set(key, entry);
  };
  for (const { field, template, url, name } of templatesOf(spec)) {
    for (const alternative of template.split(" || ")) {
      const direct = url ? [] : directKeys(alternative);
      for (const { key, index, length } of placeholders(alternative)) {
        if (key === undefined) continue;
        if (!url) {
          const credential = name !== undefined && CREDENTIAL_NAME.test(name) && direct.includes(key);
          add(key, "text", field, credential ? field : undefined);
          continue;
        }
        const position = urlPosition(alternative, index, index + length);
        // A query parameter whose name says it is a credential (Paycor's `?subscription-key=`).
        const param = /[?&]([^?&#=]+)=$/.exec(alternative.slice(0, index))?.[1];
        const credential =
          position === "query" && param !== undefined && CREDENTIAL_NAME.test(param)
            ? `${field} query parameter ${param}`
            : undefined;
        add(key, position, field, credential);
      }
    }
  }
  for (const key of Object.keys(SIGNED_KEYS[provider] ?? {})) add(key, "text", "signing");
  return keys;
}

/** Why a key is a secret (sealed, never shown), or undefined. */
function secretReason(spec: ProviderSpec, key: string, rule: ConfigKey | undefined): string | undefined {
  if (spec.connection_config?.[key]?.secret === true) return "the catalog marks it secret";
  if (SECRET_NAME.test(key)) return "its name says it is a credential";
  if (rule?.credentialUse !== undefined) return `it goes into ${rule.credentialUse}`;
  return undefined;
}

/**
 * The connectionConfig keys a connector holds as secrets: sealed with the encryption keyring, never
 * returned, filled in only at use. A key is one when the catalog marks it secret, its name says it is
 * a credential, or a template puts it straight into a credential header or parameter.
 */
export function secretConfigKeys(spec: ProviderSpec, provider: string): Set<string> {
  const out = new Set<string>();
  for (const [key, rule] of configKeyUses(spec, provider)) {
    if (secretReason(spec, key, rule) !== undefined) out.add(key);
  }
  return out;
}

/** Fields that only go to the provider's token endpoint or API in a request, never to a read or a browser. */
const PRIVATE_FIELD =
  /^(token_params|refresh_params|token_headers|refresh_token_params|refresh_token_headers|request_params|assertion|additional_steps|proxy\.headers)\.|^signing$/;

function given(config: Record<string, string>, key: string): boolean {
  return Object.hasOwn(config, key) && config[key] !== "";
}

/** Why the key can't be set on a connector, or undefined: the provider learns it per credential. */
function unsettable(spec: ProviderSpec, key: string): string | undefined {
  return learnedKeys(spec).has(key) ? "the provider learns it per credential" : undefined;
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
  if (
    positions.has("port") &&
    !(/^[0-9]{1,5}$/.test(value) && Number(value) >= 1 && Number(value) <= PORT_MAX)
  ) {
    return `${at} is a port, so it must be a number from 1 to ${PORT_MAX}.`;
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
  const keys = configKeyUses(spec, provider);
  const unknown = Object.keys(config).filter((key) => !keys.has(key));
  if (unknown.length > 0) {
    return keys.size === 0
      ? `provider "${provider}" takes no connectionConfig; leave it out.`
      : `connectionConfig has ${unknown.map((key) => `"${key}"`).join(", ")}, which provider "${provider}" doesn't use. It uses ${[...keys.keys()].join(", ")}.`;
  }
  for (const key of Object.keys(config)) {
    const why = unsettable(spec, key);
    if (why) return `connectionConfig.${key} can't be set on a connector: ${why}.`;
    const rule = keys.get(key)!;
    const secret = secretReason(spec, key, rule);
    const shown = [...rule.fields].find((field) => !PRIVATE_FIELD.test(field));
    if (secret !== undefined && shown !== undefined) {
      return `connectionConfig.${key} is a secret (${secret}), but the catalog also puts it in ${shown}, which reads, links or callers see, so this provider needs a connection in code.`;
    }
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
    // A credentialed request leaves out a parameter whose optional key isn't set, as Nango's runtime does.
    const optional = (key: string) =>
      CREDENTIAL_MODES.has(spec.auth_mode) &&
      !field.includes("_url") &&
      spec.connection_config?.[key]?.optional === true;
    const missing = [
      ...new Set(configOf(alternatives[0] ?? []).filter((key) => !given(config, key) && !optional(key))),
    ];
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

/** The template's fixed host suffix a filled host must end with, or undefined when it fixes none. */
function fixedSuffix(alternative: string): string | undefined {
  const scheme = alternative.indexOf("://");
  if (scheme < 0) return undefined;
  const afterScheme = alternative.slice(scheme + 3);
  const hostEnd = afterScheme.search(/[/?#]/);
  const authority = hostEnd < 0 ? afterScheme : afterScheme.slice(0, hostEnd);
  // A placeholder right after a ":" is the port, not part of the host name.
  const inHost = placeholders(authority).filter(({ index }) => authority[index - 1] !== ":");
  const last = inHost.at(-1);
  if (!last) return undefined;
  const suffix = authority
    .slice(last.index + last.length)
    .replace(/:.*$/, "")
    .toLowerCase();
  // The fixed tail must hold a registrable domain, two whole labels after the one the value joins
  // (".zendesk.com", "-api.centrastage.net"). With fewer (".com", "example") the value names the
  // domain, as a whole-host value does: the admin is trusted with it, and only the address rules apply.
  const labels = suffix.split(".").slice(1);
  return labels.length >= 2 && labels.every((label) => /^[a-z0-9-]+$/.test(label)) ? suffix : undefined;
}

/** Whether the template's host comes from a value (a placeholder in it, or a value that starts the URL). */
function hostFromValue(alternative: string): boolean {
  const scheme = alternative.indexOf("://");
  if (scheme < 0) return placeholders(alternative).some(({ index }) => index === 0);
  const afterScheme = alternative.slice(scheme + 3);
  const hostEnd = afterScheme.search(/[/?#]/);
  return placeholders(hostEnd < 0 ? afterScheme : afterScheme.slice(0, hostEnd)).length > 0;
}

/** The alternative fillUrl picks with these values: the first whose placeholders are all set ones. */
function chosenAlternative(template: string, values: Record<string, string>): string | undefined {
  return template
    .split(" || ")
    .find((alternative) =>
      placeholders(alternative).every(({ key }) => key !== undefined && given(values, key)),
    );
}

/** Whether the URL these values fill the template into takes its host from one of them. */
export function hostFromValues(template: string, values: Record<string, string>): boolean {
  const chosen = chosenAlternative(template, values);
  return chosen !== undefined && hostFromValue(chosen);
}

/**
 * Why one URL filled from values (the connector's connectionConfig, or what a credential learned)
 * escapes the host its template fixes, or undefined. For a template such as
 * `https://${connectionConfig.subdomain}.zendesk.com/oauth/tokens` the filled host must end with
 * `.zendesk.com`; where the catalog lists the provider's domains (`allowed_hosts`), a host taken from
 * a value must be one of them or under one. Never repeats a value.
 */
export function filledUrlProblem(
  spec: ProviderSpec,
  field: string,
  template: string,
  filled: string,
  values: Record<string, string>,
): string | undefined {
  const chosen = chosenAlternative(template, values);
  if (chosen === undefined || !hostFromValue(chosen)) return undefined;
  let host: string;
  try {
    host = hostOf(new URL(filled));
  } catch {
    return `${field} isn't a valid URL once its values are filled in.`;
  }
  const suffix = fixedSuffix(chosen);
  if (suffix !== undefined && !host.endsWith(suffix)) {
    return `${field} must stay on a host ending in "${suffix}", as the catalog's template fixes it.`;
  }
  const allowed = spec.allowed_hosts ?? [];
  if (allowed.length > 0 && !allowed.some((domain) => host === domain || host.endsWith(`.${domain}`))) {
    return `${field} must be on one of the provider's domains (${allowed.join(", ")}), as the catalog lists them.`;
  }
  return undefined;
}

/** filledUrlProblem for every URL field the catalog filled from a connector's connectionConfig. */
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
    const problem = filledUrlProblem(spec, field, template, filled, config);
    if (problem) return problem;
  }
  return undefined;
}

/** The deferred fields a token or a refresh can't do without, filled from the credential at use. */
const NEEDED_AT_USE: readonly DeferredField[] = ["refresh_url", "proxy.base_url"];
/** URL fields used before a credential exists, so never fillable from one. */
const BEFORE_CREDENTIAL: readonly DeferredField[] = [
  "authorization_url",
  "token_url",
  "registration_url",
  "mcp_server_url",
];

/**
 * Why a deferred field the engine needs at use can't ever be filled, or undefined: some alternative
 * must need only the config's keys and keys the provider returns in its token response, which
 * open-connect stores with the credential. A key learned any other way (Mailchimp's `dc`, read from a
 * metadata endpoint after sign-in) never reaches open-connect.
 */
export function deferredProblem(
  spec: ProviderSpec,
  resolved: ResolvedProvider,
  config: Record<string, string>,
): string | undefined {
  // The sign-in URLs are used before there is a credential to learn from. GitHub Apps' installation
  // URL is filled by the engine's own code (github-app.ts).
  for (const field of BEFORE_CREDENTIAL) {
    const template = resolved.deferred?.[field];
    if (template === undefined || resolved.name === "github-app") continue;
    const key = placeholders(template).find(({ key }) => key !== undefined && !given(config, key))?.key;
    return `the catalog's ${field} needs connectionConfig.${key ?? "(a learned key)"}, which the provider learns per credential, but ${field} is used before there is one, so open-connect can't run this sign-in.`;
  }
  const returned = new Set(spec.token_response_metadata ?? []);
  for (const field of NEEDED_AT_USE) {
    const template = resolved.deferred?.[field];
    if (template === undefined) continue;
    const missing = template
      .split(" || ")
      .map((alternative) =>
        placeholders(alternative).flatMap(({ key }) =>
          key === undefined || given(config, key) || returned.has(key) ? [] : [key],
        ),
      );
    if (missing.some((keys) => keys.length === 0)) continue;
    return `the catalog's ${field} needs connectionConfig.${missing[0]![0]}, which the provider gives outside its token response, so open-connect never learns it. A connection in code can set it in connectionConfig.`;
  }
  return undefined;
}

/**
 * Why a value a credential learned (from the token response) can't go where the catalog puts it, or
 * undefined: the same rules as for a connector's connectionConfig value there. Never repeats the value.
 */
export function learnedValueProblem(
  spec: ProviderSpec,
  provider: string,
  key: string,
  value: string,
): string | undefined {
  const rule = configKeyUses(spec, provider).get(key);
  return rule ? valueProblem(key, value, rule, provider) : undefined;
}
