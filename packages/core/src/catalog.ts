import { randomBytes } from "node:crypto";
import { getProvider, getProviders } from "@nangohq/providers";
import { OpenConnectError } from "./errors.js";
import { OWNED_PROVIDERS } from "./providers/catalog/index.js";
import { fillRecord, fillUrl, type TemplateVars, type ValueCheck } from "./template.js";

export type AuthMode =
  | "OAUTH2"
  | "OAUTH2_CC"
  | "API_KEY"
  | "BASIC"
  | "MCP_OAUTH2"
  | "MCP_OAUTH2_GENERIC"
  | "JWT"
  | "TWO_STEP"
  | "APP"
  | "OAUTH1"
  | "TBA"
  | "SIGNATURE"
  | "BILL"
  | "NONE";

export const SUPPORTED_AUTH_MODES: readonly AuthMode[] = [
  "OAUTH2",
  "OAUTH2_CC",
  "API_KEY",
  "BASIC",
  "MCP_OAUTH2",
  "MCP_OAUTH2_GENERIC",
  "JWT",
  "TWO_STEP",
  "APP",
  "OAUTH1",
  "TBA",
  "SIGNATURE",
  "BILL",
  "NONE",
];

/** Catalog modes with no declared shape open-connect can run, and why (docs/design.md lists them). */
export const UNBUILT_MODES: Record<string, string> = {
  AWS_SIGV4:
    "It needs the operator's AWS keys, an STS AssumeRole call and a SigV4 signature on every request; call AWS with the AWS SDK.",
  CUSTOM:
    "Its entry (github-app-oauth) is a GitHub App plus a user sign-in that Nango runs in its own code; use github-app or github.",
  INSTALL_PLUGIN:
    "Its entry (crisp-plugin-install) is a provider-specific install flow with no declared token request.",
};

export interface FieldSchema {
  type?: string;
  title?: string;
  description?: string;
  pattern?: string;
  optional?: boolean;
  secret?: boolean;
  enum?: string[];
  example?: string;
  default_value?: string;
  hidden?: boolean;
  /** The value's kind, such as hostname, uri, uuid or email; connectors check the ones they know. */
  format?: string;
  prefix?: string;
  suffix?: string;
  /** Learned per credential during auth (a GitHub installation id), not set in config. */
  automated?: boolean;
}

export interface JwtTemplate {
  signing_key: string;
  expires_in_ms: number;
  header: { alg: string; typ?: string; kid?: string };
  payload: Record<string, string | string[] | undefined>;
}

/** TWO_STEP: a JWT built from credential fields, sent as the `assertion` credential. */
export interface AssertionTemplate {
  type: string;
  key?: string;
  singleUse?: boolean;
  lifetimeInSeconds?: number;
  header?: Record<string, string>;
  payload?: Record<string, string>;
}

/** TWO_STEP: a request made after the token request, reading `${stepN.path}` from earlier answers. */
export interface TwoStepStep {
  token_url: string;
  token_request_method?: "GET";
  body_format?: string;
  token_params?: Record<string, unknown>;
  token_headers?: Record<string, string>;
}

/** A check request for a typed key: any endpoint that answers 2xx accepts it. */
export interface KeyVerification {
  method?: "GET" | "POST";
  /** Paths under the entry's `proxy.base_url`, or under `base_url_override`. */
  endpoints: string[];
  headers?: Record<string, string>;
  /** Sent as JSON. */
  data?: Record<string, unknown>;
  base_url_override?: string;
}

/** The catalog fields open-connect reads. Field names match `@nangohq/providers`. */
export interface ProviderSpec {
  display_name: string;
  auth_mode: AuthMode;
  authorization_url?: string;
  authorization_params?: Record<string, string>;
  authorization_url_replacements?: Record<string, string>;
  /** The authorize page's route in a single-page app: the query goes after `#/<fragment>`. */
  authorization_url_fragment?: string;
  /** Parts of the authorize URL written as they are; `scopes` with separator `+` means `scope=a+b`. */
  authorization_url_skip_encode?: string[];
  /** The callback parameter that carries the authorization code, when it isn't `code`. */
  authorization_code_param_in_callback?: string;
  /** The token endpoint needs mutual TLS, which open-connect doesn't do. */
  require_client_certificate?: boolean;
  token_url?: string;
  token_params?: Record<string, string>;
  token_headers?: Record<string, string>;
  token_request_method?: "GET";
  refresh_url?: string;
  refresh_params?: Record<string, string>;
  scope_separator?: string;
  default_scopes?: string[];
  disable_pkce?: boolean;
  authorization_method?: "header" | "body";
  token_request_auth_method?: "basic" | "none" | "custom" | "private_key_jwt";
  body_format?: "form" | "json" | "query" | "xml";
  alternate_access_token_response_path?: string;
  token_response_metadata?: string[];
  token_expiration_buffer?: number;
  expires_in_unit?: "milliseconds";
  token_response?: {
    token: string;
    token_expiration?: string;
    token_expiration_strategy?: "expireAt" | "expireIn";
    refresh_token?: string;
  };
  /**
   * How long tokens last where the provider's answer never says. For OAUTH2 it is a guess: a token older
   * than half of it is refreshed, and one that can't be is used until the provider turns it down. For
   * TWO_STEP and BILL it is the token's lifetime, and 0 is no fixed one.
   */
  token_expires_in_ms?: number;
  /**
   * TWO_STEP and BILL, open-connect's own field: the longest a token made by login is used, from
   * the provider's docs, when its session ends sooner than the answer says (Tableau's idle timeout).
   */
  token_max_age_ms?: number;
  signature?: { protocol: string; hmac_secret_encoding?: "hex" | "utf8" };
  token?: JwtTemplate;
  proxy?: {
    base_url?: string;
    headers?: Record<string, string>;
    /** Parts of every request open-connect doesn't send; an entry whose key is only here is refused. */
    query?: Record<string, string>;
    body?: Record<string, unknown>;
    /** A request that says whether a typed key is good (key-check.ts). Set it to undefined to skip the check. */
    verification?: KeyVerification | undefined;
  };
  /** OAUTH1: the request-token endpoint, its extra parameters, and how requests are signed. */
  request_url?: string;
  request_params?: Record<string, string>;
  signature_method?: string;
  /**
   * OAUTH1, open-connect's own field: false when the provider's request-token answer leaves out
   * `oauth_callback_confirmed`, which RFC 5849 §2.1 requires. Unset, a request token without it is refused.
   */
  oauth_callback_confirmed?: boolean;
  /** TWO_STEP: the token request's parameters and headers when a refresh token is held. */
  refresh_token_params?: Record<string, unknown>;
  refresh_token_headers?: Record<string, string>;
  assertion?: AssertionTemplate;
  /** TWO_STEP: fields the assertion is signed with, entered with the credential. */
  assertion_option?: Record<string, FieldSchema>;
  /** TWO_STEP: fields Nango takes from the integration; open-connect takes them with the credential. */
  integration_config?: Record<string, FieldSchema>;
  additional_steps?: TwoStepStep[];
  /** TWO_STEP: response headers kept with the credential (`set-cookie` becomes `_cookies`). */
  token_response_headers?: string[];
  allow_unverified_https?: boolean;
  credentials?: Record<string, FieldSchema>;
  connection_config?: Record<string, FieldSchema>;
  registration_url?: string;
  client_registration?: "dynamic" | "static" | "cimd";
  registration_params?: Record<string, string | string[]>;
  mcp_endpoint?: string;
  mcp_server_url?: string;
  post_connection_script?: string;
  /** open-connect's own field, set through overrides: an RFC 7009 revocation endpoint. */
  revoke_url?: string;
  /** The domains the provider's API and sign-in live under; a filled host must be one of them or under one. */
  allowed_hosts?: string[];
}

export type ProviderOverrides = Partial<ProviderSpec>;

/**
 * The MCP server a catalog entry names: `mcp_server_url`, or else `proxy.base_url` joined with
 * `mcp_endpoint`, the way Nango writes most of its MCP entries. Undefined for an entry that names none.
 */
export function catalogMcpUrl(
  spec: Pick<ProviderSpec, "mcp_server_url" | "mcp_endpoint" | "proxy">,
): string | undefined {
  if (spec.mcp_server_url) return spec.mcp_server_url;
  const base = spec.proxy?.base_url;
  if (typeof base !== "string" || base === "" || spec.mcp_endpoint === undefined) return undefined;
  const path = spec.mcp_endpoint.replace(/^\/+/, "");
  return path === "" ? base : `${base.replace(/\/+$/, "")}/${path}`;
}

/** Which catalog a provider's entry came from: open-connect's own, or Nango's optional fallback. */
export type CatalogSource = "open-connect" | "nango";

export interface ResolvedProvider extends ProviderSpec {
  name: string;
  source: CatalogSource;
  /**
   * URL fields left out because they are built from a value the provider learns per credential
   * (Salesforce's instance_url), with their templates: filled at use from the credential.
   */
  deferred?: Partial<Record<DeferredField, string>>;
  /**
   * TWO_STEP and BILL: URL fields built from a credential field (`${credentials.username}`), with their
   * templates, filled at each token request from the credential.
   */
  atUse?: Partial<Record<DeferredField, string>>;
}

/** Auth modes whose token is made from fields a person or admin enters (credentialed.ts). */
export const CREDENTIAL_MODES: ReadonlySet<AuthMode> = new Set(["TWO_STEP", "JWT", "SIGNATURE", "BILL"]);

/** Where the engine looks providers up. */
export interface CatalogOptions {
  /**
   * Look up a provider open-connect's own catalog lacks in the @nangohq/providers package. Default
   * true. That package's repo is under the Elastic License 2.0; set false to use open-connect's
   * catalog alone.
   */
  nangoFallback?: boolean;
}

const URL_FIELDS = [
  "request_url",
  "authorization_url",
  "token_url",
  "refresh_url",
  "registration_url",
  "mcp_server_url",
  "revoke_url",
] as const;

/** A URL field catalog.get can leave out until a credential has the values it needs. */
export type DeferredField = (typeof URL_FIELDS)[number] | "proxy.base_url";

/** An entry with overrides laid over it. An override of part of `proxy` keeps the entry's other proxy fields. */
export function mergeOverrides(spec: ProviderSpec, overrides: ProviderOverrides = {}): ProviderSpec {
  const given = Object.fromEntries(
    Object.entries(overrides).filter(([, value]) => value !== undefined),
  ) as ProviderOverrides;
  return {
    ...spec,
    ...given,
    ...(spec.proxy && given.proxy ? { proxy: { ...spec.proxy, ...given.proxy } } : {}),
  };
}

/**
 * The provider catalog, read as data: open-connect's own entries first, then (unless turned off)
 * Nango's. One provider's entry comes from one catalog; fields are never merged across the two.
 */
export function createCatalog(catalogOptions: CatalogOptions = {}) {
  const fallback = catalogOptions.nangoFallback !== false;
  return {
    /** Looks up a provider, resolving aliases, applying overrides and filling `${connectionConfig.*}`. */
    get(
      name: string,
      options: { connectionConfig?: Record<string, string>; overrides?: ProviderOverrides } = {},
    ) {
      const found = lookup(name, fallback);
      if (!found) {
        throw new OpenConnectError(
          "config_error",
          !fallback && lookup(name, true)
            ? `Provider "${name}" is only in Nango's catalog, and catalog.nangoFallback is off. Turn the fallback on, or add an entry for it to open-connect's catalog.`
            : `Unknown provider "${name}". Use a name from open-connect's catalog${fallback ? " or @nangohq/providers" : ""}.`,
        );
      }
      // The package caches provider objects, so work on a copy.
      const raw = structuredClone(found.spec) as ProviderSpec;
      const merged = mergeOverrides(raw, options.overrides);
      if (!SUPPORTED_AUTH_MODES.includes(merged.auth_mode)) {
        throw new OpenConnectError(
          "config_error",
          `Provider "${name}" uses auth mode ${String(merged.auth_mode)}, which open-connect doesn't run. ${UNBUILT_MODES[String(merged.auth_mode)] ?? ""}`.trim(),
        );
      }
      const connectionConfig = options.connectionConfig ?? {};
      refuseUnknownKeys(name, merged, connectionConfig);
      const vars: TemplateVars = { connectionConfig };
      const check = checkAgainstSchema(name, merged.connection_config);
      // Every given value meets its field's enum or pattern, including those only a header reads.
      for (const [key, value] of Object.entries(connectionConfig)) {
        const problem = check(`connectionConfig.${key}`, value);
        if (problem) throw new OpenConnectError("config_error", problem);
      }
      const where = (field: string) => `Provider "${name}" field ${field}`;
      const resolved: ResolvedProvider = { ...merged, name, source: found.source };
      const learned = learnedKeys(merged);
      const deferred: Partial<Record<DeferredField, string>> = {};
      const atUse: Partial<Record<DeferredField, string>> = {};
      for (const field of URL_FIELDS) {
        const value = merged[field];
        if (typeof value !== "string") continue;
        // A token URL built from a credential field is filled at each token request.
        if (CREDENTIAL_MODES.has(merged.auth_mode) && readsBeyondConfig(value)) {
          delete resolved[field];
          atUse[field] = value;
          continue;
        }
        // A URL built from a value learned per credential can't be filled from config; it waits for one.
        if (needsLearned(value, learned, connectionConfig)) {
          delete resolved[field];
          deferred[field] = value;
        } else resolved[field] = fillUrl(value, vars, where(field), check);
      }
      if (merged.authorization_params) {
        // Some providers ask for a fresh nonce as `${random}`.
        resolved.authorization_params = fillRecord(
          merged.authorization_params,
          { ...vars, random: randomBytes(16).toString("hex") },
          where("authorization_params"),
          check,
        );
      }
      if (merged.proxy?.base_url) {
        // An API base learned per credential (Salesforce's instance_url) waits the same way.
        const { base_url: base, ...rest } = merged.proxy;
        if (needsLearned(base, learned, connectionConfig)) {
          resolved.proxy = rest;
          deferred["proxy.base_url"] = base;
        } else resolved.proxy = { ...rest, base_url: fillUrl(base, vars, where("proxy.base_url"), check) };
      }
      if (Object.keys(deferred).length > 0) resolved.deferred = deferred;
      if (Object.keys(atUse).length > 0) resolved.atUse = atUse;
      return resolved;
    },

    /**
     * Fills a deferred URL field with the connection's values and those its credential learned. Throws
     * a config_error naming the missing key (never a value) when one isn't there.
     */
    fillDeferred(provider: ResolvedProvider, field: DeferredField, values: Record<string, string>): string {
      const template = provider.deferred?.[field];
      if (template === undefined) {
        throw new OpenConnectError("config_error", `Provider "${provider.name}" has no deferred ${field}.`);
      }
      const connectionConfig: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(values)) {
        connectionConfig[key] = value;
        // A learned key can be a path in the token response (Teamwork's installation.apiEndPoint).
        const parts = key.split(".");
        if (parts.length > 1) {
          let node = connectionConfig;
          for (const part of parts.slice(0, -1)) {
            const next = Object.hasOwn(node, part) ? node[part] : undefined;
            if (!next || typeof next !== "object") node[part] = {};
            node = node[part] as Record<string, unknown>;
          }
          node[parts.at(-1)!] = value;
        }
      }
      return fillUrl(
        template,
        { connectionConfig },
        `Provider "${provider.name}" field ${field}`,
        checkAgainstSchema(provider.name, provider.connection_config),
      );
    },

    /**
     * A copy of the provider's entry from the catalog it resolves from (open-connect's, or Nango's when
     * the fallback is on) with overrides laid over it, templates unfilled; undefined for an unknown name.
     */
    spec(name: string, overrides?: ProviderOverrides): ProviderSpec | undefined {
      const found = lookup(name, fallback);
      return found ? mergeOverrides(structuredClone(found.spec), overrides) : undefined;
    },

    /**
     * Checks a connection's connectionConfig keys against the provider's entry without filling
     * anything: a key the entry doesn't declare or use is a config_error naming the valid keys.
     */
    checkConfigKeys(
      name: string,
      connectionConfig: Record<string, string>,
      overrides: ProviderOverrides = {},
    ) {
      const found = lookup(name, fallback);
      if (!found) return;
      refuseUnknownKeys(name, mergeOverrides(found.spec, overrides), connectionConfig);
    },

    /** A provider's auth mode after overrides, without filling templates; undefined for an unknown name. */
    authMode(name: string, overrides: ProviderOverrides = {}): AuthMode | undefined {
      return overrides.auth_mode ?? lookup(name, fallback)?.spec.auth_mode;
    },

    /** Which catalog a provider resolves from; undefined for an unknown name. */
    source(name: string): CatalogSource | undefined {
      return lookup(name, fallback)?.source;
    },

    /** Every provider name this catalog resolves, sorted: open-connect's own, and Nango's when the fallback is on. */
    names(): string[] {
      const names = new Set(Object.keys(OWNED_PROVIDERS));
      if (fallback) for (const name of Object.keys(getProviders() ?? {})) names.add(name);
      return [...names].sort();
    },
  };
}

/**
 * A catalog with Nango's fallback always on, for code that has no engine options (scripts, tests,
 * one-off lookups). It ignores `catalog.nangoFallback`: an engine looks providers up in its own
 * catalog, made from its options, so library code serving connections should use the engine, or
 * `createCatalog({ nangoFallback: false })` to match an engine with the fallback off.
 */
export const catalog = createCatalog();

/** A provider's catalog entry before overrides and templates, from the catalog it resolved from. */
export function catalogEntry(name: string, source: CatalogSource): ProviderSpec | null {
  const found = lookup(name, source === "nango");
  return found?.source === source ? found.spec : null;
}

function lookup(name: string, fallback: boolean): { spec: ProviderSpec; source: CatalogSource } | null {
  if (Object.hasOwn(OWNED_PROVIDERS, name)) {
    const owned = OWNED_PROVIDERS[name];
    if (owned) return { spec: owned.spec, source: "open-connect" };
  }
  if (!fallback) return null;
  const all = getProviders() ?? {};
  const found = Object.hasOwn(all, name) ? getProvider(name) : null;
  return found && typeof found === "object"
    ? { spec: found as unknown as ProviderSpec, source: "nango" }
    : null;
}

const CONFIG_KEY = /\$\{connectionConfig\.([A-Za-z0-9_.-]+)\}/g;

/** Whether a template reads anything but connectionConfig (a credential field, a function). */
function readsBeyondConfig(template: string): boolean {
  return [...template.matchAll(/\$\{([^}]+)\}/g)].some(([, path]) => !path!.startsWith("connectionConfig."));
}

/**
 * The connectionConfig keys a provider learns per credential rather than from config: those the
 * catalog marks automated, and those it reads from the token response (token_response_metadata).
 */
export function learnedKeys(
  spec: Pick<ProviderSpec, "connection_config" | "token_response_metadata">,
): Set<string> {
  const keys = new Set(spec.token_response_metadata ?? []);
  for (const [key, field] of Object.entries(spec.connection_config ?? {})) {
    if (field?.automated === true) keys.add(key);
  }
  return keys;
}

/**
 * Whether a template waits for a value learned per credential: going through its alternatives in
 * order, the first that could be filled needs a learned key the config doesn't set. Gong's
 * `${connectionConfig.api_base_url_for_customer} || https://api.gong.io` waits, and falls back at use.
 */
function needsLearned(template: string, learned: Set<string>, given: Record<string, string>): boolean {
  const set = (key: string) => Object.hasOwn(given, key) && given[key] !== "";
  for (const alternative of template.split(" || ")) {
    const missing = [...alternative.matchAll(CONFIG_KEY)].map(([, key]) => key!).filter((key) => !set(key));
    if (missing.length === 0) return false;
    if (missing.every((key) => learned.has(key))) return true;
  }
  return false;
}

/** Every string a spec's templates can read: URLs, params, headers and the JWT template. */
function templateStrings(spec: ProviderSpec): string[] {
  const out: string[] = [];
  const walk = (value: unknown) => {
    if (typeof value === "string") out.push(value);
    else if (Array.isArray(value)) for (const item of value) walk(item);
    else if (value && typeof value === "object") for (const item of Object.values(value)) walk(item);
  };
  walk({ ...spec, connection_config: undefined, credentials: undefined });
  return out;
}

/** The connectionConfig keys an entry takes: those it declares and those its templates read. */
export function configKeys(spec: ProviderSpec): string[] {
  const keys = new Set(Object.keys(spec.connection_config ?? {}));
  for (const text of templateStrings(spec))
    for (const [, key] of text.matchAll(CONFIG_KEY)) if (key) keys.add(key);
  return [...keys].sort();
}

/** A connectionConfig key the entry doesn't take would be silently ignored, so refuse it. */
function refuseUnknownKeys(name: string, spec: ProviderSpec, given: Record<string, string>): void {
  const valid = configKeys(spec);
  const unknown = Object.keys(given).filter((key) => !valid.includes(key));
  if (unknown.length === 0) return;
  throw new OpenConnectError(
    "config_error",
    `Provider "${name}" doesn't take connectionConfig ${unknown.map((key) => `"${key}"`).join(", ")}. ${
      valid.length > 0 ? `It takes: ${valid.join(", ")}.` : "It takes no connectionConfig."
    }`,
  );
}

/** Refuses a connectionConfig value that the catalog's enum or pattern rules out. */
export function checkAgainstSchema(
  provider: string,
  schema: Record<string, FieldSchema> | undefined,
): ValueCheck {
  return (path, value) => {
    if (!path.startsWith("connectionConfig.")) return undefined;
    const key = path.slice("connectionConfig.".length);
    const field = schema && Object.hasOwn(schema, key) ? schema[key] : undefined;
    if (!field) return undefined;
    if (field.enum && !field.enum.includes(value)) {
      return `Provider "${provider}": connectionConfig.${key} must be one of ${field.enum.join(", ")}.`;
    }
    let pattern: RegExp | undefined;
    try {
      pattern = field.pattern ? new RegExp(field.pattern) : undefined;
    } catch {
      return `Provider "${provider}": connectionConfig.${key} can't be checked: the catalog's pattern for it isn't a JavaScript regular expression.`;
    }
    if (pattern && !pattern.test(value)) {
      return `Provider "${provider}": connectionConfig.${key} doesn't match the pattern ${field.pattern}.`;
    }
    return undefined;
  };
}
