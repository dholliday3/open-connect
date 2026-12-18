import { randomBytes } from "node:crypto";
import { getProvider, getProviders } from "@nangohq/providers";
import { OpenConnectError } from "./errors.js";
import { EXTRA_PROVIDERS } from "./providers/extra.js";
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
  | "APP";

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
];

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

/** The catalog fields open-connect reads. Field names match `@nangohq/providers`. */
export interface ProviderSpec {
  display_name: string;
  auth_mode: AuthMode;
  authorization_url?: string;
  authorization_params?: Record<string, string>;
  authorization_url_replacements?: Record<string, string>;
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
  token_expires_in_ms?: number;
  signature?: { protocol: string };
  token?: JwtTemplate;
  proxy?: { base_url?: string; headers?: Record<string, string> };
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

export interface ResolvedProvider extends ProviderSpec {
  name: string;
  /**
   * URL fields left out because they are built from a value the provider learns per credential
   * (Salesforce's instance_url), with their templates: filled at use from the credential.
   */
  deferred?: Partial<Record<DeferredField, string>>;
}

const URL_FIELDS = [
  "authorization_url",
  "token_url",
  "refresh_url",
  "registration_url",
  "mcp_server_url",
  "revoke_url",
] as const;

/** A URL field catalog.get can leave out until a credential has the values it needs. */
export type DeferredField = (typeof URL_FIELDS)[number] | "proxy.base_url";

/** The pinned provider catalog, read as data. */
export const catalog = {
  /** Looks up a provider, resolving aliases, applying overrides and filling `${connectionConfig.*}`. */
  get(
    name: string,
    options: { connectionConfig?: Record<string, string>; overrides?: ProviderOverrides } = {},
  ) {
    const found = lookup(name);
    if (!found) {
      throw new OpenConnectError(
        "config_error",
        `Unknown provider "${name}". Use a name from @nangohq/providers.`,
      );
    }
    // The package caches provider objects, so work on a copy.
    const raw = structuredClone(found) as unknown as ProviderSpec;
    const overrides = Object.fromEntries(
      Object.entries(options.overrides ?? {}).filter(([, value]) => value !== undefined),
    ) as ProviderOverrides;
    const merged: ProviderSpec = { ...raw, ...overrides };
    // An override of proxy.base_url (a self-hosted host) keeps the catalog's proxy headers.
    if (raw.proxy && overrides.proxy) merged.proxy = { ...raw.proxy, ...overrides.proxy };
    if (!SUPPORTED_AUTH_MODES.includes(merged.auth_mode)) {
      throw new OpenConnectError(
        "config_error",
        `Provider "${name}" uses auth mode ${String(merged.auth_mode)}, which open-connect doesn't support yet.`,
      );
    }
    const connectionConfig = options.connectionConfig ?? {};
    const vars: TemplateVars = { connectionConfig };
    const check = checkAgainstSchema(name, merged.connection_config);
    const where = (field: string) => `Provider "${name}" field ${field}`;
    const resolved: ResolvedProvider = { ...merged, name };
    const learned = learnedKeys(merged);
    const deferred: Partial<Record<DeferredField, string>> = {};
    for (const field of URL_FIELDS) {
      const value = merged[field];
      if (typeof value !== "string") continue;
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

  /** A copy of the provider's catalog entry, templates unfilled; undefined for an unknown name. */
  spec(name: string): ProviderSpec | undefined {
    const found = lookup(name);
    return found ? (structuredClone(found) as unknown as ProviderSpec) : undefined;
  },

  /** A provider's auth mode after overrides, without filling templates; undefined for an unknown name. */
  authMode(name: string, overrides: ProviderOverrides = {}): AuthMode | undefined {
    return overrides.auth_mode ?? (lookup(name) as ProviderSpec | null)?.auth_mode;
  },
};

function lookup(name: string): object | null {
  const all = getProviders() ?? {};
  const found = Object.hasOwn(all, name)
    ? getProvider(name)
    : Object.hasOwn(EXTRA_PROVIDERS, name)
      ? EXTRA_PROVIDERS[name]
      : null;
  return found && typeof found === "object" ? found : null;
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
    const missing = [...alternative.matchAll(/\$\{connectionConfig\.([A-Za-z0-9_.-]+)\}/g)]
      .map(([, key]) => key!)
      .filter((key) => !set(key));
    if (missing.length === 0) return false;
    if (missing.every((key) => learned.has(key))) return true;
  }
  return false;
}

/** Refuses a connectionConfig value that the catalog's enum or pattern rules out. */
function checkAgainstSchema(provider: string, schema: Record<string, FieldSchema> | undefined): ValueCheck {
  return (path, value) => {
    if (!path.startsWith("connectionConfig.")) return undefined;
    const key = path.slice("connectionConfig.".length);
    const field = schema && Object.hasOwn(schema, key) ? schema[key] : undefined;
    if (!field) return undefined;
    if (field.enum && !field.enum.includes(value)) {
      return `Provider "${provider}": connectionConfig.${key} must be one of ${field.enum.join(", ")}.`;
    }
    if (field.pattern && !new RegExp(field.pattern).test(value)) {
      return `Provider "${provider}": connectionConfig.${key} doesn't match the pattern ${field.pattern}.`;
    }
    return undefined;
  };
}
