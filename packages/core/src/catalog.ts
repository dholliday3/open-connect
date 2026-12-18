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
}

export type ProviderOverrides = Partial<ProviderSpec>;

/** Which catalog a provider's entry came from: open-connect's own, or Nango's optional fallback. */
export type CatalogSource = "open-connect" | "nango";

export interface ResolvedProvider extends ProviderSpec {
  name: string;
  source: CatalogSource;
}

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
  "authorization_url",
  "token_url",
  "refresh_url",
  "registration_url",
  "mcp_server_url",
  "revoke_url",
] as const;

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
      const resolved: ResolvedProvider = { ...merged, name, source: found.source };
      for (const field of URL_FIELDS) {
        const value = merged[field];
        if (typeof value !== "string") continue;
        // A URL built from a value learned per credential can't be filled from config; leave it out.
        if (needsAutomated(value, merged.connection_config, connectionConfig)) delete resolved[field];
        else resolved[field] = fillUrl(value, vars, where(field), check);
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
        resolved.proxy = {
          ...merged.proxy,
          base_url: fillUrl(merged.proxy.base_url, vars, where("proxy.base_url"), check),
        };
      }
      return resolved;
    },

    /** A provider's auth mode after overrides, without filling templates; undefined for an unknown name. */
    authMode(name: string, overrides: ProviderOverrides = {}): AuthMode | undefined {
      return overrides.auth_mode ?? lookup(name, fallback)?.spec.auth_mode;
    },

    /** Which catalog a provider resolves from; undefined for an unknown name. */
    source(name: string): CatalogSource | undefined {
      return lookup(name, fallback)?.source;
    },
  };
}

/** The catalog with Nango's fallback on, for code that has no engine options. */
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

function needsAutomated(
  template: string,
  schema: Record<string, FieldSchema> | undefined,
  given: Record<string, string>,
): boolean {
  for (const [, key] of template.matchAll(/\$\{connectionConfig\.([A-Za-z0-9_]+)\}/g)) {
    if (key && !Object.hasOwn(given, key) && schema && Object.hasOwn(schema, key) && schema[key]?.automated)
      return true;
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
