import { getProvider } from "@nangohq/providers";
import { OpenConnectError } from "./errors.js";
import { fillRecord, fillTemplate, type TemplateVars } from "./template.js";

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
}

export type ProviderOverrides = Partial<ProviderSpec>;

export interface ResolvedProvider extends ProviderSpec {
  name: string;
}

const URL_FIELDS = [
  "authorization_url",
  "token_url",
  "refresh_url",
  "registration_url",
  "mcp_server_url",
] as const;

/** The pinned provider catalog, read as data. */
export const catalog = {
  /** Looks up a provider, resolving aliases, applying overrides and filling `${connectionConfig.*}`. */
  get(
    name: string,
    options: { connectionConfig?: Record<string, string>; overrides?: ProviderOverrides } = {},
  ) {
    const raw = getProvider(name) as unknown as ProviderSpec | null;
    if (!raw) {
      throw new OpenConnectError(
        "config_error",
        `Unknown provider "${name}". Use a name from @nangohq/providers.`,
      );
    }
    const merged: ProviderSpec = { ...raw, ...options.overrides };
    if (!SUPPORTED_AUTH_MODES.includes(merged.auth_mode)) {
      throw new OpenConnectError(
        "config_error",
        `Provider "${name}" uses auth mode ${String(merged.auth_mode)}, which open-connect doesn't support yet.`,
      );
    }
    const vars: TemplateVars = { connectionConfig: options.connectionConfig ?? {} };
    const where = (field: string) => `Provider "${name}" field ${field}`;
    const resolved: ResolvedProvider = { ...merged, name };
    for (const field of URL_FIELDS) {
      const value = merged[field];
      if (typeof value === "string") resolved[field] = fillTemplate(value, vars, where(field));
    }
    if (merged.authorization_params) {
      resolved.authorization_params = fillRecord(
        merged.authorization_params,
        vars,
        where("authorization_params"),
      );
    }
    if (merged.proxy?.base_url) {
      resolved.proxy = {
        ...merged.proxy,
        base_url: fillTemplate(merged.proxy.base_url, vars, where("proxy.base_url")),
      };
    }
    return resolved;
  },
};
