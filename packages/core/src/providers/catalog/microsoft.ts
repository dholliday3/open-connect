import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog, OwnedProvider } from "./types.js";

// Endpoints and client auth methods; the issuer is per tenant.
const DISCOVERY = "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration";
// {tenant} is common, organizations, consumers or a tenant id; scopes are space-separated; PKCE
// (S256) is supported; a refresh token comes back only with offline_access.
const AUTH_CODE = "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow";
// "a single endpoint, https://graph.microsoft.com".
const GRAPH = "https://learn.microsoft.com/en-us/graph/overview";
const NO_REVOKE =
  "No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens).";

const TENANT = {
  tenant: {
    type: "string",
    title: "Tenant",
    description: "common, organizations, consumers, or your tenant ID or domain. Default common.",
    // AUTH_CODE: "Valid values are common, organizations, consumers, and tenant identifiers" (GUID or domain).
    pattern: "^[A-Za-z0-9][A-Za-z0-9.-]*$",
    optional: true,
  },
} as const;

function endpoint(path: "authorize" | "token", fallback: string): string {
  return `https://login.microsoftonline.com/\${connectionConfig.tenant}/oauth2/v2.0/${path} || https://login.microsoftonline.com/${fallback}/oauth2/v2.0/${path}`;
}

/** A Microsoft Graph user-OAuth entry; `fallback` is the tenant used when none is configured. */
function graph(display_name: string, fallback = "common"): OwnedProvider {
  const spec: ProviderSpec = {
    display_name,
    auth_mode: "OAUTH2",
    authorization_url: endpoint("authorize", fallback),
    token_url: endpoint("token", fallback),
    scope_separator: " ",
    default_scopes: ["offline_access"],
    proxy: { base_url: "https://graph.microsoft.com" },
    connection_config: TENANT,
  };
  return { spec, source: [DISCOVERY, AUTH_CODE, GRAPH], verified: true, note: NO_REVOKE };
}

export const MICROSOFT: OwnedCatalog = {
  microsoft: graph("Microsoft (Graph)"),
  "microsoft-entra-id": graph("Microsoft Entra ID"),
  "microsoft-tenant-specific": graph("Microsoft (single tenant)", "organizations"),
  outlook: graph("Outlook"),
  "one-drive": graph("OneDrive"),
  "one-drive-personal": graph("OneDrive (personal)", "consumers"),
  "sharepoint-online": graph("SharePoint Online"),
  "microsoft-teams": graph("Microsoft Teams"),
  "microsoft-excel": graph("Microsoft Excel"),
  "microsoft-word": graph("Microsoft Word"),
  "microsoft-powerpoint": graph("Microsoft PowerPoint"),
  "microsoft-planner": graph("Microsoft Planner"),
  // v2-oauth2-client-creds-grant-flow: POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token,
  // grant_type client_credentials, scope https://graph.microsoft.com/.default; tenant is required.
  "microsoft-oauth2-cc": {
    spec: {
      display_name: "Microsoft (client credentials)",
      auth_mode: "OAUTH2_CC",
      token_url: "https://login.microsoftonline.com/${connectionConfig.tenantId}/oauth2/v2.0/token",
      scope_separator: " ",
      default_scopes: ["https://graph.microsoft.com/.default"],
      proxy: { base_url: "https://graph.microsoft.com" },
      connection_config: {
        tenantId: { ...TENANT.tenant, description: "Your tenant ID or domain.", optional: false },
      },
    },
    source: [
      "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow",
      GRAPH,
    ],
    verified: true,
    note: NO_REVOKE,
  },
};
