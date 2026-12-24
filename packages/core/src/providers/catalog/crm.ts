import type { FieldSchema, ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog, OwnedProvider } from "./types.js";

const SALESFORCE_ENDPOINTS =
  "https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_endpoints.htm&type=5";
const SALESFORCE_REVOKE =
  "https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_revoke_token.htm&type=5";

const SALESFORCE_TIMEOUT =
  "https://developer.salesforce.com/docs/platform/api-metadata/references/meta-types/metadata-profilesessionsetting.html";

// oauth-scope-parameter-values: "refresh_token, offline_access" are synonyms that allow a refresh token.
const SALESFORCE_SCOPES =
  "https://developer.salesforce.com/docs/platform/mobile-sdk/guide/oauth-scope-parameter-values.html";

const SALESFORCE_DOMAIN: Record<string, FieldSchema> = {
  hostname: {
    type: "string",
    title: "My Domain login host",
    description: "Optional: your My Domain host, such as mycompany.my.salesforce.com.",
    // A host name; a Lightning host (*.lightning.force.com) serves the UI, not OAuth.
    pattern:
      "^(?!.*\\.lightning\\.force\\.com$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$",
    optional: true,
  },
  // The org's API host, the token response's instance_url.
  instance_url: {
    type: "string",
    title: "Instance URL",
    pattern: "^https://[A-Za-z0-9.-]+$",
    automated: true,
  },
};

function salesforce(display_name: string, login: string): OwnedProvider {
  const url = (path: string) =>
    `https://\${connectionConfig.hostname}/services/oauth2/${path} || https://${login}/services/oauth2/${path}`;
  const spec: ProviderSpec = {
    display_name,
    auth_mode: "OAUTH2",
    authorization_url: url("authorize"),
    token_url: url("token"),
    revoke_url: url("revoke"),
    scope_separator: " ",
    default_scopes: ["offline_access"],
    // The API host is the org's instance_url from the token response.
    token_response_metadata: ["instance_url", "id"],
    // The answer has no expires_in: a token ends with the org's session timeout, and 15 minutes is the shortest an admin can pick.
    token_expires_in_ms: 15 * 60 * 1000,
    proxy: { base_url: "${connectionConfig.instance_url}" },
    // My Domain hosts: *.my.salesforce.com, *.lightning.force.com, *.my.salesforce-setup.com, *.my.salesforce-sites.com.
    allowed_hosts: ["salesforce.com", "force.com", "salesforce-setup.com", "salesforce-sites.com"],
    connection_config: SALESFORCE_DOMAIN,
  };
  return {
    spec,
    source: [SALESFORCE_ENDPOINTS, SALESFORCE_REVOKE, SALESFORCE_SCOPES, SALESFORCE_TIMEOUT],
    verified: true,
    note: "The API base URL is the token response's instance_url, filled per credential. The token answer states no lifetime, so tokens are refreshed as if they lasted 15 minutes, the shortest session timeout. Where yours is longer: set overrides.token_expires_in_ms.",
  };
}

// zoho.com/accounts/protocol/oauth/multi-dc.html: one accounts server per data center.
const ZOHO_ACCOUNTS = {
  extension: {
    type: "string",
    title: "Data center domain",
    description: "Outside the US data center: the accounts domain's ending, such as eu for accounts.zoho.eu.",
    enum: ["com", "eu", "in", "com.au", "jp", "sa", "uk"],
    optional: true,
  },
  // Zoho's callback names the accounts server as accounts-server.
  "accounts-server": {
    type: "string",
    title: "Accounts server",
    description: "Outside the US data center: your accounts server, such as https://accounts.zoho.eu.",
    pattern: "^https://accounts\\.(zoho\\.(com|eu|in|com\\.au|jp|sa|uk)|zohocloud\\.ca)$",
    optional: true,
  },
  // The token response's api_domain, such as https://www.zohoapis.eu: learned per credential.
  api_domain: {
    type: "string",
    title: "API domain",
    pattern: "^https://[A-Za-z0-9.-]+$",
    automated: true,
  },
} satisfies Record<string, FieldSchema>;

// multi-dc: each data center's accounts server (accounts.zoho.<extension>, accounts.zohocloud.ca) and
// API domain (www.zohoapis.<extension>, www.zohoapis.ca); a learned api_domain must be on one of them.
const ZOHO_HOSTS = [
  ...ZOHO_ACCOUNTS.extension.enum.flatMap((extension) => [`zoho.${extension}`, `zohoapis.${extension}`]),
  "zohocloud.ca",
  "zohoapis.ca",
];

// multi-dc: "Use this domain in all API endpoints", such as https://www.zohoapis.eu/crm/v7/Leads.
const ZOHO_API = "https://www.zohoapis.${connectionConfig.extension} || ${connectionConfig.api_domain}";

function zoho(display_name: string, extra: string[], base = ZOHO_API, note = ""): OwnedProvider {
  return {
    spec: {
      display_name,
      auth_mode: "OAUTH2",
      authorization_url:
        "https://accounts.zoho.${connectionConfig.extension}/oauth/v2/auth || ${connectionConfig.accounts-server}/oauth/v2/auth || https://accounts.zoho.com/oauth/v2/auth",
      token_url:
        "https://accounts.zoho.${connectionConfig.extension}/oauth/v2/token || ${connectionConfig.accounts-server}/oauth/v2/token || https://accounts.zoho.com/oauth/v2/token",
      // "If you want to generate the refresh token, set this value as offline."
      authorization_params: { access_type: "offline" },
      scope_separator: ",",
      // The service API host is the token response's api_domain.
      token_response_metadata: ["api_domain"],
      proxy: { base_url: base },
      allowed_hosts: ZOHO_HOSTS,
      connection_config: ZOHO_ACCOUNTS,
    },
    source: [
      "https://www.zoho.com/accounts/protocol/oauth/web-server-applications.html",
      "https://www.zoho.com/accounts/protocol/oauth/multi-dc.html",
      "https://www.zoho.com/crm/developer/docs/api/v8/auth-request.html",
      ...extra,
    ],
    verified: true,
    note: `${note}No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read.`,
  };
}

export const CRM: OwnedCatalog = {
  salesforce: salesforce("Salesforce", "login.salesforce.com"),
  "salesforce-sandbox": salesforce("Salesforce (sandbox)", "test.salesforce.com"),
  hubspot: {
    spec: {
      display_name: "HubSpot",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.hubspot.com/oauth/authorize",
      // The 2026-03 versioned token endpoint; introspection is {token_url}/introspect.
      token_url: "https://api.hubapi.com/oauth/2026-09/token",
      revoke_url: "https://api.hubapi.com/oauth/2026-09/token/revoke",
      scope_separator: " ",
      post_connection_script: "hubspotPostConnection",
      proxy: { base_url: "https://api.hubapi.com" },
    },
    source: [
      "https://developers.hubspot.com/docs/apps/developer-platform/build-apps/authentication/oauth/working-with-oauth",
      "https://developers.hubspot.com/docs/api-reference/2026-03/authentication/oauth-tokens/refresh-oauth-token.md",
      "https://developers.hubspot.com/docs/api-reference/2026-03/authentication/oauth-tokens/token-introspect.md",
      "https://developers.hubspot.com/docs/api-reference/2026-03/authentication/oauth-tokens/revoke-token.md",
      "https://developers.hubspot.com/docs/api-reference/latest/authentication/oauth-tokens/revoke-token.md",
    ],
    verified: true,
    note: "post_connection_script is open-connect's own hook name: after connect it records hub_id as portalId.",
  },
  "hubspot-mcp": {
    spec: { display_name: "HubSpot MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.hubspot.com" },
    source: [
      "https://developers.hubspot.com/docs/apps/developer-platform/build-apps/integrate-with-the-remote-hubspot-mcp-server",
    ],
    verified: true,
    note: "The page doesn't say whether dynamic client registration works; HubSpot issues MCP clients from a custom connector, so set clientId.",
  },
  pipedrive: {
    spec: {
      display_name: "Pipedrive",
      auth_mode: "OAUTH2",
      authorization_url: "https://oauth.pipedrive.com/oauth/authorize",
      token_url: "https://oauth.pipedrive.com/oauth/token",
      token_request_auth_method: "basic",
      // RFC 7009: a form body with token and token_type_hint, Basic client auth (app-uninstallation page).
      revoke_url: "https://oauth.pipedrive.com/oauth/revoke",
      // "The base URL path, including the company_domain, where the requests can be sent to."
      token_response_metadata: ["api_domain"],
      proxy: { base_url: "${connectionConfig.api_domain}/api" },
      // api_domain is the company's own host, such as https://acme.pipedrive.com.
      allowed_hosts: ["pipedrive.com"],
      connection_config: {
        api_domain: {
          type: "string",
          title: "API domain",
          pattern: "^https://[A-Za-z0-9.-]+$",
          automated: true,
        },
      },
    },
    source: [
      "https://pipedrive.readme.io/docs/marketplace-oauth-authorization",
      "https://pipedrive.readme.io/docs/app-uninstallation",
    ],
    verified: true,
    note: "Revoking the refresh token marks the app uninstalled for that user. The API base URL is the token response's api_domain plus /api (paths under /v1 or /v2), filled per credential.",
  },
  zoho: zoho("Zoho", ["https://www.zoho.com/crm/developer/docs/api/v8/multi-dc.html"]),
  "zoho-crm": zoho("Zoho CRM", [
    "https://www.zoho.com/crm/developer/docs/api/v8/oauth-overview.html",
    "https://www.zoho.com/crm/developer/docs/api/v8/multi-dc.html",
  ]),
  "zoho-desk": zoho(
    "Zoho Desk",
    ["https://desk.zoho.com/DeskAPIDocument"],
    "https://desk.zoho.com/api",
    "API paths are under /v1. Desk has a host per data center (desk.zoho.eu, desk.zoho.in, desk.zoho.com.au, desk.zoho.jp, desk.zohocloud.ca and others): outside the US, override proxy.base_url. ",
  ),
  "zoho-books": zoho("Zoho Books", ["https://www.zoho.com/crm/developer/docs/api/v8/multi-dc.html"]),
  intercom: {
    spec: {
      display_name: "Intercom",
      auth_mode: "OAUTH2",
      authorization_url:
        "https://app.${connectionConfig.region}.intercom.com/oauth || https://app.intercom.com/oauth",
      token_url: "https://api.intercom.io/auth/eagle/token",
      // rest-apis: US https://api.intercom.io, EU https://api.eu.intercom.io, AU https://api.au.intercom.io.
      proxy: { base_url: "https://api.${connectionConfig.region}.intercom.io || https://api.intercom.io" },
      allowed_hosts: ["intercom.com", "intercom.io"],
      connection_config: {
        region: {
          type: "string",
          title: "Region",
          description: "EU or AU workspaces only: eu or au.",
          enum: ["eu", "au"],
          optional: true,
        },
      },
    },
    source: [
      "https://developers.intercom.com/docs/build-an-integration/learn-more/authentication/setting-up-oauth",
      "https://developers.intercom.com/building-apps/docs/rest-apis",
    ],
    verified: true,
    note: "EU and AU workspaces (set region) authorize at app.eu.intercom.com or app.au.intercom.com and call api.eu.intercom.io or api.au.intercom.io; the OAuth page gives one token URL for every region. Tokens don't expire and there is no refresh token. Scopes are set on the app.",
  },
  zendesk: {
    spec: {
      display_name: "Zendesk",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.zendesk.com/oauth/authorizations/new",
      token_url: "https://${connectionConfig.subdomain}.zendesk.com/oauth/tokens",
      // expires_in (300 to 172,800 seconds) on the token and refresh requests asks for an expiring
      // access token, which brings a refresh token; 1800 is Zendesk's stated default.
      token_params: { expires_in: "1800" },
      refresh_params: { expires_in: "1800" },
      scope_separator: " ",
      proxy: { base_url: "https://${connectionConfig.subdomain}.zendesk.com" },
      allowed_hosts: ["zendesk.com"],
      connection_config: {
        subdomain: { type: "string", title: "Subdomain", description: "The acme in acme.zendesk.com." },
      },
    },
    source: [
      "https://support.zendesk.com/hc/en-us/articles/4408845965210-Using-OAuth-authentication-with-your-application",
    ],
    verified: true,
    note: "No revoke_url: the page documents none. API paths are under /api/v2.",
  },
  freshdesk: {
    spec: {
      display_name: "Freshdesk",
      auth_mode: "BASIC",
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.freshdesk.com",
        verification: { endpoints: ["/api/v2/agents/me"] },
      },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Freshdesk subdomain",
          description: "The acme in acme.freshdesk.com.",
          pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$",
        },
      },
      // "Use your personal API key as the username ... with any placeholder characters as the password (the docs use X)".
      credentials: {
        username: { type: "string", title: "API key", secret: true },
        password: { type: "string", hidden: true, default_value: "X" },
      },
    },
    source: ["https://developers.freshdesk.com/api/"],
    verified: true,
    note: "API paths are under /api/v2.",
  },
  front: {
    spec: {
      display_name: "Front",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.frontapp.com/oauth/authorize",
      token_url: "https://app.frontapp.com/oauth/token",
      token_request_auth_method: "basic",
      proxy: { base_url: "https://api2.frontapp.com" },
    },
    source: ["https://dev.frontapp.com/docs/oauth", "https://dev.frontapp.com/docs/base-url"],
    verified: true,
    note: "No revoke_url: the OAuth page documents none.",
  },
  "helpscout-mailbox": {
    spec: {
      display_name: "Help Scout (Mailbox API)",
      auth_mode: "OAUTH2",
      authorization_url: "https://secure.helpscout.net/authentication/authorizeClientApplication",
      token_url: "https://api.helpscout.net/v2/oauth2/token",
      proxy: { base_url: "https://api.helpscout.net" },
    },
    source: ["https://developer.helpscout.com/mailbox-api/overview/authentication/"],
    verified: true,
    note: "No scopes and no revoke_url on the page. API paths are under /v2.",
  },
};
