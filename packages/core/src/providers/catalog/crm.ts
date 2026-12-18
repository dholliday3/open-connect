import type { FieldSchema, ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog, OwnedProvider } from "./types.js";

const SALESFORCE_ENDPOINTS =
  "https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_endpoints.htm&type=5";
const SALESFORCE_REVOKE =
  "https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_revoke_token.htm&type=5";

const SALESFORCE_DOMAIN: Record<string, FieldSchema> = {
  hostname: {
    type: "string",
    title: "My Domain login host",
    description: "Optional: your My Domain host, such as mycompany.my.salesforce.com.",
    optional: true,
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
    // The API host is the org's instance_url from the token response.
    token_response_metadata: ["instance_url", "id"],
    connection_config: SALESFORCE_DOMAIN,
  };
  return { spec, source: [SALESFORCE_ENDPOINTS, SALESFORCE_REVOKE], verified: true };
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
  accountsServer: {
    type: "string",
    title: "Accounts server",
    description: "Outside the US data center: your accounts server, such as https://accounts.zoho.eu.",
    pattern: "^https://accounts\\.(zoho\\.(com|eu|in|com\\.au|jp|sa|uk)|zohocloud\\.ca)$",
    optional: true,
  },
} satisfies Record<string, FieldSchema>;

function zoho(display_name: string, extra: string[]): OwnedProvider {
  return {
    spec: {
      display_name,
      auth_mode: "OAUTH2",
      authorization_url:
        "https://accounts.zoho.${connectionConfig.extension}/oauth/v2/auth || ${connectionConfig.accountsServer}/oauth/v2/auth || https://accounts.zoho.com/oauth/v2/auth",
      token_url:
        "https://accounts.zoho.${connectionConfig.extension}/oauth/v2/token || ${connectionConfig.accountsServer}/oauth/v2/token || https://accounts.zoho.com/oauth/v2/token",
      // "If you want to generate the refresh token, set this value as offline."
      authorization_params: { access_type: "offline" },
      scope_separator: ",",
      // The service API host is the token response's api_domain.
      token_response_metadata: ["api_domain"],
      connection_config: ZOHO_ACCOUNTS,
    },
    source: [
      "https://www.zoho.com/accounts/protocol/oauth/web-server-applications.html",
      "https://www.zoho.com/accounts/protocol/oauth/multi-dc.html",
      "https://www.zoho.com/crm/developer/docs/api/v8/auth-request.html",
      ...extra,
    ],
    verified: true,
    note: "No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read.",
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
      // "The base URL path, including the company_domain, where the requests can be sent to."
      token_response_metadata: ["api_domain"],
    },
    source: ["https://pipedrive.readme.io/docs/marketplace-oauth-authorization"],
    verified: true,
    note: "No revoke_url or fixed API base URL on the page read; calls go to the token response's api_domain.",
  },
  zoho: zoho("Zoho", []),
  "zoho-crm": zoho("Zoho CRM", ["https://www.zoho.com/crm/developer/docs/api/v8/oauth-overview.html"]),
  "zoho-desk": zoho("Zoho Desk", []),
  "zoho-books": zoho("Zoho Books", []),
  intercom: {
    spec: {
      display_name: "Intercom",
      auth_mode: "OAUTH2",
      authorization_url:
        "https://app.${connectionConfig.region}.intercom.com/oauth || https://app.intercom.com/oauth",
      token_url: "https://api.intercom.io/auth/eagle/token",
      proxy: { base_url: "https://api.intercom.io" },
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
    ],
    verified: true,
    note: "EU and AU workspaces authorize at app.eu.intercom.com and app.au.intercom.com (set region); the token and API host is the same for every region. Tokens don't expire and there is no refresh token. Scopes are set on the app.",
  },
  zendesk: {
    spec: {
      display_name: "Zendesk",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.zendesk.com/oauth/authorizations/new",
      token_url: "https://${connectionConfig.subdomain}.zendesk.com/oauth/tokens",
      scope_separator: " ",
      proxy: { base_url: "https://${connectionConfig.subdomain}.zendesk.com" },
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
      proxy: { base_url: "https://${connectionConfig.subdomain}.freshdesk.com" },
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
