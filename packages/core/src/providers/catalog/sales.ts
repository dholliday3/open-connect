import type { OwnedCatalog } from "./types.js";

/** A key sent as the Basic username with a blank password. */
const KEY_AS_USERNAME = {
  username: { type: "string", title: "API key", secret: true },
  password: { type: "string", hidden: true, default_value: "" },
};

/** Sales engagement, recruiting, work management and community. */
export const SALES: OwnedCatalog = {
  smartsheet: {
    spec: {
      display_name: "Smartsheet",
      auth_mode: "OAUTH2",
      authorization_url:
        "https://${connectionConfig.app_host}/b/authorize || https://app.smartsheet.com/b/authorize",
      token_url: "https://api.${connectionConfig.domain}/2.0/token || https://api.smartsheet.com/2.0/token",
      scope_separator: " ",
      proxy: { base_url: "https://api.${connectionConfig.domain} || https://api.smartsheet.com" },
      allowed_hosts: ["smartsheet.com", "smartsheetgov.com", "smartsheet.eu", "smartsheet.au"],
      connection_config: {
        // base-url: api.smartsheet.com, api.smartsheetgov.com, api.smartsheet.eu and api.smartsheet.au, each /2.0.
        domain: {
          type: "string",
          title: "Region",
          description:
            "Optional: smartsheet.com (default), smartsheetgov.com, smartsheet.eu or smartsheet.au.",
          enum: ["smartsheet.com", "smartsheetgov.com", "smartsheet.eu", "smartsheet.au"],
          optional: true,
        },
        app_host: {
          type: "string",
          title: "Authorization host",
          description: "Optional: the web app host that authorizes, default app.smartsheet.com.",
          pattern: "^app\\.([a-z0-9-]+\\.)*smartsheet(gov)?\\.(com|eu|au)$",
          optional: true,
        },
      },
    },
    source: [
      "https://developers.smartsheet.com/api/smartsheet/guides/advanced-topics/oauth",
      "https://developers.smartsheet.com/api/smartsheet/guides/basics/base-url.md",
    ],
    verified: false,
    note: "API paths are under /2.0. The OAuth page gives only app.smartsheet.com and api.smartsheet.com; the regional API hosts are from the base-URL page, but the regions' authorization and token hosts aren't documented, so they follow the API host unconfirmed. No revoke endpoint on these pages.",
  },
  outreach: {
    spec: {
      display_name: "Outreach",
      auth_mode: "OAUTH2",
      authorization_url: "https://api.outreach.io/oauth/authorize",
      token_url: "https://api.outreach.io/oauth/token",
      scope_separator: " ",
      proxy: { base_url: "https://api.outreach.io" },
    },
    source: ["https://developers.outreach.io/api/oauth/"],
    verified: true,
    note: "The page shows scopes joined with +, the URL encoding of a space. API paths are under /api/v2. No revoke endpoint on this page.",
  },
  salesloft: {
    spec: {
      display_name: "Salesloft",
      auth_mode: "OAUTH2",
      authorization_url: "https://accounts.salesloft.com/oauth/authorize",
      token_url: "https://accounts.salesloft.com/oauth/token",
    },
    source: ["https://developers.salesloft.com/docs/platform/api-basics/oauth-authentication/"],
    verified: false,
    note: "Authorize and token URLs confirmed; the client goes in the request body. The API base URL, scope separator and revocation aren't on Salesloft's pages read: set proxy.base_url with overrides.",
  },
  "gong-oauth": {
    spec: {
      display_name: "Gong (OAuth)",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.gong.io/oauth2/authorize",
      token_url: "https://app.gong.io/oauth2/generate-customer-token",
      // Token and refresh requests carry "Authorization: Basic base64(client_id:client_secret)".
      token_request_auth_method: "basic",
      scope_separator: " ",
      token_response_metadata: ["api_base_url_for_customer"],
      // "Each company has its own base URL", returned as api_base_url_for_customer.
      proxy: { base_url: "${connectionConfig.api_base_url_for_customer}" },
      // Gong's API hosts, such as https://us-1234.api.gong.io, are under gong.io.
      allowed_hosts: ["gong.io"],
      connection_config: {
        api_base_url_for_customer: {
          type: "string",
          title: "API base URL",
          pattern: "^https://[A-Za-z0-9.-]+$",
          automated: true,
        },
      },
    },
    source: [
      "https://help.gong.io/docs/create-an-app-for-gong",
      "https://help.gong.io/apidocs/gong-api-overview.md",
    ],
    verified: true,
    note: "The API base URL is the token response's api_base_url_for_customer, filled per credential; Gong names no shared API host.",
  },
  lever: {
    spec: {
      display_name: "Lever",
      auth_mode: "OAUTH2",
      authorization_url: "https://auth.lever.co/authorize",
      token_url: "https://auth.lever.co/oauth/token",
      authorization_params: { audience: "https://api.lever.co/v1/" },
      proxy: { base_url: "https://api.lever.co" },
    },
    source: ["https://hire.lever.co/developer/documentation"],
    verified: true,
    note: "No revoke endpoint on this page. API paths are under /v1.",
  },
  "lever-basic": {
    spec: {
      display_name: "Lever (API key)",
      auth_mode: "BASIC",
      proxy: { base_url: "https://api.lever.co" },
      credentials: KEY_AS_USERNAME,
    },
    source: ["https://hire.lever.co/developer/documentation"],
    verified: true,
    note: "API paths are under /v1.",
  },
  ashby: {
    spec: {
      display_name: "Ashby",
      auth_mode: "BASIC",
      proxy: { base_url: "https://api.ashbyhq.com" },
      credentials: KEY_AS_USERNAME,
    },
    source: ["https://developers.ashbyhq.com/reference/authentication"],
    verified: true,
  },
  "greenhouse-harvest": {
    spec: {
      display_name: "Greenhouse Harvest",
      auth_mode: "BASIC",
      proxy: { base_url: "https://harvest.greenhouse.io" },
      credentials: KEY_AS_USERNAME,
    },
    source: ["https://docs.greenhouse.io/harvest.html"],
    verified: true,
    note: "API paths are under /v1.",
  },
  discord: {
    spec: {
      display_name: "Discord",
      auth_mode: "OAUTH2",
      authorization_url: "https://discord.com/oauth2/authorize",
      token_url: "https://discord.com/api/oauth2/token",
      revoke_url: "https://discord.com/api/oauth2/token/revoke",
      scope_separator: " ",
      proxy: { base_url: "https://discord.com" },
    },
    source: ["https://docs.discord.com/developers/topics/oauth2"],
    verified: true,
    note: "API paths are under /api/v10.",
  },
  linkedin: {
    spec: {
      display_name: "LinkedIn",
      auth_mode: "OAUTH2",
      authorization_url: "https://www.linkedin.com/oauth/v2/authorization",
      token_url: "https://www.linkedin.com/oauth/v2/accessToken",
      scope_separator: " ",
      proxy: { base_url: "https://api.linkedin.com" },
    },
    source: ["https://learn.microsoft.com/en-us/linkedin/shared/authentication/authorization-code-flow"],
    verified: true,
    note: "No revoke endpoint in this article.",
  },
};
