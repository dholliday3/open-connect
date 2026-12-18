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
      authorization_url: "https://app.smartsheet.com/b/authorize",
      token_url: "https://api.smartsheet.com/2.0/token",
      scope_separator: " ",
      proxy: { base_url: "https://api.smartsheet.com" },
    },
    source: ["https://developers.smartsheet.com/api/smartsheet/guides/advanced-topics/oauth"],
    verified: true,
    note: "The API base is the token endpoint's /2.0 root. No revoke endpoint on this page. API paths are under /2.0.",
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
    note: "Authorize and token URLs confirmed; the API base URL, scope separator and revocation aren't on this page.",
  },
  "gong-oauth": {
    spec: {
      display_name: "Gong (OAuth)",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.gong.io/oauth2/authorize",
      token_url: "https://app.gong.io/oauth2/generate-customer-token",
      scope_separator: " ",
      token_response_metadata: ["api_base_url_for_customer"],
    },
    source: ["https://help.gong.io/docs/create-an-app-for-gong"],
    verified: true,
    note: "Each customer's API host is api_base_url_for_customer in the token response (kept as metadata), so there is no fixed proxy base URL.",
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
