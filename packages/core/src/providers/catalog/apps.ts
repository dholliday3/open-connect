import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

const DOCUSIGN_SOURCE = ["https://developers.docusign.com/platform/auth/authcode/authcode-get-token/"];
const DOCUSIGN_NOTE =
  "No proxy base URL: each account's API host is the base_uri that /oauth/userinfo returns. No revoke endpoint on this page.";
function docusign(host: string, display_name: string): ProviderSpec {
  return {
    display_name,
    auth_mode: "OAUTH2",
    authorization_url: `https://${host}/oauth/auth`,
    token_url: `https://${host}/oauth/token`,
    token_request_auth_method: "basic",
    scope_separator: " ",
  };
}

/** Commerce, marketing, messaging, files, e-signature, design and forms. */
export const APPS: OwnedCatalog = {
  shopify: {
    spec: {
      display_name: "Shopify",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.myshopify.com/admin/oauth/authorize",
      token_url: "https://${connectionConfig.subdomain}.myshopify.com/admin/oauth/access_token",
      scope_separator: ",",
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.myshopify.com",
        headers: { "X-Shopify-Access-Token": "${accessToken}" },
      },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Store name",
          description: "The part of the store's myshopify.com host before .myshopify.com.",
          // Shopify's shop check is ^[a-zA-Z0-9][a-zA-Z0-9\-]*\.myshopify\.com$; this is its first part.
          pattern: "^[a-zA-Z0-9][a-zA-Z0-9-]*$",
        },
      },
    },
    source: [
      "https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens/authorization-code-grant",
    ],
    verified: true,
    note: "Admin API paths are versioned (/admin/api/<version>/graphql.json). No revoke_url: none on this page.",
  },
  mailchimp: {
    spec: {
      display_name: "Mailchimp",
      auth_mode: "OAUTH2",
      authorization_url: "https://login.mailchimp.com/oauth2/authorize",
      token_url: "https://login.mailchimp.com/oauth2/token",
    },
    source: ["https://mailchimp.com/developer/marketing/guides/access-user-data-oauth-2/"],
    verified: false,
    note: "Authorize and token URLs confirmed. The per-account API host (data center) and token lifetime aren't on this page, so there is no proxy base URL.",
  },
  "klaviyo-oauth": {
    spec: {
      display_name: "Klaviyo (OAuth)",
      auth_mode: "OAUTH2",
      authorization_url: "https://www.klaviyo.com/oauth/authorize",
      token_url: "https://a.klaviyo.com/oauth/token",
      revoke_url: "https://a.klaviyo.com/oauth/revoke",
      token_request_auth_method: "basic",
      scope_separator: " ",
      proxy: { base_url: "https://a.klaviyo.com" },
    },
    source: ["https://developers.klaviyo.com/en/docs/set_up_oauth"],
    verified: true,
    note: "PKCE is required. API calls also need a revision header, which the caller sets.",
  },
  sendgrid: {
    spec: {
      display_name: "SendGrid",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.sendgrid.com", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "API key", secret: true } },
    },
    source: ["https://www.twilio.com/docs/sendgrid/for-developers/sending-email/api-getting-started"],
    verified: true,
    note: "Web API v3 paths are under /v3.",
  },
  twilio: {
    spec: {
      display_name: "Twilio",
      auth_mode: "BASIC",
      proxy: { base_url: "https://api.twilio.com" },
      credentials: {
        username: { type: "string", title: "API key SID (or Account SID)" },
        password: { type: "string", title: "API key secret (or Auth Token)", secret: true },
      },
    },
    source: ["https://www.twilio.com/docs/usage/requests-to-twilio"],
    verified: true,
    note: "Paths are versioned, such as /2010-04-01/Accounts.json.",
  },
  zoom: {
    spec: {
      display_name: "Zoom",
      auth_mode: "OAUTH2",
      authorization_url: "https://zoom.us/oauth/authorize",
      token_url: "https://zoom.us/oauth/token",
      revoke_url: "https://zoom.us/oauth/revoke",
      token_request_auth_method: "basic",
      proxy: { base_url: "https://api.zoom.us" },
    },
    source: [
      "https://zoom.us/.well-known/oauth-authorization-server",
      "https://developers.zoom.us/docs/integrations/oauth/",
    ],
    verified: true,
    note: "API paths are under /v2.",
  },
  dropbox: {
    spec: {
      display_name: "Dropbox",
      auth_mode: "OAUTH2",
      authorization_url: "https://www.dropbox.com/oauth2/authorize",
      token_url: "https://api.dropboxapi.com/oauth2/token",
      authorization_params: { token_access_type: "offline" },
      scope_separator: " ",
      proxy: { base_url: "https://api.dropboxapi.com" },
    },
    source: [
      "https://docs.dropboxapi.com/dropbox-api/docs/oauth",
      "https://docs.dropboxapi.com/dropbox-api/docs/get-started/authorization",
    ],
    verified: true,
    note: "token_access_type=offline asks for a refresh token. No revoke_url: /2/auth/token/revoke authenticates with the token being revoked, not RFC 7009. File content calls go to content.dropboxapi.com.",
  },
  box: {
    spec: {
      display_name: "Box",
      auth_mode: "OAUTH2",
      authorization_url: "https://account.box.com/api/oauth2/authorize",
      token_url: "https://api.box.com/oauth2/token",
      revoke_url: "https://api.box.com/oauth2/revoke",
      proxy: { base_url: "https://api.box.com" },
    },
    source: [
      "https://developer.box.com/guides/authentication/oauth2/without-sdk.md",
      "https://developer.box.com/reference/post-oauth2-revoke.md",
    ],
    verified: true,
    note: "Revoke takes client_id, client_secret and token in a form body. API paths are under /2.0.",
  },
  docusign: {
    spec: docusign("account.docusign.com", "DocuSign"),
    source: DOCUSIGN_SOURCE,
    verified: true,
    note: DOCUSIGN_NOTE,
  },
  "docusign-sandbox": {
    spec: docusign("account-d.docusign.com", "DocuSign (developer)"),
    source: DOCUSIGN_SOURCE,
    verified: true,
    note: DOCUSIGN_NOTE,
  },
  figma: {
    spec: {
      display_name: "Figma",
      auth_mode: "OAUTH2",
      authorization_url: "https://www.figma.com/oauth",
      token_url: "https://api.figma.com/v1/oauth/token",
      refresh_url: "https://api.figma.com/v1/oauth/refresh",
      token_request_auth_method: "basic",
      scope_separator: " ",
      proxy: { base_url: "https://api.figma.com" },
    },
    source: ["https://developers.figma.com/docs/rest-api/oauth-apps/"],
    verified: true,
    note: "No revoke endpoint documented. Figma for Government uses api.figma-gov.com.",
  },
  miro: {
    spec: {
      display_name: "Miro",
      auth_mode: "OAUTH2",
      authorization_url: "https://miro.com/oauth/authorize",
      token_url: "https://api.miro.com/v1/oauth/token",
      proxy: { base_url: "https://api.miro.com" },
    },
    source: ["https://developers.miro.com/docs/getting-started-with-oauth"],
    verified: true,
    note: "API paths are under /v2. No revoke endpoint or scope separator on this page.",
  },
  webflow: {
    spec: {
      display_name: "Webflow",
      auth_mode: "OAUTH2",
      authorization_url: "https://webflow.com/oauth/authorize",
      token_url: "https://api.webflow.com/oauth/access_token",
      scope_separator: " ",
    },
    source: ["https://developers.webflow.com/data/reference/oauth-app"],
    verified: true,
    note: "No proxy base URL: not on this page. No revoke_url: /oauth/revoke_authorization takes access_token, not RFC 7009's token.",
  },
  typeform: {
    spec: {
      display_name: "Typeform",
      auth_mode: "OAUTH2",
      authorization_url: "https://api.typeform.com/oauth/authorize",
      token_url: "https://api.typeform.com/oauth/token",
      scope_separator: " ",
      default_scopes: ["offline"],
      proxy: { base_url: "https://api.typeform.com" },
    },
    source: ["https://www.typeform.com/developers/get-started/applications/"],
    verified: true,
    note: "The offline scope returns a refresh token. Accounts in the EU data center use a separate host.",
  },
};
