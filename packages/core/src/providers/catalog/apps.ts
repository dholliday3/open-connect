import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

const DOCUSIGN_SOURCE = [
  "https://developers.docusign.com/platform/auth/authcode/authcode-get-token/",
  // "For the sandbox environment, the base URI is demo.docusign.net"; it "will change to www.docusign.net"
  // in production, where other accounts live on hosts such as na2.docusign.net.
  "https://docusign.com/blog/developers/dsdev-from-the-trenches-your-apps-approved-for-go-live-now-configure-your-production-account",
];
const DOCUSIGN_NOTE =
  "eSignature paths are under /restapi. A production account may live on another host (na2.docusign.net, ca.docusign.net…): its base_uri from /oauth/userinfo; override proxy.base_url for those. No revoke endpoint on the auth pages.";
function docusign(host: string, apiHost: string, display_name: string): ProviderSpec {
  return {
    display_name,
    auth_mode: "OAUTH2",
    authorization_url: `https://${host}/oauth/auth`,
    token_url: `https://${host}/oauth/token`,
    token_request_auth_method: "basic",
    scope_separator: " ",
    proxy: { base_url: `https://${apiHost}` },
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
      // expiring=1 asks for an expiring offline token with a refresh token; apps created on or after
      // December 1, 2026 must use them.
      token_params: { expiring: "1" },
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
      "https://shopify.dev/docs/apps/build/authentication-authorization/access-token-types/offline-access-tokens",
    ],
    verified: true,
    note: "Asks for expiring offline tokens (expiring=1), which Shopify requires of apps created from December 1, 2026. Admin API paths are versioned (/admin/api/<version>/graphql.json). No revoke_url: none on this page.",
  },
  mailchimp: {
    spec: {
      display_name: "Mailchimp",
      auth_mode: "OAUTH2",
      authorization_url: "https://login.mailchimp.com/oauth2/authorize",
      token_url: "https://login.mailchimp.com/oauth2/token",
      // "The <dc> part of the URL corresponds to the data center for your account"; the quick start
      // calls https://api.mailchimp.com/3.0/ with no data center.
      proxy: { base_url: "https://${connectionConfig.dc}.api.mailchimp.com || https://api.mailchimp.com" },
      connection_config: {
        dc: {
          type: "string",
          title: "Data center",
          description: "The account's data center, such as us6.",
          pattern: "^[a-z]+\\d*$",
          automated: true,
        },
      },
    },
    source: [
      "https://mailchimp.com/developer/marketing/guides/access-user-data-oauth-2/",
      "https://mailchimp.com/developer/marketing/api-concepts/authentication/oauth-2.md",
      "https://mailchimp.com/developer/guides/marketing-api-conventions/",
      "https://www.mailchimp.com/developer/marketing/guides/quick-start",
    ],
    verified: false,
    note: "Tokens \"have no expiry, so there is no refresh_token\". API paths are under /3.0, on the account's data-center host once dc is known, else api.mailchimp.com. How an OAuth app learns dc isn't on the pages read.",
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
      proxy: {
        base_url: "https://a.klaviyo.com",
        // Every API call names a revision; revisions retire two years after release.
        headers: { revision: "${connectionConfig.revision} || 2026-10-15" },
      },
      connection_config: {
        revision: {
          type: "string",
          title: "API revision",
          description: "Optional: the revision header to send, such as 2026-10-15 (the default).",
          pattern: "^\\d{4}-\\d{2}-\\d{2}(\\.pre)?$",
          optional: true,
        },
      },
    },
    source: [
      "https://developers.klaviyo.com/en/docs/set_up_oauth",
      "https://developers.klaviyo.com/en/docs/api_versioning_and_deprecation_policy",
    ],
    verified: true,
    note: "PKCE is required. API calls send revision 2026-10-15, the newest revision on Klaviyo's versioning page, unless connectionConfig.revision names another.",
  },
  sendgrid: {
    spec: {
      display_name: "SendGrid",
      auth_mode: "API_KEY",
      // Every key may read its own scopes; one that isn't valid gets a 401.
      proxy: {
        base_url: "https://api.sendgrid.com",
        headers: { authorization: "Bearer ${apiKey}" },
        verification: { endpoints: ["/v3/scopes"] },
      },
      credentials: { apiKey: { type: "string", title: "API key", secret: true } },
    },
    source: [
      "https://www.twilio.com/docs/sendgrid/for-developers/sending-email/api-getting-started",
      "https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions/retrieve-a-list-of-scopes-for-which-this-user-has-access",
    ],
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
      // "The https://api.zoom.us/v2/ URL is the default request base URL."
      proxy: { base_url: "https://api.zoom.us/v2" },
    },
    source: [
      "https://zoom.us/.well-known/oauth-authorization-server",
      "https://developers.zoom.us/docs/integrations/oauth/",
      "https://developers.zoom.us/docs/api/using-zoom-apis/",
    ],
    verified: true,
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
    spec: docusign("account.docusign.com", "www.docusign.net", "DocuSign"),
    source: DOCUSIGN_SOURCE,
    verified: true,
    note: DOCUSIGN_NOTE,
  },
  "docusign-sandbox": {
    spec: docusign("account-d.docusign.com", "demo.docusign.net", "DocuSign (developer)"),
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
      proxy: { base_url: "https://api.webflow.com" },
    },
    source: [
      "https://developers.webflow.com/data/reference/oauth-app",
      "https://developers.webflow.com/data/reference/versioning.md",
    ],
    verified: true,
    note: "API paths are under /v2 (or /beta). No revoke_url: /oauth/revoke_authorization takes access_token, not RFC 7009's token.",
  },
  calendly: {
    spec: {
      display_name: "Calendly",
      auth_mode: "OAUTH2",
      authorization_url: "https://auth.calendly.com/oauth/authorize",
      token_url: "https://auth.calendly.com/oauth/token",
      // "Use HTTP Basic authentication with your client ID as the username and your client secret as the password."
      token_request_auth_method: "basic",
      // The token response's owner and organization are links on the API host.
      token_response_metadata: ["owner", "organization"],
      proxy: { base_url: "https://api.calendly.com" },
    },
    source: [
      "https://developer.calendly.com/creating-an-oauth-app",
      "https://developer.calendly.com/api-docs/calendly-o-auth/o-auth/post-oauth-refresh-token",
    ],
    verified: false,
    note: '"Every OAuth app must use Proof Key for Code Exchange (PKCE) with the S256 method." Scopes are picked on the app. The API host is from the token reference\'s sample owner link (https://api.calendly.com/users/…), not stated in prose. No revoke endpoint on these pages.',
  },
  typeform: {
    spec: {
      display_name: "Typeform",
      auth_mode: "OAUTH2",
      authorization_url:
        "https://${connectionConfig.authHost}/oauth/authorize || https://api.typeform.com/oauth/authorize",
      token_url: "https://${connectionConfig.authHost}/oauth/token || https://api.typeform.com/oauth/token",
      scope_separator: " ",
      default_scopes: ["offline"],
      proxy: { base_url: "https://${connectionConfig.apiHost} || https://api.typeform.com" },
      allowed_hosts: ["typeform.com", "typeform.eu"],
      connection_config: {
        authHost: {
          type: "string",
          title: "Authorization host",
          description: "Optional: api.typeform.eu for the new EU data center; default api.typeform.com.",
          enum: ["api.typeform.com", "api.typeform.eu"],
          optional: true,
        },
        apiHost: {
          type: "string",
          title: "API host",
          description:
            "Optional: api.eu.typeform.com or api.typeform.eu for EU accounts; default api.typeform.com.",
          enum: ["api.typeform.com", "api.eu.typeform.com", "api.typeform.eu"],
          optional: true,
        },
      },
    },
    source: [
      "https://www.typeform.com/developers/get-started/applications/",
      "https://www.typeform.com/developers/get-started/responses-data-center/",
    ],
    verified: false,
    note: "The offline scope returns a refresh token. EU accounts call api.eu.typeform.com or api.typeform.eu; the new EU data center authorizes at api.typeform.eu. The data-center page names no token host, so the token URL follows the authorization host unconfirmed.",
  },
};
