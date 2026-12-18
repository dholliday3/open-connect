import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

const SQUARE_SOURCES = [
  "https://developer.squareup.com/docs/oauth-api/overview",
  "https://developer.squareup.com/docs/oauth-api/refresh-revoke-limit-scope",
  "https://developer.squareup.com/reference/square/oauth-api/obtain-token",
];
const SQUARE_NOTE =
  "No revoke_url: Square's RevokeToken takes the access token and an 'Authorization: Client <secret>' header, not RFC 7009. Scopes are space-separated in the authorize URL (shown as + once encoded). API paths are under /v2.";
function square(host: string, display_name: string): ProviderSpec {
  return {
    display_name,
    auth_mode: "OAUTH2",
    authorization_url: `https://${host}/oauth2/authorize`,
    token_url: `https://${host}/oauth2/token`,
    scope_separator: " ",
    body_format: "json",
    proxy: { base_url: `https://${host}` },
  };
}

/** Payments, accounting, spend management and HR. */
export const FINANCE: OwnedCatalog = {
  stripe: {
    spec: {
      display_name: "Stripe (Connect OAuth)",
      auth_mode: "OAUTH2",
      authorization_url: "https://connect.stripe.com/oauth/authorize",
      token_url: "https://connect.stripe.com/oauth/token",
      default_scopes: ["read_write"],
      token_response_metadata: ["stripe_user_id"],
      proxy: { base_url: "https://api.stripe.com" },
    },
    source: ["https://docs.stripe.com/connect/oauth-reference", "https://docs.stripe.com/api/authentication"],
    verified: true,
    note: "Stripe Connect OAuth: the client secret is the platform's secret key. No revoke_url: /oauth/deauthorize disconnects an account by stripe_user_id, not RFC 7009.",
  },
  "stripe-api-key": {
    spec: {
      display_name: "Stripe (API key)",
      auth_mode: "BASIC",
      proxy: { base_url: "https://api.stripe.com" },
      credentials: {
        username: {
          type: "string",
          title: "Secret or restricted key",
          secret: true,
          pattern: "^(sk|rk)_(live|test)_\\S+$",
        },
        password: { type: "string", hidden: true, default_value: "" },
      },
    },
    source: ["https://docs.stripe.com/api/authentication", "https://docs.stripe.com/keys"],
    verified: true,
    note: "Stripe documents Basic auth with the key as the username and no password; a Bearer header also works.",
  },
  quickbooks: {
    spec: {
      display_name: "QuickBooks Online",
      auth_mode: "OAUTH2",
      authorization_url: "https://appcenter.intuit.com/connect/oauth2",
      token_url: "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer",
      revoke_url: "https://developer.api.intuit.com/v2/oauth2/tokens/revoke",
      scope_separator: " ",
    },
    source: ["https://developer.api.intuit.com/.well-known/openid_configuration"],
    verified: false,
    note: "OAuth endpoints from Intuit's discovery document. The API base URL and token-endpoint client authentication aren't confirmed: Intuit's guides render only with JavaScript. Set proxy.base_url yourself.",
  },
  xero: {
    spec: {
      display_name: "Xero",
      auth_mode: "OAUTH2",
      authorization_url: "https://login.xero.com/identity/connect/authorize",
      token_url: "https://identity.xero.com/connect/token",
      scope_separator: " ",
      proxy: { base_url: "https://api.xero.com" },
    },
    source: [
      "https://raw.githubusercontent.com/XeroAPI/Xero-OpenAPI/master/xero-identity.yaml",
      "https://github.com/XeroAPI/php-oauth2-example",
    ],
    verified: false,
    note: "Authorize, token and API host from Xero's own OpenAPI and sample. Revocation, client authentication and offline_access aren't confirmed: Xero's OAuth guide renders only with JavaScript.",
  },
  squareup: {
    spec: square("connect.squareup.com", "Square"),
    source: SQUARE_SOURCES,
    verified: true,
    note: SQUARE_NOTE,
  },
  "squareup-sandbox": {
    spec: square("connect.squareupsandbox.com", "Square (sandbox)"),
    source: SQUARE_SOURCES,
    verified: true,
    note: SQUARE_NOTE,
  },
  ramp: {
    spec: {
      display_name: "Ramp",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.ramp.com/v1/authorize",
      token_url: "https://api.ramp.com/developer/v1/token",
      revoke_url: "https://api.ramp.com/developer/v1/token/revoke",
      token_request_auth_method: "basic",
      scope_separator: " ",
      proxy: { base_url: "https://api.ramp.com" },
    },
    source: ["https://docs.ramp.com/llms-guides/authorization.txt"],
    verified: true,
    note: "The guide gives the token URL as {environment-url}/developer/v1/token; the production host is from its revoke example.",
  },
  "brex-api-key": {
    spec: {
      display_name: "Brex (user token)",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.brex.com", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "User token", secret: true } },
    },
    source: ["https://developer.brex.com/docs/authentication/"],
    verified: true,
  },
  "mercury-api-key": {
    spec: {
      display_name: "Mercury (API token)",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.mercury.com/api/v1", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "API token", secret: true } },
    },
    source: ["https://docs.mercury.com/reference/getting-started-with-your-api"],
    verified: true,
  },
  "bamboohr-basic": {
    spec: {
      display_name: "BambooHR (API key)",
      auth_mode: "BASIC",
      proxy: { base_url: "https://${connectionConfig.subdomain}.bamboohr.com/api/v1" },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Company domain",
          description: "The part of your BambooHR URL before .bamboohr.com.",
          pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$",
        },
      },
      credentials: {
        username: { type: "string", title: "API key", secret: true },
        password: { type: "string", hidden: true, default_value: "x" },
      },
    },
    source: ["https://documentation.bamboohr.com/docs/getting-started"],
    verified: true,
    note: "The key is the Basic username; the password is any string (BambooHR's example uses x).",
  },
  bamboohr: {
    spec: {
      display_name: "BambooHR",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.bamboohr.com/authorize.php?request=authorize",
      token_url: "https://${connectionConfig.subdomain}.bamboohr.com/token.php?request=token",
      proxy: { base_url: "https://${connectionConfig.subdomain}.bamboohr.com/api/v1" },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Company domain",
          description: "The part of your BambooHR URL before .bamboohr.com.",
          pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$",
        },
      },
    },
    source: ["https://documentation.bamboohr.com/docs/getting-started"],
    verified: false,
    note: "Authorize and token URLs from BambooHR's getting-started page; scope separator and revocation aren't documented there.",
  },
};
