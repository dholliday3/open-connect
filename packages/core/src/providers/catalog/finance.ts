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

// get-meta-company: baseApiUrl is "the public API gateway for this company", the data center's API
// host plus /api/gateway.php/ plus the company domain, "for legacy gateway-style API traffic".
const BAMBOO_GATEWAY = "https://api.bamboohr.com/api/gateway.php/${connectionConfig.subdomain}";
const BAMBOO_NOTE =
  "The base URL is the gateway form these connections have always used (paths under /v1). BambooHR's docs now write https://{companyDomain}.bamboohr.com/api/v1 and call the gateway legacy, and don't confirm the api.bamboohr.com host, which is per data center: override proxy.base_url to use the newer form.";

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
      // Stripe-Context acts for a connected account (acct_…, or a parent/child path); left out when unset.
      proxy: {
        base_url: "https://api.stripe.com",
        headers: { "stripe-context": "${connectionConfig.context}" },
      },
      connection_config: {
        context: {
          type: "string",
          title: "Stripe context",
          description: "Optional: the connected account to act for, such as acct_123 or acct_123/acct_456.",
          pattern: "^acct_[A-Za-z0-9]+(/acct_[A-Za-z0-9]+)*$",
          optional: true,
        },
      },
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
    source: [
      "https://docs.stripe.com/api/authentication",
      "https://docs.stripe.com/keys",
      "https://docs.stripe.com/context",
    ],
    verified: true,
    note: "Stripe documents Basic auth with the key as the username and no password; a Bearer header also works.",
  },
  quickbooks: {
    spec: {
      display_name: "QuickBooks Online",
      auth_mode: "OAUTH2",
      authorization_url: "https://appcenter.intuit.com/connect/oauth2",
      token_url: "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer",
      scope_separator: " ",
      // Intuit's OAuth client sends Authorization: Basic base64(clientId:clientSecret) and no PKCE.
      token_request_auth_method: "basic",
      proxy: { base_url: "https://quickbooks.api.intuit.com" },
      connection_config: {
        // The company id, sent to the redirect URI as realmId; API paths are /v3/company/{realmId}/….
        realmId: {
          type: "string",
          title: "Company ID (realmId)",
          description: "Optional: the QuickBooks company id the connection was made for.",
          pattern: "^\\d{1,20}$",
          optional: true,
        },
      },
    },
    source: [
      "https://developer.api.intuit.com/.well-known/openid_configuration",
      "https://raw.githubusercontent.com/intuit/oauth-jsclient/master/src/OAuthClient.js",
    ],
    verified: true,
    note: "Endpoints from Intuit's discovery document; client auth, scopes, the API host and realmId from Intuit's own OAuth client. Sandbox companies use https://sandbox-quickbooks.api.intuit.com (override proxy.base_url). No revoke_url: Intuit's revoke takes a JSON body with Basic auth, a request shape open-connect's revoke doesn't send.",
  },
  xero: {
    spec: {
      display_name: "Xero",
      auth_mode: "OAUTH2",
      authorization_url: "https://login.xero.com/identity/connect/authorize",
      token_url: "https://identity.xero.com/connect/token",
      scope_separator: " ",
      // Xero's own sample asks for "openid email profile offline_access …"; offline_access brings the refresh token.
      default_scopes: ["offline_access", "openid"],
      proxy: { base_url: "https://api.xero.com" },
    },
    source: [
      "https://raw.githubusercontent.com/XeroAPI/Xero-OpenAPI/master/xero-identity.yaml",
      "https://github.com/XeroAPI/php-oauth2-example",
      "https://www.github.com/XeroAPI/xero-php-oauth2",
    ],
    verified: false,
    note: "Authorize, token and API host from Xero's own OpenAPI and samples; default scopes from Xero's sample. Revocation and client authentication aren't confirmed: Xero's OAuth guide renders only with JavaScript.",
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
    note: 'Brex "currently only offers a production API server at https://api.brex.com"; there is no staging host.',
  },
  "mercury-api-key": {
    spec: {
      display_name: "Mercury (API token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://${connectionConfig.environment} || https://api.mercury.com",
        headers: { authorization: "Bearer ${apiKey}" },
      },
      connection_config: {
        environment: {
          type: "string",
          title: "Environment",
          description: "Optional: api.mercury.com (default) or api-sandbox.mercury.com.",
          enum: ["api.mercury.com", "api-sandbox.mercury.com"],
          optional: true,
        },
      },
      credentials: { apiKey: { type: "string", title: "API token", secret: true } },
    },
    source: [
      "https://docs.mercury.com/reference/getting-started-with-your-api",
      "https://docs.mercury.com/docs/using-mercury-sandbox",
    ],
    verified: true,
    note: "API paths are under /api/v1 on both hosts.",
  },
  "bamboohr-basic": {
    spec: {
      display_name: "BambooHR (API key)",
      auth_mode: "BASIC",
      proxy: { base_url: BAMBOO_GATEWAY },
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
    source: [
      "https://documentation.bamboohr.com/docs/getting-started",
      "https://documentation.bamboohr.com/reference/get-meta-company.md",
    ],
    verified: false,
    note: `The key is the Basic username; the password is any string (BambooHR's example uses x). ${BAMBOO_NOTE}`,
  },
  bamboohr: {
    spec: {
      display_name: "BambooHR",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.bamboohr.com/authorize.php?request=authorize",
      token_url: "https://${connectionConfig.subdomain}.bamboohr.com/token.php?request=token",
      proxy: { base_url: BAMBOO_GATEWAY },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Company domain",
          description: "The part of your BambooHR URL before .bamboohr.com.",
          pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$",
        },
      },
    },
    source: [
      "https://documentation.bamboohr.com/docs/getting-started",
      "https://documentation.bamboohr.com/reference/get-meta-company.md",
    ],
    verified: false,
    note: `Authorize and token URLs from BambooHR's getting-started page; revocation isn't documented there. ${BAMBOO_NOTE}`,
  },
};
