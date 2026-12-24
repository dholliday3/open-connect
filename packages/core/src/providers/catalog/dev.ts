import { SNOWFLAKE_HOST_PATTERN } from "../snowflake.js";
import type { OwnedCatalog } from "./types.js";

/** Developer platforms, infrastructure and incident tools. */
export const DEV: OwnedCatalog = {
  sentry: {
    spec: {
      display_name: "Sentry (auth token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://${connectionConfig.hostname}/api || https://sentry.io/api",
        headers: { authorization: "Bearer ${apiKey}" },
      },
      connection_config: {
        hostname: {
          type: "string",
          title: "Host",
          description:
            "Optional: sentry.io (default), or your data region's host, us.sentry.io or de.sentry.io.",
          enum: ["sentry.io", "us.sentry.io", "de.sentry.io"],
          optional: true,
        },
      },
      credentials: { apiKey: { type: "string", title: "Auth token", secret: true } },
    },
    source: ["https://docs.sentry.io/api/auth/", "https://docs.sentry.io/api/"],
    verified: true,
    note: "Paths below the base URL start with /0/ (full path /api/0/…). Sentry's API page names sentry.io, us.sentry.io and de.sentry.io; Nango's eu.sentry.io isn't among them. Self-hosted Sentry: override proxy.base_url.",
  },
  cloudflare: {
    spec: {
      display_name: "Cloudflare (API token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.cloudflare.com/client",
        headers: { authorization: "Bearer ${apiKey}" },
      },
      credentials: { apiKey: { type: "string", title: "API token", secret: true } },
    },
    source: ["https://developers.cloudflare.com/fundamentals/api/how-to/make-api-calls/"],
    verified: true,
    note: "API paths are under /v4.",
  },
  vercel: {
    spec: {
      display_name: "Vercel (access token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.vercel.com",
        headers: { authorization: "Bearer ${apiKey}" },
        verification: { endpoints: ["/v7/deployments?limit=1"] },
      },
      credentials: { apiKey: { type: "string", title: "Access token", secret: true } },
    },
    source: [
      "https://vercel.com/docs/rest-api/getting-started.md",
      "https://vercel.com/docs/rest-api/deployments/list-deployments",
    ],
    verified: true,
  },
  pagerduty: {
    spec: {
      display_name: "PagerDuty",
      auth_mode: "OAUTH2",
      authorization_url: "https://identity.pagerduty.com/oauth/authorize",
      token_url: "https://identity.pagerduty.com/oauth/token",
      scope_separator: " ",
      proxy: { base_url: "https://api.pagerduty.com" },
    },
    source: [
      "https://docs.pagerduty.com/developer/oauth-functionality",
      "https://docs.pagerduty.com/developer/rest-api-overview",
    ],
    verified: true,
    note: "Scoped OAuth apps must use PKCE. No revoke endpoint (revocation is in the app registration UI).",
  },
  okta: {
    spec: {
      display_name: "Okta (org authorization server)",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.okta.com/oauth2/v1/authorize",
      token_url: "https://${connectionConfig.subdomain}.okta.com/oauth2/v1/token",
      scope_separator: " ",
      proxy: { base_url: "https://${connectionConfig.subdomain}.okta.com" },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Okta org",
          description: "The acme in acme.okta.com.",
          pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$",
        },
      },
    },
    source: ["https://developer.okta.com/docs/api/openapi/okta-oauth/oauth/tag/OrgAS"],
    verified: false,
    note: "Org authorization server endpoints, https://{yourOktaDomain}/oauth2/v1/…. Orgs on oktapreview.com, okta-emea.com or a custom domain: override the URLs. Client authentication, PKCE for a client with a secret and the revoke request aren't confirmed on the page read, so there is no revoke_url.",
  },
  snowflake: {
    spec: {
      display_name: "Snowflake (OAuth)",
      auth_mode: "OAUTH2",
      authorization_url:
        "https://${connectionConfig.snowflake_account_url}/oauth/authorize || https://${connectionConfig.subdomain}.snowflakecomputing.com/oauth/authorize",
      token_url:
        "https://${connectionConfig.snowflake_account_url}/oauth/token-request || https://${connectionConfig.subdomain}.snowflakecomputing.com/oauth/token-request",
      token_request_auth_method: "basic",
      scope_separator: " ",
      default_scopes: ["refresh_token"],
      proxy: {
        base_url:
          "https://${connectionConfig.snowflake_account_url} || https://${connectionConfig.subdomain}.snowflakecomputing.com",
        headers: { "X-Snowflake-Authorization-Token-Type": "OAUTH" },
      },
      // Set one: the whole account host (the docs' <snowflake_account_url>), or the part before
      // .snowflakecomputing.com.
      connection_config: {
        snowflake_account_url: {
          type: "string",
          title: "Account URL host",
          description: "Your account's host, such as myorg-myaccount.snowflakecomputing.com.",
          pattern: "^[A-Za-z0-9_.-]+\\.snowflakecomputing\\.com$",
          optional: true,
        },
        subdomain: {
          type: "string",
          title: "Account host",
          description:
            "The part of your account URL before .snowflakecomputing.com: myorg-myaccount, or a locator with its region and cloud, such as xy12345.us-east-2.aws.",
          pattern: SNOWFLAKE_HOST_PATTERN,
          example: "xy12345.us-east-2.aws",
          optional: true,
        },
      },
    },
    source: [
      "https://docs.snowflake.com/en/user-guide/oauth-custom",
      "https://docs.snowflake.com/en/developer-guide/sql-api/authenticating",
      "https://docs.snowflake.com/en/user-guide/admin-account-identifier",
    ],
    verified: true,
    note: "Snowflake OAuth for custom clients. The refresh_token scope asks for offline access. No revoke endpoint on these pages.",
  },
};

/** CRM and HR entries researched with the developer batch. */
export const MORE: OwnedCatalog = {
  close: {
    spec: {
      display_name: "Close",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.close.com/oauth2/authorize/",
      token_url: "https://api.close.com/oauth2/token/",
      revoke_url: "https://api.close.com/oauth2/revoke/",
      // "If your application has offline_access scope refresh_token property will be present".
      default_scopes: ["offline_access"],
      proxy: { base_url: "https://api.close.com/api" },
    },
    source: [
      "https://developer.close.com/api/overview/oauth-authentication",
      "https://developer.close.com/topics/authentication/",
    ],
    verified: true,
    note: "Revoke takes client_id, client_secret and token (the refresh token) in the body. API paths are under /v1.",
  },
  gusto: {
    spec: {
      display_name: "Gusto",
      auth_mode: "OAUTH2",
      authorization_url: "https://api.gusto.com/oauth/authorize",
      token_url: "https://api.gusto.com/oauth/token",
      proxy: { base_url: "https://api.gusto.com" },
    },
    source: [
      "https://docs.gusto.com/app-integrations/docs/oauth2",
      "https://docs.gusto.com/app-integrations/docs/authentication",
    ],
    verified: true,
    note: "Production only; development calls go to api.gusto-demo.com. No revoke endpoint on these pages.",
  },
};
