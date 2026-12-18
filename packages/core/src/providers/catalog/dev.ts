import type { OwnedCatalog } from "./types.js";

/** Developer platforms, infrastructure and incident tools. */
export const DEV: OwnedCatalog = {
  sentry: {
    spec: {
      display_name: "Sentry (auth token)",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://sentry.io/api", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "Auth token", secret: true } },
    },
    source: ["https://docs.sentry.io/api/auth/"],
    verified: true,
    note: "API paths are under /api/0/. Self-hosted Sentry: override proxy.base_url. API paths are under /0.",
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
      proxy: { base_url: "https://api.vercel.com", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "Access token", secret: true } },
    },
    source: ["https://vercel.com/docs/rest-api/getting-started.md"],
    verified: true,
  },
  pagerduty: {
    spec: {
      display_name: "PagerDuty",
      auth_mode: "OAUTH2",
      authorization_url: "https://identity.pagerduty.com/oauth/authorize",
      token_url: "https://identity.pagerduty.com/oauth/token",
      scope_separator: " ",
    },
    source: ["https://docs.pagerduty.com/developer/oauth-functionality"],
    verified: true,
    note: "Scoped OAuth apps must use PKCE. No revoke endpoint (revocation is in the app registration UI). No proxy base URL stated on this page.",
  },
  snowflake: {
    spec: {
      display_name: "Snowflake (OAuth)",
      auth_mode: "OAUTH2",
      authorization_url: "https://${connectionConfig.subdomain}.snowflakecomputing.com/oauth/authorize",
      token_url: "https://${connectionConfig.subdomain}.snowflakecomputing.com/oauth/token-request",
      token_request_auth_method: "basic",
      scope_separator: " ",
      default_scopes: ["refresh_token"],
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.snowflakecomputing.com",
        headers: { "X-Snowflake-Authorization-Token-Type": "OAUTH" },
      },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Account host",
          description:
            "The part of your account URL before .snowflakecomputing.com, such as myorg-myaccount.",
          pattern: "^[A-Za-z0-9_-]+$",
        },
      },
    },
    source: [
      "https://docs.snowflake.com/en/user-guide/oauth-custom",
      "https://docs.snowflake.com/en/developer-guide/sql-api/authenticating",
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
