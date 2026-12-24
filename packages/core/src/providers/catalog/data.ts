import { SNOWFLAKE_HOST_PATTERN } from "../snowflake.js";
import type { OwnedCatalog } from "./types.js";

/** Product analytics, data warehouses and feature flags. */
export const DATA: OwnedCatalog = {
  posthog: {
    spec: {
      display_name: "PostHog",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.posthog.com",
        headers: { authorization: "Bearer ${apiKey}" },
      },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Cloud region",
          description:
            "us or eu for the private API (us.posthog.com, eu.posthog.com); us.i or eu.i for the public ingestion hosts.",
          enum: ["us", "eu", "us.i", "eu.i"],
        },
      },
      credentials: {
        apiKey: { type: "string", title: "API Key", secret: true, pattern: "^phx_\\S+$" },
      },
    },
    source: ["https://posthog.com/docs/api", "https://posthog.com/docs/api/personal-api-keys.md"],
    verified: true,
    note: "Personal API key. The phx_ prefix is from the secret-scanning list on the API overview page. us.i and eu.i are the public POST-only ingestion hosts (capture, flags), which take a project token, not a personal key. Self-hosted: override proxy.base_url.",
  },
  clickhouse: {
    spec: {
      display_name: "ClickHouse Cloud",
      auth_mode: "BASIC",
      proxy: { base_url: "https://api.clickhouse.cloud", verification: { endpoints: ["/v1/organizations"] } },
      credentials: {
        username: { type: "string", title: "Key ID" },
        password: { type: "string", title: "Key Secret", secret: true },
      },
    },
    source: ["https://clickhouse.com/docs/cloud/manage/openapi"],
    verified: true,
    note: "Cloud control-plane API; its endpoints are under /v1. Key ID and key secret go as HTTP Basic.",
  },
  "snowflake-jwt": {
    spec: {
      display_name: "Snowflake (key-pair JWT)",
      auth_mode: "JWT",
      token: {
        signing_key: "${privateKey}",
        expires_in_ms: 3_600_000,
        header: { alg: "RS256", typ: "JWT" },
        payload: {},
      },
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.snowflakecomputing.com",
        headers: {
          authorization: "Bearer ${accessToken}",
          accept: "application/json",
          "X-Snowflake-Authorization-Token-Type": "KEYPAIR_JWT",
        },
      },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Account host",
          description:
            "The part of your account URL before .snowflakecomputing.com: myorg-myaccount, or a locator with its region and cloud, such as xy12345.us-east-2.aws.",
          pattern: SNOWFLAKE_HOST_PATTERN,
          example: "xy12345.us-east-2.aws",
        },
        accountIdentifier: {
          type: "string",
          title: "Account identifier",
          description:
            "The org-account identifier, such as MYORG-MYACCOUNT, or the account locator with its region, such as XY12345.US-EAST-2.AWS.",
        },
        userName: { type: "string", title: "User", description: "The Snowflake user the key belongs to." },
      },
    },
    source: [
      "https://docs.snowflake.com/en/developer-guide/sql-api/authenticating",
      "https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests",
      "https://docs.snowflake.com/en/user-guide/admin-account-identifier",
    ],
    verified: true,
    note: "open-connect signs the JWT in code (iss ACCOUNT.USER.SHA256:fingerprint, sub ACCOUNT.USER, at most one hour).",
  },
  tableau: {
    spec: {
      display_name: "Tableau (PAT)",
      auth_mode: "TWO_STEP",
      token_url: "https://${connectionConfig.hostname}/api/${connectionConfig.version}/auth/signin",
      token_headers: { "content-type": "application/json", accept: "application/json" },
      token_params: {
        credentials: {
          personalAccessTokenName: "${credentials.pat}",
          personalAccessTokenSecret: "${credentials.secret}",
          site: { contentUrl: "${credentials.contentUrl}" },
        },
      } as unknown as Record<string, string>,
      token_response: {
        token: "credentials.token",
        token_expiration: "credentials.estimatedTimeToExpiration",
        token_expiration_strategy: "expireAt",
      },
      // "A credentials token is valid for 120 minutes on Tableau Cloud"; on Tableau Server "typically"
      // 240. The shorter, so a token is made again before either signs it out.
      token_max_age_ms: 120 * 60 * 1000,
      proxy: {
        base_url: "https://${connectionConfig.hostname}/api/${connectionConfig.version}",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          "x-tableau-auth": "${accessToken}",
        },
      },
      credentials: {
        pat: { type: "string", title: "Personal access token name" },
        secret: { type: "string", title: "Personal access token secret", secret: true },
        contentUrl: {
          type: "string",
          title: "Site content URL",
          description:
            "Tableau Cloud: your site's content URL. Tableau Server's default site: leave it empty.",
          optional: true,
        },
      },
      connection_config: {
        hostname: {
          type: "string",
          title: "Server host",
          description:
            "Your Tableau Server's host, or on Tableau Cloud the pod's host, such as prod-ca-a.online.tableau.com.",
          format: "hostname",
          example: "prod-ca-a.online.tableau.com",
        },
        version: {
          type: "string",
          title: "REST API version",
          description: "The REST API version your server runs, such as 3.30.",
          pattern: "^\\d+\\.\\d+$",
          example: "3.30",
        },
      },
    },
    source: [
      "https://help.tableau.com/current/api/rest_api/en-us/REST/rest_api_concepts_auth.htm",
      "https://help.tableau.com/current/api/rest_api/en-us/REST/rest_api_ref_authentication.htm",
    ],
    verified: true,
    note: "estimatedTimeToExpiration is the personal access token's (DAYS:HH:MM), not the session's, so the session is capped at Tableau Cloud's 120 minutes. A server whose wgserver.session.idle_limit is lower: set overrides.token_max_age_ms. Sign out (POST …/auth/signout) authenticates with X-Tableau-Auth, not an RFC 7009 body, so there is no revoke_url.",
  },
  // Carried over from open-connect's earlier extra.ts, which quoted the page it cites.
  growthbook: {
    spec: {
      display_name: "GrowthBook",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://${connectionConfig.apiHost}/api || https://api.growthbook.io/api",
        headers: { authorization: "Bearer ${apiKey}" },
      },
      connection_config: {
        apiHost: {
          type: "string",
          title: "API host",
          description: "Self-hosted GrowthBook only: the API host, such as growthbook-api.example.com.",
          optional: true,
        },
      },
      credentials: {
        apiKey: { type: "string", title: "Secret key or personal access token", secret: true },
      },
    },
    source: ["https://docs.growthbook.io/api/introduction"],
    verified: true,
  },
  sybill: {
    spec: {
      display_name: "Sybill",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.sybill.ai",
        headers: { authorization: "Bearer ${apiKey}" },
        verification: { endpoints: ["/v1/health"] },
      },
      credentials: {
        apiKey: { type: "string", title: "API key", secret: true, pattern: "^sk_live_\\S+$" },
      },
    },
    source: ["https://api.sybill.ai/docs/authentication", "https://api.sybill.ai/docs/endpoints.html"],
    verified: true,
  },
};
