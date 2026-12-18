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
          description: "us for US Cloud (us.posthog.com), eu for EU Cloud (eu.posthog.com).",
          enum: ["us", "eu"],
        },
      },
      credentials: {
        apiKey: { type: "string", title: "API Key", secret: true, pattern: "^phx_\\S+$" },
      },
    },
    source: ["https://posthog.com/docs/api", "https://posthog.com/docs/api/personal-api-keys.md"],
    verified: true,
    note: "Personal API key. The phx_ prefix is from the secret-scanning list on the API overview page. Self-hosted: override proxy.base_url.",
  },
  clickhouse: {
    spec: {
      display_name: "ClickHouse Cloud",
      auth_mode: "BASIC",
      proxy: { base_url: "https://api.clickhouse.cloud" },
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
        headers: { "X-Snowflake-Authorization-Token-Type": "KEYPAIR_JWT" },
      },
      connection_config: {
        subdomain: {
          type: "string",
          title: "Account host",
          description:
            "The part of your account URL before .snowflakecomputing.com, such as myorg-myaccount.",
          pattern: "^[A-Za-z0-9_-]+$",
        },
        accountIdentifier: {
          type: "string",
          title: "Account identifier",
          description: "The org-account identifier, such as MYORG-MYACCOUNT.",
        },
        userName: { type: "string", title: "User", description: "The Snowflake user the key belongs to." },
      },
    },
    source: ["https://docs.snowflake.com/en/developer-guide/sql-api/authenticating"],
    verified: true,
    note: "open-connect signs the JWT in code (iss ACCOUNT.USER.SHA256:fingerprint, sub ACCOUNT.USER, at most one hour).",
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
      proxy: { base_url: "https://api.sybill.ai", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: {
        apiKey: { type: "string", title: "API key", secret: true, pattern: "^sk_live_\\S+$" },
      },
    },
    source: ["https://api.sybill.ai/docs/authentication"],
    verified: true,
  },
};
