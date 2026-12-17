import type { ProviderSpec } from "../catalog.js";

/**
 * Providers open-connect supports that the pinned @nangohq/providers 0.72.10 lacks. The catalog wins
 * once it has an entry with the same name.
 */
export const EXTRA_PROVIDERS: Record<string, ProviderSpec> = {
  // docs.growthbook.io/api/introduction: Cloud is https://api.growthbook.io/api; self-hosted is the
  // API_HOST plus /api; keys go in "Authorization: Bearer <key>".
  growthbook: {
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
  // api.sybill.ai/docs/authentication: "Authorization: Bearer sk_live_<key>", requests to https://api.sybill.ai/v1/…
  sybill: {
    display_name: "Sybill",
    auth_mode: "API_KEY",
    proxy: { base_url: "https://api.sybill.ai", headers: { authorization: "Bearer ${apiKey}" } },
    credentials: {
      apiKey: { type: "string", title: "API key", secret: true, pattern: "^sk_live_\\S+$" },
    },
  },
};
