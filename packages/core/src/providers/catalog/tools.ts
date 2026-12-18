import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

function bearerKey(display_name: string, base_url: string, title: string): ProviderSpec {
  return {
    display_name,
    auth_mode: "API_KEY",
    proxy: { base_url, headers: { authorization: "Bearer ${apiKey}" } },
    credentials: { apiKey: { type: "string", title, secret: true } },
  };
}

/** Developer databases, CI, email delivery and time tracking with a token or a plain OAuth app. */
export const TOOLS: OwnedCatalog = {
  supabase: {
    spec: bearerKey("Supabase (Management API)", "https://api.supabase.com", "Personal access token"),
    source: ["https://supabase.com/docs/reference/api/introduction"],
    verified: true,
  },
  neon: {
    spec: bearerKey("Neon", "https://console.neon.tech/api", "API key"),
    source: ["https://neon.com/docs/reference/api"],
    verified: true,
    note: "API paths are under /v2.",
  },
  buildkite: {
    spec: bearerKey("Buildkite", "https://api.buildkite.com", "API access token"),
    source: ["https://buildkite.com/docs/apis/rest-api"],
    verified: true,
    note: "REST paths are under /v2.",
  },
  circleci: {
    spec: {
      display_name: "CircleCI",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://circleci.com", headers: { "Circle-Token": "${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "Personal API token", secret: true } },
    },
    source: ["https://circleci.com/docs/api-developers-guide/"],
    verified: true,
    note: "CircleCI Server: override proxy.base_url with your host. API paths are under /api/v2.",
  },
  postmark: {
    spec: {
      display_name: "Postmark",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.postmarkapp.com", headers: { "X-Postmark-Server-Token": "${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "Server API token", secret: true } },
    },
    source: ["https://postmarkapp.com/developer/api/overview"],
    verified: true,
    note: "A server token; account-level endpoints take X-Postmark-Account-Token instead.",
  },
  shortcut: {
    spec: {
      display_name: "Shortcut",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.app.shortcut.com", headers: { "Shortcut-Token": "${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "API token", secret: true } },
    },
    source: ["https://developer.shortcut.com/api/rest/v3"],
    verified: true,
  },
  harvest: {
    spec: {
      display_name: "Harvest",
      auth_mode: "OAUTH2",
      authorization_url: "https://id.getharvest.com/oauth2/authorize",
      token_url: "https://id.getharvest.com/api/v2/oauth2/token",
      proxy: { base_url: "https://api.harvestapp.com" },
    },
    source: ["https://help.getharvest.com/api-v2/authentication-api/authentication/authentication/"],
    verified: true,
    note: "Requests also need a Harvest-Account-Id header, which the caller sets per account. API paths are under /v2.",
  },
  coda: {
    spec: bearerKey("Coda", "https://coda.io/apis/v1", "API token"),
    source: ["https://docs.superhuman.com/developers/apis/v1"],
    verified: true,
    note: "Coda's API docs now live under docs.superhuman.com.",
  },
  amplitude: {
    spec: {
      display_name: "Amplitude",
      auth_mode: "BASIC",
      proxy: { base_url: "https://amplitude.com" },
      credentials: {
        username: { type: "string", title: "API key" },
        password: { type: "string", title: "Secret key", secret: true },
      },
    },
    source: ["https://amplitude.com/docs/apis/authentication"],
    verified: true,
    note: "US data center host; EU projects use a regional host: override proxy.base_url.",
  },
  canva: {
    spec: {
      display_name: "Canva",
      auth_mode: "OAUTH2",
      authorization_url: "https://www.canva.com/api/oauth/authorize",
      token_url: "https://api.canva.com/rest/v1/oauth/token",
      token_request_auth_method: "basic",
      scope_separator: " ",
      proxy: { base_url: "https://api.canva.com" },
    },
    source: ["https://www.canva.dev/docs/connect/authentication/"],
    verified: true,
    note: "Canva Connect requires PKCE. The API base is the token endpoint's /rest/v1 root. Revocation is a separate reference page not read here. API paths are under /rest/v1.",
  },
  aircall: {
    spec: {
      display_name: "Aircall",
      auth_mode: "OAUTH2",
      authorization_url: "https://dashboard.aircall.io/oauth/authorize",
      token_url: "https://api.aircall.io/v1/oauth/token",
    },
    source: ["https://developer.aircall.io/tutorials/how-aircall-oauth-flow-works/"],
    verified: false,
    note: "Authorize and token URLs confirmed; the API base URL isn't stated on this page.",
  },
  productboard: {
    spec: {
      display_name: "Productboard",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.productboard.com/oauth2/authorize",
      token_url: "https://app.productboard.com/oauth2/token",
      proxy: { base_url: "https://api.productboard.com" },
    },
    source: [
      "https://developer.productboard.com/reference/oauth-authorization-code",
      "https://developer.productboard.com/reference/authentication",
    ],
    verified: true,
    note: "No revoke_url: Productboard's revoke puts the client secret and token in the query string, not an RFC 7009 body.",
  },
  mixpanel: {
    spec: {
      display_name: "Mixpanel (service account)",
      auth_mode: "BASIC",
      proxy: { base_url: "https://mixpanel.com" },
      credentials: {
        username: { type: "string", title: "Service account username" },
        password: { type: "string", title: "Service account secret", secret: true },
      },
    },
    source: ["https://docs.mixpanel.com/reference/service-accounts"],
    verified: true,
    note: "US host from the page's examples; EU residency projects use a regional host: override proxy.base_url.",
  },
};
