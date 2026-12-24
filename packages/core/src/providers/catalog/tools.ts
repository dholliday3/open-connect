import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

function bearerKey(display_name: string, base_url: string, title: string, check?: string): ProviderSpec {
  return {
    display_name,
    auth_mode: "API_KEY",
    proxy: {
      base_url,
      headers: { authorization: "Bearer ${apiKey}" },
      ...(check ? { verification: { endpoints: [check] } } : {}),
    },
    credentials: { apiKey: { type: "string", title, secret: true } },
  };
}

/** Developer databases, CI, email delivery and time tracking with a token or a plain OAuth app. */
export const TOOLS: OwnedCatalog = {
  // A project's own APIs (REST under /rest/v1, Auth, Storage) at https://<project_ref>.supabase.co.
  supabase: {
    spec: {
      display_name: "Supabase (project API)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://${connectionConfig.projectUrl}",
        // "Send publishable and secret keys on the apikey header, not on Authorization: Bearer."
        headers: { apikey: "${apiKey}" },
      },
      connection_config: {
        projectUrl: {
          type: "string",
          title: "Project host",
          description: "Your project's host, such as abcdefghijklmnop.supabase.co.",
        },
      },
      credentials: { apiKey: { type: "string", title: "Publishable or secret key", secret: true } },
    },
    source: ["https://supabase.com/docs/guides/api", "https://supabase.com/docs/guides/api/api-keys"],
    verified: true,
    note: "The key goes on the apikey header only: Supabase says publishable and secret keys don't go on Authorization: Bearer, which Nango's entry also sent. REST paths are under /rest/v1. For the Management API use supabase-management.",
  },
  "supabase-management": {
    spec: bearerKey("Supabase (Management API)", "https://api.supabase.com", "Personal access token"),
    source: ["https://supabase.com/docs/reference/api/introduction"],
    verified: true,
    note: "API paths are under /v1.",
  },
  neon: {
    spec: bearerKey("Neon", "https://console.neon.tech/api", "API key", "/v2/auth"),
    source: [
      "https://neon.com/docs/reference/api",
      "https://neon.com/docs/reference/api/users/get-auth-details.md",
    ],
    verified: true,
    note: "API paths are under /v2.",
  },
  buildkite: {
    spec: bearerKey("Buildkite", "https://api.buildkite.com", "API access token", "/v2/access-token"),
    source: [
      "https://buildkite.com/docs/apis/rest-api",
      "https://buildkite.com/docs/apis/rest-api/access-token",
    ],
    verified: true,
    note: "REST paths are under /v2.",
  },
  circleci: {
    spec: {
      display_name: "CircleCI",
      auth_mode: "API_KEY",
      // The guide recommends the token as a Bearer credential; the Circle-Token header also works.
      proxy: {
        base_url: "https://circleci.com",
        headers: { authorization: "Bearer ${apiKey}" },
        verification: { endpoints: ["/api/v2/me"] },
      },
      credentials: { apiKey: { type: "string", title: "Personal API token", secret: true } },
    },
    source: ["https://circleci.com/docs/api-developers-guide/", "https://circleci.com/docs/api/v2/"],
    verified: true,
    note: "CircleCI Server: override proxy.base_url with your host. API paths are under /api/v2.",
  },
  postmark: {
    spec: {
      display_name: "Postmark",
      auth_mode: "API_KEY",
      // The email API reference marks Accept, Content-Type and X-Postmark-Server-Token required.
      proxy: {
        base_url: "https://api.postmarkapp.com",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          "X-Postmark-Server-Token": "${apiKey}",
        },
        verification: { endpoints: ["/server"] },
      },
      credentials: { apiKey: { type: "string", title: "Server API token", secret: true } },
    },
    source: [
      "https://postmarkapp.com/developer/api/overview",
      "https://postmarkapp.com/developer/api/email-api",
      "https://postmarkapp.com/developer/api/server-api",
    ],
    verified: true,
    note: "A server token; account-level endpoints take X-Postmark-Account-Token instead.",
  },
  shortcut: {
    spec: {
      display_name: "Shortcut",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.app.shortcut.com",
        headers: { "Shortcut-Token": "${apiKey}" },
        verification: { endpoints: ["/api/v3/member"] },
      },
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
      scope_separator: " ",
      proxy: {
        base_url: "https://api.harvestapp.com",
        // Harvest asks every request for a User-Agent naming the app and a contact, like "MyApp (you@example.com)".
        headers: { "user-agent": "${connectionConfig.appDetails} || open-connect" },
      },
      connection_config: {
        appDetails: {
          type: "string",
          title: "User-Agent",
          description: "Optional: your app's name and a contact, such as MyApp (you@example.com).",
          optional: true,
        },
      },
    },
    source: ["https://help.getharvest.com/api-v2/authentication-api/authentication/authentication/"],
    verified: true,
    note: "Requests also need a Harvest-Account-Id header, which the caller sets per account. Set appDetails to your app's User-Agent; the default is open-connect. API paths are under /v2.",
  },
  coda: {
    spec: bearerKey("Coda", "https://coda.io/apis/v1", "API token", "/whoami"),
    source: ["https://docs.superhuman.com/developers/apis/v1"],
    verified: true,
    note: "Coda's API docs now live under docs.superhuman.com.",
  },
  amplitude: {
    spec: {
      display_name: "Amplitude",
      auth_mode: "BASIC",
      // Dashboard REST and Export APIs: https://amplitude.com (US), https://analytics.eu.amplitude.com (EU).
      proxy: {
        base_url: "https://${connectionConfig.hostname} || https://amplitude.com",
        verification: { endpoints: ["/api/2/events/list"] },
      },
      connection_config: {
        hostname: {
          type: "string",
          title: "Data center host",
          description: "Optional: amplitude.com (US, default) or analytics.eu.amplitude.com (EU).",
          enum: ["amplitude.com", "analytics.eu.amplitude.com"],
          optional: true,
        },
      },
      credentials: {
        username: { type: "string", title: "API key" },
        password: { type: "string", title: "Secret key", secret: true },
      },
    },
    source: [
      "https://amplitude.com/docs/apis/authentication",
      "https://amplitude.com/docs/apis",
      "https://amplitude.com/docs/apis/analytics/dashboard-rest",
    ],
    verified: true,
    note: "Other Amplitude APIs (HTTP ingestion, cohorts) have their own hosts: override proxy.base_url for them.",
  },
  canva: {
    spec: {
      display_name: "Canva",
      auth_mode: "OAUTH2",
      authorization_url: "https://www.canva.com/api/oauth/authorize",
      token_url: "https://api.canva.com/rest/v1/oauth/token",
      token_request_auth_method: "basic",
      // A form body with token, Basic client auth ("recommended") or client_id and client_secret in the body.
      revoke_url: "https://api.canva.com/rest/v1/oauth/revoke",
      scope_separator: " ",
      proxy: { base_url: "https://api.canva.com" },
    },
    source: [
      "https://www.canva.dev/docs/connect/authentication/",
      "https://www.canva.dev/docs/connect/api-reference/authentication/revoke-token/",
    ],
    verified: true,
    note: "Canva Connect requires PKCE. The API base is the token endpoint's /rest/v1 root. API paths are under /rest/v1. The revoke page lists token, not token_type_hint, which open-connect also sends (RFC 7009 §2.1 lets a server ignore it).",
  },
  aircall: {
    spec: {
      display_name: "Aircall",
      auth_mode: "OAUTH2",
      authorization_url: "https://dashboard.aircall.io/oauth/authorize",
      token_url: "https://api.aircall.io/v1/oauth/token",
      // "The root endpoint of Aircall Public API is https://api.aircall.io/v1."
      proxy: { base_url: "https://api.aircall.io" },
    },
    source: [
      "https://developer.aircall.io/tutorials/how-aircall-oauth-flow-works/",
      "https://developers.aircall.io/api-references",
    ],
    verified: true,
    note: "The client goes in a JSON token request body. Tokens don't expire. API paths are under /v1.",
  },
  productboard: {
    spec: {
      display_name: "Productboard",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.productboard.com/oauth2/authorize",
      token_url: "https://app.productboard.com/oauth2/token",
      // "you'll need to specify the version using the X-Version header" (version 1 is the only one).
      proxy: { base_url: "https://api.productboard.com", headers: { "x-version": "1" } },
    },
    source: [
      "https://developer.productboard.com/reference/oauth-authorization-code",
      "https://developer.productboard.com/reference/authentication",
      "https://developer.productboard.com/v1.0.0/reference/versioning-and-compatibility",
    ],
    verified: true,
    note: "No revoke_url: Productboard's revoke puts the client secret and token in the query string, not an RFC 7009 body.",
  },
  mixpanel: {
    spec: {
      display_name: "Mixpanel (service account)",
      auth_mode: "BASIC",
      proxy: { base_url: "https://mixpanel.com", verification: { endpoints: ["/api/app/me"] } },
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
