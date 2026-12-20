import type { ServiceConfig } from "@dholliday3/open-connect-server";

// The open-connect service's config for the browser run: a TS module, read by `node` as is.
const fake = process.env.OPEN_CONNECT_FAKE_PROVIDER_URL!;

const config: ServiceConfig = {
  connections: {
    linear: {
      provider: "linear",
      clientId: "fake-client-id",
      clientSecret: "fake-client-secret",
      overrides: {
        authorization_url: `${fake}/authorize`,
        token_url: `${fake}/token`,
        revoke_url: `${fake}/revoke`,
        authorization_params: {},
        default_scopes: [],
        disable_pkce: false,
      },
    },
    posthog: { provider: "posthog", connectionConfig: { subdomain: "us" } },
  },
  tools: {
    "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "linear" },
    "posthog.query": { connection: "posthog", token: "user", capability: "posthog" },
  },
  grants: { linear: ["group:everyone"], posthog: ["group:everyone"] },
  groups: () => ["everyone"],
  allowedReturnOrigins: [process.env.E2E_APP_URL!],
  callers: { "e2e-app": { token: process.env.E2E_SERVICE_TOKEN!, connections: ["linear", "posthog"] } },
};

export default config;
