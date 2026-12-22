import { randomBytes } from "node:crypto";
import {
  type ConnectionDefinition,
  memoryStorage,
  type OpenConnectOptions,
  openConnect,
  type Principal,
  type Storage,
} from "@dholliday3/open-connect";
import { migrate, postgresStorage } from "@dholliday3/open-connect/postgres";
import pg from "pg";

/**
 * Builds open-connect for the example from environment variables:
 *
 * - `PUBLIC_URL`: where the app is reachable, default http://localhost:3000.
 * - `OPEN_CONNECT_KEY`: a base64 32-byte key (`openssl rand -base64 32`). Required with a database.
 * - `DATABASE_URL`: Postgres. Without it credentials live in memory and vanish on restart.
 * - `LINEAR_CLIENT_ID`, `LINEAR_CLIENT_SECRET`: a Linear OAuth app whose callback URL is
 *   `${PUBLIC_URL}/api/connect/callback`.
 * - `OPEN_CONNECT_FAKE_PROVIDER_URL`: point "linear" at the test fake provider instead (end-to-end runs).
 */
async function buildConnect(env: NodeJS.ProcessEnv = process.env, basePath = "/api/connect") {
  const publicUrl = (env.PUBLIC_URL ?? "http://localhost:3000").replace(/\/+$/, "");
  let storage: Storage;
  let key = env.OPEN_CONNECT_KEY;
  if (env.DATABASE_URL) {
    if (!key) throw new Error("Set OPEN_CONNECT_KEY (openssl rand -base64 32) when DATABASE_URL is set.");
    const pool = new pg.Pool({ connectionString: env.DATABASE_URL });
    // Without a listener, one idle connection dropped by the database ends the process.
    pool.on("error", (error) => console.error("Lost an idle database connection:", error.message));
    await migrate(pool);
    storage = postgresStorage(pool);
  } else {
    console.warn("No DATABASE_URL: connections are kept in memory and lost on restart.");
    storage = memoryStorage();
    key ??= randomBytes(32).toString("base64");
  }

  const connections: Record<string, ConnectionDefinition> = {
    posthog: { provider: "posthog", connectionConfig: { subdomain: env.POSTHOG_REGION ?? "us" } },
  };
  const fake = env.OPEN_CONNECT_FAKE_PROVIDER_URL;
  if (fake) {
    connections.linear = {
      provider: "linear",
      clientId: "fake-client-id",
      clientSecret: "fake-client-secret",
      overrides: {
        authorization_url: `${fake}/authorize`,
        token_url: `${fake}/token`,
        revoke_url: `${fake}/revoke`,
        authorization_params: {},
        default_scopes: [],
        // The fake provider insists on PKCE.
        disable_pkce: false,
      },
    };
  } else if (env.LINEAR_CLIENT_ID && env.LINEAR_CLIENT_SECRET) {
    connections.linear = {
      provider: "linear",
      clientId: env.LINEAR_CLIENT_ID,
      clientSecret: env.LINEAR_CLIENT_SECRET,
    };
  }

  const options: OpenConnectOptions = {
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key } },
    baseUrl: `${publicUrl}${basePath}`,
    connections,
    tools: {
      ...(connections.linear
        ? { "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "linear" } }
        : {}),
      "posthog.query": { connection: "posthog", token: "user", capability: "posthog" },
    },
    // Everyone signed in to the example may use both tools; a real app names people or groups.
    grants: { linear: ["group:everyone"], posthog: ["group:everyone"] },
    groups: () => ["everyone"],
    authenticate: (request) => signedIn(request.headers.get("cookie")),
    onError: (error) => console.error("open-connect:", error.message),
  };
  return { connect: openConnect(options), publicUrl, tools: Object.keys(options.tools ?? {}) };
}

/** The example's stand-in for a real session: a cookie holding a name. Replace with your own auth. */
export const SESSION_COOKIE = "example_user";

export function signedIn(cookieHeader: string | null | undefined): Principal | null {
  for (const part of (cookieHeader ?? "").split(";")) {
    const [name, ...value] = part.trim().split("=");
    if (name === SESSION_COOKIE) {
      const id = decodeURIComponent(value.join("="));
      return /^[\w.@-]{1,64}$/.test(id) ? { type: "user", id } : null;
    }
  }
  return null;
}

type Built = Awaited<ReturnType<typeof buildConnect>>;
const shared = globalThis as typeof globalThis & { __openConnect?: Promise<Built> };

/**
 * One open-connect per server process. Next can load this module more than once (route handlers
 * and pages are bundled apart, and dev reloads), so the instance lives on globalThis.
 */
export function getConnect(): Promise<Built> {
  // A failed start (database down, say) isn't cached, so the next request tries again.
  shared.__openConnect ??= buildConnect().catch((error: unknown) => {
    shared.__openConnect = undefined;
    throw error;
  });
  return shared.__openConnect;
}
