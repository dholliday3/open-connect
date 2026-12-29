import { type OpenConnect, OpenConnectError, openConnect } from "@dholliday3/open-connect";
import { migrate, postgresStorage } from "@dholliday3/open-connect/postgres";
import pg from "pg";
import extension from "../extension.js";
import type { ConnectExtensionConfig } from "./config.js";
import { callHook, connectRoutePath, eveCallbackOrigins, evePublicUrl, groupsFromAccess } from "./runtime.js";

/**
 * Our choice, not a measurement: a token request, a connect route and a lease heartbeat at once. A credential
 * lock holds no connection while its work runs, so even 1 works (packages/postgres tests).
 */
const POOL_MAX = 3;
/** unmeasured: long enough for a cold serverless database to wake, short of a function timeout. */
const CONNECT_TIMEOUT_MS = 5_000;

let building: Promise<OpenConnect> | undefined;
let refused: OpenConnectError | undefined;
let ownPool: pg.Pool | undefined;

const config = () => extension.config as ConnectExtensionConfig;

/**
 * open-connect, built on first use from the mount's config: never at load, so `eve build` needs no secrets.
 * A mistake in the config (a key or URL that isn't set) is kept and answered at once from then on, until
 * the process restarts with new env vars. Anything else, such as the database being down or a role that
 * can't migrate yet, is tried again on the next use, on the same pool.
 */
export function ready(): Promise<OpenConnect> {
  if (refused) return Promise.reject(refused);
  building ??= build(config()).catch((error: unknown) => {
    building = undefined;
    throw error;
  });
  return building;
}

function pool(c: ConnectExtensionConfig): pg.Pool {
  if (c.pool) return c.pool;
  if (ownPool) return ownPool;
  if (!c.databaseUrl) {
    throw new OpenConnectError("config_error", "open-connect needs databaseUrl (or pool, or storage).");
  }
  // A database that can't be reached fails a request in seconds instead of hanging every turn (pg waits forever by default).
  ownPool = new pg.Pool({
    connectionString: c.databaseUrl,
    max: c.poolMax ?? POOL_MAX,
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
  });
  // An idle connection the server or a pooler closes must not take the process down.
  ownPool.on("error", (error) =>
    report(c, new Error(`open-connect lost an idle database connection (${error.name}).`)),
  );
  return ownPool;
}

/** Builds open-connect itself. Every config_error here comes from the config, so it is kept. */
function create(c: ConnectExtensionConfig): OpenConnect {
  try {
    const {
      databaseUrl: _url,
      pool: _pool,
      poolMax: _max,
      storage,
      schema,
      migrate: _migrate,
      publicUrl,
      allowedReturnOrigins,
      eveConnections: _connections,
      principal: _principal,
      connectors: _connectors,
      onReady: _ready,
      encryptionKeys,
      groups,
      ...options
    } = c;
    const url = publicUrl ?? evePublicUrl();
    if (!url) {
      throw new OpenConnectError(
        "config_error",
        "open-connect needs publicUrl, the agent's public URL (like https://agent.example.com), or WORKFLOW_LOCAL_BASE_URL set to it.",
      );
    }
    return openConnect({
      ...options,
      storage: storage ?? postgresStorage(pool(c), schema === undefined ? {} : { schema }),
      encryptionKeys: encryptionKeys as OpenConnectOptions["encryptionKeys"],
      ...(groups === undefined
        ? {}
        : { groups: typeof groups === "function" ? groups : groupsFromAccess(groups) }),
      baseUrl: `${url.replace(/\/+$/, "")}${connectRoutePath()}`,
      allowedReturnOrigins: [url, ...eveCallbackOrigins(), ...(allowedReturnOrigins ?? [])],
      onError: (error) => report(c, error),
    });
  } catch (error) {
    if (error instanceof OpenConnectError && error.code === "config_error") refused = error;
    throw error;
  }
}

type OpenConnectOptions = Parameters<typeof openConnect>[0];

/** open-connect's errors never carry a secret, so the default prints them. */
export function report(c: ConnectExtensionConfig, error: unknown): void {
  callHook(c.onError ?? ((printed) => console.error(`open-connect: ${printed.message}`)), error);
}

async function build(c: ConnectExtensionConfig): Promise<OpenConnect> {
  const connect = create(c);
  if (!c.storage && c.migrate !== false) {
    // Migrations only add, so a schema a newer release already moved ahead is left as it is.
    try {
      await migrate(pool(c), c.schema === undefined ? {} : { schema: c.schema });
    } catch (error) {
      if (!(error instanceof OpenConnectError && error.code === "config_error")) throw error;
      throw new OpenConnectError(
        "config_error",
        `${error.message} Or set migrate: false in the mount and run \`open-connect migrate\` as a deploy step.`,
      );
    }
  }
  c.onReady?.(connect);
  return connect;
}
