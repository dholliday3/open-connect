import type { Server, ServerResponse } from "node:http";
import { parseArgs } from "node:util";
import {
  checkRetentionDays,
  type EncryptionKeys,
  OpenConnectError,
  pruneAudit,
  rotateKeys,
} from "@dholliday3/open-connect";
import { DEFAULT_SCHEMA, migrate, postgresStorage } from "@dholliday3/open-connect/postgres";
import { serve } from "@hono/node-server";
import pg from "pg";
import { hashToken, newToken } from "./callers.ts";
import { loadConfig, withCatalogEnv } from "./config.ts";
import { createService } from "./service.ts";

const USAGE = `Usage: open-connect-server [command] [--config <file>] [--days <n>]

Commands:
  serve        Apply pending migrations, then serve the API (the default).
  migrate      Apply pending migrations and exit.
  rotate-key   Re-encrypt every credential with the current key; exits 1 while any row uses an old key.
  prune-audit  Delete audit events older than --days, or the config's audit.retentionDays.
  new-token    Print a new service token and the sha256 to put in the config.

Environment:
  OPEN_CONNECT_CONFIG            The config file (JSON, or a JS/TS module), unless --config is given.
  DATABASE_URL                   The service's own Postgres (OPEN_CONNECT_DATABASE_URL wins if set).
  OPEN_CONNECT_ENCRYPTION_KEYS   {"current": "k2", "keys": {"k1": "<base64>", "k2": "<base64>"}}
  OPEN_CONNECT_KEY               Or one base64 32-byte key, used as key id "k1".
  PUBLIC_URL                     The origin people and providers reach the service at.
  PORT                           Default 3000.
  OPEN_CONNECT_SCHEMA            Default ${DEFAULT_SCHEMA}.
  DATABASE_CONNECT_TIMEOUT_MS    How long to wait for a new Postgres connection. Unset: no limit (pg's own).
  OPEN_CONNECT_NANGO_FALLBACK    "false" looks providers up in open-connect's own catalog only (default "true":
                                 Nango's catalog fills in providers ours lacks). Wins over the config's catalog.
`;

function need(env: NodeJS.ProcessEnv, name: string, why: string): string {
  const value = env[name];
  if (!value) throw new OpenConnectError("config_error", `Set ${name}: ${why}.`);
  return value;
}

function databaseUrl(env: NodeJS.ProcessEnv): string {
  return (
    env.OPEN_CONNECT_DATABASE_URL ||
    need(env, "DATABASE_URL", "the service keeps credentials in its own Postgres")
  );
}

export function encryptionKeys(env: NodeJS.ProcessEnv): EncryptionKeys {
  const json = env.OPEN_CONNECT_ENCRYPTION_KEYS;
  const single = env.OPEN_CONNECT_KEY;
  if (json && single) {
    throw new OpenConnectError(
      "config_error",
      "Set OPEN_CONNECT_ENCRYPTION_KEYS or OPEN_CONNECT_KEY, not both.",
    );
  }
  if (single) return { current: "k1", keys: { k1: single } };
  if (!json) {
    throw new OpenConnectError(
      "config_error",
      "Set OPEN_CONNECT_KEY to a base64 32-byte key (`openssl rand -base64 32`), or OPEN_CONNECT_ENCRYPTION_KEYS.",
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new OpenConnectError("config_error", "OPEN_CONNECT_ENCRYPTION_KEYS isn't valid JSON.");
  }
  const keys = parsed as EncryptionKeys;
  if (typeof keys?.current !== "string" || typeof keys.keys !== "object" || keys.keys === null) {
    throw new OpenConnectError("config_error", 'OPEN_CONNECT_ENCRYPTION_KEYS needs "current" and "keys".');
  }
  return keys;
}

/** pg's connectionTimeoutMillis, when the operator sets one. pg's default is to wait forever. */
function connectTimeout(env: NodeJS.ProcessEnv): { connectionTimeoutMillis?: number } {
  const raw = env.DATABASE_CONNECT_TIMEOUT_MS;
  if (raw === undefined || raw === "") return {};
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) {
    throw new OpenConnectError(
      "config_error",
      `DATABASE_CONNECT_TIMEOUT_MS "${raw}" isn't a whole number of milliseconds above 0.`,
    );
  }
  return { connectionTimeoutMillis: value };
}

/** --days, or the config's audit.retentionDays. */
async function retentionDays(
  values: { config?: string | undefined; days?: string | undefined },
  env: NodeJS.ProcessEnv,
): Promise<number> {
  if (values.days !== undefined) return checkRetentionDays(Number(values.days || NaN), "--days");
  const file = values.config ?? env.OPEN_CONNECT_CONFIG;
  const days = file ? (await loadConfig(file, env)).audit?.retentionDays : undefined;
  if (days === undefined) {
    throw new OpenConnectError(
      "config_error",
      "Say how many days of audit events to keep: --days 90, or audit.retentionDays in the config.",
    );
  }
  return checkRetentionDays(days);
}

function port(env: NodeJS.ProcessEnv): number {
  const value = Number(env.PORT ?? 3000);
  if (!Number.isInteger(value) || value < 0 || value > 65535) {
    throw new OpenConnectError("config_error", `PORT "${env.PORT}" isn't a port number.`);
  }
  return value;
}

/**
 * Returns a function that stops the server once the calls in flight have finished: one may hold a refresh
 * token the provider has just replaced. close() alone waits for as long as a client keeps its connection
 * busy, or holds one open without a request, so each connection is closed after its current call.
 */
function drain(server: Server, done: () => void): () => void {
  const running = new Set<ServerResponse>();
  let stopping = false;
  const closeIdle = () => {
    if (stopping && running.size === 0) server.closeAllConnections();
  };
  server.prependListener("request", (_request, response) => {
    running.add(response);
    if (stopping) response.setHeader("connection", "close");
    response.once("close", () => {
      running.delete(response);
      closeIdle();
    });
  });
  return () => {
    stopping = true;
    server.close(done);
    for (const response of running) if (!response.headersSent) response.setHeader("connection", "close");
    closeIdle();
  };
}

/**
 * Runs one command. `serve` resolves once the server listens and keeps the process alive; it closes
 * the server and the pool on SIGTERM or SIGINT. Other commands resolve with an exit code.
 */
export async function run(argv: string[], env: NodeJS.ProcessEnv): Promise<number | undefined> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { config: { type: "string" }, days: { type: "string" }, help: { type: "boolean" } },
  });
  const command = positionals[0] ?? "serve";
  if (values.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (command === "new-token") {
    const token = newToken();
    process.stdout.write(
      `token:       ${token}\ntokenSha256: ${hashToken(token)}\n\nGive the token to the caller as a secret. Put tokenSha256 in its entry under "callers".\n`,
    );
    return 0;
  }
  if (command !== "serve" && command !== "migrate" && command !== "rotate-key" && command !== "prune-audit") {
    process.stderr.write(`Unknown command "${command}".\n\n${USAGE}`);
    return 1;
  }

  const schema = env.OPEN_CONNECT_SCHEMA || DEFAULT_SCHEMA;
  if (command === "serve") {
    // Check everything, the catalog included, before touching the database, so a bad config fails fast.
    const config = withCatalogEnv(
      await loadConfig(
        values.config ?? need(env, "OPEN_CONNECT_CONFIG", "the path of the service's config file"),
        env,
      ),
      env,
    );
    const publicUrl = need(env, "PUBLIC_URL", "the origin people and providers reach the service at");
    const keys = encryptionKeys(env);
    const listenPort = port(env);
    const pool = new pg.Pool({ connectionString: databaseUrl(env), ...connectTimeout(env) });
    // pg emits a dropped idle connection as an error, which exits the process when nobody listens.
    pool.on("error", (error) =>
      process.stderr.write(`open-connect: lost an idle database connection: ${error.message}\n`),
    );
    try {
      const service = createService({
        ...config,
        storage: postgresStorage(pool, { schema }),
        encryptionKeys: keys,
        publicUrl,
        onError: (error) => process.stderr.write(`open-connect: ${error.message}\n`),
      });
      await migrate(pool, { schema });
      const server = serve({ fetch: service.fetch, port: listenPort }, (info) =>
        process.stdout.write(
          `open-connect service listening on port ${info.port}, public URL ${publicUrl}\n`,
        ),
      ) as Server;
      server.on("error", (error) => {
        process.stderr.write(`open-connect: couldn't listen on port ${listenPort}: ${error.message}\n`);
        process.exitCode = 1;
        void pool.end();
      });
      const stop = drain(server, () => void pool.end());
      process.once("SIGTERM", stop);
      process.once("SIGINT", stop);
    } catch (error) {
      await pool.end();
      throw error;
    }
    return undefined;
  }

  const keys = command === "rotate-key" ? encryptionKeys(env) : undefined;
  const days = command === "prune-audit" ? await retentionDays(values, env) : undefined;
  const pool = new pg.Pool({ connectionString: databaseUrl(env), max: 2, ...connectTimeout(env) });
  try {
    if (command === "migrate") {
      const applied = await migrate(pool, { schema });
      process.stdout.write(
        applied.length
          ? `Applied migrations ${applied.join(", ")} to ${schema}.\n`
          : `${schema} is up to date.\n`,
      );
      return 0;
    }
    if (days !== undefined) {
      const { deleted } = await pruneAudit({
        storage: postgresStorage(pool, { schema }),
        retentionDays: days,
      });
      process.stdout.write(`Deleted ${deleted} audit events older than ${days} days from ${schema}.\n`);
      return 0;
    }
    const result = await rotateKeys({ storage: postgresStorage(pool, { schema }), encryptionKeys: keys! });
    process.stdout.write(
      `Re-encrypted ${result.credentials} credentials, ${result.registrations} registrations and ${result.definitions} connector secrets (client secrets and private keys) with key "${keys!.current}".\n`,
    );
    if (result.remaining > 0) {
      process.stderr.write(
        `${result.remaining} rows still use an old key. Check every process uses "${keys!.current}" as current, then run rotate-key again.\n`,
      );
      return 1;
    }
    return 0;
  } finally {
    await pool.end();
  }
}
