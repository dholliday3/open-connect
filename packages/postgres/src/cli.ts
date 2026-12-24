#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  checkRetentionDays,
  type EncryptionKeys,
  FLOW_TTL_MS,
  OpenConnectError,
  pruneAudit,
  rotateKeys,
} from "@dholliday3/open-connect-core";
import pg from "pg";
import { migrate } from "./migrations.js";
import { DEFAULT_SCHEMA } from "./schema.js";
import { postgresStorage } from "./storage.js";

const USAGE = `Usage: open-connect <command> [options]

Commands:
  migrate        Create the schema and apply pending migrations.
  rotate-key     Re-encrypt every credential with the current key.
  prune-audit    Delete audit events older than --days, in small batches. Safe to run while the app does.
  generate-key   Print a new random 32-byte key, base64.

Options:
  --database-url <url>   Postgres URL. Default: $OPEN_CONNECT_DATABASE_URL, then $DATABASE_URL.
                         Prefer the variable: other users on the machine can see command lines.
  --schema <name>        Default: ${DEFAULT_SCHEMA}.
  --days <n>             prune-audit: how many days of audit events to keep. Required.

rotate-key reads keys from $OPEN_CONNECT_ENCRYPTION_KEYS as JSON:
  {"current": "k2", "keys": {"k1": "<base64>", "k2": "<base64>"}}
Set k2 as current in every process first, then run rotate-key. It exits 1 while any row still
uses an old key.
`;

function databaseUrl(flag: string | undefined): string {
  const url = flag ?? process.env.OPEN_CONNECT_DATABASE_URL ?? process.env.DATABASE_URL;
  if (!url) throw new OpenConnectError("config_error", "Set --database-url or OPEN_CONNECT_DATABASE_URL.");
  return url;
}

function encryptionKeys(): EncryptionKeys {
  const raw = process.env.OPEN_CONNECT_ENCRYPTION_KEYS;
  if (!raw) throw new OpenConnectError("config_error", "Set OPEN_CONNECT_ENCRYPTION_KEYS.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new OpenConnectError("config_error", "OPEN_CONNECT_ENCRYPTION_KEYS isn't valid JSON.");
  }
  const keys = parsed as EncryptionKeys;
  if (typeof keys?.current !== "string" || typeof keys.keys !== "object" || keys.keys === null) {
    throw new OpenConnectError("config_error", 'OPEN_CONNECT_ENCRYPTION_KEYS needs "current" and "keys".');
  }
  return keys;
}

export async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      "database-url": { type: "string" },
      schema: { type: "string" },
      days: { type: "string" },
      help: { type: "boolean" },
    },
  });
  const [command] = positionals;
  if (values.help || !command) {
    process.stdout.write(USAGE);
    return command || values.help ? 0 : 1;
  }
  if (command === "generate-key") {
    process.stdout.write(`${randomBytes(32).toString("base64")}\n`);
    return 0;
  }
  if (command !== "migrate" && command !== "rotate-key" && command !== "prune-audit") {
    process.stderr.write(`Unknown command "${command}".\n\n${USAGE}`);
    return 1;
  }
  const schema = values.schema ?? DEFAULT_SCHEMA;
  const keys = command === "rotate-key" ? encryptionKeys() : undefined;
  const days =
    command === "prune-audit" ? checkRetentionDays(Number(values.days ?? NaN), "--days") : undefined;
  const pool = new pg.Pool({ connectionString: databaseUrl(values["database-url"]), max: 2 });
  try {
    if (command === "migrate") {
      const applied = await migrate(pool, { schema });
      process.stdout.write(
        applied.length
          ? `Applied migrations ${applied.join(", ")} to ${schema}.\n`
          : `${schema} is up to date.\n`,
      );
    } else if (days !== undefined) {
      const { deleted } = await pruneAudit({
        storage: postgresStorage(pool, { schema }),
        retentionDays: days,
      });
      process.stdout.write(`Deleted ${deleted} audit events older than ${days} days from ${schema}.\n`);
    } else {
      const result = await rotateKeys({ storage: postgresStorage(pool, { schema }), encryptionKeys: keys! });
      process.stdout.write(
        `Re-encrypted ${result.credentials} credentials, ${result.registrations} registrations and ${result.definitions} connector secrets (client secrets and private keys) with key "${keys!.current}".\n`,
      );
      if (result.remaining > 0) {
        process.stderr.write(
          `${result.remaining} rows still use an old key${result.failed ? ` (${result.failed} couldn't be re-encrypted)` : ""}. ` +
            `Check that every process has "current" set to "${keys!.current}" and every old key is in OPEN_CONNECT_ENCRYPTION_KEYS, then run rotate-key again. Keep the old keys until it reports 0.\n`,
        );
        return 1;
      }
      process.stdout.write(
        `No rows use an old key. Drop old keys once ${FLOW_TTL_MS / 60_000} minutes have passed since the switch, so connects already in progress can finish.\n`,
      );
    }
    return 0;
  } finally {
    await pool.end();
  }
}

// Run only as a script (the bin link resolves to this file), not when imported by tests.
const invoked =
  process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
if (invoked) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      // Config errors are written for people; anything else prints its message only, never a stack
      // that could hold a connection string.
      process.stderr.write(`open-connect: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}
