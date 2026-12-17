import type { Pool } from "pg";
import { DEFAULT_SCHEMA, quoteSchema } from "./schema.js";

/** Migrations in order. Never edit one that has shipped; add a new one. `$schema` is the quoted schema. */
export const MIGRATIONS: { version: number; name: string; sql: string }[] = [
  {
    version: 1,
    name: "initial",
    sql: `
      -- Close the schema: only the role that runs migrations (and so owns the tables) can use it.
      REVOKE ALL ON SCHEMA $schema FROM PUBLIC;

      CREATE TABLE $schema.credentials (
        id text PRIMARY KEY,
        connection text NOT NULL,
        principal_type text NOT NULL CHECK (principal_type IN ('user', 'agent', 'app')),
        principal_id text NOT NULL,
        provider text NOT NULL,
        status text NOT NULL CHECK (status IN ('active', 'revoked')),
        scopes text[] NOT NULL,
        metadata jsonb NOT NULL,
        ciphertext text NOT NULL,
        key_id text NOT NULL,
        expires_at timestamptz,
        created_at timestamptz NOT NULL,
        updated_at timestamptz NOT NULL,
        refreshed_at timestamptz,
        UNIQUE (connection, principal_type, principal_id)
      );
      CREATE INDEX credentials_principal ON $schema.credentials (principal_type, principal_id);
      CREATE INDEX credentials_key_id ON $schema.credentials (key_id);

      CREATE TABLE $schema.flows (
        id text PRIMARY KEY,
        kind text NOT NULL,
        connection text NOT NULL,
        principal_type text NOT NULL,
        principal_id text NOT NULL,
        expires_at timestamptz NOT NULL,
        data jsonb NOT NULL
      );
      CREATE INDEX flows_expires_at ON $schema.flows (expires_at);

      CREATE TABLE $schema.client_registrations (
        connection text NOT NULL,
        issuer text NOT NULL,
        client_id text NOT NULL,
        ciphertext text,
        key_id text,
        created_at timestamptz NOT NULL,
        PRIMARY KEY (connection, issuer)
      );

      CREATE TABLE $schema.audit_events (
        id bigserial PRIMARY KEY,
        at timestamptz NOT NULL,
        action text NOT NULL,
        decision text NOT NULL,
        connection text,
        principal_type text,
        principal_id text,
        tool text,
        code text,
        caller text
      );
      CREATE INDEX audit_events_at ON $schema.audit_events (at DESC);
    `,
  },
];

/** A fixed key for the migration lock, so two processes never migrate at once. */
const MIGRATION_LOCK = "open-connect migrate";

/**
 * Creates the schema if needed and applies pending migrations, each in its own transaction.
 * Run it as the role open-connect will use: that role owns the tables, and no other role can read them.
 */
export async function migrate(pool: Pool, options: { schema?: string } = {}): Promise<number[]> {
  const schema = quoteSchema(options.schema ?? DEFAULT_SCHEMA);
  const client = await pool.connect();
  const applied: number[] = [];
  try {
    await client.query("SELECT pg_advisory_lock(hashtextextended($1, 0))", [MIGRATION_LOCK]);
    try {
      await client.query(`CREATE SCHEMA IF NOT EXISTS ${schema}`);
      await client.query(
        `CREATE TABLE IF NOT EXISTS ${schema}.schema_migrations (version integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`,
      );
      const done = new Set(
        (await client.query<{ version: number }>(`SELECT version FROM ${schema}.schema_migrations`)).rows.map(
          (row) => row.version,
        ),
      );
      for (const migration of MIGRATIONS) {
        if (done.has(migration.version)) continue;
        await client.query("BEGIN");
        try {
          await client.query(migration.sql.replaceAll("$schema", schema));
          await client.query(`INSERT INTO ${schema}.schema_migrations (version, name) VALUES ($1, $2)`, [
            migration.version,
            migration.name,
          ]);
          await client.query("COMMIT");
        } catch (error) {
          await client.query("ROLLBACK");
          throw error;
        }
        applied.push(migration.version);
      }
    } finally {
      await client.query("SELECT pg_advisory_unlock(hashtextextended($1, 0))", [MIGRATION_LOCK]);
    }
  } finally {
    client.release();
  }
  return applied;
}
