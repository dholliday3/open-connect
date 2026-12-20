import { OpenConnectError } from "@dholliday3/open-connect-core";
import type { Pool, PoolClient } from "pg";
import { DEFAULT_SCHEMA, quoteSchema } from "./schema.js";

/**
 * Migrations in order. Never edit one that has shipped; add a new one. `$schema` is the quoted schema.
 * migrate runs them all in one transaction, so a statement that can't run in a transaction block
 * (CREATE INDEX CONCURRENTLY, for one) doesn't work here.
 */
export const MIGRATIONS: { version: number; name: string; sql: string }[] = [
  {
    version: 1,
    name: "initial",
    sql: `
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
  {
    version: 2,
    name: "credential_leases",
    // A row per credential being written: who holds it and until when, by the database clock.
    sql: `
      CREATE TABLE $schema.credential_leases (
        connection text NOT NULL,
        principal_type text NOT NULL CHECK (principal_type IN ('user', 'agent', 'app')),
        principal_id text NOT NULL,
        holder text NOT NULL,
        lease_until timestamptz NOT NULL,
        PRIMARY KEY (connection, principal_type, principal_id)
      );
    `,
  },
  {
    version: 3,
    name: "connector_definitions",
    // Self-serve connectors. Every write bumps the one revision row in the same transaction, so a
    // process sees a change by reading one integer (docs/self-serve.md).
    sql: `
      CREATE TABLE $schema.connector_definitions (
        slug text PRIMARY KEY CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
        id text NOT NULL,
        version bigint NOT NULL,
        data jsonb NOT NULL,
        ciphertext text,
        key_id text,
        created_at timestamptz NOT NULL,
        updated_at timestamptz NOT NULL,
        CHECK ((ciphertext IS NULL) = (key_id IS NULL))
      );

      CREATE TABLE $schema.connector_revision (
        only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
        revision bigint NOT NULL
      );
      INSERT INTO $schema.connector_revision (only_row, revision) VALUES (true, 0);

      ALTER TABLE $schema.audit_events ADD COLUMN remote_tool text;
    `,
  },
  {
    version: 4,
    name: "audit_details",
    sql: `
      ALTER TABLE $schema.audit_events ADD COLUMN tool_filter_enforced boolean, ADD COLUMN host text;
    `,
  },
  {
    version: 5,
    name: "connector_sealed_fields",
    // A connector's sealed private key (GitHub App, Google service account, Snowflake key pair) and its
    // sealed secret connectionConfig values (Datadog's application key), each kept apart from the client
    // secret with its own additional data and key id.
    sql: `
      ALTER TABLE $schema.connector_definitions
        ADD COLUMN private_key_ciphertext text,
        ADD COLUMN private_key_key_id text,
        ADD COLUMN secret_config_ciphertext text,
        ADD COLUMN secret_config_key_id text,
        ADD CONSTRAINT connector_definitions_private_key_sealed
          CHECK ((private_key_ciphertext IS NULL) = (private_key_key_id IS NULL)),
        ADD CONSTRAINT connector_definitions_secret_config_sealed
          CHECK ((secret_config_ciphertext IS NULL) = (secret_config_key_id IS NULL));
    `,
  },
];

/** A fixed key for the migration lock, so two processes never migrate at once. */
const MIGRATION_LOCK = "open-connect migrate";

/** A role name as SQL: PUBLIC for grantee 0, else the quoted role name. */
const ROLE_SQL = `CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END`;

/**
 * Every grant in the schema to a role other than the owner: on the schema itself, and on its
 * tables, columns and sequences. PUBLIC shows as grantee 0.
 */
async function foreignGrants(client: PoolClient, schemaName: string) {
  const { rows } = await client.query<{
    kind: "SCHEMA" | "TABLE" | "SEQUENCE";
    target: string;
    role: string;
  }>(
    `SELECT 'SCHEMA' AS kind, quote_ident(n.nspname) AS target, ${ROLE_SQL} AS role
       FROM pg_namespace n, aclexplode(n.nspacl) a
      WHERE n.nspname = $1 AND a.grantee <> n.nspowner
     UNION
     SELECT CASE WHEN c.relkind = 'S' THEN 'SEQUENCE' ELSE 'TABLE' END,
            quote_ident(n.nspname) || '.' || quote_ident(c.relname), ${ROLE_SQL}
       FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(c.relacl) a
      WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f') AND a.grantee <> c.relowner
     UNION
     -- Column grants: REVOKE ALL on the table also revokes them.
     SELECT 'TABLE', quote_ident(n.nspname) || '.' || quote_ident(c.relname), ${ROLE_SQL}
       FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace,
            aclexplode(t.attacl) a
      WHERE n.nspname = $1 AND t.attnum > 0 AND a.grantee <> c.relowner`,
    [schemaName],
  );
  return rows;
}

/**
 * Closes the schema to every role but its owner. Postgres gives PUBLIC nothing on a new schema or
 * table, but default privileges (ALTER DEFAULT PRIVILEGES) or an earlier GRANT can, and
 * migrating into an existing schema keeps whatever it had. So every migrate revokes each
 * grant it finds, then checks again and fails if any is left.
 */
async function closeSchema(client: PoolClient, schemaName: string, schema: string): Promise<void> {
  const { rows: owners } = await client.query<{ foreign: string | null }>(
    `SELECT string_agg(DISTINCT pg_get_userbyid(owner), ', ') AS foreign FROM (
       SELECT nspowner AS owner FROM pg_namespace WHERE nspname = $1
       UNION ALL SELECT relowner FROM pg_class WHERE relnamespace = to_regnamespace($2)
       UNION ALL SELECT proowner FROM pg_proc WHERE pronamespace = to_regnamespace($2)
       UNION ALL SELECT typowner FROM pg_type WHERE typnamespace = to_regnamespace($2)
       UNION ALL SELECT oprowner FROM pg_operator WHERE oprnamespace = to_regnamespace($2)
       UNION ALL SELECT collowner FROM pg_collation WHERE collnamespace = to_regnamespace($2)
       UNION ALL SELECT conowner FROM pg_conversion WHERE connamespace = to_regnamespace($2)
       UNION ALL SELECT opcowner FROM pg_opclass WHERE opcnamespace = to_regnamespace($2)
       UNION ALL SELECT opfowner FROM pg_opfamily WHERE opfnamespace = to_regnamespace($2)
       UNION ALL SELECT stxowner FROM pg_statistic_ext WHERE stxnamespace = to_regnamespace($2)
       UNION ALL SELECT cfgowner FROM pg_ts_config WHERE cfgnamespace = to_regnamespace($2)
       UNION ALL SELECT dictowner FROM pg_ts_dict WHERE dictnamespace = to_regnamespace($2)
     ) o WHERE owner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)`,
    [schemaName, schema],
  );
  if (owners[0]?.foreign) {
    throw new OpenConnectError(
      "config_error",
      `Schema ${schemaName} has objects owned by ${owners[0].foreign}. Run migrate as the role that owns the schema, or use an empty schema.`,
    );
  }
  for (const grant of await foreignGrants(client, schemaName)) {
    const target = grant.kind === "SCHEMA" ? schema : grant.target;
    await client.query(`REVOKE ALL ON ${grant.kind} ${target} FROM ${grant.role} CASCADE`);
  }
  const left = await foreignGrants(client, schemaName);
  if (left.length > 0) {
    const roles = [...new Set(left.map((grant) => grant.role))].join(", ");
    throw new OpenConnectError(
      "config_error",
      `Couldn't revoke access to schema ${schemaName} from ${roles}. A role that granted it must revoke it.`,
    );
  }
}

/**
 * Creates the schema if needed, applies pending migrations and closes the schema to every other
 * role, all in one transaction. Run it as the role open-connect will use: that role owns the
 * tables. Superusers, members of that role and roles with pg_read_all_data can still read them
 * (as ciphertext); Postgres offers no way to stop that.
 */
export async function migrate(pool: Pool, options: { schema?: string } = {}): Promise<number[]> {
  const schemaName = options.schema ?? DEFAULT_SCHEMA;
  const schema = quoteSchema(schemaName);
  const client = await pool.connect();
  const applied: number[] = [];
  let failed = false;
  try {
    await inTransaction(client, async () => {
      // A transaction-scoped lock ends with the transaction, so it is safe behind a
      // transaction-mode pooler; a second migrate waits here, then finds the work done.
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [MIGRATION_LOCK]);
      // CREATE SCHEMA IF NOT EXISTS needs CREATE on the database even when the schema exists.
      const existing = await client.query<{ mine: boolean; owner: string }>(
        "SELECT nspowner = (SELECT oid FROM pg_roles WHERE rolname = current_user) AS mine, pg_get_userbyid(nspowner) AS owner FROM pg_namespace WHERE nspname = $1",
        [schemaName],
      );
      if (existing.rowCount === 0) {
        try {
          await client.query(`CREATE SCHEMA IF NOT EXISTS ${schema}`);
        } catch (error) {
          if ((error as { code?: string }).code === "42501") {
            throw new OpenConnectError(
              "config_error",
              `Schema "${schemaName}" doesn't exist and this role can't create it. Grant it CREATE on the database, or create the schema for it (CREATE SCHEMA ${schemaName} AUTHORIZATION <role>).`,
            );
          }
          throw error;
        }
      } else if (!existing.rows[0]?.mine) {
        // Touch nothing in a schema another role owns: closeSchema would refuse it after the fact.
        throw new OpenConnectError(
          "config_error",
          `Schema "${schemaName}" is owned by ${existing.rows[0]?.owner}, not the role running migrate. Run migrate as its owner, the role used only by open-connect.`,
        );
      }
      await client.query(
        `CREATE TABLE IF NOT EXISTS ${schema}.schema_migrations (version integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`,
      );
      const done = new Set(
        (
          await client.query<{ version: string }>(
            `SELECT version::text AS version FROM ${schema}.schema_migrations`,
          )
        ).rows.map((row) => Number(row.version)),
      );
      for (const migration of MIGRATIONS) {
        if (done.has(migration.version)) continue;
        await client.query(migration.sql.replaceAll("$schema", schema));
        await client.query(`INSERT INTO ${schema}.schema_migrations (version, name) VALUES ($1, $2)`, [
          migration.version,
          migration.name,
        ]);
        applied.push(migration.version);
      }
      // Close it before COMMIT, so default privileges never open a new table even for a moment.
      await closeSchema(client, schemaName, schema);
    });
  } catch (error) {
    failed = true;
    throw error;
  } finally {
    // A client whose ROLLBACK may have failed could be mid-transaction: destroy it, never pool it.
    client.release(failed);
  }
  return applied;
}

async function inTransaction(client: PoolClient, fn: () => Promise<void>): Promise<void> {
  await client.query("BEGIN");
  try {
    await fn();
    await client.query("COMMIT");
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // Keep the original error. A client that can't roll back is destroyed by the caller.
    }
    throw error;
  }
}
