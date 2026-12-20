import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import {
  type AuditEvent,
  type ConnectorDefinition,
  type CredentialRow,
  checkSlug,
  DefinitionsMissingError,
  type FlowKind,
  type FlowRow,
  nestedLockError,
  OpenConnectError,
  PROVIDER_TIMEOUT_MS,
  type Principal,
  principalKey,
  type RegistrationRow,
  type SaveDefinitionResult,
  type Storage,
} from "@dholliday3/open-connect-core";
import type { Pool, PoolClient } from "pg";
import { DEFAULT_SCHEMA, quoteSchema } from "./schema.js";

/** setTimeout's longest delay; the heartbeat runs every third of the lease. */
const MAX_LEASE_MS = 3 * (2 ** 31 - 1);
/** A floor against hammering the database with heartbeats, not a recommendation. */
const MIN_LEASE_MS = 300;

/**
 * Two provider calls' worth: the lease outlives one whole provider call even if every heartbeat
 * during it fails, and a holder that dies blocks its credential for at most this long.
 */
export const DEFAULT_LEASE_MS = 2 * PROVIDER_TIMEOUT_MS;

export interface PostgresStorageOptions {
  /** The schema the migrations created. Default `open_connect`. */
  schema?: string;
  /**
   * How long a credential lock lasts without a heartbeat, in milliseconds. The holder renews it
   * every third of this while its work runs. At least 300; default {@link DEFAULT_LEASE_MS}.
   */
  leaseMs?: number;
}

// Waiters poll, since LISTEN doesn't survive a transaction-mode pooler. Our choice, not a
// measurement: a waiter sees a release at most about 1.5 s late (1 s plus jitter).
const POLL_FIRST_MS = 25;
const POLL_MAX_MS = 1_000;

/** Postgres' SQLSTATE for a table that doesn't exist. */
const UNDEFINED_TABLE = "42P01";
// PostgreSQL's undefined_column: a connector column a later migration adds (5: sealed private keys and secret config) is missing.
const UNDEFINED_COLUMN = "42703";
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/*
 * Every value is read back as text and parsed here, so an app's process-wide pg type parsers
 * (for timestamptz, jsonb, arrays or bigint) can't change what open-connect sees.
 */
const msText = (column: string) => `(floor(extract(epoch from ${column}) * 1000))::bigint::text`;
const toMs = (value: string | null) => (value === null ? null : Number(value));
const time = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString());

const CREDENTIAL_COLUMNS = `id, connection, principal_type, principal_id, provider, status,
  to_json(scopes)::text AS scopes, metadata::text AS metadata, ciphertext, key_id,
  ${msText("expires_at")} AS expires_at, ${msText("created_at")} AS created_at,
  ${msText("updated_at")} AS updated_at, ${msText("refreshed_at")} AS refreshed_at`;

interface CredentialRecord {
  id: string;
  connection: string;
  principal_type: Principal["type"];
  principal_id: string;
  provider: string;
  status: CredentialRow["status"];
  scopes: string;
  metadata: string;
  ciphertext: string;
  key_id: string;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
  refreshed_at: string | null;
}

function toCredential(r: CredentialRecord): CredentialRow {
  return {
    id: r.id,
    connection: r.connection,
    principal: { type: r.principal_type, id: r.principal_id },
    provider: r.provider,
    status: r.status,
    scopes: JSON.parse(r.scopes) as string[],
    metadata: JSON.parse(r.metadata) as Record<string, unknown>,
    secret: { ciphertext: r.ciphertext, keyId: r.key_id },
    expiresAt: toMs(r.expires_at),
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
    refreshedAt: toMs(r.refreshed_at),
  };
}

const REGISTRATION_COLUMNS = `connection, issuer, client_id, ciphertext, key_id, ${msText("created_at")} AS created_at`;

interface RegistrationRecord {
  connection: string;
  issuer: string;
  client_id: string;
  ciphertext: string | null;
  key_id: string | null;
  created_at: string;
}

function toRegistration(r: RegistrationRecord): RegistrationRow {
  return {
    connection: r.connection,
    issuer: r.issuer,
    clientId: r.client_id,
    secret: r.ciphertext !== null && r.key_id !== null ? { ciphertext: r.ciphertext, keyId: r.key_id } : null,
    createdAt: Number(r.created_at),
  };
}

const DEFINITION_COLUMNS = `slug, id, version::text AS version, data::text AS data, ciphertext, key_id,
  private_key_ciphertext, private_key_key_id, secret_config_ciphertext, secret_config_key_id,
  ${msText("created_at")} AS created_at, ${msText("updated_at")} AS updated_at`;

interface DefinitionRecord {
  slug: string;
  id: string;
  version: string;
  data: string;
  ciphertext: string | null;
  key_id: string | null;
  private_key_ciphertext: string | null;
  private_key_key_id: string | null;
  secret_config_ciphertext: string | null;
  secret_config_key_id: string | null;
  created_at: string;
  updated_at: string;
}

/** Columns hold what is looked up or sealed; the rest of the connector is one JSON value. */
function toDefinition(r: DefinitionRecord): ConnectorDefinition {
  const { secretConfigKeys, ...data } = JSON.parse(r.data) as Omit<
    ConnectorDefinition,
    "slug" | "id" | "version" | "clientSecret" | "privateKey" | "secretConfig" | "createdAt" | "updatedAt"
  >;
  const sealedConfig =
    r.secret_config_ciphertext !== null && r.secret_config_key_id !== null
      ? { ciphertext: r.secret_config_ciphertext, keyId: r.secret_config_key_id }
      : undefined;
  return {
    ...data,
    slug: r.slug,
    id: r.id,
    version: Number(r.version),
    clientSecret:
      r.ciphertext !== null && r.key_id !== null ? { ciphertext: r.ciphertext, keyId: r.key_id } : null,
    ...(r.private_key_ciphertext !== null && r.private_key_key_id !== null
      ? { privateKey: { ciphertext: r.private_key_ciphertext, keyId: r.private_key_key_id } }
      : {}),
    // The names of the sealed keys go with the sealed value: a row an older process rewrote has neither.
    ...(sealedConfig ? { secretConfig: sealedConfig, secretConfigKeys: secretConfigKeys ?? [] } : {}),
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
  };
}

/** A credential lease this call chain holds, while the locked work runs. */
interface Lease {
  connection: string;
  principal: Principal;
  holder: string;
  active: boolean;
  /** Guarded writes started while active, which release waits for. */
  pending: Set<Promise<unknown>>;
}

/** Runs fn after every earlier fn for the same key has settled. */
function keyedQueue() {
  const tails = new Map<string, Promise<unknown>>();
  return async <T>(key: string, fn: () => Promise<T>): Promise<T> => {
    const previous = tails.get(key) ?? Promise.resolve();
    const run = previous.then(fn, fn);
    const settled = run.then(
      () => undefined,
      () => undefined,
    );
    tails.set(key, settled);
    try {
      return await run;
    } finally {
      if (tails.get(key) === settled) tails.delete(key);
    }
  };
}

/**
 * Storage in your Postgres. Run `migrate()` (or `open-connect migrate`) first, as the role this
 * pool connects with.
 *
 * Every statement stands alone, except connector writes, which are short transactions; so the pool
 * can be a direct connection or any pooler, including transaction mode (PgBouncer, Supabase's and
 * Neon's pooled URLs). Credential locks are leases:
 * rows in `credential_leases` with an expiry set by the database clock and renewed while the
 * locked work runs, so they hold across processes and lapse if the holder dies.
 */
export function postgresStorage(pool: Pool, options: PostgresStorageOptions = {}): Storage {
  const schema = quoteSchema(options.schema ?? DEFAULT_SCHEMA);
  const leaseMs = options.leaseMs ?? DEFAULT_LEASE_MS;
  if (!Number.isSafeInteger(leaseMs) || leaseMs < MIN_LEASE_MS || leaseMs > MAX_LEASE_MS) {
    throw new OpenConnectError(
      "config_error",
      `leaseMs must be a whole number of milliseconds from ${MIN_LEASE_MS} to ${MAX_LEASE_MS}.`,
    );
  }
  const leases = `${schema}.credential_leases`;
  const LEASE_KEY = "connection = $1 AND principal_type = $2 AND principal_id = $3";
  const leaseUntil = (param: string) => `now() + ${param}::double precision * interval '1 millisecond'`;
  // Set while this call chain holds a lease. It goes inactive when fn settles, so work that
  // starts after that neither counts as holding the lease nor is refused a lock of its own.
  const locked = new AsyncLocalStorage<Lease>();
  // In one process, callers for the same credential queue here, so only one of them polls.
  const queue = keyedQueue();

  async function query<R>(text: string, values: unknown[] = []): Promise<R[]> {
    return (await pool.query(text, values)).rows as R[];
  }

  /**
   * A statement on the connector tables: a missing table means migration 3 hasn't run, a missing
   * column that migration 5 hasn't. Either way no stored connector is used until it does.
   */
  async function onDefinitions<R>(run: () => Promise<R>): Promise<R> {
    try {
      return await run();
    } catch (error) {
      const code = (error as { code?: unknown }).code;
      throw code === UNDEFINED_TABLE || code === UNDEFINED_COLUMN ? new DefinitionsMissingError() : error;
    }
  }

  /**
   * A connector write: one short transaction that first locks the revision row, so connector
   * writes run one at a time and each statement after the lock sees every write before it. fn
   * returns whether to commit; the result is what it found.
   */
  async function connectorWrite<R>(
    fn: (client: PoolClient, revision: number) => Promise<{ commit: boolean; result: R }>,
  ): Promise<R> {
    return onDefinitions(() => connectorTransaction(fn));
  }

  async function connectorTransaction<R>(
    fn: (client: PoolClient, revision: number) => Promise<{ commit: boolean; result: R }>,
  ): Promise<R> {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
    } catch (error) {
      client.release(true);
      throw error;
    }
    // A client whose ROLLBACK failed may still be mid-transaction: destroy it, never pool it.
    let broken = false;
    try {
      const { rows } = await client.query<{ revision: string }>(
        `SELECT revision::text AS revision FROM ${schema}.connector_revision WHERE only_row FOR UPDATE`,
      );
      if (!rows[0]) {
        throw new OpenConnectError("config_error", "The connector revision row is missing. Run migrate.");
      }
      const { commit, result } = await fn(client, Number(rows[0].revision));
      await client.query(commit ? "COMMIT" : "ROLLBACK");
      return result;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {
        broken = true;
      });
      throw error;
    } finally {
      client.release(broken);
    }
  }

  /** The lease this call chain holds on (connection, principal), if any. */
  function heldLease(connection: string, principal: Principal): Lease | undefined {
    const lease = locked.getStore();
    if (!lease?.active || lease.connection !== connection) return undefined;
    return principalKey(lease.principal) === principalKey(principal) ? lease : undefined;
  }

  function leaseLost(connection: string): Error {
    // A plain Error, like any storage failure: token() reports it to onError and refuses
    // `unavailable` with "try again", which is what a retry needs.
    return new Error(
      `The lock on a "${connection}" credential was taken over by another process before this write, so open-connect didn't save it; that process may have changed the credential. Try again. If this repeats, raise leaseMs.`,
    );
  }

  /** Runs a guarded write, tracked so the lock isn't released while it is in flight. */
  async function guarded<R>(lease: Lease, write: Promise<R>): Promise<R> {
    lease.pending.add(write);
    try {
      return await write;
    } finally {
      lease.pending.delete(write);
    }
  }

  /** Takes the lease if nobody holds an unexpired one. */
  async function tryAcquire(connection: string, principal: Principal, holder: string): Promise<boolean> {
    const rows = await query(
      `INSERT INTO ${leases} (connection, principal_type, principal_id, holder, lease_until)
       VALUES ($1, $2, $3, $4, ${leaseUntil("$5")})
       ON CONFLICT (connection, principal_type, principal_id) DO UPDATE SET
         holder = EXCLUDED.holder, lease_until = EXCLUDED.lease_until
       WHERE ${leases}.lease_until <= now()
       RETURNING holder`,
      [connection, principal.type, principal.id, holder, leaseMs],
    );
    return rows.length > 0;
  }

  async function release(connection: string, principal: Principal, holder: string): Promise<void> {
    await query(`DELETE FROM ${leases} WHERE ${LEASE_KEY} AND holder = $4`, [
      connection,
      principal.type,
      principal.id,
      holder,
    ]);
  }

  /**
   * Renews the lease every third of its life until stopped, even after it expired: holding the
   * row is what counts, since a takeover always changes the holder. Stops once another holds it.
   */
  function heartbeat(connection: string, principal: Principal, holder: string) {
    let stopped = false;
    let timer: NodeJS.Timeout | undefined;
    let beat: Promise<void> = Promise.resolve();
    const schedule = () => {
      timer = setTimeout(
        () => {
          beat = query(
            `UPDATE ${leases} SET lease_until = ${leaseUntil("$5")}
           WHERE ${LEASE_KEY} AND holder = $4 RETURNING holder`,
            [connection, principal.type, principal.id, holder, leaseMs],
          ).then(
            (rows) => {
              // Gone or taken over: another process may hold it now, and the write guard refuses ours.
              if (rows.length > 0 && !stopped) schedule();
            },
            () => {
              // A missed beat isn't a lost lease; the next one may land, and writes check the row.
              if (!stopped) schedule();
            },
          );
        },
        Math.floor(leaseMs / 3),
      );
      timer.unref();
    };
    schedule();
    return async () => {
      stopped = true;
      clearTimeout(timer);
      await beat;
    };
  }

  return {
    async getCredential(connection, principal) {
      const [row] = await query<CredentialRecord>(
        `SELECT ${CREDENTIAL_COLUMNS} FROM ${schema}.credentials
         WHERE connection = $1 AND principal_type = $2 AND principal_id = $3`,
        [connection, principal.type, principal.id],
      );
      return row ? toCredential(row) : null;
    },

    async saveCredential(row) {
      const values = [
        row.connection,
        row.principal.type,
        row.principal.id,
        row.id,
        row.provider,
        row.status,
        row.scopes,
        JSON.stringify(row.metadata),
        row.secret.ciphertext,
        row.secret.keyId,
        time(row.expiresAt),
        time(row.createdAt),
        time(row.updatedAt),
        time(row.refreshedAt),
      ];
      const lease = heldLease(row.connection, row.principal);
      // Under a lease the write happens only while this holder still has it, checked in the same
      // statement. FOR SHARE makes a takeover of the lease wait for this write to commit.
      const write = query(
        `INSERT INTO ${schema}.credentials
           (connection, principal_type, principal_id, id, provider, status, scopes, metadata,
            ciphertext, key_id, expires_at, created_at, updated_at, refreshed_at)
         SELECT $1, $2, $3, $4, $5, $6, $7::text[], $8::jsonb, $9, $10, $11::timestamptz,
           $12::timestamptz, $13::timestamptz, $14::timestamptz
         ${
           lease ? `WHERE EXISTS (SELECT 1 FROM ${leases} WHERE ${LEASE_KEY} AND holder = $15 FOR SHARE)` : ""
         }
         ON CONFLICT (connection, principal_type, principal_id) DO UPDATE SET
           id = EXCLUDED.id, provider = EXCLUDED.provider, status = EXCLUDED.status,
           scopes = EXCLUDED.scopes, metadata = EXCLUDED.metadata, ciphertext = EXCLUDED.ciphertext,
           key_id = EXCLUDED.key_id, expires_at = EXCLUDED.expires_at, created_at = EXCLUDED.created_at,
           updated_at = EXCLUDED.updated_at, refreshed_at = EXCLUDED.refreshed_at
         RETURNING id`,
        lease ? [...values, lease.holder] : values,
      );
      const rows = lease ? await guarded(lease, write) : await write;
      if (rows.length === 0) throw leaseLost(row.connection);
    },

    async deleteCredential(connection, principal) {
      const lease = heldLease(connection, principal);
      if (!lease) {
        const rows = await query(`DELETE FROM ${schema}.credentials WHERE ${LEASE_KEY} RETURNING id`, [
          connection,
          principal.type,
          principal.id,
        ]);
        return rows.length > 0;
      }
      const [result] = await guarded(
        lease,
        query<{ held: string; deleted: string }>(
          `WITH lease AS (
           SELECT 1 FROM ${leases} WHERE ${LEASE_KEY} AND holder = $4 FOR SHARE
         ), deleted AS (
           DELETE FROM ${schema}.credentials WHERE ${LEASE_KEY} AND EXISTS (SELECT 1 FROM lease) RETURNING id
         )
         SELECT (SELECT count(*) FROM lease)::text AS held, (SELECT count(*) FROM deleted)::text AS deleted`,
          [connection, principal.type, principal.id, lease.holder],
        ),
      );
      if (result?.held === "0") throw leaseLost(connection);
      return result?.deleted !== "0";
    },

    async listCredentials(filter) {
      const where: string[] = [];
      const values: unknown[] = [];
      if (filter.connection !== undefined) {
        values.push(filter.connection);
        where.push(`connection = $${values.length}`);
      }
      if (filter.principal !== undefined) {
        values.push(filter.principal.type, filter.principal.id);
        where.push(`principal_type = $${values.length - 1} AND principal_id = $${values.length}`);
      }
      const rows = await query<CredentialRecord>(
        `SELECT ${CREDENTIAL_COLUMNS} FROM ${schema}.credentials
         ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY created_at, id`,
        values,
      );
      return rows.map(toCredential);
    },

    async withCredentialLock(connection, principal, fn) {
      // Locks don't nest (see Storage.withCredentialLock): two callers nesting in opposite orders
      // would wait on each other forever.
      if (locked.getStore()?.active) throw nestedLockError();
      return queue(`${connection}\u0000${principalKey(principal)}`, async () => {
        const holder = randomUUID();
        let wait = POLL_FIRST_MS;
        for (;;) {
          let acquired: boolean;
          try {
            acquired = await tryAcquire(connection, principal, holder);
          } catch (error) {
            // The insert may have landed even though the reply didn't: drop it, or it blocks this
            // credential until it expires.
            await release(connection, principal, holder).catch(() => undefined);
            throw error;
          }
          if (acquired) break;
          await sleep(wait + Math.random() * (wait / 2));
          wait = Math.min(wait * 2, POLL_MAX_MS);
        }
        const stop = heartbeat(connection, principal, holder);
        const lease: Lease = { connection, principal, holder, active: true, pending: new Set() };
        try {
          return await locked.run(lease, fn);
        } finally {
          lease.active = false;
          // Writes fn started and didn't await still count as inside the lock.
          await Promise.allSettled(lease.pending);
          await stop();
          // If this fails the lease lapses on its own after leaseMs; fn's outcome stands.
          await release(connection, principal, holder).catch(() => undefined);
        }
      });
    },

    async saveFlow(row) {
      await query(
        `INSERT INTO ${schema}.flows (id, kind, connection, principal_type, principal_id, expires_at, data)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
        [
          row.id,
          row.kind,
          row.connection,
          row.principal.type,
          row.principal.id,
          time(row.expiresAt),
          JSON.stringify(row.data),
        ],
      );
    },

    async deleteExpiredFlows(now) {
      await query(`DELETE FROM ${schema}.flows WHERE expires_at <= $1`, [time(now)]);
    },

    async takeFlow(id, kind) {
      // DELETE … RETURNING is atomic: two takes of the same id can't both get the row.
      const [row] = await query<{
        id: string;
        kind: FlowKind;
        connection: string;
        principal_type: Principal["type"];
        principal_id: string;
        expires_at: string;
        data: string;
      }>(
        `DELETE FROM ${schema}.flows WHERE id = $1 AND kind = $2
         RETURNING id, kind, connection, principal_type, principal_id,
           ${msText("expires_at")} AS expires_at, data::text AS data`,
        [id, kind],
      );
      if (!row) return null;
      const flow: FlowRow = {
        id: row.id,
        kind: row.kind,
        connection: row.connection,
        principal: { type: row.principal_type, id: row.principal_id },
        expiresAt: Number(row.expires_at),
        data: JSON.parse(row.data) as Record<string, unknown>,
      };
      return flow;
    },

    async appendAudit(event) {
      // Columns from migrations 3 and 4 are named only when set, so audits work before those run.
      const extra: [string, unknown][] = [
        ...(event.remoteTool !== undefined ? [["remote_tool", event.remoteTool] as [string, unknown]] : []),
        ...(event.toolFilterEnforced === true ? [["tool_filter_enforced", true] as [string, unknown]] : []),
        ...(event.host !== undefined ? [["host", event.host] as [string, unknown]] : []),
      ];
      await query(
        `INSERT INTO ${schema}.audit_events
           (at, action, decision, connection, principal_type, principal_id, tool, code, caller${extra.map(([column]) => `, ${column}`).join("")})
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9${extra.map((_, i) => `, $${10 + i}`).join("")})`,
        [
          time(event.at),
          event.action,
          event.decision,
          event.connection ?? null,
          event.principal?.type ?? null,
          event.principal?.id ?? null,
          event.tool ?? null,
          event.code ?? null,
          event.caller ?? null,
          ...extra.map(([, value]) => value),
        ],
      );
    },

    async listAudit(options = {}) {
      const limited = options.limit !== undefined;
      const rows = await query<{
        at: string;
        action: string;
        decision: AuditEvent["decision"];
        connection: string | null;
        principal_type: Principal["type"] | null;
        principal_id: string | null;
        tool: string | null;
        code: string | null;
        caller: string | null;
        remote_tool: string | null;
        tool_filter_enforced: string | null;
        host: string | null;
      }>(
        `SELECT ${msText("at")} AS at, action, decision, connection, principal_type, principal_id, tool, code, caller,
                to_jsonb(e) ->> 'remote_tool' AS remote_tool,
                to_jsonb(e) ->> 'tool_filter_enforced' AS tool_filter_enforced,
                to_jsonb(e) ->> 'host' AS host
         FROM ${schema}.audit_events e ORDER BY at DESC, id DESC ${limited ? "LIMIT $1" : ""}`,
        limited ? [options.limit] : [],
      );
      return rows.map((r) => ({
        at: Number(r.at),
        action: r.action,
        decision: r.decision,
        ...(r.connection !== null ? { connection: r.connection } : {}),
        ...(r.principal_type !== null && r.principal_id !== null
          ? { principal: { type: r.principal_type, id: r.principal_id } }
          : {}),
        ...(r.tool !== null ? { tool: r.tool } : {}),
        ...(r.remote_tool !== null ? { remoteTool: r.remote_tool } : {}),
        ...(r.tool_filter_enforced === "true" ? { toolFilterEnforced: true as const } : {}),
        ...(r.host !== null ? { host: r.host } : {}),
        ...(r.code !== null ? { code: r.code } : {}),
        ...(r.caller !== null ? { caller: r.caller } : {}),
      }));
    },

    async getRegistration(connection, issuer) {
      const [row] = await query<RegistrationRecord>(
        `SELECT ${REGISTRATION_COLUMNS} FROM ${schema}.client_registrations WHERE connection = $1 AND issuer = $2`,
        [connection, issuer],
      );
      return row ? toRegistration(row) : null;
    },

    async saveRegistration(row) {
      await query(
        `INSERT INTO ${schema}.client_registrations (connection, issuer, client_id, ciphertext, key_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (connection, issuer) DO UPDATE SET
           client_id = EXCLUDED.client_id, ciphertext = EXCLUDED.ciphertext, key_id = EXCLUDED.key_id,
           created_at = EXCLUDED.created_at`,
        [
          row.connection,
          row.issuer,
          row.clientId,
          row.secret?.ciphertext ?? null,
          row.secret?.keyId ?? null,
          time(row.createdAt),
        ],
      );
    },

    async listRegistrations() {
      const rows = await query<RegistrationRecord>(
        `SELECT ${REGISTRATION_COLUMNS} FROM ${schema}.client_registrations ORDER BY connection, issuer`,
      );
      return rows.map(toRegistration);
    },

    async deleteRegistration(connection, issuer, clientId) {
      const rows = await query(
        `DELETE FROM ${schema}.client_registrations WHERE connection = $1 AND issuer = $2 AND client_id = $3 RETURNING issuer`,
        [connection, issuer, clientId],
      );
      return rows.length > 0;
    },

    async swapRegistrationSecret(connection, issuer, from, to) {
      const rows = await query(
        `UPDATE ${schema}.client_registrations SET ciphertext = $5, key_id = $6
         WHERE connection = $1 AND issuer = $2 AND ciphertext = $3 AND key_id = $4 RETURNING issuer`,
        [connection, issuer, from.ciphertext, from.keyId, to.ciphertext, to.keyId],
      );
      return rows.length > 0;
    },

    async listDefinitions() {
      const rows = await onDefinitions(() =>
        query<DefinitionRecord>(
          `SELECT ${DEFINITION_COLUMNS} FROM ${schema}.connector_definitions ORDER BY slug COLLATE "C"`,
        ),
      );
      return rows.map(toDefinition);
    },

    async getDefinition(slug) {
      const [row] = await onDefinitions(() =>
        query<DefinitionRecord>(
          `SELECT ${DEFINITION_COLUMNS} FROM ${schema}.connector_definitions WHERE slug = $1`,
          [slug],
        ),
      );
      return row ? toDefinition(row) : null;
    },

    async saveDefinition(row, options = {}) {
      checkSlug(row.slug);
      const { slug, id, clientSecret, privateKey, secretConfig, createdAt, updatedAt, ...data } = row;
      const { version: _ignored, ...fields } = data as typeof data & { version?: number };
      return connectorWrite<SaveDefinitionResult>(async (client, revision) => {
        const refuse = (refused: "conflict" | "owner_limit") => ({ commit: false, result: { refused } });
        if (options.expectedRevision !== undefined && options.expectedRevision !== revision) {
          return refuse("conflict");
        }
        if (options.expectedVersion !== undefined) {
          const { rows } = await client.query<{ version: string }>(
            `SELECT version::text AS version FROM ${schema}.connector_definitions WHERE slug = $1`,
            [slug],
          );
          const current = rows[0] ? Number(rows[0].version) : null;
          if (current !== options.expectedVersion) return refuse("conflict");
        }
        if (options.ownerLimit !== undefined && row.ownerScope === "user" && row.owner) {
          const { rows } = await client.query<{ owned: string }>(
            `SELECT count(*)::text AS owned FROM ${schema}.connector_definitions
              WHERE slug <> $1 AND data->>'ownerScope' = 'user'
                AND data->'owner'->>'type' = $2 AND data->'owner'->>'id' = $3`,
            [slug, row.owner.type, row.owner.id],
          );
          if (Number(rows[0]?.owned ?? 0) >= options.ownerLimit) return refuse("owner_limit");
        }
        const next = revision + 1;
        await client.query(`UPDATE ${schema}.connector_revision SET revision = $1 WHERE only_row`, [next]);
        await client.query(
          `INSERT INTO ${schema}.connector_definitions (slug, id, version, data, ciphertext, key_id,
             private_key_ciphertext, private_key_key_id, secret_config_ciphertext, secret_config_key_id,
             created_at, updated_at)
           VALUES ($1, $2, $3, $4::jsonb, $5, $6, $9, $10, $11, $12, $7, $8)
           ON CONFLICT (slug) DO UPDATE SET
             id = EXCLUDED.id, version = EXCLUDED.version, data = EXCLUDED.data,
             ciphertext = EXCLUDED.ciphertext, key_id = EXCLUDED.key_id,
             private_key_ciphertext = EXCLUDED.private_key_ciphertext,
             private_key_key_id = EXCLUDED.private_key_key_id,
             secret_config_ciphertext = EXCLUDED.secret_config_ciphertext,
             secret_config_key_id = EXCLUDED.secret_config_key_id,
             created_at = EXCLUDED.created_at, updated_at = EXCLUDED.updated_at`,
          [
            slug,
            id,
            next,
            JSON.stringify(fields),
            clientSecret?.ciphertext ?? null,
            clientSecret?.keyId ?? null,
            time(createdAt),
            time(updatedAt),
            privateKey?.ciphertext ?? null,
            privateKey?.keyId ?? null,
            secretConfig?.ciphertext ?? null,
            secretConfig?.keyId ?? null,
          ],
        );
        return { commit: true, result: { revision: next } };
      });
    },

    async deleteDefinition(slug, options = {}) {
      return connectorWrite(async (client, revision) => {
        const { rows } = await client.query(
          `DELETE FROM ${schema}.connector_definitions
            WHERE slug = $1 AND ($2::bigint IS NULL OR version = $2::bigint) RETURNING slug`,
          [slug, options.expectedVersion ?? null],
        );
        if (rows.length === 0) return { commit: false, result: false };
        await client.query(`UPDATE ${schema}.connector_revision SET revision = $1 WHERE only_row`, [
          revision + 1,
        ]);
        return { commit: true, result: true };
      });
    },

    async definitionsRevision() {
      const [row] = await onDefinitions(() =>
        query<{ revision: string }>(
          `SELECT revision::text AS revision FROM ${schema}.connector_revision WHERE only_row`,
        ),
      );
      if (!row)
        throw new OpenConnectError("config_error", "The connector revision row is missing. Run migrate.");
      return Number(row.revision);
    },

    async swapDefinitionSecret(slug, from, to, field = "clientSecret") {
      // Column names come from this fixed table, never from the caller.
      const [text, keyId] =
        field === "privateKey"
          ? ["private_key_ciphertext", "private_key_key_id"]
          : field === "secretConfig"
            ? ["secret_config_ciphertext", "secret_config_key_id"]
            : ["ciphertext", "key_id"];
      return connectorWrite(async (client, revision) => {
        const next = revision + 1;
        const { rows } = await client.query(
          `UPDATE ${schema}.connector_definitions SET ${text} = $4, ${keyId} = $5, version = $6
            WHERE slug = $1 AND ${text} = $2 AND ${keyId} = $3
           RETURNING slug`,
          [slug, from.ciphertext, from.keyId, to.ciphertext, to.keyId, next],
        );
        if (rows.length === 0) return { commit: false, result: false };
        await client.query(`UPDATE ${schema}.connector_revision SET revision = $1 WHERE only_row`, [next]);
        return { commit: true, result: true };
      });
    },
  };
}
