import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  type AuditEvent,
  type CredentialRow,
  type FlowKind,
  type FlowRow,
  nestedLockError,
  type Principal,
  principalKey,
  type RegistrationRow,
  type Storage,
} from "@open-connect/core";
import type { Pool, PoolClient } from "pg";
import { DEFAULT_SCHEMA, quoteSchema } from "./schema.js";

export interface PostgresStorageOptions {
  /** The schema the migrations created. Default `open_connect`. */
  schema?: string;
}

/**
 * Advisory locks take a 64-bit key. Hashing the credential's identity in JS (not with hashtext in
 * SQL) keeps NUL separators out of Postgres text. Two credentials that collide just share a lock.
 */
function lockKey(identity: string): string {
  return createHash("sha256").update(identity).digest().readBigInt64BE(0).toString();
}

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

/** The client that holds a credential lock, while the locked work runs. */
interface Holder {
  client: PoolClient;
  active: boolean;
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
 * Locks are Postgres session advisory locks, so they hold across processes. The pool must give
 * each client its own server session: a direct connection or a pooler in session mode. Behind a
 * transaction-mode pooler (PgBouncer's transaction mode, many hosted "pooled" URLs) the lock and
 * the unlock can land on different server connections.
 */
export function postgresStorage(pool: Pool, options: PostgresStorageOptions = {}): Storage {
  const schema = quoteSchema(options.schema ?? DEFAULT_SCHEMA);
  // Inside withCredentialLock every query runs on the client that holds the lock, so locked work
  // never needs a second pool connection. The holder goes inactive when the lock is released, so
  // async work that outlives fn falls back to the pool instead of borrowing a returned client.
  const locked = new AsyncLocalStorage<Holder>();
  // In one process, callers for the same credential queue here before taking a pool connection,
  // so waiting for a lock holds at most one connection per credential.
  const queue = keyedQueue();

  async function query<R>(text: string, values: unknown[] = []): Promise<R[]> {
    const holder = locked.getStore();
    const result =
      holder?.active === true ? await holder.client.query(text, values) : await pool.query(text, values);
    return result.rows as R[];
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
      await query(
        `INSERT INTO ${schema}.credentials
           (id, connection, principal_type, principal_id, provider, status, scopes, metadata,
            ciphertext, key_id, expires_at, created_at, updated_at, refreshed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text[], $8::jsonb, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (connection, principal_type, principal_id) DO UPDATE SET
           id = EXCLUDED.id, provider = EXCLUDED.provider, status = EXCLUDED.status,
           scopes = EXCLUDED.scopes, metadata = EXCLUDED.metadata, ciphertext = EXCLUDED.ciphertext,
           key_id = EXCLUDED.key_id, expires_at = EXCLUDED.expires_at, created_at = EXCLUDED.created_at,
           updated_at = EXCLUDED.updated_at, refreshed_at = EXCLUDED.refreshed_at`,
        [
          row.id,
          row.connection,
          row.principal.type,
          row.principal.id,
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
        ],
      );
    },

    async deleteCredential(connection, principal) {
      const rows = await query(
        `DELETE FROM ${schema}.credentials
         WHERE connection = $1 AND principal_type = $2 AND principal_id = $3 RETURNING id`,
        [connection, principal.type, principal.id],
      );
      return rows.length > 0;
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
      const key = lockKey(`credential\u0000${connection}\u0000${principalKey(principal)}`);
      // Locks don't nest (see Storage.withCredentialLock): a nested lock waits on a second session
      // that Postgres can't see is part of a cycle, and may wait forever for a pool connection.
      if (locked.getStore()?.active) throw nestedLockError();
      return queue(key, async () => {
        const client = await pool.connect();
        // Destroy the client, never return it to the pool, unless the unlock is confirmed: a pooled
        // connection that still held the lock would block this credential until it closed.
        let unlocked = false;
        try {
          // A session lock, not a transaction: the provider call inside fn can take a while, and an
          // open transaction would hold back vacuum. If this process dies, Postgres drops the lock.
          await client.query("SELECT pg_advisory_lock($1::bigint)", [key]);
          const holder: Holder = { client, active: true };
          try {
            return await locked.run(holder, fn);
          } finally {
            holder.active = false;
            try {
              const result = await client.query("SELECT pg_advisory_unlock($1::bigint)::text AS ok", [key]);
              unlocked = result.rows[0]?.ok === "true";
            } catch {
              unlocked = false;
            }
          }
        } finally {
          client.release(!unlocked);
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
      await query(
        `INSERT INTO ${schema}.audit_events
           (at, action, decision, connection, principal_type, principal_id, tool, code, caller)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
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
      }>(
        `SELECT ${msText("at")} AS at, action, decision, connection, principal_type, principal_id, tool, code, caller
         FROM ${schema}.audit_events ORDER BY at DESC, id DESC ${limited ? "LIMIT $1" : ""}`,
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
  };
}
