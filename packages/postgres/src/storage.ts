import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  type AuditEvent,
  type CredentialRow,
  type FlowKind,
  type FlowRow,
  OpenConnectError,
  type Principal,
  principalKey,
  type RegistrationRow,
  type Storage,
} from "@open-connect/core";
import type { Pool, PoolClient, QueryResultRow } from "pg";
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

const time = (ms: number | null) => (ms === null ? null : new Date(ms));
const ms = (value: Date | null) => (value === null ? null : value.getTime());

interface CredentialRecord {
  id: string;
  connection: string;
  principal_type: Principal["type"];
  principal_id: string;
  provider: string;
  status: CredentialRow["status"];
  scopes: string[];
  metadata: Record<string, unknown>;
  ciphertext: string;
  key_id: string;
  expires_at: Date | null;
  created_at: Date;
  updated_at: Date;
  refreshed_at: Date | null;
}

function toCredential(r: CredentialRecord): CredentialRow {
  return {
    id: r.id,
    connection: r.connection,
    principal: { type: r.principal_type, id: r.principal_id },
    provider: r.provider,
    status: r.status,
    scopes: r.scopes,
    metadata: r.metadata,
    secret: { ciphertext: r.ciphertext, keyId: r.key_id },
    expiresAt: ms(r.expires_at),
    createdAt: r.created_at.getTime(),
    updatedAt: r.updated_at.getTime(),
    refreshedAt: ms(r.refreshed_at),
  };
}

/**
 * Storage in your Postgres. Run `migrate()` (or `open-connect migrate`) first, as the role this
 * pool connects with. Locks are Postgres advisory locks, so they hold across processes.
 */
export function postgresStorage(pool: Pool, options: PostgresStorageOptions = {}): Storage {
  const schema = quoteSchema(options.schema ?? DEFAULT_SCHEMA);
  // Inside withCredentialLock every query runs on the client that holds the lock, so a waiting
  // caller never needs a second pool connection to finish (and can't exhaust the pool).
  const locked = new AsyncLocalStorage<PoolClient>();

  async function query<R extends QueryResultRow>(text: string, values: unknown[] = []): Promise<R[]> {
    const client = locked.getStore();
    const result = client ? await client.query<R>(text, values) : await pool.query<R>(text, values);
    return result.rows;
  }

  return {
    async getCredential(connection, principal) {
      const [row] = await query<CredentialRecord>(
        `SELECT * FROM ${schema}.credentials WHERE connection = $1 AND principal_type = $2 AND principal_id = $3`,
        [connection, principal.type, principal.id],
      );
      return row ? toCredential(row) : null;
    },

    async saveCredential(row) {
      await query(
        `INSERT INTO ${schema}.credentials
           (id, connection, principal_type, principal_id, provider, status, scopes, metadata,
            ciphertext, key_id, expires_at, created_at, updated_at, refreshed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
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
        `DELETE FROM ${schema}.credentials WHERE connection = $1 AND principal_type = $2 AND principal_id = $3 RETURNING id`,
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
        `SELECT * FROM ${schema}.credentials ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY created_at, id`,
        values,
      );
      return rows.map(toCredential);
    },

    async withCredentialLock(connection, principal, fn) {
      const held = locked.getStore();
      if (held) {
        throw new OpenConnectError(
          "config_error",
          "withCredentialLock was called while already holding a lock.",
        );
      }
      const key = lockKey(`credential\u0000${connection}\u0000${principalKey(principal)}`);
      const client = await pool.connect();
      let healthy = true;
      try {
        // A session lock, not a transaction: the provider call inside fn can take a while, and an
        // open transaction would hold back vacuum. If this process dies, Postgres drops the lock.
        await client.query("SELECT pg_advisory_lock($1::bigint)", [key]);
        try {
          return await locked.run(client, fn);
        } finally {
          try {
            await client.query("SELECT pg_advisory_unlock($1::bigint)", [key]);
          } catch {
            healthy = false;
          }
        }
      } finally {
        // A client whose unlock failed may still hold the lock: destroy it rather than return it.
        client.release(!healthy);
      }
    },

    async saveFlow(row) {
      await query(
        `INSERT INTO ${schema}.flows (id, kind, connection, principal_type, principal_id, expires_at, data)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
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
        expires_at: Date;
        data: Record<string, unknown>;
      }>(`DELETE FROM ${schema}.flows WHERE id = $1 AND kind = $2 RETURNING *`, [id, kind]);
      if (!row) return null;
      const flow: FlowRow = {
        id: row.id,
        kind: row.kind,
        connection: row.connection,
        principal: { type: row.principal_type, id: row.principal_id },
        expiresAt: row.expires_at.getTime(),
        data: row.data,
      };
      return flow;
    },

    async appendAudit(event) {
      await query(
        `INSERT INTO ${schema}.audit_events (at, action, decision, connection, principal_type, principal_id, tool, code, caller)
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
      const rows = await query<{
        at: Date;
        action: string;
        decision: AuditEvent["decision"];
        connection: string | null;
        principal_type: Principal["type"] | null;
        principal_id: string | null;
        tool: string | null;
        code: string | null;
        caller: string | null;
      }>(
        `SELECT * FROM ${schema}.audit_events ORDER BY at DESC, id DESC ${options.limit !== undefined ? "LIMIT $1" : ""}`,
        options.limit !== undefined ? [options.limit] : [],
      );
      return rows.map((r) => ({
        at: r.at.getTime(),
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
        `SELECT * FROM ${schema}.client_registrations WHERE connection = $1 AND issuer = $2`,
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
        `SELECT * FROM ${schema}.client_registrations ORDER BY connection, issuer`,
      );
      return rows.map(toRegistration);
    },
  };
}

interface RegistrationRecord {
  connection: string;
  issuer: string;
  client_id: string;
  ciphertext: string | null;
  key_id: string | null;
  created_at: Date;
}

function toRegistration(r: RegistrationRecord): RegistrationRow {
  return {
    connection: r.connection,
    issuer: r.issuer,
    clientId: r.client_id,
    secret: r.ciphertext !== null && r.key_id !== null ? { ciphertext: r.ciphertext, keyId: r.key_id } : null,
    createdAt: r.created_at.getTime(),
  };
}
