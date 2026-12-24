import { AsyncLocalStorage } from "node:async_hooks";
import { CONNECTOR_SLUG, type ConnectorDefinition } from "./connectors.js";
import type { Sealed } from "./crypto.js";
import { OpenConnectError } from "./errors.js";
import { type Principal, principalKey } from "./types.js";

export type CredentialStatus = "active" | "revoked";

/** One principal's credential for one connection. The secret is always ciphertext. */
export interface CredentialRow {
  id: string;
  connection: string;
  principal: Principal;
  provider: string;
  status: CredentialStatus;
  /** Scopes the provider granted. */
  scopes: string[];
  /** Non-secret details from the provider, such as a team id or an installation id. */
  metadata: Record<string, unknown>;
  secret: Sealed;
  /** Milliseconds since the Unix epoch, or null when the credential doesn't expire. */
  expiresAt: number | null;
  createdAt: number;
  updatedAt: number;
  refreshedAt: number | null;
}

export type FlowKind = "connect_session" | "oauth_state" | "form_session";

/** A short-lived, single-use row: a connect session or an OAuth state. The id is a hash of the secret. */
export interface FlowRow {
  id: string;
  kind: FlowKind;
  connection: string;
  principal: Principal;
  expiresAt: number;
  data: Record<string, unknown>;
}

export type AuditDecision = "allowed" | "refused";

export interface AuditEvent {
  at: number;
  action: string;
  decision: AuditDecision;
  connection?: string;
  principal?: Principal;
  tool?: string;
  /** Self-serve connectors: the remote tool a token was asked for (a tool name, never a secret). */
  remoteTool?: string;
  /** A connector token asked for with toolFilterEnforced: the caller (the eve bridge) applies the tool filter. */
  toolFilterEnforced?: true;
  /** connector_probe: the host probed, never the URL (its path or query could hold what an admin pasted). */
  host?: string;
  code?: string;
  caller?: string;
}

/** An MCP client registration for one connection. */
export interface RegistrationRow {
  connection: string;
  /** The authorization server the registration belongs to. */
  issuer: string;
  clientId: string;
  /** The encrypted client information the server returned (RFC 7591), secret included. */
  secret: Sealed | null;
  createdAt: number;
}

/** A connector write's outcome: the new revision, or why storage didn't write. */
export type SaveDefinitionResult =
  | { revision: number }
  /** `conflict`: the revision or the row's version wasn't the expected one. `owner_limit`: see ownerLimit. */
  | { refused: "conflict" | "owner_limit" };

export interface SaveDefinitionOptions {
  /** Write only while the revision counter is still this. */
  expectedRevision?: number;
  /** Write only while the row's version is still this; null: only while there is no row. */
  expectedVersion?: number | null;
  /** A personal connector: write only while its owner has fewer than this many others. */
  ownerLimit?: number;
}

/** Where open-connect keeps its rows. Every credential lookup names the principal. */
export interface Storage {
  getCredential(connection: string, principal: Principal): Promise<CredentialRow | null>;
  /** Inserts or replaces the row for (connection, principal). */
  saveCredential(row: CredentialRow): Promise<void>;
  deleteCredential(connection: string, principal: Principal): Promise<boolean>;
  listCredentials(filter: { principal?: Principal; connection?: string }): Promise<CredentialRow[]>;
  /**
   * Runs fn while holding a lock on (connection, principal), across processes where the storage
   * allows. Locks don't nest: two callers taking two locks in opposite orders would wait on each
   * other forever, so a lock taken while this call chain holds one throws a config_error. Work
   * started inside fn and not awaited counts as inside it until fn settles.
   */
  withCredentialLock<T>(connection: string, principal: Principal, fn: () => Promise<T>): Promise<T>;
  saveFlow(row: FlowRow): Promise<void>;
  deleteExpiredFlows(now: number): Promise<void>;
  /** Deletes the row and returns it, so a second take of the same id gets null. */
  takeFlow(id: string, kind: FlowKind): Promise<FlowRow | null>;
  appendAudit(event: AuditEvent): Promise<void>;
  /** Newest first. */
  listAudit(options?: { limit?: number }): Promise<AuditEvent[]>;
  /**
   * Deletes up to `limit` audit events from before `before` (milliseconds since the epoch), oldest
   * first, and returns how many. Fewer than `limit` means no older row is left that another call isn't
   * already deleting: it must not wait for one. Only `audit.retentionDays` needs it.
   */
  pruneAudit?(options: { before: number; limit: number }): Promise<number>;
  getRegistration(connection: string, issuer: string): Promise<RegistrationRow | null>;
  saveRegistration(row: RegistrationRow): Promise<void>;
  listRegistrations(): Promise<RegistrationRow[]>;
  /**
   * Deletes the registration for (connection, issuer) only if it still names clientId, so a
   * registration saved meanwhile survives. Returns whether it deleted.
   */
  deleteRegistration(connection: string, issuer: string, clientId: string): Promise<boolean>;
  /**
   * Replaces a registration's secret only if it is still `from` (same ciphertext and key id), in
   * one atomic step. Returns whether it did. Key rotation uses it so a registration saved meanwhile
   * is never overwritten.
   */
  swapRegistrationSecret(connection: string, issuer: string, from: Sealed, to: Sealed): Promise<boolean>;
  /** Self-serve connectors, by slug. */
  listDefinitions(): Promise<ConnectorDefinition[]>;
  getDefinition(slug: string): Promise<ConnectorDefinition | null>;
  /**
   * Inserts or replaces the connector and bumps the revision, in one atomic step, after the checks
   * the options ask for; the stored row's version becomes the new revision (`row.version` is
   * ignored). Concurrent writes are ordered, so each check sees every write before it. Refuses a
   * slug that isn't one (CONNECTOR_SLUG).
   */
  saveDefinition(
    row: Omit<ConnectorDefinition, "version">,
    options?: SaveDefinitionOptions,
  ): Promise<SaveDefinitionResult>;
  /**
   * Deletes the connector and bumps the revision, atomically; with `expectedVersion`, only while
   * the row's version is still that. Returns whether it deleted.
   */
  deleteDefinition(slug: string, options?: { expectedVersion?: number }): Promise<boolean>;
  /** A counter every connector write bumps, so a process can tell cheaply that its copy is stale. */
  definitionsRevision(): Promise<number>;
  /**
   * Like swapRegistrationSecret, for a connector's client secret, or its private key or sealed secret
   * connectionConfig when `field` says so; bumps the revision when it swaps, and the row's version with it.
   */
  swapDefinitionSecret(
    slug: string,
    from: Sealed,
    to: Sealed,
    field?: DefinitionSecretField,
  ): Promise<boolean>;
}

/** The sealed fields of a connector row. */
export type DefinitionSecretField = "clientSecret" | "privateKey" | "secretConfig";

/** Refuses a connector slug a storage won't keep. Exported for storage adapters. */
export function checkSlug(slug: string): void {
  if (typeof slug !== "string" || !CONNECTOR_SLUG.test(slug)) {
    throw new OpenConnectError("bad_request", "A connector slug must match ^[a-z0-9][a-z0-9-]{0,62}$.");
  }
}

/**
 * Storage has no self-serve connector tables: the migration that adds them hasn't run. The engine
 * then serves no stored connectors and keeps the connections in code working.
 */
export class DefinitionsMissingError extends OpenConnectError {
  constructor() {
    super(
      "config_error",
      "The self-serve connector tables are missing or older than this version, so no stored connector is used. Run migrate; connections in code keep working meanwhile.",
    );
  }
}

/** The error for taking a credential lock inside another. Exported for storage adapters. */
export function nestedLockError(): OpenConnectError {
  return new OpenConnectError(
    "config_error",
    "withCredentialLock was called while this call already holds a credential lock. Locks don't nest.",
  );
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

/** Storage in process memory, for tests and local development. Everything is lost on restart. */
export function memoryStorage(): Storage {
  const credentials = new Map<string, CredentialRow>();
  const flows = new Map<string, FlowRow>();
  const audit: AuditEvent[] = [];
  const registrations = new Map<string, RegistrationRow>();
  const definitions = new Map<string, ConnectorDefinition>();
  let revision = 0;
  const locks = new Map<string, Promise<unknown>>();
  // Set while the current async call chain holds a lock, to refuse a nested one.
  const held = new AsyncLocalStorage<{ active: boolean }>();
  const key = (connection: string, principal: Principal) => `${connection}\u0000${principalKey(principal)}`;

  return {
    async getCredential(connection, principal) {
      const row = credentials.get(key(connection, principal));
      return row ? clone(row) : null;
    },
    async saveCredential(row) {
      credentials.set(key(row.connection, row.principal), clone(row));
    },
    async deleteCredential(connection, principal) {
      return credentials.delete(key(connection, principal));
    },
    async listCredentials(filter) {
      return [...credentials.values()]
        .filter((row) => !filter.connection || row.connection === filter.connection)
        .filter((row) => !filter.principal || principalKey(row.principal) === principalKey(filter.principal))
        .map(clone);
    },
    async withCredentialLock(connection, principal, fn) {
      const id = key(connection, principal);
      if (held.getStore()?.active) throw nestedLockError();
      const inner = async () => {
        const holder = { active: true };
        try {
          return await held.run(holder, fn);
        } finally {
          holder.active = false;
        }
      };
      const previous = locks.get(id) ?? Promise.resolve();
      const run = previous.then(inner, inner);
      const settled = run.then(
        () => undefined,
        () => undefined,
      );
      locks.set(id, settled);
      try {
        return await run;
      } finally {
        if (locks.get(id) === settled) locks.delete(id);
      }
    },
    async saveFlow(row) {
      flows.set(row.id, clone(row));
    },
    async deleteExpiredFlows(now) {
      for (const [id, row] of flows) if (row.expiresAt <= now) flows.delete(id);
    },
    async takeFlow(id, kind) {
      const row = flows.get(id);
      if (!row || row.kind !== kind) return null;
      flows.delete(id);
      return row;
    },
    async appendAudit(event) {
      audit.push(clone(event));
    },
    async listAudit(options) {
      return audit
        .slice(-(options?.limit ?? audit.length))
        .reverse()
        .map(clone);
    },
    async pruneAudit({ before, limit }) {
      const old = new Set(
        audit
          .filter((event) => event.at < before)
          .sort((a, b) => a.at - b.at)
          .slice(0, limit),
      );
      audit.splice(0, audit.length, ...audit.filter((event) => !old.has(event)));
      return old.size;
    },
    async getRegistration(connection, issuer) {
      const row = registrations.get(`${connection}\u0000${issuer}`);
      return row ? clone(row) : null;
    },
    async saveRegistration(row) {
      registrations.set(`${row.connection}\u0000${row.issuer}`, clone(row));
    },
    async listRegistrations() {
      return [...registrations.values()].map(clone);
    },
    async deleteRegistration(connection, issuer, clientId) {
      const id = `${connection}\u0000${issuer}`;
      if (registrations.get(id)?.clientId !== clientId) return false;
      return registrations.delete(id);
    },
    async swapRegistrationSecret(connection, issuer, from, to) {
      const row = registrations.get(`${connection}\u0000${issuer}`);
      if (!row?.secret || row.secret.ciphertext !== from.ciphertext || row.secret.keyId !== from.keyId) {
        return false;
      }
      row.secret = { ...to };
      return true;
    },
    async listDefinitions() {
      return [...definitions.values()].sort((a, b) => (a.slug < b.slug ? -1 : 1)).map(clone);
    },
    async getDefinition(slug) {
      const row = definitions.get(slug);
      return row ? clone(row) : null;
    },
    async saveDefinition(row, options = {}) {
      checkSlug(row.slug);
      if (options.expectedRevision !== undefined && options.expectedRevision !== revision) {
        return { refused: "conflict" };
      }
      const current = definitions.get(row.slug);
      if (options.expectedVersion !== undefined && (current?.version ?? null) !== options.expectedVersion) {
        return { refused: "conflict" };
      }
      const owner = row.ownerScope === "user" ? row.owner : undefined;
      if (options.ownerLimit !== undefined && owner) {
        const owned = [...definitions.values()].filter(
          (other) =>
            other.slug !== row.slug &&
            other.ownerScope === "user" &&
            other.owner !== undefined &&
            principalKey(other.owner) === principalKey(owner),
        ).length;
        if (owned >= options.ownerLimit) return { refused: "owner_limit" };
      }
      revision += 1;
      const { privateKey, secretConfig, secretConfigKeys, ...fields } = row;
      // A row without a private key or secret config reads back without the fields, as from Postgres.
      definitions.set(
        row.slug,
        clone({
          ...fields,
          ...(privateKey ? { privateKey } : {}),
          ...(secretConfig ? { secretConfig, secretConfigKeys: secretConfigKeys ?? [] } : {}),
          version: revision,
        }),
      );
      return { revision };
    },
    async deleteDefinition(slug, options = {}) {
      const current = definitions.get(slug);
      if (!current) return false;
      if (options.expectedVersion !== undefined && current.version !== options.expectedVersion) return false;
      definitions.delete(slug);
      revision += 1;
      return true;
    },
    async definitionsRevision() {
      return revision;
    },
    async swapDefinitionSecret(slug, from, to, field = "clientSecret") {
      const row = definitions.get(slug);
      const held = row?.[field];
      if (!row || !held || held.ciphertext !== from.ciphertext || held.keyId !== from.keyId) {
        return false;
      }
      row[field] = { ...to };
      revision += 1;
      row.version = revision;
      return true;
    },
  };
}
