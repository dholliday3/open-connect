import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  type OpenConnectOptions,
  openConnect,
  type Principal,
  pruneAudit,
  Refusal,
} from "@dholliday3/open-connect-core";
import {
  CLIENT_ID,
  type FakeProvider,
  startFakeMcpServer,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { storageConformance } from "@dholliday3/open-connect-storage-conformance";
import pg from "pg";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { main } from "../src/cli.js";
import { MIGRATIONS, migrate, postgresStorage } from "../src/index.js";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
// When url is a pooler: Postgres itself, for roles the pooler doesn't know and backends to terminate.
const directUrl = process.env.OPEN_CONNECT_TEST_DIRECT_URL ?? url;
const alice: Principal = { type: "user", id: "alice" };
const bob: Principal = { type: "user", id: "bob" };
const key = () => randomBytes(32).toString("base64");
const ALL = MIGRATIONS.map((m) => m.version);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const credential = (principal: Principal, ciphertext: string) => ({
  id: `id-${ciphertext}`,
  connection: "linear",
  principal,
  provider: "linear",
  status: "active" as const,
  scopes: [],
  metadata: {},
  secret: { ciphertext, keyId: "k1" },
  expiresAt: null,
  createdAt: 0,
  updatedAt: 0,
  refreshedAt: null,
});

/** A promise and the function that resolves it. */
function gate(): { promise: Promise<void>; open: () => void } {
  let open: () => void = () => {};
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

const pools: pg.Pool[] = [];
function pool(max = 10): pg.Pool {
  // Every test opens its own pools and they end only in afterAll, so idle clients close quickly
  // to stay under Postgres's max_connections (100 by default) across the whole file.
  const p = new pg.Pool({ connectionString: url, max, idleTimeoutMillis: 500 });
  pools.push(p);
  return p;
}
const schemas: string[] = [];
async function freshSchema(): Promise<string> {
  const schema = `oc_test_${randomBytes(6).toString("hex")}`;
  schemas.push(schema);
  await migrate(pool(2), { schema });
  return schema;
}

afterAll(async () => {
  if (!url) return;
  const admin = new pg.Pool({ connectionString: url, max: 1 });
  for (const schema of schemas) await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await admin.end();
  await Promise.all(pools.map((p) => p.end()));
});

describe.skipIf(!url)("postgres", () => {
  storageConformance("postgres", async () => postgresStorage(pool(), { schema: await freshSchema() }));

  let fake: FakeProvider | undefined;
  afterEach(async () => {
    await fake?.close();
    fake = undefined;
  });

  async function app(
    schema: string,
    p: pg.Pool,
    keys: OpenConnectOptions["encryptionKeys"],
    clock: { now: number },
    extra: Partial<OpenConnectOptions> = {},
  ) {
    const provider = fake!;
    return openConnect({
      storage: postgresStorage(p, { schema }),
      encryptionKeys: keys,
      baseUrl: "https://app.example.com/connect",
      connections: {
        linear: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: provider.quirks.clientSecret,
          scopes: ["read"],
          overrides: {
            authorization_url: `${provider.url}/authorize`,
            token_url: `${provider.url}/token`,
            authorization_params: {},
            default_scopes: [],
            disable_pkce: false,
          },
        },
      },
      tools: {
        "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "read" },
      },
      grants: { read: ["user:alice"] },
      now: () => new Date(clock.now),
      ...extra,
    });
  }

  async function consent(connect: Awaited<ReturnType<typeof app>>) {
    const link = await connect.connectUrl({ connection: "linear", principal: alice });
    const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(await fake!.approve(begun.url));
    await connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
  }

  it("makes one refresh call when two processes ask for an expiring token at once", async () => {
    // The delay makes every caller read the expiring row before the first refresh finishes.
    fake = await startFakeProvider({ expiresIn: 60, tokenDelayMs: 300 });
    const schema = await freshSchema();
    const keys = { current: "k1", keys: { k1: key() } };
    const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
    // Two openConnect instances on separate pools stand in for two processes.
    const one = await app(schema, pool(), keys, clock);
    const two = await app(schema, pool(), keys, clock);
    await consent(one);
    clock.now += 3_600_000;
    const request = { connection: "linear", principal: alice, tool: "linear.search" };
    await one.listTools(alice); // warm both pools so the calls start together
    await two.listTools(alice);
    const [a, b, c] = await Promise.all([one.token(request), two.token(request), two.token(request)]);
    expect(fake.calls.refresh_token).toBe(1);
    expect(b.token).toBe(a.token);
    expect(c.token).toBe(a.token);
  });

  it("keeps connections in code working before the connector migration has run, and refuses connector writes", async () => {
    fake = await startFakeProvider();
    const schema = await freshSchema();
    const p = pool(2);
    // The database as an older release left it: no migrations 3 and 4.
    await p.query(
      `DROP TABLE "${schema}".connector_definitions, "${schema}".connector_revision;
       ALTER TABLE "${schema}".audit_events DROP COLUMN remote_tool, DROP COLUMN tool_filter_enforced, DROP COLUMN host;
       DELETE FROM "${schema}".schema_migrations WHERE version >= 3`,
    );
    const errors: Error[] = [];
    const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
    const connect = await app(schema, p, { current: "k1", keys: { k1: key() } }, clock, {
      grants: { read: ["user:alice"], "open-connect:admin": ["user:root"] },
      onError: (error) => errors.push(error),
      definitionsRefreshMs: 0,
    });
    await consent(connect);
    const request = { connection: "linear", principal: alice, tool: "linear.search", remoteTool: "search" };
    expect((await connect.token(request)).token).toBeDefined();
    expect((await connect.token(request)).token).toBeDefined();
    expect(await connect.listTools(alice)).toEqual(["linear.search"]);
    expect(await connect.listAvailableConnectors(alice)).toEqual([]);
    await expect(connect.connectorPolicy("notes", alice)).rejects.toMatchObject({ code: "not_granted" });
    expect((await connect.audit.list({ limit: 1 }))[0]).toMatchObject({
      action: "token",
      decision: "allowed",
    });
    expect(errors.map((error) => error.message)).toEqual([expect.stringMatching(/run migrate/i)]);
    const root: Principal = { type: "user", id: "root" };
    const notes = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    };
    for (const call of [
      () => connect.admin.saveConnector(notes, root),
      () => connect.admin.listConnectors(),
      () => connect.admin.getConnector("notes"),
      () => connect.admin.deleteConnector("notes", root),
    ]) {
      const error = await call().then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(Refusal);
      expect(error).toMatchObject({ code: "unavailable" });
    }
    // Once migrated, connectors work, with no restart.
    await migrate(pool(2), { schema });
    await connect.admin.saveConnector(notes, root);
    expect((await connect.admin.listConnectors()).connectors.map((c) => c.slug)).toEqual(["notes"]);
  });

  it("uses no stored connector before migration 5 has run, and picks them up once it has", async () => {
    fake = await startFakeProvider();
    const schema = await freshSchema();
    const p = pool(2);
    const root: Principal = { type: "user", id: "root" };
    const notes = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    };
    const errors: Error[] = [];
    const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
    const keys = { current: "k1", keys: { k1: key() } };
    const options = {
      grants: { read: ["user:alice"], "open-connect:admin": ["user:root"] },
      onError: (error: Error) => errors.push(error),
      definitionsRefreshMs: 0,
    };
    await (await app(schema, p, keys, clock, options)).admin.saveConnector(notes, root);
    // The database as the previous release left it: connector tables, but no sealed-field columns.
    await p.query(
      `ALTER TABLE "${schema}".connector_definitions DROP COLUMN private_key_ciphertext, DROP COLUMN private_key_key_id,
         DROP COLUMN secret_config_ciphertext, DROP COLUMN secret_config_key_id;
       DELETE FROM "${schema}".schema_migrations WHERE version >= 5`,
    );
    const connect = await app(schema, p, keys, clock, options);
    await consent(connect);
    const request = { connection: "linear", principal: alice, tool: "linear.search", remoteTool: "search" };
    expect((await connect.token(request)).token).toBeDefined();
    expect(await connect.listAvailableConnectors(alice)).toEqual([]);
    expect(errors.map((error) => error.message)).toEqual([expect.stringMatching(/run migrate/i)]);
    await expect(connect.admin.listConnectors()).rejects.toMatchObject({ code: "unavailable" });
    await migrate(pool(2), { schema });
    expect((await connect.admin.listConnectors()).connectors.map((c) => c.slug)).toEqual(["notes"]);
  });

  it("finishes with a one-connection pool, because a lock holds no connection while its work runs", async () => {
    fake = await startFakeProvider({ expiresIn: 60 });
    const schema = await freshSchema();
    const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
    const connect = await app(schema, pool(1), { current: "k1", keys: { k1: key() } }, clock);
    await consent(connect);
    clock.now += 3_600_000;
    const request = { connection: "linear", principal: alice, tool: "linear.search" };
    const [a, b] = await Promise.all([connect.token(request), connect.token(request)]);
    expect(a.token).toBe(b.token);
    expect(fake.calls.refresh_token).toBe(1);
  });

  const TABLES = [
    "credentials",
    "flows",
    "audit_events",
    "client_registrations",
    "credential_leases",
    "connector_definitions",
    "connector_revision",
    "schema_migrations",
  ];

  /** Runs fn with a fresh login role that can connect and read the public schema, then drops it. */
  async function withReader(
    fn: (role: string, reader: pg.Client, admin: pg.Pool, roleUrl: string) => Promise<void>,
  ) {
    const role = `oc_reader_${randomBytes(4).toString("hex")}`;
    const password = randomBytes(12).toString("hex");
    const admin = pool(1);
    await admin.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
    try {
      const db = (await admin.query<{ db: string }>("SELECT current_database() AS db")).rows[0]!.db;
      await admin.query(`GRANT CONNECT ON DATABASE "${db}" TO ${role}`);
      await admin.query(`GRANT USAGE ON SCHEMA public TO ${role}`);
      await admin.query(`GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${role}`);
      const as = new URL(directUrl!);
      as.username = role;
      as.password = password;
      const reader = new pg.Client({ connectionString: as.toString() });
      await reader.connect();
      try {
        await fn(role, reader, admin, as.toString());
      } finally {
        await reader.end();
      }
    } finally {
      await admin.query(`DROP OWNED BY ${role}`);
      await admin.query(`DROP ROLE ${role}`);
    }
  }

  async function expectClosed(reader: pg.Client, schema: string) {
    for (const table of TABLES) {
      await expect(reader.query(`SELECT * FROM "${schema}".${table}`)).rejects.toMatchObject({
        code: "42501",
      });
    }
  }

  it("is closed to a role without a grant, even one that can read the public schema", async () => {
    const schema = await freshSchema();
    await postgresStorage(pool(), { schema }).saveCredential({
      id: "x",
      connection: "linear",
      principal: alice,
      provider: "linear",
      status: "active",
      scopes: [],
      metadata: {},
      secret: { ciphertext: "v1.x", keyId: "k1" },
      expiresAt: null,
      createdAt: 0,
      updatedAt: 0,
      refreshedAt: null,
    });
    await withReader(async (_role, reader) => expectClosed(reader, schema));
  });

  it("closes the schema even when default privileges or earlier grants open it", async () => {
    await withReader(async (role, reader, admin) => {
      // An existing schema someone already opened, with default privileges that would open every
      // table and sequence created in it, to the reader and to PUBLIC.
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      schemas.push(schema);
      await admin.query(`CREATE SCHEMA "${schema}"`);
      await admin.query(`GRANT USAGE, CREATE ON SCHEMA "${schema}" TO ${role}, PUBLIC`);
      await admin.query(
        `ALTER DEFAULT PRIVILEGES IN SCHEMA "${schema}" GRANT SELECT ON TABLES TO ${role}, PUBLIC`,
      );
      await admin.query(`ALTER DEFAULT PRIVILEGES IN SCHEMA "${schema}" GRANT USAGE ON SEQUENCES TO ${role}`);

      expect(await migrate(pool(2), { schema })).toEqual(ALL);
      await expectClosed(reader, schema);
      const usage = await admin.query<{ ok: boolean }>("SELECT has_schema_privilege($1, $2, 'USAGE') AS ok", [
        role,
        schema,
      ]);
      expect(usage.rows[0]!.ok).toBe(false);

      // A grant made after migrating is revoked by the next migrate.
      await admin.query(`GRANT USAGE ON SCHEMA "${schema}" TO ${role}`);
      await admin.query(`GRANT SELECT ON "${schema}".credentials TO ${role}`);
      await expect(reader.query(`SELECT * FROM "${schema}".credentials`)).resolves.toBeDefined();
      expect(await migrate(pool(2), { schema })).toEqual([]);
      await expectClosed(reader, schema);
      // Column grants alone, which a table-level check doesn't see.
      await admin.query(`GRANT SELECT (ciphertext), UPDATE (key_id) ON "${schema}".credentials TO ${role}`);
      expect(await migrate(pool(2), { schema })).toEqual([]);
      const columns = await admin.query<{ ok: boolean }>(
        `SELECT has_column_privilege($1, '"${schema}".credentials', 'ciphertext', 'SELECT')
             OR has_column_privilege($1, '"${schema}".credentials', 'key_id', 'UPDATE') AS ok`,
        [role],
      );
      expect(columns.rows[0]!.ok).toBe(false);
    });
  });

  it("migrates as a non-superuser role with CREATE on the database, which then owns the schema", async () => {
    await withReader(async (role, _reader, admin, roleUrl) => {
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      const db = (await admin.query<{ db: string }>("SELECT current_database() AS db")).rows[0]!.db;
      await admin.query(`GRANT CREATE ON DATABASE "${db}" TO ${role}`);
      const own = new pg.Pool({ connectionString: roleUrl, max: 2 });
      try {
        expect(await migrate(own, { schema })).toEqual(ALL);
        expect(await migrate(own, { schema })).toEqual([]);
      } finally {
        await own.end();
      }
      const owner = await admin.query<{ owner: string }>(
        "SELECT pg_get_userbyid(nspowner) AS owner FROM pg_namespace WHERE nspname = $1",
        [schema],
      );
      expect(owner.rows[0]!.owner).toBe(role);
    });
  });

  it("migrates into a schema a superuser made for its role, without CREATE on the database", async () => {
    await withReader(async (role, _reader, admin, roleUrl) => {
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      await admin.query(`CREATE SCHEMA "${schema}" AUTHORIZATION ${role}`);
      const own = new pg.Pool({ connectionString: roleUrl, max: 2 });
      try {
        expect(await migrate(own, { schema })).toEqual(ALL);
        expect(await migrate(own, { schema })).toEqual([]);
      } finally {
        await own.end();
      }
    });
  });

  it("refuses to migrate into a schema another role owns", async () => {
    await withReader(async (role, _reader, admin) => {
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      schemas.push(schema);
      await admin.query(`CREATE SCHEMA "${schema}" AUTHORIZATION ${role}`);
      await expect(migrate(pool(2), { schema })).rejects.toMatchObject({
        code: "config_error",
        message: expect.stringContaining(role),
      });
      await admin.query(`DROP SCHEMA "${schema}" CASCADE`);

      // A function another role owns inside an otherwise fine schema.
      const other = `oc_test_${randomBytes(6).toString("hex")}`;
      schemas.push(other);
      await admin.query(`CREATE SCHEMA "${other}"`);
      await admin.query(`CREATE FUNCTION "${other}".f() RETURNS int LANGUAGE sql AS 'SELECT 1'`);
      await admin.query(`ALTER FUNCTION "${other}".f() OWNER TO ${role}`);
      await expect(migrate(pool(2), { schema: other })).rejects.toMatchObject({ code: "config_error" });
      await admin.query(`DROP SCHEMA "${other}" CASCADE`);
    });
  });

  it("creates nothing in a schema another role owns, even one that granted it USAGE and CREATE", async () => {
    await withReader(async (role, _reader, admin, roleUrl) => {
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      schemas.push(schema);
      await admin.query(`CREATE SCHEMA "${schema}"`);
      await admin.query(`GRANT USAGE, CREATE ON SCHEMA "${schema}" TO ${role}`);
      const own = new pg.Pool({ connectionString: roleUrl, max: 2 });
      try {
        await expect(migrate(own, { schema })).rejects.toMatchObject({ code: "config_error" });
      } finally {
        await own.end();
      }
      const tables = await admin.query("SELECT 1 FROM pg_tables WHERE schemaname = $1", [schema]);
      expect(tables.rowCount).toBe(0);
      await admin.query(`DROP SCHEMA "${schema}" CASCADE`);
    });
  });

  it("refuses with config_error when the schema is missing and the role can't create it", async () => {
    await withReader(async (_role, _reader, _admin, roleUrl) => {
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      const own = new pg.Pool({ connectionString: roleUrl, max: 2 });
      try {
        await expect(migrate(own, { schema })).rejects.toMatchObject({
          code: "config_error",
          message: expect.stringContaining("CREATE SCHEMA"),
        });
      } finally {
        await own.end();
      }
    });
  });

  let adminPool: pg.Pool | undefined;
  const admin = () => {
    adminPool ??= pool(1);
    return adminPool;
  };

  /** Expires every lease in the schema now, as if its holder had stalled past its lease. */
  async function expireLeases(schema: string) {
    await admin().query(`UPDATE "${schema}".credential_leases SET lease_until = now() - interval '1 second'`);
  }

  it("saves a credential under a lease that expired but that nobody took over", async () => {
    const schema = await freshSchema();
    const late = postgresStorage(pool(), { schema });
    await late.withCredentialLock("linear", alice, async () => {
      // A heartbeat that came late, from pool starvation or a stalled event loop.
      await expireLeases(schema);
      await late.saveCredential(credential(alice, "rotated"));
    });
    expect((await late.getCredential("linear", alice))?.secret.ciphertext).toBe("rotated");
  });

  it("deletes a credential under its own lease, live or expired but not taken over", async () => {
    const schema = await freshSchema();
    const storage = postgresStorage(pool(), { schema });
    await storage.saveCredential(credential(alice, "a1"));
    await storage.saveCredential(credential(bob, "b1"));
    expect(
      await storage.withCredentialLock("linear", alice, () => storage.deleteCredential("linear", alice)),
    ).toBe(true);
    const deleted = await storage.withCredentialLock("linear", bob, async () => {
      await expireLeases(schema);
      return storage.deleteCredential("linear", bob);
    });
    expect(deleted).toBe(true);
    expect(await storage.listCredentials({})).toEqual([]);
  });

  it("renews a lease that expired while its work still runs, so no other process walks in", async () => {
    const schema = await freshSchema();
    const leaseMs = 300;
    const slow = postgresStorage(pool(), { schema, leaseMs });
    const other = postgresStorage(pool(), { schema, leaseMs });
    const order: string[] = [];
    let waiting: Promise<void> = Promise.resolve();
    await slow.withCredentialLock("linear", alice, async () => {
      await expireLeases(schema);
      // Three beats' time for the heartbeat to renew it, then another process tries.
      await sleep(leaseMs);
      waiting = other.withCredentialLock("linear", alice, async () => {
        order.push("other");
      });
      await sleep(3 * leaseMs);
      order.push("slow");
    });
    await waiting;
    expect(order).toEqual(["slow", "other"]);
  });

  it("refuses a credential write after another process took over its lease, and keeps the newer write", async () => {
    const schema = await freshSchema();
    // Two storages on separate pools stand in for two processes.
    const stalled = postgresStorage(pool(), { schema });
    const other = postgresStorage(pool(), { schema });
    await stalled.saveCredential(credential(alice, "v1"));
    await stalled.withCredentialLock("linear", alice, async () => {
      await expireLeases(schema);
      await other.withCredentialLock("linear", alice, () => other.saveCredential(credential(alice, "v2")));
      await expect(stalled.saveCredential(credential(alice, "stale"))).rejects.toThrow(/taken over/);
      await expect(stalled.deleteCredential("linear", alice)).rejects.toThrow(/taken over/);
    });
    expect((await other.getCredential("linear", alice))?.secret.ciphertext).toBe("v2");
  });

  it("releases only its own lease, never one another process took over", async () => {
    const schema = await freshSchema();
    const first = postgresStorage(pool(), { schema });
    const second = postgresStorage(pool(), { schema });
    const third = postgresStorage(pool(), { schema });
    const secondIn = gate();
    const secondDone = gate();
    let held: Promise<void> = Promise.resolve();
    await first.withCredentialLock("linear", alice, async () => {
      await expireLeases(schema);
      held = second.withCredentialLock("linear", alice, async () => {
        secondIn.open();
        await secondDone.promise;
      });
      await secondIn.promise;
    });
    // First has released. If that had deleted second's lease, third would get in now.
    let thirdIn = false;
    const waiting = third.withCredentialLock("linear", alice, async () => {
      thirdIn = true;
    });
    await sleep(300);
    expect(thirdIn).toBe(false);
    secondDone.open();
    await Promise.all([held, waiting]);
    expect(thirdIn).toBe(true);
  });

  it("makes a second process wait while the first holds a live lease", async () => {
    const schema = await freshSchema();
    const one = postgresStorage(pool(), { schema });
    const two = postgresStorage(pool(), { schema });
    const order: string[] = [];
    const inside = gate();
    const done = gate();
    const first = one.withCredentialLock("linear", alice, async () => {
      inside.open();
      await done.promise;
      order.push("one");
    });
    await inside.promise;
    const second = two.withCredentialLock("linear", alice, async () => {
      order.push("two");
    });
    await sleep(300);
    expect(order).toEqual([]);
    done.open();
    await Promise.all([first, second]);
    expect(order).toEqual(["one", "two"]);
  });

  it("takes over a lease left by a holder that died, once it expires", async () => {
    const schema = await freshSchema();
    await admin().query(
      `INSERT INTO "${schema}".credential_leases VALUES ('linear', 'user', 'alice', 'dead', now() + interval '500 milliseconds')`,
    );
    const storage = postgresStorage(pool(), { schema });
    const started = Date.now();
    expect(await storage.withCredentialLock("linear", alice, async () => "in")).toBe("in");
    expect(Date.now() - started).toBeGreaterThanOrEqual(400);
  });

  it("keeps renewing the lease while slow work runs past the lease time", async () => {
    const schema = await freshSchema();
    const leaseMs = 300;
    const slow = postgresStorage(pool(), { schema, leaseMs });
    const other = postgresStorage(pool(), { schema, leaseMs });
    const order: string[] = [];
    const inside = gate();
    const first = slow.withCredentialLock("linear", alice, async () => {
      inside.open();
      await sleep(4 * leaseMs);
      order.push("slow");
      // Still the holder, so its write goes through.
      await slow.saveCredential(credential(alice, "slow"));
    });
    await inside.promise;
    await other.withCredentialLock("linear", alice, async () => {
      order.push("other");
    });
    await first;
    expect(order).toEqual(["slow", "other"]);
  });

  it("refuses a leaseMs that isn't a whole number of milliseconds", () => {
    for (const leaseMs of [300.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => postgresStorage(pool(1), { leaseMs })).toThrow(/leaseMs/);
    }
  });

  it("refuses a leaseMs so short its heartbeat would hammer the database", () => {
    for (const leaseMs of [-1, 0, 3, 299]) {
      expect(() => postgresStorage(pool(1), { leaseMs })).toThrow(/leaseMs/);
    }
    expect(() => postgresStorage(pool(1), { leaseMs: 300 })).not.toThrow();
  });

  it("refuses a leaseMs whose heartbeat interval setTimeout can't hold", () => {
    const max = 3 * (2 ** 31 - 1);
    expect(() => postgresStorage(pool(1), { leaseMs: max + 1 })).toThrow(/leaseMs/);
    expect(() => postgresStorage(pool(1), { leaseMs: max })).not.toThrow();
  });

  it("doesn't guard writes that outlive the lock, which no longer holds a lease", async () => {
    const schema = await freshSchema();
    const storage = postgresStorage(pool(), { schema });
    let late: Promise<unknown> = Promise.resolve();
    await storage.withCredentialLock("linear", alice, async () => {
      late = sleep(50).then(() => storage.saveCredential(credential(alice, "late")));
    });
    await late;
    expect((await storage.getCredential("linear", alice))?.secret.ciphertext).toBe("late");
  });

  it("doesn't let callers waiting on one credential take every pool connection", async () => {
    const schema = await freshSchema();
    const storage = postgresStorage(pool(2), { schema });
    let release: () => void = () => {};
    const blocker = new Promise<void>((resolve) => {
      release = resolve;
    });
    const order: string[] = [];
    const first = storage.withCredentialLock("linear", alice, async () => {
      await blocker;
      order.push("alice");
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    const waiters = [1, 2, 3].map(() => storage.withCredentialLock("linear", alice, async () => undefined));
    await new Promise((resolve) => setTimeout(resolve, 50));
    await storage.withCredentialLock("linear", bob, async () => {
      order.push("bob");
    });
    release();
    await Promise.all([first, ...waiters]);
    expect(order).toEqual(["bob", "alice"]);
  });

  it("reads rows correctly when the app sets its own pg type parsers", async () => {
    const schema = await freshSchema();
    const storage = postgresStorage(pool(), { schema });
    const row = {
      id: "x",
      connection: "linear",
      principal: alice,
      provider: "linear",
      status: "active" as const,
      scopes: ["read", "a,b"],
      metadata: { team: "eng" },
      secret: { ciphertext: "v1.x", keyId: "k1" },
      expiresAt: Date.parse("2026-12-17T01:02:03.456Z"),
      createdAt: Date.parse("2026-12-17T00:00:00.001Z"),
      updatedAt: Date.parse("2026-12-17T00:00:00.002Z"),
      refreshedAt: null,
    };
    await storage.saveCredential(row);
    const types = pg.types;
    // timestamptz, jsonb, text[], int8, int4 and bool.
    const saved = [1184, 3802, 1009, 20, 23, 16].map((oid) => [oid, types.getTypeParser(oid)] as const);
    for (const [oid] of saved) types.setTypeParser(oid, () => "overridden");
    try {
      expect(await migrate(pool(2), { schema })).toEqual([]);
      expect(await storage.getCredential("linear", alice)).toEqual(row);
      // Five locks in a row reuse one connection: a misread lease reply would fail or close one.
      const p = pool(1);
      let connects = 0;
      p.on("connect", () => {
        connects += 1;
      });
      const locking = postgresStorage(p, { schema });
      for (let i = 0; i < 5; i++) await locking.withCredentialLock("linear", alice, async () => undefined);
      expect(connects).toBe(1);
      await storage.appendAudit({ at: row.createdAt, action: "token", decision: "allowed" });
      expect((await storage.listAudit())[0]!.at).toBe(row.createdAt);
    } finally {
      for (const [oid, parser] of saved) types.setTypeParser(oid, parser);
    }
  });

  it("migrates once when two processes migrate at the same time, and is a no-op after", async () => {
    const schema = `oc_test_${randomBytes(6).toString("hex")}`;
    schemas.push(schema);
    const results = await Promise.all([migrate(pool(2), { schema }), migrate(pool(2), { schema })]);
    expect(results.flat()).toEqual(ALL);
    expect(await migrate(pool(2), { schema })).toEqual([]);
  });

  it("migrates as a no-op after a rollback, when the schema has a migration this version doesn't know", async () => {
    const schema = await freshSchema();
    const p = pool(2);
    await p.query(
      `INSERT INTO "${schema}".schema_migrations (version, name) VALUES (999, 'from_a_newer_release')`,
    );
    expect(await migrate(p, { schema })).toEqual([]);
  });

  it("rotate-key re-encrypts every row, and the old key stops working once dropped", async () => {
    fake = await startFakeProvider();
    const schema = await freshSchema();
    const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
    const k1 = key();
    const k2 = key();
    const before = await app(schema, pool(), { current: "k1", keys: { k1 } }, clock);
    await consent(before);
    const request = { connection: "linear", principal: alice, tool: "linear.search" };
    const token = (await before.token(request)).token;

    process.env.OPEN_CONNECT_ENCRYPTION_KEYS = JSON.stringify({ current: "k2", keys: { k1, k2 } });
    let out = "";
    const write = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string) => {
      out += chunk;
      return true;
    }) as typeof process.stdout.write;
    try {
      expect(await main(["rotate-key", "--database-url", url!, "--schema", schema])).toBe(0);
    } finally {
      process.stdout.write = write;
      delete process.env.OPEN_CONNECT_ENCRYPTION_KEYS;
    }
    expect(out).toContain("Re-encrypted 1 credentials");
    expect(out).not.toContain(k1);
    expect(out).not.toContain(k2);

    const raw = await pool(1).query(`SELECT key_id FROM "${schema}".credentials`);
    expect(raw.rows.map((r) => r.key_id)).toEqual(["k2"]);
    const after = await app(schema, pool(), { current: "k2", keys: { k2 } }, clock);
    expect((await after.token(request)).token).toBe(token);
    const oldOnly = await app(schema, pool(), { current: "k1", keys: { k1 } }, clock);
    const refused = await oldOnly.token(request).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).code).toBe("unavailable");
  });

  it("rotate-key exits 1 and keeps counting while a row still uses an old key", async () => {
    const schema = await freshSchema();
    const storage = postgresStorage(pool(), { schema });
    // A row sealed with a key the run doesn't have: it can't be re-encrypted.
    await storage.saveCredential({
      id: "x",
      connection: "linear",
      principal: bob,
      provider: "linear",
      status: "active",
      scopes: [],
      metadata: {},
      secret: { ciphertext: "v1.x", keyId: "k0" },
      expiresAt: null,
      createdAt: 0,
      updatedAt: 0,
      refreshedAt: null,
    });
    process.env.OPEN_CONNECT_ENCRYPTION_KEYS = JSON.stringify({ current: "k2", keys: { k2: key() } });
    process.env.OPEN_CONNECT_DATABASE_URL = url;
    let err = "";
    const write = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string) => {
      err += chunk;
      return true;
    }) as typeof process.stderr.write;
    try {
      expect(await main(["rotate-key", "--schema", schema])).toBe(1);
    } finally {
      process.stderr.write = write;
      delete process.env.OPEN_CONNECT_ENCRYPTION_KEYS;
      delete process.env.OPEN_CONNECT_DATABASE_URL;
    }
    expect(err).toContain("1 rows still use an old key (1 couldn't be re-encrypted)");
  });

  it("refuses with unavailable, naming nothing secret, when Postgres is unreachable", async () => {
    fake = await startFakeProvider();
    const schema = await freshSchema();
    const dead = new URL(url!);
    dead.port = "1";
    dead.password = "hunter2";
    const p = new pg.Pool({ connectionString: dead.toString(), max: 1, connectionTimeoutMillis: 2000 });
    pools.push(p);
    const connect = await app(schema, p, { current: "k1", keys: { k1: key() } }, { now: Date.now() });
    const refused = await connect
      .token({ connection: "linear", principal: alice, tool: "linear.search" })
      .catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).code).toBe("unavailable");
    expect(JSON.stringify(refused)).not.toContain("hunter2");
  });

  it("stores an MCP registration sealed, and reuses it for the next connect", async () => {
    const mcp = await startFakeMcpServer();
    try {
      const schema = await freshSchema();
      const p = pool();
      const connect = openConnect({
        storage: postgresStorage(p, { schema }),
        encryptionKeys: { current: "k1", keys: { k1: key() } },
        baseUrl: "https://app.example.com/connect",
        connections: { mcp: { provider: "linear-mcp", overrides: { mcp_server_url: mcp.serverUrl } } },
      });
      for (const principal of [alice, bob]) {
        const link = await connect.connectUrl({ connection: "mcp", principal });
        const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
        if (begun.kind !== "redirect") throw new Error("expected a redirect");
        const callback = new URL(await mcp.approve(begun.url));
        await connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
      }
      expect(mcp.calls.register).toBe(1);
      const [client] = [...mcp.clients.values()];
      const raw = await p.query(`SELECT * FROM "${schema}".client_registrations`);
      expect(raw.rows).toHaveLength(1);
      expect(raw.rows[0].key_id).toBe("k1");
      const dump = JSON.stringify([raw.rows, (await p.query(`SELECT * FROM "${schema}".credentials`)).rows]);
      expect(dump).not.toContain(client!.secret);
    } finally {
      await mcp.close();
    }
  });

  it("serves a connector from Postgres with its client secret sealed, and rotate-key re-seals it", async () => {
    const mcp = await startFakeMcpServer();
    const SECRET = "PLANTED-connector-secret-42";
    mcp.clients.set("pre-registered", {
      authMethod: "client_secret_basic",
      secret: SECRET,
      redirectUris: ["https://app.example.com/connect/callback"],
    });
    try {
      const schema = await freshSchema();
      const p = pool();
      const k1 = key();
      const k2 = key();
      const make = (keys: { current: string; keys: Record<string, string> }) =>
        openConnect({
          storage: postgresStorage(p, { schema }),
          encryptionKeys: keys,
          baseUrl: "https://app.example.com/connect",
          connections: {},
          grants: { "open-connect:admin": ["user:root"] },
          groups: () => ["support"],
          // The fake MCP server listens on 127.0.0.1; connectors reach it only because it is listed.
          allowHosts: ["127.0.0.1"],
          definitionsRefreshMs: 0,
        });
      const before = make({ current: "k1", keys: { k1 } });
      await before.admin.saveConnector(
        {
          slug: "notes",
          name: "Notes",
          protocol: "mcp",
          url: mcp.serverUrl,
          authMode: "user",
          clientId: "pre-registered",
          clientSecret: SECRET,
          authorizationServer: mcp.url,
          allowedGroups: ["support"],
        },
        { type: "user", id: "root" },
      );
      const link = await before.connectUrl({ connection: "notes", principal: alice });
      const begun = await before.engine.beginConnect(new URL(link).searchParams.get("session")!);
      if (begun.kind !== "redirect") throw new Error("expected a redirect");
      await before.engine.finishConnect(
        new URL(await mcp.approve(begun.url)).searchParams,
        begun.browserNonce,
      );
      const request = { connection: "notes", principal: alice, tool: "notes" };
      const token = (await before.token(request)).token;

      const raw = await p.query(`SELECT * FROM "${schema}".connector_definitions`);
      expect(raw.rows).toHaveLength(1);
      expect(raw.rows[0].key_id).toBe("k1");
      expect(JSON.stringify(raw.rows)).not.toContain(SECRET);
      expect(JSON.stringify(raw.rows)).toContain("pre-registered");

      process.env.OPEN_CONNECT_ENCRYPTION_KEYS = JSON.stringify({ current: "k2", keys: { k1, k2 } });
      let out = "";
      const write = process.stdout.write.bind(process.stdout);
      process.stdout.write = ((chunk: string) => {
        out += chunk;
        return true;
      }) as typeof process.stdout.write;
      try {
        expect(await main(["rotate-key", "--database-url", url!, "--schema", schema])).toBe(0);
      } finally {
        process.stdout.write = write;
        delete process.env.OPEN_CONNECT_ENCRYPTION_KEYS;
      }
      expect(out).toContain("1 connector secrets");
      const resealed = await p.query(`SELECT key_id FROM "${schema}".connector_definitions`);
      expect(resealed.rows.map((r) => r.key_id)).toEqual(["k2"]);
      // A process with only the new key still loads the connector, so the token still comes back.
      const after = make({ current: "k2", keys: { k2 } });
      expect((await after.token(request)).token).toBe(token);
      expect((await after.admin.listConnectors()).connectors[0]).toMatchObject({
        active: true,
        hasClientSecret: true,
      });
    } finally {
      await mcp.close();
    }
  });

  it("refuses text jsonb can't hold as a bad request, never a raw database error, and audits it", async () => {
    const schema = await freshSchema();
    const p = pool(2);
    const errors: Error[] = [];
    const connect = openConnect({
      storage: postgresStorage(p, { schema }),
      encryptionKeys: { current: "k", keys: { k: key() } },
      baseUrl: "https://app.example.com/connect",
      connections: {},
      grants: { "open-connect:admin": ["user:root"] },
      onError: (error) => errors.push(error),
    });
    const notes = {
      slug: "notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    } as const;
    const attempts: [Record<string, unknown>, Principal][] = [
      [
        { ...notes, name: "Notes \uD800" },
        { type: "user", id: "root" },
      ],
      [
        { ...notes, name: "Notes", description: "\uDC00" },
        { type: "user", id: "root" },
      ],
      [
        { ...notes, name: "Notes" },
        { type: "user", id: "ro\u0000ot" },
      ],
    ];
    for (const [input, actor] of attempts) {
      const outcome = await connect.admin.saveConnector(input, actor).then(
        () => "saved",
        (error: unknown) => `${(error as Error).name}:${(error as { code?: string }).code}`,
      );
      expect(outcome).toBe("OpenConnectError:bad_request");
    }
    expect(errors).toEqual([]);
    expect((await p.query(`SELECT 1 FROM "${schema}".connector_definitions`)).rows).toEqual([]);
    const audit = await p.query(`SELECT decision, code FROM "${schema}".audit_events`);
    expect(audit.rows).toEqual(Array(3).fill({ decision: "refused", code: "bad_request" }));
  });

  it("outlives a connection dropped in the middle of a migration or a connector write", async () => {
    const schema = `oc_test_${randomBytes(6).toString("hex")}`;
    schemas.push(schema);
    // Needs the built package, as pnpm type-check leaves it.
    const script = fileURLToPath(new URL("./dropped-connection.mjs", import.meta.url));
    const { stdout } = await promisify(execFile)(process.execPath, [script, directUrl!, schema]);
    expect(stdout.trim().split("\n")).toEqual([
      "migrate failed, then worked",
      "connector write failed, then worked",
    ]);
  });

  /** `count` audit events, each a minute older than the last, starting `days` days ago. */
  const fillAudit = (p: pg.Pool, schema: string, count: number, days: number) =>
    p.query(
      `INSERT INTO "${schema}".audit_events (at, action, decision)
       SELECT now() - make_interval(days => $2, mins => i), 'token', 'allowed' FROM generate_series(1, $1) i`,
      [count, days],
    );
  const auditCount = async (p: pg.Pool, schema: string) =>
    Number((await p.query(`SELECT count(*) FROM "${schema}".audit_events`)).rows[0].count);

  it("two replicas prune the same backlog at once: each row goes once, and nothing newer goes", async () => {
    const schema = await freshSchema();
    const p = pool(2);
    await fillAudit(p, schema, 6_500, 91);
    await fillAudit(p, schema, 40, 1);
    const runs = await Promise.all(
      [pool(1), pool(1)].map((replica) =>
        pruneAudit({ storage: postgresStorage(replica, { schema }), retentionDays: 90 }),
      ),
    );
    expect(runs.map((run) => run.done)).toEqual([true, true]);
    expect(runs[0]!.deleted + runs[1]!.deleted).toBe(6_500);
    expect(await auditCount(p, schema)).toBe(40);
  });

  it("a batch never takes more than its limit, and skips rows another delete holds instead of waiting", async () => {
    const schema = await freshSchema();
    const p = pool(3);
    await fillAudit(p, schema, 10, 91);
    const storage = postgresStorage(p, { schema });
    const other = await p.connect();
    try {
      await other.query("BEGIN");
      const held = await other.query(
        `SELECT id FROM "${schema}".audit_events ORDER BY at LIMIT 4 FOR UPDATE`,
      );
      expect(held.rows).toHaveLength(4);
      expect(await storage.pruneAudit!({ before: Date.now(), limit: 5 })).toBe(5);
      expect(await storage.pruneAudit!({ before: Date.now(), limit: 5 })).toBe(1);
      await other.query("ROLLBACK");
    } finally {
      other.release();
    }
    expect(await storage.pruneAudit!({ before: Date.now(), limit: 5 })).toBe(4);
  });

  it("finds the old rows by index, so a run with nothing to delete reads next to nothing", async () => {
    const schema = await freshSchema();
    const p = pool(1);
    await fillAudit(p, schema, 20_000, 1);
    await p.query(`ANALYZE "${schema}".audit_events`);
    const plan = await p.query(
      `EXPLAIN SELECT id FROM "${schema}".audit_events WHERE at < now() - interval '90 days'
       ORDER BY at LIMIT 1000 FOR UPDATE SKIP LOCKED`,
    );
    expect(JSON.stringify(plan.rows)).toContain("Index Scan Backward using audit_events_at");
  });

  it("prune-audit deletes from the command line, and deletes nothing without a sound --days", async () => {
    const schema = await freshSchema();
    const p = pool(1);
    await fillAudit(p, schema, 3, 91);
    await fillAudit(p, schema, 2, 1);
    const args = ["prune-audit", "--database-url", url!, "--schema", schema];
    for (const days of [[], ["--days", ""], ["--days", "0"], ["--days", "ninety"], ["--days", "1.5"]]) {
      await expect(main([...args, ...days])).rejects.toThrow(/--days must be a whole number/);
    }
    expect(await auditCount(p, schema)).toBe(5);
    let out = "";
    const write = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string) => {
      out += chunk;
      return true;
    }) as typeof process.stdout.write;
    try {
      expect(await main([...args, "--days", "90"])).toBe(0);
    } finally {
      process.stdout.write = write;
    }
    expect(out).toBe(`Deleted 3 audit events older than 90 days from ${schema}.\n`);
    expect(await auditCount(p, schema)).toBe(2);
  });

  it("rejects a schema name that isn't a plain identifier", () => {
    expect(() => postgresStorage(pool(1), { schema: 'x"; DROP TABLE y; --' })).toThrow(/Schema/);
  });
});
