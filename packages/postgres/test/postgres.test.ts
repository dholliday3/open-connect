import { randomBytes } from "node:crypto";
import { type OpenConnectOptions, openConnect, type Principal, Refusal } from "@open-connect/core";
import {
  CLIENT_ID,
  type FakeProvider,
  startFakeMcpServer,
  startFakeProvider,
} from "@open-connect/fake-provider";
import { storageConformance } from "@open-connect/storage-conformance";
import pg from "pg";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { main } from "../src/cli.js";
import { migrate, postgresStorage } from "../src/index.js";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
const alice: Principal = { type: "user", id: "alice" };
const bob: Principal = { type: "user", id: "bob" };
const key = () => randomBytes(32).toString("base64");

const pools: pg.Pool[] = [];
function pool(max = 10): pg.Pool {
  const p = new pg.Pool({ connectionString: url, max });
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

  it("finishes with a one-connection pool, because locked work reuses the lock's connection", async () => {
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

  const TABLES = ["credentials", "flows", "audit_events", "client_registrations", "schema_migrations"];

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
      const as = new URL(url!);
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

      expect(await migrate(pool(2), { schema })).toEqual([1]);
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
        expect(await migrate(own, { schema })).toEqual([1]);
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
        expect(await migrate(own, { schema })).toEqual([1]);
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

  it("doesn't leak a lock when taking it times out on the client", async () => {
    const schema = await freshSchema();
    const holder = pool(1);
    const storage = postgresStorage(holder, { schema });
    let release: () => void = () => {};
    const blocker = new Promise<void>((resolve) => {
      release = resolve;
    });
    let entered: () => void = () => {};
    const inside = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const held = storage.withCredentialLock("linear", alice, async () => {
      entered();
      await blocker;
    });
    await inside;
    // pg's query_timeout gives up on the client side; the server keeps waiting for the lock and
    // would take it as soon as it is free, on a connection the pool still holds.
    const impatient = new pg.Pool({ connectionString: url, max: 1, query_timeout: 200 });
    pools.push(impatient);
    await expect(
      postgresStorage(impatient, { schema }).withCredentialLock("linear", alice, async () => "x"),
    ).rejects.toThrow();
    release();
    await held;
    // If the timed-out connection had gone back to the pool, it would now hold the lock and this
    // would wait forever.
    const next = postgresStorage(pool(1), { schema }).withCredentialLock("linear", alice, async () => "next");
    const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error("lock leaked")), 3_000));
    expect(await Promise.race([next, timeout])).toBe("next");
  });

  it("sends work that outlives the lock to the pool, not to the released connection", async () => {
    const schema = await freshSchema();
    const p = pool(2);
    const storage = postgresStorage(p, { schema });
    let acquired = 0;
    p.on("acquire", () => {
      acquired += 1;
    });
    let late: Promise<unknown> = Promise.resolve();
    await storage.withCredentialLock("linear", alice, async () => {
      late = new Promise((resolve) => setTimeout(resolve, 50)).then(() =>
        storage.getCredential("linear", bob),
      );
    });
    const before = acquired;
    await late;
    expect(acquired).toBe(before + 1);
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
      // Five locks in a row reuse one connection: a misread unlock would close each one.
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
    expect(results.flat()).toEqual([1]);
    expect(await migrate(pool(2), { schema })).toEqual([]);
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

  it("rejects a schema name that isn't a plain identifier", () => {
    expect(() => postgresStorage(pool(1), { schema: 'x"; DROP TABLE y; --' })).toThrow(/Schema/);
  });
});
