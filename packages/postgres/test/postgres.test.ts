import { randomBytes } from "node:crypto";
import { type OpenConnectOptions, openConnect, type Principal, Refusal } from "@open-connect/core";
import { CLIENT_ID, type FakeProvider, startFakeProvider } from "@open-connect/fake-provider";
import { storageConformance } from "@open-connect/storage-conformance";
import pg from "pg";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { main } from "../src/cli.js";
import { migrate, postgresStorage } from "../src/index.js";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
const alice: Principal = { type: "user", id: "alice" };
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
        for (const table of [
          "credentials",
          "flows",
          "audit_events",
          "client_registrations",
          "schema_migrations",
        ]) {
          await expect(reader.query(`SELECT * FROM "${schema}".${table}`)).rejects.toMatchObject({
            code: "42501",
          });
        }
      } finally {
        await reader.end();
      }
    } finally {
      await admin.query(`DROP OWNED BY ${role}`);
      await admin.query(`DROP ROLE ${role}`);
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

  it("rejects a schema name that isn't a plain identifier", () => {
    expect(() => postgresStorage(pool(1), { schema: 'x"; DROP TABLE y; --' })).toThrow(/Schema/);
  });
});
