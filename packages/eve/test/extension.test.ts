import { randomBytes } from "node:crypto";
import { memoryStorage } from "@dholliday3/open-connect";
import pg from "pg";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { ConnectExtensionConfig } from "../extension/lib/config.ts";
import { configSchema } from "../extension/lib/config.ts";
import { connectRoutePath, eveCallbackOrigins } from "../extension/lib/runtime.ts";

const validate = (value: unknown) => configSchema["~standard"].validate(value);
const messages = (value: unknown) => {
  const result = validate(value);
  return "issues" in result && result.issues ? result.issues.map((i) => i.message).join("\n") : "";
};

const tools = { "linear.read": { connection: "linear", token: "user", capability: "linear.read" } };
/** A mount as `eve build` sees it: every value read from an env var is unset. */
const atBuild = {
  databaseUrl: undefined,
  encryptionKeys: { current: "k1", keys: { k1: undefined } },
  publicUrl: undefined,
  connections: { linear: { provider: "linear", clientId: undefined, clientSecret: undefined } },
  tools,
  eveConnections: {
    linear: { tool: "linear.read", url: "https://mcp.linear.app/mcp", description: "Linear" },
  },
};

describe("the extension's config", () => {
  it("takes a mount whose secrets and URLs are unset, as at build time", () => {
    expect(validate(atBuild)).toEqual({ value: atBuild });
  });

  it.each([
    [null, "Pass connect("],
    [{ ...atBuild, encryptionKeys: undefined }, "encryptionKeys is required"],
    [{ ...atBuild, connections: undefined }, "connections is required"],
    [{ ...atBuild, poolMax: 0 }, "poolMax must be a whole number"],
    [{ ...atBuild, migrate: "yes" }, "migrate must be true or false"],
    [{ ...atBuild, groups: ["support"] }, "groups must be a function, or an access list"],
    [{ ...atBuild, groups: { support: "U1" } }, "groups must be a function, or an access list"],
    [{ ...atBuild, audit: 90 }, "audit must be an object"],
    [{ ...atBuild, connectors: "all" }, "connectors must be true, false"],
    [{ ...atBuild, connectors: { approval: "always" } }, "connectors.approval must be a function"],
    [{ ...atBuild, connectors: { aproval: () => undefined } }, "connectors.aproval isn't an option"],
    [
      {
        ...atBuild,
        eveConnections: { linear: { ...atBuild.eveConnections.linear, allowJoinedTurns: "yes" } },
      },
      "eveConnections.linear.allowJoinedTurns must be true or false",
    ],
    [
      {
        ...atBuild,
        eveConnections: { linear: { ...atBuild.eveConnections.linear, allowJoinedTurns: true } },
      },
      "allowJoinedTurns is for a tool on the shared token",
    ],
    [{ ...atBuild, eveConnections: { Linear: atBuild.eveConnections.linear } }, "isn't a name eve takes"],
    [
      { ...atBuild, eveConnections: { linear: { ...atBuild.eveConnections.linear, tool: "nope" } } },
      "must name one of tools",
    ],
    [
      { ...atBuild, eveConnections: { linear: { tool: "linear.read", description: "Linear" } } },
      "needs a url (MCP)",
    ],
    [
      {
        ...atBuild,
        eveConnections: { linear: { tool: "linear.read", description: "L", spec: "https://x/spec.json" } },
      },
      "baseUrl is required with spec",
    ],
  ])("refuses %j", (config, message) => {
    expect(messages(config)).toContain(message);
  });
});

describe("eve's callback origins", () => {
  it("follows eve: Vercel production's domain, WORKFLOW_LOCAL_BASE_URL, then the deployment's URL", () => {
    expect(
      eveCallbackOrigins({
        VERCEL_ENV: "production",
        VERCEL_PROJECT_PRODUCTION_URL: "agent.example.com",
        VERCEL_URL: "agent-abc123.vercel.app",
      }),
    ).toEqual(["https://agent.example.com", "https://agent-abc123.vercel.app"]);
    expect(eveCallbackOrigins({ VERCEL_ENV: "preview", VERCEL_URL: "agent-abc123.vercel.app" })).toEqual([
      "https://agent-abc123.vercel.app",
    ]);
    expect(eveCallbackOrigins({ WORKFLOW_LOCAL_BASE_URL: "https://agent.example.com" })).toEqual([
      "https://agent.example.com",
    ]);
    expect(eveCallbackOrigins({})).toEqual([]);
  });

  it("puts eve's EVE_PUBLIC_ROUTE_PREFIX in front of the connect routes", () => {
    expect(connectRoutePath({})).toBe("/eve/v1/open-connect");
    expect(connectRoutePath({ EVE_PUBLIC_ROUTE_PREFIX: "agents/triage/" })).toBe(
      "/agents/triage/eve/v1/open-connect",
    );
  });
});

/** A fresh copy of the extension, mounted with this config, as eve does on the server's first request. */
async function mount(config: Partial<ConnectExtensionConfig>) {
  vi.resetModules();
  const extension = (await import("../extension/extension.ts")).default;
  extension({ ...atBuild, ...config } as ConnectExtensionConfig);
  return import("../extension/lib/connect.ts");
}

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
const admin = url ? new pg.Pool({ connectionString: url, max: 1 }) : undefined;
const schemas: string[] = [];
afterAll(async () => {
  for (const schema of schemas) await admin?.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await admin?.end();
});

/** The function behind a `defineDynamic` value, as eve calls it before each model call. */
function resolverOf(
  value: unknown,
): (ctx: unknown) => Promise<Record<string, Record<string, unknown>> | null> {
  type Resolver = (ctx: unknown) => Promise<Record<string, Record<string, unknown>> | null>;
  const [symbol] = Object.getOwnPropertySymbols(value);
  return (value as Record<symbol, Resolver>)[symbol!]!;
}

describe("the extension's connections", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
  });

  it("gives one connection per eveConnections entry, with an instanceKey, without building open-connect", async () => {
    await mount({ connectors: true });
    const connections = resolverOf((await import("../extension/connections/tools.ts")).default);
    const ctx = {
      session: { id: "s1", auth: { current: null, initiator: null } },
      turn: { id: "t1" },
      memo: async (_key: unknown, fn: () => unknown) => fn(),
    };
    const set = await connections(ctx);
    expect(Object.keys(set ?? {})).toEqual(["linear"]);
    const linear = set!.linear!;
    expect(linear).toMatchObject({
      url: "https://mcp.linear.app/mcp",
      instanceKey: "open-connect:linear.read",
    });
    // The key isn't set: the token request says so, and the turn goes on.
    const auth = await (linear.auth as (ctx: unknown) => Promise<{ getToken: () => Promise<unknown> }>)(ctx);
    await expect(auth.getToken()).rejects.toMatchObject({ reason: "config_error" });
    // So does the report on self-serve connectors, which has no open-connect to go through.
    await vi.waitFor(() =>
      expect(console.error).toHaveBeenCalledWith(expect.stringMatching(/^open-connect: /)),
    );
  });

  it("hands every option on, and sends an error in onUnavailable to onError", async () => {
    const errors: string[] = [];
    const every = {
      includePersonal: false,
      filter: () => true,
      connectionName: () => "x",
      approval: () => undefined,
      allowJoinedTurns: true,
      offerDisconnected: false,
      onUnavailable: () => Promise.reject(new Error("pager down")),
    };
    expect(messages({ ...atBuild, connectors: every })).toBe("");
    await mount({ connectors: every, onError: (error) => errors.push(error.message) });
    const connections = resolverOf((await import("../extension/connections/tools.ts")).default);
    const auth = { current: null, initiator: null };
    await connections({ session: { auth }, memo: async (_key: unknown, fn: () => unknown) => fn() });
    await vi.waitFor(() => expect(errors).toEqual(["pager down"]));
  });

  it.each([
    [undefined, "turn_steered"],
    [true, "not_connected"],
  ])("goes on in a turn others joined when an entry says so: %s", async (allowJoinedTurns, reason) => {
    await mount({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: "https://agent.example.com",
      allowBearerLinks: true,
      connections: { calls: { provider: "sybill" } },
      tools: { "calls.read": { connection: "calls", token: "app", capability: "calls" } },
      grants: { calls: ["user:ada", "user:bob"] },
      eveConnections: {
        calls: {
          tool: "calls.read",
          url: "https://calls.example.com/mcp",
          description: "Calls",
          ...(allowJoinedTurns ? { allowJoinedTurns } : {}),
        },
      },
    });
    const person = (principalId: string) => ({
      principalId,
      principalType: "user",
      authenticator: "test",
      attributes: {},
    });
    const ctx = {
      session: { auth: { current: person("ada"), initiator: person("ada"), steeredBy: [person("bob")] } },
    };
    const connections = resolverOf((await import("../extension/connections/tools.ts")).default);
    const { calls } = (await connections(ctx))!;
    const auth = await (calls!.auth as (ctx: unknown) => Promise<{ getToken: () => Promise<unknown> }>)(ctx);
    await expect(auth.getToken()).rejects.toMatchObject({ reason });
  });
});

describe("building on first use", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
  });

  it("refuses with a config_error, and keeps answering it, when the key isn't set", async () => {
    const { ready } = await mount({
      databaseUrl: "postgres://nobody@127.0.0.1:1/none",
      publicUrl: "https://agent.example.com",
    });
    for (let i = 0; i < 2; i++) {
      await expect(ready()).rejects.toMatchObject({
        code: "config_error",
        message: /Encryption key "k1" isn't set/,
      });
    }
  });

  it("refuses with a config_error when there's no public URL to send people back to", async () => {
    vi.stubEnv("WORKFLOW_LOCAL_BASE_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    const key = randomBytes(32).toString("base64");
    const { ready } = await mount({
      databaseUrl: "postgres://nobody@127.0.0.1:1/none",
      encryptionKeys: { current: "k1", keys: { k1: key } },
    });
    await expect(ready()).rejects.toMatchObject({ code: "config_error", message: /needs publicUrl/ });
    vi.unstubAllEnvs();
  });

  it("opens a connect link when publicUrl has a path, which a proxy strips before eve", async () => {
    const { ready } = await mount({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      connections: { sybill: { provider: "sybill" } },
      tools: { "linear.read": { connection: "sybill", token: "user", capability: "calls" } },
      publicUrl: "https://agent.example.com/bot",
      allowBearerLinks: true,
    });
    const connect = await ready();
    const link = await connect.connectUrl({ connection: "sybill", principal: { type: "user", id: "alice" } });
    expect(link).toMatch(/^https:\/\/agent\.example\.com\/bot\/eve\/v1\/open-connect\/sybill\?session=/);
    const { routes } = (await import("../extension/channels/routes.ts")).default as unknown as {
      routes: { handler: (request: Request, ctx: unknown) => Promise<Response> }[];
    };
    const request = new Request(link.replace("/bot/", "/"));
    expect((await routes[0]!.handler(request, { params: { path: "sybill" } })).status).toBe(200);
  });

  it.skipIf(!url)("creates its tables on first use, once, and serves the connect routes", async () => {
    const schema = `oc_ext_${randomBytes(6).toString("hex")}`;
    schemas.push(schema);
    const ready: unknown[] = [];
    const { ready: build } = await mount({
      databaseUrl: url,
      schema,
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: "https://agent.example.com",
      allowBearerLinks: true,
      grants: { "linear.read": ["group:support"] },
      groups: { support: ["slack:T1:U1"] },
      onReady: (connect) => ready.push(connect),
    });
    const [first, second] = await Promise.all([build(), build()]);
    expect(first).toBe(second);
    expect(ready).toHaveLength(1);
    const { rows } = await admin!.query("SELECT count(*)::int AS n FROM pg_tables WHERE schemaname = $1", [
      schema,
    ]);
    expect(rows[0].n).toBeGreaterThan(0);
    const page = await first.handler(new Request("https://agent.example.com/eve/v1/open-connect/linear"));
    expect(page.status).toBe(400);
    expect(await page.text()).toContain("missing its session");
    await expect(
      first.token({ connection: "linear", principal: { type: "user", id: "nobody" }, tool: "linear.read" }),
    ).rejects.toMatchObject({ code: "not_granted" });
    // The access list is read as groupsFromAccess reads it: this person holds the grant, and isn't connected.
    await expect(
      first.token({
        connection: "linear",
        principal: { type: "user", id: "slack:T1:U1" },
        tool: "linear.read",
      }),
    ).rejects.toMatchObject({ code: "not_connected" });
  });
});

describe("the audit-retention schedule", () => {
  type Schedule = { cron: string; run: () => Promise<void> };
  const schedule = async () =>
    (await import("../extension/schedules/audit-retention.ts")).default as unknown as Schedule;

  it("does nothing, and opens no database, unless the mount sets audit.retentionDays", async () => {
    for (const audit of [undefined, {}]) {
      // Building open-connect from this mount would throw: its key isn't set.
      await mount({ audit });
      await (await schedule()).run();
    }
    await mount({ audit: { retentionDays: 90 } });
    await expect((await schedule()).run()).rejects.toMatchObject({ code: "config_error" });
  });

  it("runs once a day and deletes what is older than the mount says", async () => {
    const storage = memoryStorage();
    const day = 24 * 60 * 60 * 1_000;
    for (const days of [1, 29, 31]) {
      await storage.appendAudit({ at: Date.now() - days * day, action: "token", decision: "allowed" });
    }
    await mount({
      storage,
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: "https://agent.example.com",
      audit: { retentionDays: 30 },
      allowBearerLinks: true,
    });
    const daily = await schedule();
    expect(daily.cron).toMatch(/^\d+ \d+ \* \* \*$/);
    await daily.run();
    expect(await storage.listAudit()).toHaveLength(2);
  });
});
