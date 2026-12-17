import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { createClient, type OpenConnectClient } from "@open-connect/client";
import { type Principal, type ProviderOverrides, Refusal } from "@open-connect/core";
import { CLIENT_ID, CLIENT_SECRET, type FakeProvider, startFakeProvider } from "@open-connect/fake-provider";
import { migrate, postgresStorage } from "@open-connect/postgres";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createService, hashToken, type Service } from "../src/index.ts";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
const alice: Principal = { type: "user", id: "alice" };
const bob: Principal = { type: "user", id: "bob" };
const dwight: Principal = { type: "agent", id: "dwight" };

const DWIGHT_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
const ADMIN_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
const DB_SECRET = "postgres://admin:hunter2@db:5432/app";

function fakeOverrides(fake: FakeProvider): ProviderOverrides {
  return {
    authorization_url: `${fake.url}/authorize`,
    token_url: `${fake.url}/token`,
    revoke_url: `${fake.url}/revoke`,
    authorization_params: {},
    default_scopes: [],
    scope_separator: " ",
    disable_pkce: false,
  };
}

async function refusal(promise: Promise<unknown>): Promise<Refusal> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(Refusal);
  return error as Refusal;
}

describe.skipIf(!url)("service and client (PLAN M8)", () => {
  const pools: pg.Pool[] = [];
  const schemas: string[] = [];
  const errors: Error[] = [];
  const clock = { offset: 0 };
  let fake: FakeProvider;
  let service: Service;
  let base: string;
  let close: () => Promise<void>;
  let client: OpenConnectClient;
  let admin: OpenConnectClient;

  beforeAll(async () => {
    fake = await startFakeProvider();
    const pool = new pg.Pool({ connectionString: url });
    pools.push(pool);
    const schema = `oc_test_${randomBytes(6).toString("hex")}`;
    schemas.push(schema);
    await migrate(pool, { schema });

    let handle: (request: Request) => Promise<Response> = async () => new Response(null, { status: 503 });
    const server = serve({ fetch: (request) => handle(request), port: 0, hostname: "127.0.0.1" });
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("no port");
    base = `http://127.0.0.1:${address.port}`;
    close = () => new Promise((resolve) => server.close(() => resolve()));

    service = createService({
      storage: postgresStorage(pool, { schema }),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: base,
      connections: {
        linear: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          scopes: ["read"],
          overrides: fakeOverrides(fake),
        },
        // A second connection on the same fake provider, so a token can be scoped to one of two.
        notion: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          overrides: fakeOverrides(fake),
        },
      },
      tools: {
        "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "linear:read" },
        "linear.create_issue": {
          connection: "linear",
          scopes: ["read", "write"],
          token: "user",
          capability: "linear:write",
        },
        "notion.search": { connection: "notion", scopes: ["read"], token: "user", capability: "notion:read" },
      },
      grants: {
        "linear:read": ["user:alice", "user:bob", "user:erin", "user:frank", "group:support"],
        "linear:write": ["user:alice", "user:carol"],
        "notion:read": ["user:alice"],
      },
      groups: (principal) => {
        if (principal.id === "broken") throw new Error(`directory down at ${DB_SECRET}`);
        return principal.id === "dwight" ? ["support"] : [];
      },
      allowedReturnOrigins: ["https://app.example.com"],
      callers: {
        dwight: { token: DWIGHT_TOKEN, connections: ["linear"] },
        admin: { tokenSha256: hashToken(ADMIN_TOKEN), connections: ["linear", "notion"] },
      },
      now: () => new Date(Date.now() + clock.offset),
      onError: (error) => errors.push(error),
    });
    handle = service.fetch;
    client = createClient({ url: base, token: DWIGHT_TOKEN });
    admin = createClient({ url: `${base}/`, token: ADMIN_TOKEN });
  });

  afterAll(async () => {
    await close?.();
    await fake?.close();
    const cleanup = new pg.Pool({ connectionString: url, max: 1 });
    for (const schema of schemas) await cleanup.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
    await cleanup.end();
    await Promise.all(pools.map((p) => p.end()));
  });

  /** A person opening a connect link the service made: Continue, the provider's Allow, the callback. */
  async function openLink(link: string): Promise<Response> {
    expect(link.startsWith(`${base}/connect/`)).toBe(true);
    const page = await fetch(link);
    expect(page.status).toBe(200);
    const session = new URL(link).searchParams.get("session")!;
    const started = await fetch(`${base}${new URL(link).pathname}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: base },
      body: new URLSearchParams({ session }),
    });
    expect(started.status).toBe(200);
    const html = await started.text();
    const authorize = /url=([^"]+)"/.exec(html)![1]!.replaceAll("&#38;", "&");
    const cookie = started.headers.get("set-cookie")!.split(";")[0]!;
    const callback = await fake.approve(authorize);
    return fetch(callback, { headers: { cookie }, redirect: "manual" });
  }

  async function consent(principal: Principal, connection = "linear"): Promise<void> {
    const done = await openLink(
      await admin.connectUrl({ connection, principal, returnTo: "https://app.example.com/done" }),
    );
    expect(done.status).toBe(303);
    expect(done.headers.get("location")).toBe(`https://app.example.com/done?connected=${connection}`);
  }

  const search = (principal: Principal) => ({ connection: "linear", principal, tool: "linear.search" });

  describe("the M2 refusal table passes through the client against the service", () => {
    it("not_granted: a principal without the capability", async () => {
      await consent(alice);
      const r = await refusal(
        client.token({ connection: "linear", principal: bob, tool: "linear.create_issue" }),
      );
      expect(r.code).toBe("not_granted");
      expect(r.message).toContain("linear:write");
    });

    it("missing_scope: names the scopes and links to reconnect through the service", async () => {
      const carol: Principal = { type: "user", id: "carol" };
      fake.quirks.grantOnly = ["read"];
      try {
        await consent(carol);
      } finally {
        fake.quirks.grantOnly = undefined;
      }
      const r = await refusal(
        client.token({ connection: "linear", principal: carol, tool: "linear.create_issue" }),
      );
      expect(r.code).toBe("missing_scope");
      expect(r.missingScopes).toEqual(["write"]);
      expect(r.connectUrl).toMatch(new RegExp(`^${base}/connect/linear\\?session=`));
    });

    it("not_connected: with a connect link that connects through the service", async () => {
      const dana: Principal = { type: "user", id: "dana" };
      const r = await refusal(
        client.token({ connection: "linear", principal: dwight, tool: "linear.search" }),
      );
      expect(r.code).toBe("not_connected");
      expect(r.connectUrl).toMatch(new RegExp(`^${base}/connect/linear\\?session=`));
      const done = await openLink(r.connectUrl!);
      expect(done.status).toBe(200);
      expect(await done.text()).toContain("linear is connected");
      expect((await client.token(search(dwight))).token).toBeTruthy();
      expect((await refusal(client.token(search(dana)))).code).toBe("not_granted");
    });

    it("reconsent_required: once the provider revokes the refresh token", async () => {
      const erin: Principal = { type: "user", id: "erin" };
      await consent(erin);
      fake.quirks.rejectRefresh = true;
      clock.offset += 2 * 3_600_000;
      try {
        const r = await refusal(client.token(search(erin)));
        expect(r.code).toBe("reconsent_required");
        expect(r.connectUrl).toMatch(/session=/);
      } finally {
        fake.quirks.rejectRefresh = false;
      }
    });

    it("provider_error: carries the provider's status when a refresh fails", async () => {
      const frank: Principal = { type: "user", id: "frank" };
      await consent(frank);
      fake.quirks.failRefresh = true;
      clock.offset += 2 * 3_600_000;
      try {
        const r = await refusal(client.token(search(frank)));
        expect(r.code).toBe("provider_error");
        expect(r.providerStatus).toBe(503);
      } finally {
        fake.quirks.failRefresh = false;
      }
      expect((await client.token(search(frank))).token).toBeTruthy();
    });

    it("unavailable: when the group lookup fails, and the error stays out of the answer", async () => {
      const r = await refusal(client.token(search({ type: "user", id: "broken" })));
      expect(r.code).toBe("unavailable");
      expect(JSON.stringify(r)).not.toContain("hunter2");
      expect(errors.some((e) => e.message.includes("directory down"))).toBe(true);
      expect((await refusal(client.listTools({ type: "user", id: "broken" }))).code).toBe("unavailable");
    });

    it("unavailable: when the service can't be reached, and the client doesn't retry", async () => {
      const calls: string[] = [];
      const down = createClient({
        url: "http://127.0.0.1:1",
        token: DWIGHT_TOKEN,
        fetch: (input, init) => {
          calls.push(String(input));
          return fetch(input, init);
        },
      });
      const r = await refusal(down.token(search(alice)));
      expect(r.code).toBe("unavailable");
      expect(r.message).not.toContain(DWIGHT_TOKEN);
      expect(calls).toHaveLength(1);
      expect((await refusal(down.listTools(alice))).code).toBe("unavailable");
    });

    it("another principal's credential: never handed over", async () => {
      const mine = (await client.token(search(alice))).token;
      expect((await refusal(client.token(search(bob)))).code).toBe("not_connected");
      await consent(bob);
      const theirs = (await client.token(search(bob))).token;
      expect(theirs).not.toBe(mine);
      expect((await client.token(search(alice))).token).toBe(mine);
    });
  });

  describe("service tokens", () => {
    it("a service token refuses connections it isn't scoped to, and the refusal is audited", async () => {
      await consent(alice, "notion");
      const request = { connection: "notion", principal: alice, tool: "notion.search" };
      expect((await admin.token(request)).token).toBeTruthy();

      const r = await refusal(client.token(request));
      expect(r.code).toBe("not_granted");
      expect(r.message).toContain('"notion"');
      expect((await refusal(client.connectUrl({ connection: "notion", principal: alice }))).code).toBe(
        "not_granted",
      );
      expect((await refusal(client.connections.list({ connection: "notion" }))).code).toBe("not_granted");
      expect((await refusal(client.connections.revoke("notion", alice))).code).toBe("not_granted");
      // Lists leave out what the token can't reach.
      expect(await client.listTools(alice)).toEqual(["linear.create_issue", "linear.search"]);
      expect(await admin.listTools(alice)).toEqual(["linear.create_issue", "linear.search", "notion.search"]);
      expect((await client.connections.list({ principal: alice })).map((c) => c.connection)).toEqual([
        "linear",
      ]);

      const refused = (await service.connect.audit.list({ limit: 50 })).filter(
        (e) => e.caller === "dwight" && e.connection === "notion",
      );
      expect(refused.map((e) => e.action).sort()).toEqual([
        "connect_url",
        "list_connections",
        "revoke",
        "token",
      ]);
      expect(refused.every((e) => e.decision === "refused" && e.code === "not_granted")).toBe(true);
      expect(refused.find((e) => e.action === "token")).toMatchObject({
        principal: alice,
        tool: "notion.search",
      });
      // Notion is still connected: the refused revoke did nothing.
      expect((await admin.token(request)).token).toBeTruthy();
    });

    it("refuses a missing or unknown token with 401, and the client fails closed", async () => {
      for (const authorization of [
        undefined,
        "Bearer nope",
        `Basic ${DWIGHT_TOKEN}`,
        `Bearer ${hashToken(DWIGHT_TOKEN)}`,
      ]) {
        const response = await fetch(`${base}/v1/token`, {
          method: "POST",
          headers: { "content-type": "application/json", ...(authorization ? { authorization } : {}) },
          body: JSON.stringify(search(alice)),
        });
        expect(response.status).toBe(401);
        expect(await response.json()).toEqual({
          error: "unauthenticated",
          message: "Send a valid service token as a Bearer token.",
        });
      }
      const stranger = createClient({ url: base, token: "oc_wrong" });
      const r = await refusal(stranger.token(search(alice)));
      expect(r.code).toBe("unavailable");
      expect(r.message).toContain("service token");
    });

    it("audits every token request with the caller", async () => {
      const before = Date.now() + clock.offset;
      await client.token(search(alice));
      await refusal(client.token({ connection: "linear", principal: bob, tool: "linear.create_issue" }));
      await admin.token(search(alice));
      const events = (await service.connect.audit.list({ limit: 20 })).filter(
        (e) => e.action === "token" && e.at >= before - 1000,
      );
      expect(events).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ decision: "allowed", principal: alice, caller: "dwight" }),
          expect.objectContaining({
            decision: "refused",
            code: "not_granted",
            principal: bob,
            caller: "dwight",
          }),
          expect.objectContaining({ decision: "allowed", principal: alice, caller: "admin" }),
        ]),
      );
      expect(events.every((e) => e.caller === "dwight" || e.caller === "admin")).toBe(true);
    });
  });

  describe("connections, links and errors", () => {
    it("lists without secrets and revokes at the provider", async () => {
      const gina: Principal = { type: "user", id: "gina" };
      await consent(gina);
      const [row] = await client.connections.list({ principal: gina });
      expect(row).toMatchObject({
        connection: "linear",
        principal: gina,
        status: "active",
        scopes: ["read", "write"],
      });
      expect(await client.connections.revoke("linear", gina)).toEqual({
        deleted: true,
        revokedAtProvider: true,
      });
      expect(await client.connections.list({ principal: gina })).toEqual([]);
      expect(await client.connections.revoke("linear", gina)).toEqual({
        deleted: false,
        revokedAtProvider: false,
      });
      const events = await service.connect.audit.list({ limit: 10 });
      expect(events).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ action: "revoke", principal: gina, caller: "dwight" }),
        ]),
      );
    });

    it("throws the library's bad_request for a return_to on another origin", async () => {
      const error = await client
        .connectUrl({ connection: "linear", principal: alice, returnTo: "https://evil.example.com/" })
        .catch((e: unknown) => e);
      expect(error).toMatchObject({ name: "OpenConnectError", code: "bad_request" });
      expect((error as Error).message).toContain("allowed origin");
    });

    it("puts no secret in any error body", async () => {
      const secrets = [
        DWIGHT_TOKEN,
        ADMIN_TOKEN,
        CLIENT_SECRET,
        "hunter2",
        ...fake.accessTokens.keys(),
        ...fake.refreshTokens.keys(),
      ];
      const bodies: string[] = [];
      const call = async (path: string, init: RequestInit = {}, token = DWIGHT_TOKEN) => {
        const response = await fetch(`${base}${path}`, {
          ...init,
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...init.headers },
        });
        expect(response.ok).toBe(false);
        bodies.push(await response.text());
      };
      const post = (body: unknown) => ({ method: "POST", body: JSON.stringify(body) });
      await call("/v1/token", post({ ...search(bob), tool: "linear.create_issue" }));
      await call("/v1/token", post({ connection: "notion", principal: alice, tool: "notion.search" }));
      await call("/v1/token", post(search({ type: "user", id: "broken" })));
      await call("/v1/token", post(search({ type: "user", id: "zed" })));
      await call("/v1/token", { method: "POST", body: "{not json" });
      await call("/v1/token", post(search(alice)), "oc_wrong");
      await call(
        "/v1/connect-url",
        post({ connection: "linear", principal: alice, returnTo: "https://evil.test" }),
      );
      await call("/v1/connections?principal=nobody");
      await call("/v1/nope");
      expect(bodies).toHaveLength(9);
      for (const body of bodies) for (const secret of secrets) expect(body).not.toContain(secret);
    });
  });

  describe("node entry", () => {
    let child: ChildProcess | undefined;
    afterAll(() => {
      child?.kill("SIGKILL");
    });

    async function freePort(): Promise<number> {
      const probe = createServer();
      await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
      const { port } = probe.address() as { port: number };
      await new Promise((resolve) => probe.close(resolve));
      return port;
    }

    const main = fileURLToPath(new URL("../src/main.ts", import.meta.url));

    function start(env: NodeJS.ProcessEnv): {
      child: ChildProcess;
      output: Promise<{ code: number | null; text: string }>;
    } {
      const proc = spawn(process.execPath, [main], { env: { PATH: process.env.PATH, ...env } });
      let text = "";
      proc.stdout.on("data", (chunk) => {
        text += chunk;
      });
      proc.stderr.on("data", (chunk) => {
        text += chunk;
      });
      return {
        child: proc,
        output: new Promise((resolve) => proc.on("exit", (code) => resolve({ code, text }))),
      };
    }

    async function writeConfig(): Promise<string> {
      const dir = await mkdtemp(join(tmpdir(), "oc-server-"));
      const file = join(dir, "open-connect.json");
      await writeFile(
        file,
        JSON.stringify({
          connections: {
            linear: {
              provider: "linear",
              clientId: CLIENT_ID,
              clientSecret: { $env: "LINEAR_CLIENT_SECRET" },
              overrides: fakeOverrides(fake),
            },
          },
          tools: {
            "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "read" },
          },
          grants: { read: ["group:support"] },
          groups: { "agent:dwight": ["support"] },
          callers: { dwight: { token: { $env: "DWIGHT_TOKEN" }, connections: ["linear"] } },
        }),
      );
      return file;
    }

    it("serves from a JSON config and the environment, and stops on SIGTERM", async () => {
      const port = await freePort();
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      schemas.push(schema);
      const publicUrl = `http://127.0.0.1:${port}`;
      const run = start({
        OPEN_CONNECT_CONFIG: await writeConfig(),
        DATABASE_URL: url,
        OPEN_CONNECT_SCHEMA: schema,
        OPEN_CONNECT_KEY: randomBytes(32).toString("base64"),
        PUBLIC_URL: publicUrl,
        PORT: String(port),
        LINEAR_CLIENT_SECRET: CLIENT_SECRET,
        DWIGHT_TOKEN,
      });
      child = run.child;
      await expect
        .poll(async () => (await fetch(`${publicUrl}/healthz`).catch(() => undefined))?.status, {
          timeout: 15_000,
        })
        .toBe(200);

      const remote = createClient({ url: publicUrl, token: DWIGHT_TOKEN });
      const r = await refusal(
        remote.token({ connection: "linear", principal: dwight, tool: "linear.search" }),
      );
      expect(r.code).toBe("not_connected");
      expect(r.connectUrl).toMatch(new RegExp(`^${publicUrl}/connect/linear\\?session=`));
      // The groups map from JSON feeds the grant check: an agent outside the group is refused first.
      expect(
        (await refusal(remote.token({ connection: "linear", principal: alice, tool: "linear.search" }))).code,
      ).toBe("not_granted");

      run.child.kill("SIGTERM");
      const { code, text } = await run.output;
      expect(code).toBe(0);
      expect(text).toContain(`listening on port ${port}`);
      expect(text).not.toContain(DWIGHT_TOKEN);
    });

    it("refuses to start when a config variable is missing, and names it", async () => {
      const run = start({
        OPEN_CONNECT_CONFIG: await writeConfig(),
        DATABASE_URL: url,
        OPEN_CONNECT_KEY: randomBytes(32).toString("base64"),
        PUBLIC_URL: "http://127.0.0.1:1",
        DWIGHT_TOKEN,
      });
      const { code, text } = await run.output;
      expect(code).toBe(1);
      expect(text).toContain("LINEAR_CLIENT_SECRET");
    });
  });
});
