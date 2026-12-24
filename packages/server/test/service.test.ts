import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { Agent, get } from "node:http";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { memoryStorage, type Principal, type ProviderOverrides, Refusal } from "@dholliday3/open-connect";
import { createClient, type OpenConnectClient } from "@dholliday3/open-connect/client";
import { migrate, postgresStorage } from "@dholliday3/open-connect/postgres";
import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeGitHub,
  type FakeProvider,
  GITHUB_APP_ID,
  startFakeGitHub,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { serve } from "@hono/node-server";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkConfig, withCatalogEnv } from "../src/config.ts";
import {
  callerTable,
  createService,
  hashToken,
  MIN_TOKEN_LENGTH,
  newToken,
  type Service,
} from "../src/index.ts";
import { jsonBodyLimit } from "../src/limits.ts";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
// When url is a pooler: Postgres itself, to terminate the service's own backends.
const directUrl = process.env.OPEN_CONNECT_TEST_DIRECT_URL ?? url;
const alice: Principal = { type: "user", id: "alice" };
const bob: Principal = { type: "user", id: "bob" };
const triageBot: Principal = { type: "agent", id: "triage-bot" };

const TRIAGE_BOT_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
const ADMIN_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
const DB_SECRET = "postgres://admin:hunter2@db:5432/app";
const WEBHOOK_SECRET = "https://hooks.example.com/services/T1/B1/xoxsecretwebhook";
const SHARED: Principal = { type: "app", id: "app" };

describe("service token config", () => {
  it("refuses a plain token shorter than new-token makes, without echoing it", () => {
    expect(MIN_TOKEN_LENGTH).toBe(newToken().length);
    const short = () =>
      callerTable({ ci: { token: "oc_ci_smoke", connections: ["linear"] } }, { linear: {} });
    expect(short).toThrow(`shorter than ${MIN_TOKEN_LENGTH} characters`);
    expect(short).not.toThrow("oc_ci_smoke");
    expect(() =>
      callerTable({ ci: { token: newToken(), connections: ["linear"] } }, { linear: {} }),
    ).not.toThrow();
  });
});

describe("catalog config", () => {
  const base = { connections: {}, callers: { ci: { token: "x", connections: [], connectors: true } } };

  it("takes nangoFallback from the config or OPEN_CONNECT_NANGO_FALLBACK, and nothing else", () => {
    expect(() => checkConfig({ ...base, catalog: { nangoFallback: "no" } })).toThrow(/"catalog" must be/);
    expect(() => checkConfig({ ...base, catalog: { other: true } })).toThrow(/"catalog" must be/);
    const config = checkConfig({ ...base, catalog: { nangoFallback: true } });
    expect(withCatalogEnv(config, { OPEN_CONNECT_NANGO_FALLBACK: "false" }).catalog).toEqual({
      nangoFallback: false,
    });
    expect(withCatalogEnv(config, {}).catalog).toEqual({ nangoFallback: true });
    expect(() => withCatalogEnv(config, { OPEN_CONNECT_NANGO_FALLBACK: "off" })).toThrow(/"true" or "false"/);
  });

  it("refuses a Nango-only provider at startup when the fallback is off", () => {
    const options = {
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: "https://oc.example.com",
      connections: {
        metabase: { provider: "metabase", connectionConfig: { hostname: "metabase.acme.com" } },
      },
      callers: { ci: { token: newToken(), connections: ["metabase"] } },
    };
    expect(() => createService({ ...options, catalog: { nangoFallback: false } })).toThrow(
      /nangoFallback is off/,
    );
    expect(() => createService(options)).not.toThrow();
  });
});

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

describe("GitHub narrowing, baseUrl and metadata through the client and the service", () => {
  // The hub id in HubSpot's own example token response ("Manage OAuth tokens", API version 2026-03).
  const HUB_ID = 1234567;
  const TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
  let github: FakeGitHub;
  let hubspot: FakeProvider;
  let service: Service;
  let client: OpenConnectClient;

  beforeAll(async () => {
    github = await startFakeGitHub({
      installations: [
        {
          id: 1001,
          account: { login: "acme", type: "Organization" },
          permissions: { issues: "write", contents: "write", metadata: "read" },
          repositories: [{ id: 1, name: "web" }],
          repository_selection: "selected",
        },
      ],
    });
    // The hubspot entry turns PKCE off (HubSpot doesn't document it for a client with a secret).
    hubspot = await startFakeProvider({ hubId: HUB_ID, pkce: false });
    service = createService({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: "https://connect.example.com",
      connections: {
        github: {
          provider: "github-app",
          appId: GITHUB_APP_ID,
          privateKey: github.privateKey,
          overrides: { proxy: { base_url: github.url } },
        },
        hubspot: {
          provider: "hubspot",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          overrides: { authorization_url: `${hubspot.url}/authorize`, token_url: `${hubspot.url}/token` },
        },
      },
      tools: {
        "gh.issues.write": {
          connection: "github",
          token: "app",
          permissions: { issues: "write" },
          capability: "gh",
        },
        "hubspot.contacts.read": {
          connection: "hubspot",
          scopes: ["crm.objects.contacts.read"],
          token: "user",
          capability: "crm",
        },
      },
      grants: { gh: ["user:alice"], crm: ["user:alice"] },
      callers: { app: { token: TOKEN, connections: ["github", "hubspot"] } },
    });
    client = createClient({
      url: "https://connect.example.com",
      token: TOKEN,
      fetch: (input, init) => service.fetch(new Request(input, init)),
    });
    const { connect } = service;
    await connect.github.linkInstallation({
      connection: "github",
      principal: SHARED,
      installation: { org: "acme" },
    });
    const link = await connect.connectUrl({ connection: "hubspot", principal: alice });
    const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(await hubspot.approve(begun.url));
    await connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
  });

  afterAll(async () => {
    await github?.close();
    await hubspot?.close();
  });

  it("sends narrowed permissions on to GitHub's installation token request", async () => {
    const result = await client.token({
      connection: "github",
      principal: alice,
      tool: "gh.issues.write",
      repositories: ["web"],
      permissions: { issues: "read" },
    });
    expect(github.tokens.get(result.token)?.permissions).toEqual({ issues: "read", metadata: "read" });
  });

  it("refuses permissions beyond the tool's declared ones with not_granted, and mints nothing", async () => {
    const before = github.calls.accessTokens;
    const beyond: Record<string, "read" | "write" | "admin">[] = [{ issues: "admin" }, { contents: "write" }];
    for (const permissions of beyond) {
      const r = await refusal(
        client.token({
          connection: "github",
          principal: alice,
          tool: "gh.issues.write",
          repositories: ["web"],
          permissions,
        }),
      );
      expect(r.code).toBe("not_granted");
    }
    expect(github.calls.accessTokens).toBe(before);
  });

  it("returns baseUrl and the allowlisted metadata", async () => {
    const result = await client.token({
      connection: "hubspot",
      principal: alice,
      tool: "hubspot.contacts.read",
    });
    expect(result.baseUrl).toBe("https://api.hubapi.com");
    expect(result.metadata).toEqual({ portalId: HUB_ID });
  });
});

describe.skipIf(!url)("service and client (PLAN M8)", () => {
  const pools: pg.Pool[] = [];
  const schemas: string[] = [];
  const errors: Error[] = [];
  const clock = { offset: 0 };
  let fake: FakeProvider;
  let service: Service;
  let config: Parameters<typeof jsonBodyLimit>[0];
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

    config = {
      connections: {
        linear: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          scopes: ["read"],
          // Like Slack: a secret the provider returns beside the token, kept as metadata.
          overrides: { ...fakeOverrides(fake), token_response_metadata: ["incoming_webhook.url"] },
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
    };
    service = createService({
      ...config,
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: base,
      storage: postgresStorage(pool, { schema }),
      grants: {
        "linear:read": ["user:alice", "user:bob", "user:erin", "user:frank", "group:support"],
        "linear:write": ["user:alice", "user:carol"],
        "notion:read": ["user:alice"],
      },
      groups: (principal) => {
        if (principal.id === "broken") throw new Error(`directory down at ${DB_SECRET}`);
        return principal.id === "triage-bot" ? ["support"] : [];
      },
      allowedReturnOrigins: ["https://app.example.com"],
      callers: {
        "triage-bot": { token: TRIAGE_BOT_TOKEN, connections: ["linear"] },
        admin: {
          tokenSha256: hashToken(ADMIN_TOKEN),
          connections: ["linear", "notion"],
          refusalLinks: true,
          manageShared: true,
        },
      },
      now: () => new Date(Date.now() + clock.offset),
      onError: (error) => errors.push(error),
    });
    handle = service.fetch;
    client = createClient({ url: base, token: TRIAGE_BOT_TOKEN });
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

  const allAudit = () => service.connect.audit.list({ limit: 1_000_000 });
  const auditCount = async () => (await allAudit()).length;
  /** The audit events written since the log held `count`, newest first. */
  async function auditSince(count: number) {
    const all = await allAudit();
    return all.slice(0, all.length - count);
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

    it("missing_scope: names the scopes; only a caller with refusalLinks gets a link to reconnect", async () => {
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
      expect(r.connectUrl).toBeUndefined();
      const linked = await refusal(
        admin.token({ connection: "linear", principal: carol, tool: "linear.create_issue" }),
      );
      expect(linked.code).toBe("missing_scope");
      expect(linked.connectUrl).toMatch(new RegExp(`^${base}/connect/linear\\?session=`));
    });

    it("not_connected: no link by default; a refusalLinks caller's link connects, audited with it", async () => {
      const dana: Principal = { type: "user", id: "dana" };
      const before = await auditCount();
      const r = await refusal(
        client.token({ connection: "linear", principal: triageBot, tool: "linear.search" }),
      );
      expect(r.code).toBe("not_connected");
      expect(r.connectUrl).toBeUndefined();
      const linked = await refusal(
        admin.token({ connection: "linear", principal: triageBot, tool: "linear.search" }),
      );
      expect(linked.connectUrl).toMatch(new RegExp(`^${base}/connect/linear\\?session=`));
      const links = (await auditSince(before)).filter((e) => e.action === "connect_url");
      expect(links).toEqual([
        expect.objectContaining({
          decision: "allowed",
          connection: "linear",
          principal: triageBot,
          caller: "admin",
        }),
      ]);
      const done = await openLink(linked.connectUrl!);
      expect(done.status).toBe(200);
      expect(await done.text()).toContain("linear is connected");
      expect((await client.token(search(triageBot))).token).toBeTruthy();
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
        expect(r.connectUrl).toBeUndefined();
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
        token: TRIAGE_BOT_TOKEN,
        fetch: (input, init) => {
          calls.push(String(input));
          return fetch(input, init);
        },
      });
      const r = await refusal(down.token(search(alice)));
      expect(r.code).toBe("unavailable");
      expect(r.message).not.toContain(TRIAGE_BOT_TOKEN);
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
        (e) => e.caller === "triage-bot" && e.connection === "notion",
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
        `Basic ${TRIAGE_BOT_TOKEN}`,
        `Bearer ${hashToken(TRIAGE_BOT_TOKEN)}`,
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
          expect.objectContaining({ decision: "allowed", principal: alice, caller: "triage-bot" }),
          expect.objectContaining({
            decision: "refused",
            code: "not_granted",
            principal: bob,
            caller: "triage-bot",
          }),
          expect.objectContaining({ decision: "allowed", principal: alice, caller: "admin" }),
        ]),
      );
      expect(events.every((e) => e.caller === "triage-bot" || e.caller === "admin")).toBe(true);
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
          expect.objectContaining({ action: "revoke", principal: gina, caller: "triage-bot" }),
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
        TRIAGE_BOT_TOKEN,
        ADMIN_TOKEN,
        CLIENT_SECRET,
        "hunter2",
        ...fake.accessTokens.keys(),
        ...fake.refreshTokens.keys(),
      ];
      const bodies: string[] = [];
      const call = async (path: string, init: RequestInit = {}, token = TRIAGE_BOT_TOKEN) => {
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

  describe("secrets, the shared credential and request limits", () => {
    const post = (path: string, body: BodyInit, token = TRIAGE_BOT_TOKEN, type = "application/json") =>
      fetch(`${base}${path}`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": type, origin: base },
        body,
        ...(body instanceof ReadableStream ? { duplex: "half" } : {}),
      } as RequestInit);

    it("lists connections without provider metadata, which can hold a secret", async () => {
      const hank: Principal = { type: "user", id: "hank" };
      fake.quirks.extraTokenFields = { incoming_webhook: { url: WEBHOOK_SECRET, channel: "#general" } };
      try {
        await consent(hank);
      } finally {
        fake.quirks.extraTokenFields = undefined;
      }
      // The engine seals it (M7), so even the library's own listing doesn't carry it.
      const [stored] = await service.connect.connections.list({ principal: hank });
      expect(stored?.status).toBe("active");
      expect(JSON.stringify(stored)).not.toContain(WEBHOOK_SECRET);

      const response = await fetch(`${base}/v1/connections?principal=user:hank`, {
        headers: { authorization: `Bearer ${TRIAGE_BOT_TOKEN}` },
      });
      const text = await response.text();
      expect(response.status).toBe(200);
      expect(text).not.toContain(WEBHOOK_SECRET);
      expect(text).not.toContain("metadata");
      const [row] = await client.connections.list({ principal: hank });
      expect(row).toMatchObject({ connection: "linear", principal: hank, status: "active" });
      expect(row).not.toHaveProperty("metadata");
    });

    it("refuses a link or revoke for the shared credential without manageShared, and audits it", async () => {
      const before = await auditCount();
      const link = await refusal(client.connectUrl({ connection: "linear", principal: SHARED }));
      expect(link.code).toBe("not_granted");
      expect(link.message).toContain("manageShared");
      expect((await refusal(client.connections.revoke("linear", SHARED))).code).toBe("not_granted");
      expect((await auditSince(before)).map((e) => [e.action, e.decision, e.caller, e.principal])).toEqual([
        ["revoke", "refused", "triage-bot", SHARED],
        ["connect_url", "refused", "triage-bot", SHARED],
      ]);
      expect(await admin.connectUrl({ connection: "linear", principal: SHARED })).toMatch(/session=/);
      expect(await admin.connections.revoke("linear", SHARED)).toEqual({
        deleted: false,
        revokedAtProvider: false,
      });
    });

    it("checks scope before the principal: an out-of-scope revoke with no principal is 403 and audited", async () => {
      const before = await auditCount();
      const response = await fetch(`${base}/v1/connections/notion`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${TRIAGE_BOT_TOKEN}` },
      });
      expect(response.status).toBe(403);
      expect(await auditSince(before)).toEqual([
        expect.objectContaining({
          action: "revoke",
          decision: "refused",
          connection: "notion",
          caller: "triage-bot",
        }),
      ]);
    });

    it("answers 400 to /v1/tools/list with an invalid principal", async () => {
      for (const principal of [undefined, { type: "robot", id: "x" }, { type: "user", id: "" }]) {
        const response = await post("/v1/tools/list", JSON.stringify({ principal }));
        expect(response.status).toBe(400);
        expect(await response.json()).toMatchObject({ error: "bad_request" });
      }
    });

    it("answers 413 to a body over the derived limit, and accepts the largest legitimate one", async () => {
      const limit = jsonBodyLimit(config, service.connect);
      const largest = {
        connection: "linear",
        principal: { type: "user", id: '"'.repeat(255) },
        tool: "linear.create_issue",
        repositories: Array.from({ length: 500 }, () => "r".repeat(100)),
      };
      const fits = await post("/v1/token", JSON.stringify(largest));
      expect(fits.status).toBe(403);
      expect(await fits.json()).toMatchObject({ code: "not_granted" });
      const link = await post(
        "/v1/connect-url",
        JSON.stringify({
          connection: "linear",
          principal: { type: "user", id: "i".repeat(255) },
          returnTo: `https://app.example.com/${"p".repeat(8000 - "https://app.example.com/".length)}`,
          scopes: ["read", "write"],
        }),
      );
      expect(link.status).toBe(200);

      const over = await post("/v1/token", JSON.stringify({ ...largest, pad: "x".repeat(limit) }));
      expect(over.status).toBe(413);
      expect(await over.json()).toMatchObject({ error: "payload_too_large" });
      // Before authentication too, and with no content-length (a streamed body).
      const chunk = new TextEncoder().encode("x".repeat(64 * 1024));
      let sent = 0;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (sent > 4 * 1024 * 1024) return controller.close();
          sent += chunk.length;
          controller.enqueue(chunk);
        },
      });
      const form = await post("/connect/linear", stream, "", "application/x-www-form-urlencoded");
      expect(form.status).toBe(413);
      const unauthenticated = await post("/v1/token", "x".repeat(limit + 1), "nope");
      expect(unauthenticated.status).toBe(413);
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
            // Its tokens are minted on demand, so a call reaches the provider with nothing connected.
            billing: {
              provider: "linear",
              clientId: CLIENT_ID,
              clientSecret: { $env: "LINEAR_CLIENT_SECRET" },
              overrides: { ...fakeOverrides(fake), auth_mode: "OAUTH2_CC" },
            },
          },
          tools: {
            "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "read" },
            "billing.read": { connection: "billing", token: "app", capability: "read" },
          },
          grants: { read: ["group:support"] },
          groups: { "agent:triage-bot": ["support"] },
          callers: {
            "triage-bot": { token: { $env: "TRIAGE_BOT_TOKEN" }, connections: ["linear", "billing"] },
          },
        }),
      );
      return file;
    }

    async function startServing(databaseUrl = url!) {
      const port = await freePort();
      const schema = `oc_test_${randomBytes(6).toString("hex")}`;
      schemas.push(schema);
      const publicUrl = `http://127.0.0.1:${port}`;
      const run = start({
        OPEN_CONNECT_CONFIG: await writeConfig(),
        DATABASE_URL: databaseUrl,
        OPEN_CONNECT_SCHEMA: schema,
        OPEN_CONNECT_KEY: randomBytes(32).toString("base64"),
        PUBLIC_URL: publicUrl,
        PORT: String(port),
        LINEAR_CLIENT_SECRET: CLIENT_SECRET,
        TRIAGE_BOT_TOKEN,
      });
      child = run.child;
      await expect
        .poll(async () => (await fetch(`${publicUrl}/healthz`).catch(() => undefined))?.status, {
          timeout: 15_000,
        })
        .toBe(200);
      return { ...run, port, schema, remote: createClient({ url: publicUrl, token: TRIAGE_BOT_TOKEN }) };
    }

    it("prune-audit keeps the config's days, --days wins over it, and it needs one of them", async () => {
      const { schema, ...run } = await startServing();
      run.child.kill("SIGTERM");
      await run.output;
      const [db] = pools;
      const count = async () =>
        Number((await db!.query(`SELECT count(*) FROM "${schema}".audit_events`)).rows[0].count);
      await db!.query(
        `INSERT INTO "${schema}".audit_events (at, action, decision)
         SELECT now() - make_interval(days => d), 'token', 'allowed' FROM unnest(ARRAY[1, 31, 91]) d`,
      );
      const file = await writeConfig();
      const prune = async (config: string, ...args: string[]) => {
        const env = {
          PATH: process.env.PATH,
          DATABASE_URL: url!,
          OPEN_CONNECT_SCHEMA: schema,
          LINEAR_CLIENT_SECRET: CLIENT_SECRET,
          TRIAGE_BOT_TOKEN,
        };
        const proc = spawn(process.execPath, [main, "prune-audit", "--config", config, ...args], { env });
        let text = "";
        for (const stream of [proc.stdout, proc.stderr]) stream.on("data", (chunk) => (text += chunk));
        const code = await new Promise((resolve) => proc.on("exit", resolve));
        return { code, text };
      };
      const unset = await prune(file);
      expect(unset.code).toBe(1);
      expect(unset.text).toContain("Say how many days of audit events to keep");
      expect(await count()).toBe(3);

      const config = JSON.parse(await readFile(file, "utf8"));
      await writeFile(file, JSON.stringify({ ...config, audit: { retentionDays: 90 } }));
      expect(await prune(file)).toEqual({
        code: 0,
        text: `Deleted 1 audit events older than 90 days from ${schema}.\n`,
      });
      expect((await prune(file, "--days", "30")).text).toContain("Deleted 1 audit events older than 30 days");
      expect(await count()).toBe(1);
    });

    it("serves from a JSON config and the environment, and stops on SIGTERM", async () => {
      const { remote, port, ...run } = await startServing();
      const r = await refusal(
        remote.token({ connection: "linear", principal: triageBot, tool: "linear.search" }),
      );
      expect(r.code).toBe("not_connected");
      // A caller from JSON without refusalLinks gets no bearer link in a refusal.
      expect(r.connectUrl).toBeUndefined();
      // The groups map from JSON feeds the grant check: an agent outside the group is refused first.
      expect(
        (await refusal(remote.token({ connection: "linear", principal: alice, tool: "linear.search" }))).code,
      ).toBe("not_granted");

      run.child.kill("SIGTERM");
      const { code, text } = await run.output;
      expect(code).toBe(0);
      expect(text).toContain(`listening on port ${port}`);
      expect(text).not.toContain(TRIAGE_BOT_TOKEN);
    });

    it("keeps serving when its idle connections drop, and finishes and stores a call in flight on SIGTERM", async () => {
      const name = `oc_test_${randomBytes(6).toString("hex")}`;
      const named = new URL(directUrl!);
      named.searchParams.set("application_name", name);
      const { remote, schema, ...run } = await startServing(named.href);
      const [db] = pools;
      const dropped = await db!.query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1",
        [name],
      );
      expect(dropped.rowCount).toBeGreaterThan(0);
      // A call made before the service has noticed may still fail; the ones after it must not.
      const usable = () => remote.listTools(triageBot).catch(() => []);
      await expect.poll(usable, { interval: 20, timeout: 10_000 }).toEqual(["billing.read"]);

      fake.quirks.onTokenRequest = async () => {
        run.child.kill("SIGTERM");
        await new Promise((resolve) => setTimeout(resolve, 200));
      };
      try {
        const answer = await remote.token({
          connection: "billing",
          principal: triageBot,
          tool: "billing.read",
        });
        expect(answer.token).toBeTruthy();
      } finally {
        delete fake.quirks.onTokenRequest;
      }
      expect((await run.output).code).toBe(0);
      expect((await db!.query(`SELECT connection FROM "${schema}".credentials`)).rows).toEqual([
        { connection: "billing" },
      ]);
    });

    it("exits on SIGTERM though a client keeps its connection busy and another holds one open", async () => {
      const { port, remote, ...run } = await startServing();
      const silent = connect(port, "127.0.0.1").on("error", () => undefined);
      await once(silent, "connect");
      let stopped = false;
      const agent = new Agent({ keepAlive: true, maxSockets: 1 });
      const call = () =>
        new Promise<void>((resolve, reject) => {
          get({ port, host: "127.0.0.1", path: "/healthz", agent }, (response) =>
            response.resume().on("end", resolve),
          ).on("error", reject);
        });
      const busy = (async () => {
        while (!stopped) await call();
      })().catch(() => undefined);
      await remote.listTools(triageBot);
      run.child.kill("SIGTERM");
      const code = await Promise.race([
        run.output.then((output) => output.code),
        new Promise((resolve) => setTimeout(resolve, 5_000, "still running")),
      ]);
      stopped = true;
      run.child.kill("SIGKILL");
      await busy;
      silent.destroy();
      agent.destroy();
      expect(code).toBe(0);
    });

    it("refuses to start when a config variable is missing, and names it", async () => {
      const run = start({
        OPEN_CONNECT_CONFIG: await writeConfig(),
        DATABASE_URL: url,
        OPEN_CONNECT_KEY: randomBytes(32).toString("base64"),
        PUBLIC_URL: "http://127.0.0.1:1",
        TRIAGE_BOT_TOKEN,
      });
      const { code, text } = await run.output;
      expect(code).toBe(1);
      expect(text).toContain("LINEAR_CLIENT_SECRET");
    });
  });
});
