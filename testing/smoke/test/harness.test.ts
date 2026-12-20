import { request as httpRequest } from "node:http";
import { createServer } from "node:net";
import type { AuditEvent } from "@dholliday3/open-connect-core";
import {
  CLIENT_ID,
  type FakeProvider,
  type Quirks,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { expectEveryToolGetsAToken } from "../src/checks.js";
import {
  forceRefresh,
  interactiveConnect,
  nangoFallback,
  refreshAuditedSince,
  SMOKE_USER,
  type Smoke,
  seedCredential,
  startSmoke,
  toolsPerScope,
} from "../src/harness.js";

const SEEDED = "rt-seeded-for-the-smoke-harness";

let fake: FakeProvider | undefined;
let smoke: Smoke | undefined;
afterEach(async () => {
  await smoke?.close();
  await fake?.close();
  smoke = undefined;
  fake = undefined;
});

/** The smoke harness against the fake provider, so the seeding and refresh path can't rot unnoticed between live runs. */
async function setUp(quirks: Partial<Quirks> = {}): Promise<{ fake: FakeProvider; smoke: Smoke }> {
  // Shaped like Linear: commas in the authorize URL, spaces in the token answer.
  fake = await startFakeProvider({ scopeSeparator: ",", responseScopeSeparator: " ", ...quirks });
  fake.refreshTokens.set(SEEDED, ["read", "write"]);
  smoke = await startSmoke({
    connections: {
      linear: {
        provider: "linear",
        clientId: CLIENT_ID,
        clientSecret: fake.quirks.clientSecret,
        overrides: { token_url: `${fake.url}/token` },
      },
    },
    tools: toolsPerScope("linear", ["read", "write"]),
    // Never touch credentials a live run keeps.
    persist: false,
  });
  await seedCredential(smoke, {
    connection: "linear",
    principal: SMOKE_USER,
    refreshToken: SEEDED,
    scopes: ["read", "write"],
  });
  return { fake, smoke };
}

describe("smoke harness", () => {
  it("records which catalog each connection's provider resolved from", async () => {
    const { smoke } = await setUp();
    expect(smoke.catalogSources).toEqual({ linear: "open-connect" });
  });

  it("seeds a refresh-token-only credential that token() refreshes, and records the rotation", async () => {
    const { fake, smoke } = await setUp();
    const refreshed = await forceRefresh(smoke, {
      connection: "linear",
      principal: SMOKE_USER,
      tool: "linear:read",
    });
    expect(fake.calls.refresh_token).toBe(1);
    expect(refreshed.refreshAudited).toBe(true);
    expect(refreshed.accessTokenChanged).toBe(true);
    expect(refreshed.refreshTokenRotated).toBe(true);
    expect(refreshed.answerHadScopes).toBe(true);
    expect(refreshed.scopesAfter).toEqual(["read", "write"]);
    expect(smoke.redactor.leaks(`seeded ${SEEDED}`)).toBe(true);
    expect(smoke.redactor.leaks(refreshed.result.headers.authorization ?? "")).toBe(true);
    await expectEveryToolGetsAToken(smoke, "linear", SMOKE_USER);
    expect(fake.calls.refresh_token).toBe(1);
  });

  it("reports a refused refresh by code, with no secret in the message", async () => {
    const { fake, smoke } = await setUp();
    fake.quirks.rejectRefresh = true;
    fake.quirks.errorBodyEcho = `echoed ${SEEDED}`;
    const error = await forceRefresh(smoke, {
      connection: "linear",
      principal: SMOKE_USER,
      tool: "linear:read",
    }).then(
      () => undefined,
      (thrown: unknown) => thrown as Error,
    );
    expect(error?.message).toMatch(/^token\(\) for linear:read: reconsent_required: /);
    expect(smoke.redactor.leaks(error?.message ?? "")).toBe(false);
    expect(error?.message).not.toContain("echoed");
  });

  it("says when the refresh answer had no scope, and leaves the stored scopes as they were", async () => {
    const { smoke } = await setUp({ omitScope: true });
    const refreshed = await forceRefresh(smoke, {
      connection: "linear",
      principal: SMOKE_USER,
      tool: "linear:read",
    });
    expect(refreshed.answerHadScopes).toBe(false);
    expect(refreshed.scopesAfter).toEqual(["read", "write"]);
    expect((await smoke.storage.getCredential("linear", SMOKE_USER))?.scopes).toEqual(["read", "write"]);
  });
});

describe("OPEN_CONNECT_NANGO_FALLBACK", () => {
  it("refuses anything but true or false, like the server", () => {
    for (const raw of ["0", "no", "False", "off"]) {
      expect(() => nangoFallback(raw), raw).toThrow(/must be "true" or "false"/);
    }
  });

  it("defaults to on, and reads true and false", () => {
    expect(nangoFallback(undefined)).toBe(true);
    expect(nangoFallback("")).toBe(true);
    expect(nangoFallback("true")).toBe(true);
    expect(nangoFallback("false")).toBe(false);
  });
});

describe("refreshAuditedSince", () => {
  const allowed: AuditEvent = {
    at: 2000,
    action: "refresh",
    decision: "allowed",
    connection: "linear",
    principal: SMOKE_USER,
  };
  const check = (event: AuditEvent) =>
    refreshAuditedSince([event], { connection: "linear", principal: SMOKE_USER, since: 1000 });

  it("counts only an allowed refresh of this connection and principal made since the call began", () => {
    expect(check(allowed)).toBe(true);
    expect(check({ ...allowed, at: 999 })).toBe(false);
    expect(check({ ...allowed, principal: { type: "user", id: "someone-else" } })).toBe(false);
    expect(check({ ...allowed, decision: "refused" })).toBe(false);
    expect(check({ ...allowed, connection: "google" })).toBe(false);
  });
});

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

/** A GET with a chosen Host header, which fetch won't send. */
function get(port: number, path: string, host: string): Promise<{ status: number; location?: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, headers: { host } }, (res) => {
      res.resume();
      resolve({
        status: res.statusCode ?? 0,
        ...(res.headers.location ? { location: res.headers.location } : {}),
      });
    });
    req.on("error", reject);
    req.end();
  });
}

async function listening(port: number): Promise<void> {
  for (let i = 0; i < 100; i++) {
    if (
      await get(port, "/nothing", `localhost:${port}`).then(
        () => true,
        () => false,
      )
    )
      return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("the interactive server never started");
}

/** A cookie jar over fetch, enough for open-connect's connect routes. */
function browser() {
  const cookies = new Map<string, string>();
  return async (url: string, init: RequestInit = {}): Promise<Response> => {
    const headers = new Headers(init.headers);
    if (cookies.size) headers.set("cookie", [...cookies].map(([k, v]) => `${k}=${v}`).join("; "));
    const response = await fetch(url, { ...init, headers, redirect: "manual" });
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(";")[0] ?? "";
      cookies.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
    }
    return response;
  };
}

const unescapeHtml = (value: string) =>
  value.replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)));

describe("interactive connect", () => {
  async function interactive(): Promise<{ fake: FakeProvider; smoke: Smoke; port: number }> {
    const port = await freePort();
    // Linear's pinned catalog entry disables PKCE.
    fake = await startFakeProvider({ scopeSeparator: ",", responseScopeSeparator: " ", pkce: false });
    smoke = await startSmoke({
      connections: {
        linear: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: fake.quirks.clientSecret,
          scopes: ["read", "write"],
          overrides: { authorization_url: `${fake.url}/authorize`, token_url: `${fake.url}/token` },
        },
      },
      tools: toolsPerScope("linear", ["read", "write"]),
      persist: false,
      port,
    });
    return { fake, smoke, port };
  }

  it("refuses /start from any host but localhost, and /done until a credential is saved", async () => {
    const { fake, smoke, port } = await interactive();
    let settled = false;
    const run = interactiveConnect(smoke, "linear", SMOKE_USER, { timeoutMs: 20_000 }).finally(() => {
      settled = true;
    });
    await listening(port);
    expect((await get(port, "/start", "smoke.tunnel.example")).status).toBe(403);
    expect((await get(port, "/start", `rebound.example:${port}`)).status).toBe(403);
    expect((await get(port, "/done", `localhost:${port}`)).status).toBe(409);
    expect(settled).toBe(false);

    const started = await get(port, "/start", `localhost:${port}`);
    expect(started.status).toBe(303);
    const open = browser();
    const shown = await open(started.location ?? "");
    const html = await shown.text();
    const action = unescapeHtml(/<form method="post" action="([^"]+)"/.exec(html)?.[1] ?? "");
    const session = unescapeHtml(/name="session" value="([^"]+)"/.exec(html)?.[1] ?? "");
    const forward = await (
      await open(new URL(action, started.location).toString(), {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ session }).toString(),
      })
    ).text();
    const authorize = unescapeHtml(/http-equiv="refresh" content="0;url=([^"]+)"/.exec(forward)?.[1] ?? "");
    const back = await open(await fake.approve(authorize));
    expect(back.status).toBe(303);
    const done = await open(new URL(back.headers.get("location") ?? "", started.location).toString());
    expect(done.status).toBe(200);
    await run;
    expect((await smoke.storage.getCredential("linear", SMOKE_USER))?.scopes).toEqual(["read", "write"]);
  });

  it("ends the run with the error when /start fails, instead of waiting out the timeout", async () => {
    const { smoke, port } = await interactive();
    const run = interactiveConnect(smoke, "not-configured", SMOKE_USER, { timeoutMs: 20_000 });
    const failed = run.then(
      () => undefined,
      (error: unknown) => error as Error,
    );
    await listening(port);
    expect((await get(port, "/start", `127.0.0.1:${port}`)).status).toBe(500);
    expect((await failed)?.message).toMatch(/^Interactive connect for not-configured failed: \/start: /);
  });
});

describe.skipIf(!process.env.OPEN_CONNECT_TEST_DATABASE_URL)("startSmoke with Postgres", () => {
  it("drops its throwaway schema when setup fails after the migration", async () => {
    const pool = new pg.Pool({ connectionString: process.env.OPEN_CONNECT_TEST_DATABASE_URL, max: 1 });
    const schemas = async () =>
      (
        await pool.query<{ name: string }>(
          "SELECT nspname AS name FROM pg_namespace WHERE nspname LIKE 'oc\\_smoke\\_%'",
        )
      ).rows.map((row) => row.name);
    try {
      const before = await schemas();
      const failed = await startSmoke({
        // A tool on an undefined connection makes openConnect() throw after migrate() made the schema.
        connections: {},
        tools: { orphan: { connection: "missing", token: "user", capability: "smoke" } },
        persist: false,
      }).then(
        async (started) => {
          await started.close();
          return undefined;
        },
        (error: unknown) => error as Error,
      );
      expect(failed?.message).toMatch(/connection "missing", which isn't defined/);
      expect((await schemas()).filter((name) => !before.includes(name))).toEqual([]);
    } finally {
      await pool.end();
    }
  });
});
