import {
  type FakeMcpServer,
  type McpQuirks,
  startFakeMcpServer,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createEngine } from "../src/engine.js";
import { Refusal } from "../src/errors.js";
import { createGuardedFetch } from "../src/net.js";
import { rotateKeys } from "../src/rotate.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { ConnectionDefinition, EncryptionKeys, OpenConnectOptions, Principal } from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

const BASE = "https://app.example.com/connect";
const CLIENT_DOC = "https://app.example.com/oauth/client.json";

const servers: FakeMcpServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

async function mcpServer(quirks: Partial<McpQuirks> = {}): Promise<FakeMcpServer> {
  const server = await startFakeMcpServer(quirks);
  servers.push(server);
  return server;
}

function linear(server: FakeMcpServer, extra: Partial<ConnectionDefinition> = {}): ConnectionDefinition {
  return { provider: "linear-mcp", overrides: { mcp_server_url: server.serverUrl }, ...extra };
}

interface Setup {
  engine: ReturnType<typeof createEngine>;
  storage: Storage;
  clock: { now: number };
  errors: Error[];
}

function setup(
  connections: Record<string, ConnectionDefinition>,
  extra: Partial<OpenConnectOptions> & { keys?: EncryptionKeys } = {},
): Setup {
  const storage = extra.storage ?? memoryStorage();
  const clock = { now: Date.now() };
  const errors: Error[] = [];
  const engine = createEngine({
    storage,
    encryptionKeys: extra.keys ?? { current: "k1", keys: { k1: key() } },
    baseUrl: BASE,
    connections,
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
    ...extra,
  });
  return { engine, storage, clock, errors };
}

async function begin(s: Setup, principal: Principal = alice, connection = "linear") {
  const link = await s.engine.connectUrl({ connection, principal });
  const session = new URL(link).searchParams.get("session")!;
  const begun = await s.engine.beginConnect(session);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  return { session, begun };
}

async function connect(s: Setup, server: FakeMcpServer, principal: Principal = alice, connection = "linear") {
  const { begun } = await begin(s, principal, connection);
  const callback = new URL(await server.approve(begun.url));
  return s.engine.finishConnect(callback.searchParams, begun.browserNonce);
}

async function call(server: FakeMcpServer, token: string): Promise<number> {
  return (await fetch(server.serverUrl, { headers: { authorization: `Bearer ${token}` } })).status;
}

describe("MCP discovery refusals", () => {
  const cases: [string, Partial<McpQuirks>, RegExp][] = [
    ["no protected-resource metadata", { noResourceMetadata: true }, /protected-resource metadata/],
    [
      "a resource that doesn't cover the server URL",
      { resource: "https://elsewhere.example/mcp" },
      /doesn't cover/,
    ],
    ["server metadata for another issuer", { issuer: "https://issuer.example" }, /must match/],
    ["no code_challenge_methods_supported", { codeChallengeMethods: null }, /PKCE with S256/],
    ["only plain PKCE", { codeChallengeMethods: ["plain"] }, /PKCE with S256/],
    ["no code response type", { responseTypes: ["token"] }, /authorization code response type/],
    [
      "an authorization server on plain http",
      { authorizationServer: "http://as.example.com" },
      /isn't https/,
    ],
    [
      "no registration and no client ID metadata document",
      { registration: false },
      /no dynamic client registration/,
    ],
  ];
  it.each(cases)("refuses %s, registers nothing and keeps the link", async (_name, quirks, message) => {
    const server = await mcpServer(quirks);
    const s = setup({ linear: linear(server) });
    const link = await s.engine.connectUrl({ connection: "linear", principal: alice });
    const session = new URL(link).searchParams.get("session")!;
    const refused = await s.engine.beginConnect(session).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).code).toBe("provider_error");
    expect((refused as Refusal).message).toMatch(message);
    expect(server.calls.register).toBe(0);
    expect(await s.storage.listRegistrations()).toEqual([]);
    // The link was put back, so the person can try again once the server is fixed.
    await expect(s.engine.beginConnect(session)).rejects.toThrow(message);
  });
});

describe("MCP refusal messages", () => {
  const cases: [string, Partial<McpQuirks>][] = [
    ["issuer", { issuer: "https://issuer.example/PLANTED-text" }],
    ["resource", { resource: "https://elsewhere.example/PLANTED-text" }],
    ["authorization server", { authorizationServer: "http://PLANTED-text.example" }],
  ];
  it.each(cases)("never repeat the server's %s", async (_name, quirks) => {
    const server = await mcpServer(quirks);
    const s = setup({ linear: linear(server) });
    const refused = (await begin(s).catch((e: unknown) => e)) as Refusal;
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused.message.toLowerCase()).not.toContain("planted");
  });
});

describe("MCP authorization responses (RFC 9207)", () => {
  it("accepts an iss that names the issuer", async () => {
    const server = await mcpServer({ issParameter: true });
    const s = setup({ linear: linear(server) });
    const { begun } = await begin(s);
    const callback = new URL(await server.approve(begun.url));
    expect(callback.searchParams.get("iss")).toBe(server.url);
    await s.engine.finishConnect(callback.searchParams, begun.browserNonce);
    expect(server.calls.authorization_code).toBe(1);
  });

  const cases: [string, boolean, (params: URLSearchParams) => void][] = [
    ["a missing iss when the server promises one", true, (p) => p.delete("iss")],
    ["an iss for another issuer", true, (p) => p.set("iss", "https://attacker.example")],
    [
      "an iss the server never promised that doesn't match",
      false,
      (p) => p.set("iss", "https://attacker.example"),
    ],
  ];
  it.each(cases)("refuses %s and exchanges no code", async (_name, issParameter, tamper) => {
    const server = await mcpServer({ issParameter });
    const s = setup({ linear: linear(server) });
    const { begun } = await begin(s);
    const callback = new URL(await server.approve(begun.url));
    tamper(callback.searchParams);
    const refused = await s.engine
      .finishConnect(callback.searchParams, begun.browserNonce)
      .catch((e: unknown) => e);
    expect((refused as { code?: string }).code).toBe("flow_error");
    expect(String((refused as Error).message)).toMatch(/didn't come from the authorization server/);
    expect(server.calls.authorization_code).toBe(0);
    expect(await s.storage.getCredential("linear", alice)).toBeNull();
  });
});

describe("MCP credentials and the current config", () => {
  it("asks for reconsent, without refreshing, when the connection now names another MCP server", async () => {
    const one = await mcpServer();
    const two = await mcpServer();
    const storage = memoryStorage();
    const keys = { current: "k1", keys: { k1: key() } };
    const before = setup({ linear: linear(one) }, { storage, keys });
    await connect(before, one);
    const { expiresAt } = await before.engine.access("linear", alice);

    const moved = setup({ linear: linear(two) }, { storage, keys });
    const fresh = (await moved.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(fresh.code).toBe("reconsent_required");
    moved.clock.now = expiresAt! + 1;
    const expired = (await moved.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(expired.code).toBe("reconsent_required");
    expect(one.calls.refresh_token + two.calls.refresh_token).toBe(0);
  });

  const changes: [string, (server: FakeMcpServer) => void, RegExp][] = [
    ["its issuer", (server) => (server.quirks.issuer = "https://issuer.example"), /must match/],
    ["PKCE S256", (server) => (server.quirks.codeChallengeMethods = ["plain"]), /PKCE with S256/],
  ];
  it.each(changes)("refuses to refresh when the server drops %s", async (_name, change, message) => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    await connect(s, server);
    const { expiresAt } = await s.engine.access("linear", alice);
    change(server);
    s.clock.now = expiresAt! - 1000;
    const refused = (await s.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(message);
    expect(server.calls.refresh_token).toBe(0);
  });
});

describe("MCP client registrations", () => {
  it("never keeps the client secret in the clear in the sign-in's state row", async () => {
    const server = await mcpServer();
    const inner = memoryStorage();
    const flows: unknown[] = [];
    const storage: Storage = {
      ...inner,
      saveFlow: async (row) => {
        flows.push(row);
        return inner.saveFlow(row);
      },
    };
    const s = setup({ linear: linear(server) }, { storage });
    await begin(s);
    const [secret] = [...server.clients.values()].map((client) => client.secret);
    expect(secret).toBeTruthy();
    expect(JSON.stringify(flows)).toContain("clientSecret");
    expect(JSON.stringify(flows)).not.toContain(secret);
  });

  it("removes a stored registration it can't read, refuses, and registers anew on the next try", async () => {
    const server = await mcpServer();
    const storage = memoryStorage();
    const s = setup({ linear: linear(server) }, { storage });
    await connect(s, server);
    const [row] = await storage.listRegistrations();
    // Sealed under a key this engine doesn't hold.
    const other = setup({ linear: linear(server) }, { keys: { current: "k9", keys: { k9: key() } } });
    await storage.saveRegistration({ ...row!, secret: other.engine.keyring.seal("{}", "elsewhere") });
    const link = await s.engine.connectUrl({ connection: "linear", principal: bob });
    const session = new URL(link).searchParams.get("session")!;
    const refused = (await s.engine.beginConnect(session).catch((e: unknown) => e)) as Refusal;
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused.code).toBe("provider_error");
    expect(await storage.listRegistrations()).toEqual([]);
    await s.engine.beginConnect(session);
    expect(server.calls.register).toBe(2);
  });

  it("never keeps the client secret in the clear, nor puts it in a refusal or a report", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    await connect(s, server);
    const [secret] = [...server.clients.values()].map((client) => client.secret);
    expect(secret).toBeTruthy();
    const stored = JSON.stringify([await s.storage.listRegistrations(), await s.storage.listCredentials({})]);
    expect(stored).not.toContain(secret);

    // The server forgets the client and echoes what was sent in its error body.
    server.forgetClients();
    const { expiresAt } = await s.engine.access("linear", alice);
    s.clock.now = expiresAt! - 1000;
    const refused = (await s.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("reconsent_required");
    const shown = JSON.stringify([refused, refused.message, s.errors.map((e) => e.message)]);
    expect(shown).not.toContain(secret);
    expect(shown).not.toContain("rejected");
  });

  it("reuses the stored registration for the next connect", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    await connect(s, server, alice);
    await connect(s, server, bob);
    expect(server.calls.register).toBe(1);
    expect(server.calls.authorization_code).toBe(2);
  });

  it("doesn't share a registration between connections or authorization servers", async () => {
    const one = await mcpServer();
    const two = await mcpServer();
    const storage = memoryStorage();
    const keys = { current: "k1", keys: { k1: key() } };
    const s = setup(
      { linear: linear(one), notion: { ...linear(one), provider: "notion-mcp" } },
      { storage, keys },
    );
    await connect(s, one, alice, "linear");
    await connect(s, one, alice, "notion");
    expect(one.calls.register).toBe(2);
    // The same connection pointed at another authorization server registers there.
    const moved = setup({ linear: linear(two) }, { storage, keys });
    await connect(moved, two, bob, "linear");
    expect(two.calls.register).toBe(1);
    const rows = await storage.listRegistrations();
    expect(rows.map((r) => [r.connection, r.issuer]).sort()).toEqual(
      [
        ["linear", one.url],
        ["linear", two.url],
        ["notion", one.url],
      ].sort(),
    );
    expect(new Set(rows.map((r) => r.clientId)).size).toBe(3);
  });

  it("registers again on the next connect when the server rejects the client at the code exchange", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    const { begun } = await begin(s);
    const callback = new URL(await server.approve(begun.url));
    server.forgetClients();
    const refused = (await s.engine
      .finishConnect(callback.searchParams, begun.browserNonce)
      .catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("provider_error");
    expect(refused.providerError).toBe("invalid_client");
    expect(await s.storage.listRegistrations()).toEqual([]);

    await connect(s, server);
    expect(server.calls.register).toBe(2);
    expect(await call(server, (await s.engine.access("linear", alice)).token)).toBe(200);
  });

  it("asks for reconsent when the server rejects the client at refresh, and registers again on reconnect", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    await connect(s, server);
    server.forgetClients();
    const { expiresAt } = await s.engine.access("linear", alice);
    s.clock.now = expiresAt! - 1000;
    const refused = (await s.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("reconsent_required");
    expect((await s.storage.getCredential("linear", alice))?.status).toBe("revoked");

    await connect(s, server);
    expect(server.calls.register).toBe(2);
    expect(await call(server, (await s.engine.access("linear", alice)).token)).toBe(200);
  });

  it("keeps everyone connected through a wrong secret on a client registered ahead of time", async () => {
    const server = await mcpServer();
    server.clients.set("pre", {
      authMethod: "client_secret_basic",
      secret: "right",
      redirectUris: [`${BASE}/callback`],
    });
    const shared = { storage: memoryStorage(), keys: { current: "k1", keys: { k1: key() } } };
    const deploy = (clientId: string, clientSecret: string) =>
      setup({ linear: linear(server, { clientId, clientSecret }) }, shared);
    const right = deploy("pre", "right");
    await connect(right, server);
    right.clock.now = (await right.engine.access("linear", alice)).expiresAt! + 1;
    for (const [clientId, code] of [
      ["pre", "provider_error"],
      // The grant belongs to the client it was made with, so another one means a new consent.
      ["other", "reconsent_required"],
    ] as const) {
      const wrong = deploy(clientId, "typo");
      wrong.clock.now = right.clock.now;
      const refused = (await wrong.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
      expect(refused.code).toBe(code);
      expect(refused.message).not.toContain("typo");
    }
    expect(await call(server, (await right.engine.access("linear", alice)).token)).toBe(200);
  });

  it("registers again when the stored registration doesn't name this app's callback", async () => {
    const server = await mcpServer();
    const storage = memoryStorage();
    const keys = { current: "k1", keys: { k1: key() } };
    await connect(setup({ linear: linear(server) }, { storage, keys }), server);
    const moved = setup(
      { linear: linear(server) },
      { storage, keys, baseUrl: "https://new.example.com/connect" },
    );
    await connect(moved, server, bob);
    expect(server.calls.register).toBe(2);
  });

  it("keeps working after key rotation drops the old key", async () => {
    const server = await mcpServer();
    const storage = memoryStorage();
    const k1 = key();
    const k2 = key();
    const before = setup({ linear: linear(server) }, { storage, keys: { current: "k1", keys: { k1 } } });
    await connect(before, server, alice);
    expect(await rotateKeys({ storage, encryptionKeys: { current: "k2", keys: { k1, k2 } } })).toMatchObject({
      remaining: 0,
      failed: 0,
    });
    const after = setup({ linear: linear(server) }, { storage, keys: { current: "k2", keys: { k2 } } });
    await connect(after, server, bob);
    expect(server.calls.register).toBe(1);
    const { expiresAt } = await after.engine.access("linear", alice);
    after.clock.now = expiresAt! - 1000;
    expect(await call(server, (await after.engine.access("linear", alice)).token)).toBe(200);
    expect(server.calls.refresh_token).toBe(1);
  });
});

describe("MCP OAuth against the fake MCP authorization server", () => {
  it("completes discovery, registration and consent, then refreshes", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    const { begun } = await begin(s);
    const authorize = new URL(begun.url);
    expect(authorize.origin).toBe(server.url);
    expect(authorize.searchParams.get("resource")).toBe(server.serverUrl);
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authorize.searchParams.get("scope")).toBe("read write");
    expect(server.clients.has(authorize.searchParams.get("client_id")!)).toBe(true);
    const callback = new URL(await server.approve(begun.url));
    await s.engine.finishConnect(callback.searchParams, begun.browserNonce);

    const first = await s.engine.access("linear", alice);
    expect(await call(server, first.token)).toBe(200);
    expect(first.row.scopes).toEqual(["read", "write"]);
    expect(first.row.metadata.mcp).toMatchObject({ issuer: server.url, resource: server.serverUrl });

    s.clock.now = first.expiresAt! - 1000;
    const second = await s.engine.access("linear", alice);
    expect(server.calls.refresh_token).toBe(1);
    expect(second.token).not.toBe(first.token);
    expect(await call(server, second.token)).toBe(200);
  });

  it("reads a refresh error sent with HTTP 200, and offers to connect again", async () => {
    const server = await mcpServer();
    let broken = false;
    const s = setup(
      { linear: linear(server) },
      {
        fetch: (async (input: string, init: RequestInit) =>
          broken && (await new Response(init.body).text()).includes("grant_type=refresh_token")
            ? Response.json({ error: "invalid_grant" })
            : fetch(input, init)) as typeof fetch,
      },
    );
    await connect(s, server);
    const { expiresAt } = await s.engine.access("linear", alice);
    broken = true;
    s.clock.now = expiresAt! + 1000;
    await expect(s.engine.access("linear", alice)).rejects.toMatchObject({
      code: "reconsent_required",
      connectUrl: expect.stringContaining("session="),
    });
  });

  it("uses the token in hand while the authorization server can't be reached", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    await connect(s, server);
    const { token, expiresAt } = await s.engine.access("linear", alice);
    await server.close();
    servers.length = 0;
    s.clock.now = expiresAt! - 1000;
    expect((await s.engine.access("linear", alice)).token).toBe(token);
  });

  it("uses the token in hand while the server's name doesn't resolve, or its answer is cut off", async () => {
    const server = await mcpServer();
    let outage: "none" | "dns" | "cut off" = "none";
    const cutOff = () =>
      new ReadableStream({
        start: (controller) => controller.error(new Error("reset")),
      });
    const s = setup(
      { linear: linear(server) },
      {
        fetch: async (input, init) => {
          if (outage === "dns") return createGuardedFetch()("https://auth.nowhere.invalid/", init);
          const response = await fetch(input, init);
          return outage === "cut off" && init?.method === "POST" ? new Response(cutOff()) : response;
        },
      },
    );
    await connect(s, server);
    const { token, expiresAt } = await s.engine.access("linear", alice);
    s.clock.now = expiresAt! - 120_000;
    outage = "dns";
    expect((await s.engine.access("linear", alice)).token).toBe(token);
    s.clock.now += 60_000;
    outage = "cut off";
    expect((await s.engine.access("linear", alice)).token).toBe(token);
    expect((await s.storage.listAudit()).filter((e) => e.action === "refresh")).toHaveLength(2);
  });

  it("keeps a credential when its connection moves to another catalog name for the same server", async () => {
    const server = await mcpServer();
    const shared = { storage: memoryStorage(), keys: { current: "k1", keys: { k1: key() } } };
    const generic = { provider: "mcp-generic", connectionConfig: { mcp_server_url: server.serverUrl } };
    const before = setup({ linear: linear(server, generic) }, shared);
    await connect(before, server);
    const after = setup({ linear: linear(server) }, shared);
    after.clock.now = (await before.engine.access("linear", alice)).expiresAt! + 1;
    expect(await call(server, (await after.engine.access("linear", alice)).token)).toBe(200);
  });

  it("reads a pre-registered client secret from the connection at refresh, and drops one an older credential kept", async () => {
    const server = await mcpServer();
    server.clients.set("pre", {
      authMethod: "client_secret_basic",
      secret: "NEW-secret",
      redirectUris: [`${BASE}/callback`],
    });
    const storage = memoryStorage();
    const keys = { current: "k1", keys: { k1: key() } };
    const pinned = (authorizationServer: string) =>
      linear(server, { clientId: "pre", clientSecret: "NEW-secret", authorizationServer });
    const s = setup({ linear: pinned(server.url) }, { storage, keys });
    await connect(s, server);
    // A credential as an older version stored it: the secret copied in, the binding unmarked.
    const made = (await storage.getCredential("linear", alice))!;
    const { preRegistered: _marked, ...binding } = made.metadata.mcp as Record<string, unknown>;
    await storage.saveCredential({
      ...made,
      metadata: { ...made.metadata, mcp: binding },
      secret: s.engine.sealSecret("linear", alice, {
        ...s.engine.openSecret(made),
        clientSecret: "OLD-secret",
      }),
    });
    s.clock.now = made.expiresAt! - 1000;
    const refreshed = await s.engine.access("linear", alice);
    expect(server.calls.refresh_token).toBe(1);
    expect(s.engine.openSecret(refreshed.row).clientSecret).toBeUndefined();

    // The operator pins another issuer: the secret isn't sent to the one the credential was made with.
    const moved = setup({ linear: pinned("https://auth.linear.example.com") }, { storage, keys });
    moved.clock.now = refreshed.expiresAt! - 1000;
    const refused = (await moved.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/another authorization server/);
    expect(refused.message).not.toContain("NEW-secret");
    expect(server.calls.refresh_token).toBe(1);
  });

  it("without an injected fetch, discovers and registers through the pinned fetch, not global fetch", async () => {
    const server = await mcpServer();
    // Global fetch would resolve the name again after any check, so it must not carry these calls.
    const globalFetch = vi.spyOn(globalThis, "fetch");
    try {
      await begin(setup({ linear: linear(server) }));
      expect(globalFetch).not.toHaveBeenCalled();
    } finally {
      globalFetch.mockRestore();
    }
    expect(server.calls.register).toBe(1);
  });

  it("uses a client ID metadata document when the server takes one, and registers nothing", async () => {
    const server = await mcpServer({ clientMetadataDocuments: { [CLIENT_DOC]: [`${BASE}/callback`] } });
    const s = setup({ linear: linear(server, { clientMetadataUrl: CLIENT_DOC }) });
    const { begun } = await begin(s);
    expect(new URL(begun.url).searchParams.get("client_id")).toBe(CLIENT_DOC);
    const callback = new URL(await server.approve(begun.url));
    await s.engine.finishConnect(callback.searchParams, begun.browserNonce);
    expect(server.calls.register).toBe(0);
    expect(await s.storage.listRegistrations()).toEqual([]);

    const { expiresAt } = await s.engine.access("linear", alice);
    s.clock.now = expiresAt! - 1000;
    expect(await call(server, (await s.engine.access("linear", alice)).token)).toBe(200);
    expect(server.calls.refresh_token).toBe(1);
  });

  it("refuses a state used twice", async () => {
    const server = await mcpServer();
    const s = setup({ linear: linear(server) });
    const { begun } = await begin(s);
    const callback = new URL(await server.approve(begun.url));
    await s.engine.finishConnect(callback.searchParams, begun.browserNonce);
    await expect(s.engine.finishConnect(callback.searchParams, begun.browserNonce)).rejects.toThrow(
      /already finished or never started/,
    );
    expect(server.calls.authorization_code).toBe(1);
  });

  it("marks the credential revoked when the server rejects the refresh token", async () => {
    const server = await mcpServer({ rejectRefresh: true });
    const s = setup({ linear: linear(server) });
    await connect(s, server);
    const { expiresAt } = await s.engine.access("linear", alice);
    s.clock.now = expiresAt! + 1;
    const refused = (await s.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("reconsent_required");
    expect(refused.connectUrl).toMatch(/^https:\/\/app\.example\.com\/connect\/linear\?session=/);
    expect((await s.storage.getCredential("linear", alice))?.status).toBe("revoked");
    // A registration that still works is kept for the reconnect.
    expect(await s.storage.listRegistrations()).toHaveLength(1);
  });
});
