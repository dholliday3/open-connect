import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { catalog, type KeyVerification } from "../src/catalog.js";
import { KEY_CHECK_TIMEOUT_MS } from "../src/key-check.js";
import { OWNED_PROVIDERS } from "../src/providers/catalog/index.js";
import { memoryStorage } from "../src/storage.js";
import type { ConnectionDefinition, OpenConnectOptions } from "../src/types.js";
import { mcpConnector, mcpServer, root, type Setup, setup } from "./connector-helpers.js";
import { alice } from "./helpers.js";

const KEY = "PLANTED-key-0123456789";
const WRONG = "PLANTED-wrong-key-0123456789";

const servers: Server[] = [];
afterEach(() => {
  for (const server of servers.splice(0)) server.close();
});

/** A provider API on 127.0.0.1; `answer` says what one request gets, and every request is kept. */
async function api(answer: (request: IncomingMessage) => { status: number; location?: string }) {
  const seen: { method: string; url: string; headers: IncomingMessage["headers"] }[] = [];
  const server = createServer((request, response) => {
    request.resume();
    seen.push({ method: request.method!, url: request.url!, headers: request.headers });
    const { status, location } = answer(request);
    response.writeHead(status, location ? { location } : {});
    // Echoes the credential, as some providers' errors do.
    response.end(JSON.stringify({ sent: request.headers }));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen };
}

function keyed(
  url: string,
  verification: KeyVerification | undefined = { endpoints: ["/me"] },
  extra: Partial<ConnectionDefinition> = {},
  options: Partial<OpenConnectOptions> = {},
): Setup {
  return setup({
    allowHosts: ["127.0.0.1"],
    checkKeys: true,
    connections: {
      keyed: {
        provider: "sybill",
        overrides: { credentials: {}, proxy: { base_url: url, verification } },
        ...extra,
      },
    },
    tools: { "keyed.use": { connection: "keyed", token: "user", capability: "keyed" } },
    grants: { keyed: ["user:alice"], "open-connect:admin": ["user:root"] },
    ...options,
  });
}

const APIKEY = { credentials: { apiKey: { title: "API key", secret: true } } };
const open = (url: string, verification?: KeyVerification, options: Partial<OpenConnectOptions> = {}) =>
  keyed(
    url,
    undefined,
    {
      overrides: {
        ...APIKEY,
        proxy: { base_url: url, verification: verification ?? { endpoints: ["/me"] } },
      },
    },
    options,
  );

const save = (s: Setup, apiKey: string) =>
  s.connect.engine.saveCredentials({ connection: "keyed", principal: alice, credentials: { apiKey } });
const stored = (s: Setup) => s.storage.getCredential("keyed", alice);
const bearer = (request: IncomingMessage) => request.headers.authorization === `Bearer ${KEY}`;

describe("a typed key is tried before it is stored", () => {
  it("refuses one the provider turns down, keeps the key that was there, and repeats neither", async () => {
    const provider = await api((request) => ({ status: bearer(request) ? 200 : 401 }));
    const storage = memoryStorage();
    const s = open(provider.url, undefined, { storage });
    await expect(save(s, WRONG)).rejects.toMatchObject({ code: "bad_request" });
    expect(await stored(s)).toBeNull();
    await save(s, KEY);
    const before = await stored(s);
    const error = await save(s, WRONG).catch((e: Error) => e);
    expect(String(error)).toMatch(/Sybill turned this down \(HTTP 401\), so it wasn't saved/);
    expect(await stored(s)).toEqual(before);
    const audit = await storage.listAudit();
    expect(audit.map((e) => [e.action, e.decision])).toEqual([
      ["connect", "refused"],
      ["connect", "allowed"],
      ["connect", "refused"],
    ]);
    const seen = JSON.stringify([String(error), s.errors.map(String), audit]);
    expect(seen).not.toContain("PLANTED");
  });

  it("gives the person the same form again, so they can paste another", async () => {
    const provider = await api((request) => ({ status: bearer(request) ? 200 : 401 }));
    const s = open(provider.url);
    const link = await s.connect.connectUrl({ connection: "keyed", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "form") throw new Error("expected a form");
    await expect(s.connect.engine.submitForm(begun.formToken, { apiKey: WRONG })).rejects.toThrow(/401/);
    await s.connect.engine.submitForm(begun.formToken, { apiKey: KEY });
    expect(await stored(s)).not.toBeNull();
  });

  it("never follows a redirect to another host with the key", async () => {
    const other = await api(() => ({ status: 200 }));
    const provider = await api(() => ({ status: 302, location: `${other.url}/me` }));
    const s = open(provider.url);
    await save(s, KEY);
    expect(other.seen).toEqual([]);
    expect(s.errors.map(String).join()).toMatch(/without knowing whether it works/);
    expect(s.errors.map(String).join()).not.toContain(KEY);
  });

  it("stores a key it couldn't check, and tells the operator", async () => {
    for (const status of [500, 404, 429]) {
      const s = open((await api(() => ({ status }))).url);
      await save(s, KEY);
      expect(await stored(s)).not.toBeNull();
      expect(s.errors.map(String)).toEqual([expect.stringContaining(`HTTP ${status}`)]);
    }
    const down = open("http://127.0.0.1:9");
    await save(down, KEY);
    expect(down.errors.map(String)).toEqual([expect.stringContaining("got no answer")]);
  });

  it("reads a 403 by what a made-up key gets: 401 means the key is known and only lacks a permission", async () => {
    const narrow = await api((request) => ({ status: bearer(request) ? 403 : 401 }));
    const s = open(narrow.url);
    await save(s, KEY);
    expect(await stored(s)).not.toBeNull();
    expect(s.errors).toEqual([]);
    expect(narrow.seen[1]!.headers.authorization).toBe(`Bearer ${"0".repeat(16)}`);
    // Vercel and Amplitude answer 403 to a wrong key.
    const always = open((await api(() => ({ status: 403 }))).url);
    await expect(save(always, WRONG)).rejects.toThrow(/HTTP 403/);
  });

  it("accepts a key that any one of the catalog's endpoints accepts, and sends what the entry declares", async () => {
    const provider = await api((request) => ({ status: request.url === "/v1/b?x=1" ? 200 : 401 }));
    const s = open(provider.url, {
      method: "POST",
      endpoints: ["/a", "v1/b?x=1"],
      headers: { Accept: "text/plain", Authorization: "never" },
      data: { limit: 1 },
    });
    await save(s, KEY);
    expect(provider.seen).toMatchObject([
      { method: "POST", url: "/a", headers: { "content-type": "application/json", accept: "text/plain" } },
      { method: "POST", url: "/v1/b?x=1", headers: { authorization: `Bearer ${KEY}` } },
    ]);
  });

  it("asks nothing when checkKeys is off, or the entry's check is taken out", async () => {
    const provider = await api(() => ({ status: 401 }));
    const off = open(provider.url, undefined, { checkKeys: false });
    await save(off, KEY);
    const none = keyed(provider.url, undefined, {
      overrides: { ...APIKEY, proxy: { base_url: provider.url, verification: undefined } },
    });
    await save(none, KEY);
    expect(provider.seen).toEqual([]);
    expect(() => setup({ checkKeys: "no" as never })).toThrow(/checkKeys must be true or false/);
  });

  it("checks a basic login, and never tries the real user name with a made-up password", async () => {
    const provider = await api(() => ({ status: 403 }));
    const s = keyed(provider.url, undefined, {
      provider: "mixpanel",
      overrides: { proxy: { base_url: provider.url } },
    });
    await expect(
      s.connect.engine.saveCredentials({
        connection: "keyed",
        principal: alice,
        credentials: { username: "ada", password: WRONG },
      }),
    ).rejects.toThrow(/HTTP 403/);
    const sent = provider.seen.map(({ headers }) =>
      Buffer.from(headers.authorization!.slice("Basic ".length), "base64").toString(),
    );
    expect(sent).toEqual([`ada:${WRONG}`, `${"0".repeat(16)}:${"0".repeat(16)}`]);
  });

  it("asks nothing when the key isn't in a header it fills, since the check would go out without it", async () => {
    const provider = await api(() => ({ status: 401 }));
    // The documented way to use a provider that takes its key in the URL: your own code places it.
    const placed = keyed(provider.url, undefined, {
      provider: "opencage",
      overrides: { proxy: { base_url: provider.url, query: {} } },
    });
    await save(placed, "0123456789abcdef".repeat(2));
    expect(await stored(placed)).not.toBeNull();
    expect(provider.seen).toEqual([]);
    expect(placed.errors).toEqual([]);
  });

  it("replaces every secret field in the made-up credential, and no field that isn't one", async () => {
    const provider = await api(() => ({ status: 403 }));
    const s = keyed(provider.url, undefined, {
      provider: "trello",
      overrides: { proxy: { base_url: provider.url } },
    });
    const fields = Object.keys(catalog.spec("trello")!.credentials!);
    await expect(
      s.connect.engine.saveCredentials({
        connection: "keyed",
        principal: alice,
        credentials: Object.fromEntries(fields.map((name) => [name, "a".repeat(64)])),
      }),
    ).rejects.toThrow(/HTTP 403/);
    expect(JSON.stringify(provider.seen[0]!.headers)).toContain("a".repeat(64));
    expect(JSON.stringify(provider.seen[1]!.headers)).not.toContain("a".repeat(64));
  });

  it("gives up after one limit for the whole check, however many requests it takes", async () => {
    const server = createServer(() => undefined);
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const hung = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const s = open(hung, { endpoints: ["/a", "/b", "/c"] });
    const timeout = vi.spyOn(AbortSignal, "timeout").mockImplementation(() => {
      const controller = new AbortController();
      setTimeout(() => controller.abort(), 200);
      return controller.signal;
    });
    try {
      await save(s, KEY);
      // The guarded fetch has a limit of its own for each request.
      expect(timeout.mock.calls.filter(([ms]) => ms === KEY_CHECK_TIMEOUT_MS)).toHaveLength(1);
    } finally {
      timeout.mockRestore();
      server.closeAllConnections();
    }
    expect(s.errors.map(String)).toEqual([expect.stringContaining("got no answer")]);
  });

  it("doesn't send a self-hosted server's key to the check host the catalog names", async () => {
    const provider = await api(() => ({ status: 401 }));
    const s = open(provider.url, { endpoints: ["/me"], base_url_override: "https://elsewhere.example" });
    await save(s, KEY);
    expect(provider.seen).toEqual([]);
    expect(s.errors).toEqual([]);
  });
});

describe("a key pasted for an MCP server", () => {
  const connector = (server: Awaited<ReturnType<typeof mcpServer>>) =>
    mcpConnector(server, { mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }] } });
  const paste = (s: Setup, apiKey: string) =>
    s.connect.engine.saveCredentials({ connection: "notes", principal: alice, credentials: { apiKey } });

  it("lists the server's tools with it, and refuses one the server turns down", async () => {
    for (const deniedStatus of [401, 403]) {
      const server = await mcpServer({ keyHeaders: { "x-api-key": KEY }, deniedStatus });
      const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true });
      await s.connect.admin.saveConnector(connector(server), root);
      const error = await paste(s, WRONG).catch((e: Error) => e);
      expect(String(error)).toContain(`Notes turned this down (HTTP ${deniedStatus})`);
      expect(String(error)).not.toContain(WRONG);
      expect(await s.storage.listCredentials({})).toEqual([]);
      await paste(s, KEY);
      expect(server.calls.tools_list).toBe(1);
      expect(s.errors).toEqual([]);
    }
  });

  it("never sends a key to a server the connector was pointed at after the form was made", async () => {
    const [first, other] = [
      await mcpServer({ keyHeaders: { "x-api-key": KEY } }),
      await mcpServer({ keyHeaders: { "x-api-key": KEY } }),
    ];
    const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true, definitionsRefreshMs: 0 });
    // Another process, on the same storage.
    const admin = setup({ allowHosts: ["127.0.0.1"], storage: s.storage });
    await s.connect.admin.saveConnector(connector(first), root);
    const link = await s.connect.connectUrl({ connection: "notes", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "form") throw new Error("expected a form");
    // Pointed elsewhere at the last moment before the form's own check reads the connectors again.
    const take = s.storage.takeFlow.bind(s.storage);
    vi.spyOn(s.storage, "takeFlow").mockImplementation(async (...args) => {
      const flow = await take(...args);
      await admin.connect.admin.saveConnector(connector(other), root);
      return flow;
    });
    const error = await s.connect.engine.submitForm(begun.formToken, { apiKey: KEY }).catch((e: Error) => e);
    expect(error).toMatchObject({ code: "flow_error" });
    expect(other.calls.tools_list ?? 0).toBe(0);
    expect(await s.storage.getCredential("notes", alice)).toBeNull();
  });

  it("doesn't take a 200 with an error in it for a yes: stored, and the operator is told", async () => {
    for (const body of [
      (id: unknown) => JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32001, message: "no" } }),
      () => "<html>Sign in</html>",
    ]) {
      const server = createServer(async (request, response) => {
        let text = "";
        for await (const chunk of request) text += chunk;
        const id = text ? JSON.parse(text).id : null;
        response.writeHead(200, { "content-type": "application/json" }).end(body(id));
      });
      servers.push(server);
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      const serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
      const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true });
      await s.connect.admin.saveConnector(
        connector({ serverUrl } as Awaited<ReturnType<typeof mcpServer>>),
        root,
      );
      await paste(s, KEY);
      expect(s.errors.map(String)).toEqual([expect.stringContaining("tools got HTTP 200")]);
    }
  });

  it("saves one that a server knows but gives no permission: a made-up key gets another answer", async () => {
    const seen: (string | undefined)[] = [];
    const provider = await api((request) => {
      seen.push(request.headers["x-api-key"] as string | undefined);
      return { status: request.headers["x-api-key"] === KEY ? 403 : 401 };
    });
    const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true });
    await s.connect.admin.saveConnector(
      connector({ serverUrl: `${provider.url}/mcp` } as Awaited<ReturnType<typeof mcpServer>>),
      root,
    );
    await paste(s, KEY);
    expect(await s.storage.getCredential("notes", alice)).not.toBeNull();
    expect(seen).toEqual([KEY, "0".repeat(16)]);
    expect(s.errors).toEqual([]);
  });

  it("never stores a key typed for one server after an admin repoints the connector during the check", async () => {
    const other = await mcpServer({ keyHeaders: { "x-api-key": KEY } });
    const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true, definitionsRefreshMs: 0 });
    // The first server answers the check only once an admin has pointed the connector at another one.
    const first = createServer((request, response) => {
      request.resume();
      void s.connect.admin.saveConnector(connector(other), root).then(() => response.writeHead(500).end());
    });
    servers.push(first);
    await new Promise<void>((resolve) => first.listen(0, "127.0.0.1", resolve));
    const serverUrl = `http://127.0.0.1:${(first.address() as AddressInfo).port}/mcp`;
    await s.connect.admin.saveConnector(
      connector({ serverUrl } as Awaited<ReturnType<typeof mcpServer>>),
      root,
    );
    const saved = vi.spyOn(s.storage, "saveCredential");
    const link = await s.connect.connectUrl({ connection: "notes", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "form") throw new Error("expected a form");
    const error = await s.connect.engine.submitForm(begun.formToken, { apiKey: KEY }).catch((e: Error) => e);
    expect(error).toMatchObject({ code: "flow_error" });
    expect(saved).not.toHaveBeenCalled();
    expect(await s.storage.getCredential("notes", alice)).toBeNull();
    expect(other.calls.tools_list ?? 0).toBe(0);
  });

  it("refuses one a server with an open handshake turns down at tools/list", async () => {
    const server = await mcpServer({
      keyHeaders: { "x-api-key": KEY },
      openMethods: ["initialize", "notifications/initialized"],
    });
    const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true });
    await s.connect.admin.saveConnector(connector(server), root);
    await expect(paste(s, WRONG)).rejects.toThrow(/HTTP 401/);
  });

  it("stores one when the server can't be asked, and tells the operator", async () => {
    const server = await mcpServer({ keyHeaders: { "x-api-key": KEY }, deniedStatus: 503 });
    const s = setup({ allowHosts: ["127.0.0.1"], checkKeys: true });
    await s.connect.admin.saveConnector(connector(server), root);
    await paste(s, WRONG);
    expect(s.errors.map(String)).toEqual([expect.stringContaining("HTTP 503")]);
  });
});

describe("open-connect's own check requests", () => {
  it("each names a path on the provider's API and the page it comes from", () => {
    const checked = Object.entries(OWNED_PROVIDERS).filter(([, { spec }]) => spec.proxy?.verification);
    expect(checked.map(([name]) => name).sort()).toMatchInlineSnapshot(`
      [
        "airtable-pat",
        "amplitude",
        "buildkite",
        "circleci",
        "clickhouse",
        "coda",
        "freshdesk",
        "github-pat",
        "gitlab-pat",
        "jira-basic",
        "mixpanel",
        "neon",
        "postmark",
        "sendgrid",
        "shortcut",
        "sybill",
        "trello",
        "vercel",
      ]
    `);
    for (const [name, { spec }] of checked) {
      const check = spec.proxy!.verification!;
      expect(check.method ?? "GET", name).toBe("GET");
      expect(check.base_url_override, name).toBeUndefined();
      for (const endpoint of check.endpoints) expect(endpoint, name).toMatch(/^\/[A-Za-z0-9/_.?=-]+$/);
      expect(catalog.spec(name)!.proxy!.verification, name).toEqual(check);
    }
  });
});
