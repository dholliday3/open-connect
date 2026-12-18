import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createGzip } from "node:zlib";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { catalog } from "../src/catalog.js";
import { Keyring } from "../src/crypto.js";
import { createEngine } from "../src/engine.js";
import { Refusal } from "../src/errors.js";
import { createMcp, MCP_MAX_BYTES } from "../src/mcp.js";
import { memoryStorage } from "../src/storage.js";
import { alice, key } from "./helpers.js";

// Hosts resolve to a documentation address (RFC 5737) unless a test names another.
const dns = vi.hoisted(() => ({ answers: new Map<string, string | Error>() }));
vi.mock("node:dns/promises", () => {
  const lookup = async (host: string) => {
    const answer = dns.answers.get(host) ?? "203.0.113.10";
    if (answer instanceof Error) throw answer;
    return [{ address: answer, family: answer.includes(":") ? 6 : 4 }];
  };
  return { lookup, default: { lookup } };
});

const MCP = "https://mcp.example.com/mcp";
const AS = "https://auth.example.com";

interface Stub {
  fetch: typeof fetch;
  redirects: Map<string, { status: number; to: string }>;
  requests: string[];
  registrations: Record<string, unknown>[];
}

/** A public MCP server and authorization server, answered without a network. */
function stub(asUrl: string, metadata: Record<string, unknown> = {}): Stub {
  const requests: string[] = [];
  const redirects = new Map<string, { status: number; to: string }>();
  const registrations: Record<string, unknown>[] = [];
  const as = {
    issuer: asUrl,
    authorization_endpoint: `${asUrl}/authorize`,
    token_endpoint: `${asUrl}/token`,
    registration_endpoint: `${asUrl}/register`,
    response_types_supported: ["code"],
    code_challenge_methods_supported: ["S256"],
    ...metadata,
  };
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const fetchStub: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    requests.push(url.href);
    const redirect = redirects.get(url.href);
    if (redirect) return new Response(null, { status: redirect.status, headers: { location: redirect.to } });
    if (
      url.origin === new URL(MCP).origin &&
      url.pathname.startsWith("/.well-known/oauth-protected-resource")
    ) {
      return json({ resource: MCP, authorization_servers: [asUrl], scopes_supported: ["read"] });
    }
    if (url.href === `${new URL(asUrl).origin}/.well-known/oauth-authorization-server`) return json(as);
    const registers = url.href === as.registration_endpoint || url.href === `${asUrl}/register`;
    if (registers && request.method === "POST") {
      const body = JSON.parse(await request.text()) as Record<string, unknown>;
      registrations.push(body);
      return json({ ...body, client_id: "client-1", token_endpoint_auth_method: "none" }, 201);
    }
    return json({ error: "not_found" }, 404);
  };
  return { fetch: fetchStub, redirects, requests, registrations };
}

async function begin(s: Stub) {
  const engine = createEngine({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: { linear: { provider: "linear-mcp", overrides: { mcp_server_url: MCP } } },
    fetch: s.fetch,
  });
  const link = await engine.connectUrl({ connection: "linear", principal: alice });
  return engine.beginConnect(new URL(link).searchParams.get("session")!);
}

async function refusal(s: Stub): Promise<Refusal> {
  const refused = await begin(s).catch((e: unknown) => e);
  expect(refused).toBeInstanceOf(Refusal);
  const r = refused as Refusal;
  expect(r.code).toBe("provider_error");
  // A probe of an internal host must not report what answered there.
  expect(r.providerStatus).toBeUndefined();
  return r;
}

beforeEach(() => dns.answers.clear());

describe("MCP hosts outside dev mode", () => {
  it("signs in with a public https server and registers without a scope", async () => {
    const s = stub(AS);
    const begun = await begin(s);
    expect(begun.kind === "redirect" && new URL(begun.url).origin).toBe(AS);
    expect(s.registrations).toHaveLength(1);
    expect(s.registrations[0]).not.toHaveProperty("scope");
  });

  const endpoints = ["authorization_endpoint", "token_endpoint", "registration_endpoint"];
  it.each(endpoints)("refuses an %s on plain http", async (field) => {
    const plain = `http://plain.example.com/${field}`;
    const s = stub(AS, { [field]: plain });
    const refused = await refusal(s);
    expect(refused.message).toMatch(/isn't https/);
    expect(refused.message).not.toContain("plain.example.com");
    expect(s.requests.some((url) => url.startsWith("http:"))).toBe(false);
    expect(s.registrations).toEqual([]);
  });

  const internal = [
    "https://127.0.0.1",
    "https://localhost",
    "https://as.localhost",
    "https://10.1.2.3",
    "https://172.16.0.1",
    "https://192.168.1.1",
    "https://100.64.0.1",
    "https://169.254.169.254",
    "https://0.0.0.0",
    "https://[::1]",
    "https://[fd00::1]",
    "https://[fe80::1]",
    "https://[::ffff:127.0.0.1]",
    "https://[::7f00:1]",
    "https://[64:ff9b::7f00:1]",
    "https://[2002:7f00:1::1]",
    "https://198.18.0.1",
    "https://224.0.0.1",
    "https://255.255.255.255",
  ];
  it.each(internal)("refuses an authorization server at %s and never calls it", async (asUrl) => {
    const s = stub(asUrl);
    const refused = await refusal(s);
    expect(refused.message).toMatch(/loopback, private or link-local/);
    expect(s.requests.every((url) => new URL(url).origin === new URL(MCP).origin)).toBe(true);
  });

  const resolving: [string, string, Record<string, unknown>][] = [
    ["an authorization server", "https://auth.internal.example", {}],
    ["a registration endpoint", AS, { registration_endpoint: "https://reg.internal.example/register" }],
  ];
  it.each(resolving)("refuses %s whose name resolves to a private address", async (_name, asUrl, meta) => {
    dns.answers.set("auth.internal.example", "10.0.0.7");
    dns.answers.set("reg.internal.example", "fd12::7");
    const s = stub(asUrl, meta);
    const refused = await refusal(s);
    expect(refused.message).toMatch(/resolves to a loopback, private or link-local address/);
    expect(s.requests.some((url) => new URL(url).hostname.endsWith(".internal.example"))).toBe(false);
    expect(s.registrations).toEqual([]);
  });

  describe("redirects", () => {
    it("follows a same-origin 307 and keeps the POST body", async () => {
      const s = stub(AS, { registration_endpoint: `${AS}/old-register` });
      s.redirects.set(`${AS}/old-register`, { status: 307, to: "/register" });
      const begun = await begin(s);
      expect(begun.kind).toBe("redirect");
      expect(s.registrations).toHaveLength(1);
      expect(s.requests).toContain(`${AS}/register`);
    });

    const elsewhere = [
      "http://169.254.169.254/latest",
      "https://10.0.0.5/register",
      "https://other.example.com/register",
    ];
    it.each(elsewhere)("refuses a redirect to %s and never calls it", async (to) => {
      const s = stub(AS);
      s.redirects.set(`${AS}/register`, { status: 307, to });
      const refused = await refusal(s);
      expect(refused.message).not.toContain(new URL(to).hostname);
      expect(s.requests).not.toContain(to);
      expect(s.registrations).toEqual([]);
    });

    it("stops after 20 same-origin redirects", async () => {
      const s = stub(AS);
      s.redirects.set(`${AS}/register`, { status: 307, to: `${AS}/register` });
      const refused = await refusal(s);
      expect(refused.message).toMatch(/redirected too many times/);
      expect(s.requests.filter((url) => url === `${AS}/register`)).toHaveLength(21);
    });
  });

  it("without an injected fetch, refuses a server whose name resolves to loopback at the connect", async () => {
    dns.answers.set("mcp.example.com", "127.0.0.1");
    const engine = createEngine({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: key() } },
      baseUrl: "https://app.example.com/connect",
      connections: { linear: { provider: "linear-mcp", overrides: { mcp_server_url: MCP } } },
    });
    const link = await engine.connectUrl({ connection: "linear", principal: alice });
    const refused = await engine.beginConnect(new URL(link).searchParams.get("session")!).catch((e) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).message).toMatch(/resolves to a loopback, private or link-local address/);
    expect((refused as Refusal).providerStatus).toBeUndefined();
  });

  it("refuses a host that doesn't resolve", async () => {
    dns.answers.set("auth.example.com", new Error("ENOTFOUND"));
    const s = stub(AS);
    expect((await refusal(s)).message).toMatch(/didn't resolve/);
    expect(s.requests.some((url) => url.startsWith(AS))).toBe(false);
  });
});

describe("MCP response size", () => {
  it("refuses a gzip bomb from a loopback MCP server without inflating it into memory", async () => {
    // 256 MiB of zeros gzips to about 250 KB; undici decompresses it as the body is read.
    const gzip = createGzip();
    const parts: Buffer[] = [];
    gzip.on("data", (chunk: Buffer) => parts.push(chunk));
    const zeros = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < 256; i++) gzip.write(zeros);
    await new Promise((done) => gzip.end(done));
    const bomb = Buffer.concat(parts);
    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" }).end(bomb);
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    try {
      const engine = createEngine({
        storage: memoryStorage(),
        encryptionKeys: { current: "k1", keys: { k1: key() } },
        baseUrl: "https://app.example.com/connect",
        connections: {
          linear: {
            provider: "linear-mcp",
            overrides: { mcp_server_url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp` },
          },
        },
      });
      const link = await engine.connectUrl({ connection: "linear", principal: alice });
      const before = process.memoryUsage().rss;
      const refused = await engine.beginConnect(new URL(link).searchParams.get("session")!).catch((e) => e);
      const grew = process.memoryUsage().rss - before;
      expect(grew).toBeLessThan(64 * 1024 * 1024);
      expect(refused).toBeInstanceOf(Refusal);
      expect((refused as Refusal).message).toMatch(new RegExp(`more than ${MCP_MAX_BYTES} bytes`));
    } finally {
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
    }
  });

  it("stops reading an injected fetch's body past the cap", async () => {
    const total = 8 * MCP_MAX_BYTES;
    let pulled = 0;
    const s = stub(AS);
    const inner = s.fetch;
    s.fetch = async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (!url.pathname.startsWith("/.well-known/oauth-protected-resource")) return inner(input, init);
      const chunk = new Uint8Array(64 * 1024).fill(0x20);
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (pulled >= total) return controller.close();
          pulled += chunk.byteLength;
          controller.enqueue(chunk);
        },
      });
      return new Response(body, { headers: { "content-type": "application/json" } });
    };
    const refused = await refusal(s);
    expect(refused.message).toMatch(new RegExp(`more than ${MCP_MAX_BYTES} bytes`));
    expect(pulled).toBeLessThan(total);
  });
});

describe("MCP dev mode", () => {
  it("applies to a loopback server URL only when the caller says the URL came from code", async () => {
    const provider = catalog.get("linear-mcp", { overrides: { mcp_server_url: "http://127.0.0.1:9/mcp" } });
    const requests: string[] = [];
    const mcpWith = (loopbackDevMode: boolean) =>
      createMcp({
        fetch: async (input) => {
          requests.push(String(input));
          return new Response(null, { status: 404 });
        },
        keyring: new Keyring({ current: "k1", keys: { k1: key() } }),
        storage: memoryStorage(),
        now: Date.now,
        callbackUrl: "https://app.example.com/connect/callback",
        loopbackDevMode,
      });
    const refused = await mcpWith(false)
      .discover(provider)
      .catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).message).toMatch(/isn't https/);
    expect(requests).toEqual([]);
    await mcpWith(true)
      .discover(provider)
      .catch(() => undefined);
    expect(requests.length).toBeGreaterThan(0);
  });
});
