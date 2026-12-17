import { beforeEach, describe, expect, it, vi } from "vitest";
import { createEngine } from "../src/engine.js";
import { Refusal } from "../src/errors.js";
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
  requests: string[];
  registrations: Record<string, unknown>[];
}

/** A public MCP server and authorization server, answered without a network. */
function stub(asUrl: string, metadata: Record<string, unknown> = {}): Stub {
  const requests: string[] = [];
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
    const url = new URL(input instanceof Request ? input.url : String(input));
    requests.push(url.href);
    if (
      url.origin === new URL(MCP).origin &&
      url.pathname.startsWith("/.well-known/oauth-protected-resource")
    ) {
      return json({ resource: MCP, authorization_servers: [asUrl], scopes_supported: ["read"] });
    }
    if (url.href === `${new URL(asUrl).origin}/.well-known/oauth-authorization-server`) return json(as);
    if (url.href === as.registration_endpoint && init?.method === "POST") {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      registrations.push(body);
      return json({ ...body, client_id: "client-1", token_endpoint_auth_method: "none" }, 201);
    }
    return json({ error: "not_found" }, 404);
  };
  return { fetch: fetchStub, requests, registrations };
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

  it("refuses a host that doesn't resolve", async () => {
    dns.answers.set("auth.example.com", new Error("ENOTFOUND"));
    const s = stub(AS);
    expect((await refusal(s)).message).toMatch(/didn't resolve/);
    expect(s.requests.some((url) => url.startsWith(AS))).toBe(false);
  });
});
