import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { createGuardedFetch, NO_ALLOWANCE, unsafeAddress } from "../src/net.js";

// Each lookup takes the next answer for its name, so a test can make a name change between lookups.
const dns = vi.hoisted(() => ({ answers: new Map<string, string[][]>(), calls: [] as string[] }));
vi.mock("node:dns/promises", () => {
  const lookup = async (host: string) => {
    dns.calls.push(host);
    const queue = dns.answers.get(host);
    const answer = queue && queue.length > 1 ? queue.shift()! : queue?.[0];
    if (!answer) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: "ENOTFOUND" });
    return answer.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  };
  return { lookup, default: { lookup } };
});

interface Peer {
  port: number;
  /** Request lines (method and path) the server received. */
  seen: string[];
  connections: number;
  headers: IncomingMessage["headers"][];
  bodies: string[];
}

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((done) => s.close(done))));
});
beforeEach(() => {
  dns.answers.clear();
  dns.calls.length = 0;
});

/** A real local http server, the network peer the guarded fetch connects to. */
async function peer(handle: (req: IncomingMessage, res: ServerResponse, p: Peer) => void): Promise<Peer> {
  const p: Peer = { port: 0, seen: [], connections: 0, headers: [], bodies: [] };
  const server = createServer(async (req, res) => {
    p.seen.push(`${req.method} ${req.url}`);
    p.headers.push(req.headers);
    let body = "";
    for await (const chunk of req) body += chunk;
    p.bodies.push(body);
    handle(req, res, p);
  });
  server.on("connection", () => p.connections++);
  server.keepAliveTimeout = 1;
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  servers.push(server);
  p.port = (server.address() as AddressInfo).port;
  return p;
}

const ok = (_req: IncomingMessage, res: ServerResponse) => res.end("ok");

async function refused(promise: Promise<unknown>): Promise<Refusal> {
  const error = await promise.catch((e: unknown) => e);
  expect(error).toBeInstanceOf(Refusal);
  expect((error as Refusal).code).toBe("provider_error");
  return error as Refusal;
}

describe("guarded fetch refusals", () => {
  const literals = [
    "127.0.0.1",
    "[::1]",
    "[::ffff:127.0.0.1]",
    "169.254.169.254",
    "10.1.2.3",
    "0.0.0.0",
    "localhost",
    "127.1",
  ];
  it.each(literals)("refuses %s before connecting", async (host) => {
    const p = await peer(ok);
    const error = await refused(createGuardedFetch()(`https://${host}:${p.port}/x`));
    expect(error.message).toMatch(/is a loopback, private or link-local address/);
    expect(p.connections).toBe(0);
    expect(dns.calls).toEqual([]);
  });

  it("refuses a name that resolves to loopback, at the connect", async () => {
    const p = await peer(ok);
    dns.answers.set("svc.test", [["127.0.0.1"]]);
    const error = await refused(createGuardedFetch()(`https://svc.test:${p.port}/x`));
    expect(error.message).toMatch(/resolves to a loopback, private or link-local address/);
    expect(p.connections).toBe(0);
  });

  it("closes the rebinding gap: a name that passes a lookup and then resolves to loopback is refused", async () => {
    const p = await peer(ok);
    dns.answers.set("rebind.test", [["203.0.113.10"], ["127.0.0.1"]]);
    const url = `https://rebind.test:${p.port}/x`;
    // A separate pre-check, like the one an injected fetch gets, passes on the first answer.
    expect(await unsafeAddress(url, NO_ALLOWANCE)).toBeUndefined();
    await refused(createGuardedFetch()(url));
    expect(dns.calls).toEqual(["rebind.test", "rebind.test"]);
    expect(p.connections).toBe(0);
  });

  it("refuses a name whose answer mixes public and internal addresses", async () => {
    const p = await peer(ok);
    dns.answers.set("mixed.test", [["203.0.113.10", "169.254.169.254"]]);
    await refused(createGuardedFetch()(`https://mixed.test:${p.port}/x`));
    expect(p.connections).toBe(0);
  });

  it("refuses a name that doesn't resolve", async () => {
    const error = await refused(createGuardedFetch()("https://nowhere.test/x"));
    expect(error.message).toMatch(/didn't resolve/);
  });

  it("refuses plain http to a public name without looking it up", async () => {
    const error = await refused(createGuardedFetch()("http://example.com/x"));
    expect(error.message).toMatch(/isn't https/);
    expect(dns.calls).toEqual([]);
  });

  it("refuses a URL with a user name or password and never repeats them", async () => {
    const error = await refused(createGuardedFetch()("https://admin:hunter2@example.com/x"));
    expect(error.message).toMatch(/user name or password/);
    expect(error.message).not.toContain("hunter2");
    expect(dns.calls).toEqual([]);
  });

  it("refuses a redirect to another origin and never calls it", async () => {
    const target = await peer(ok);
    const p = await peer((_req, res) => {
      res.writeHead(307, { location: `http://other.test:${target.port}/steal` }).end();
    });
    dns.answers.set("svc.test", [["127.0.0.1"]]);
    dns.answers.set("other.test", [["127.0.0.1"]]);
    const guarded = createGuardedFetch({ allowHosts: ["svc.test", "other.test"] });
    const error = await refused(
      guarded(`http://svc.test:${p.port}/start`, { headers: { authorization: "Bearer secret-token" } }),
    );
    expect(error.message).toMatch(/another origin/);
    expect(target.connections).toBe(0);
  });

  it("stops after 20 same-origin redirects", async () => {
    const p = await peer((_req, res) => res.writeHead(302, { location: "/again" }).end());
    const error = await refused(
      createGuardedFetch({ allowHosts: ["127.0.0.1"] })(`http://127.0.0.1:${p.port}/`),
    );
    expect(error.message).toMatch(/redirected too many times/);
    expect(p.seen).toHaveLength(21);
  });

  it("refuses a body over maxBytes, by its length or as it streams", async () => {
    const p = await peer((req, res) => {
      if (req.url === "/declared") res.end("x".repeat(101));
      else if (req.url === "/small") res.end("x".repeat(100));
      else {
        res.write("x".repeat(60));
        res.end("x".repeat(60));
      }
    });
    const guarded = createGuardedFetch({ allowHosts: ["127.0.0.1"], maxBytes: 100 });
    const declared = await refused(guarded(`http://127.0.0.1:${p.port}/declared`));
    expect(declared.message).toMatch(/more than 100 bytes/);
    const streamed = await guarded(`http://127.0.0.1:${p.port}/chunked`);
    expect(streamed.headers.get("content-length")).toBeNull();
    await refused(streamed.text());
    expect(await (await guarded(`http://127.0.0.1:${p.port}/small`)).text()).toHaveLength(100);
  });

  it("names no query string or header value in a refusal", async () => {
    const p = await peer((_req, res) =>
      res.writeHead(307, { location: "https://elsewhere.test/?code=x" }).end(),
    );
    const guarded = createGuardedFetch({ allowHosts: ["127.0.0.1"] });
    const headers = { authorization: "Bearer secret-token", cookie: "session=secret-cookie" };
    const errors = [
      await refused(guarded(`https://10.0.0.1/cb?code=secret-code&state=secret-state`, { headers })),
      await refused(guarded(`http://127.0.0.1:${p.port}/cb?code=secret-code`, { headers })),
    ];
    for (const error of errors) {
      expect(JSON.stringify(error)).not.toMatch(/secret|code=|elsewhere/);
      expect(error.message).not.toMatch(/secret|code=|elsewhere/);
    }
  });

  it("refuses an allowHosts entry that isn't a name, an address or a range", () => {
    expect(() => createGuardedFetch({ allowHosts: ["10.0.0.0/99"] })).toThrow(OpenConnectError);
    expect(() => createGuardedFetch({ allowHosts: ["https://svc.test"] })).toThrow(OpenConnectError);
  });
});

describe("guarded fetch", () => {
  it("connects to the address its own lookup vetted: an allowed name reaches the local server over http", async () => {
    const p = await peer(ok);
    // svc.test exists in no real DNS: only the pinned lookup's answer can reach the server.
    dns.answers.set("svc.test", [["127.0.0.1"]]);
    const response = await createGuardedFetch({ allowHosts: ["svc.test"] })(`http://svc.test:${p.port}/x`);
    expect(response).toBeInstanceOf(Response);
    expect(await response.text()).toBe("ok");
    expect(response.url).toBe(`http://svc.test:${p.port}/x`);
    expect(p.headers[0]?.host).toBe(`svc.test:${p.port}`);
    expect(dns.calls).toEqual(["svc.test"]);
  });

  it("lets an allowed range through by address", async () => {
    const p = await peer(ok);
    const response = await createGuardedFetch({ allowHosts: ["127.0.0.0/8"] })(`http://127.0.0.1:${p.port}/`);
    expect(response.status).toBe(200);
  });

  it("follows a same-origin redirect to a path and keeps a 307's method and body", async () => {
    const p = await peer((req, res) => {
      if (req.url === "/old") res.writeHead(307, { location: "/new" }).end();
      else res.end(`at ${req.url}`);
    });
    const guarded = createGuardedFetch({ allowHosts: ["127.0.0.1"] });
    const response = await guarded(`http://127.0.0.1:${p.port}/old`, { method: "POST", body: "payload" });
    expect(await response.text()).toBe("at /new");
    expect(p.seen).toEqual(["POST /old", "POST /new"]);
    expect(p.bodies).toEqual(["payload", "payload"]);
  });

  it("hands back the redirect itself when asked for manual redirects", async () => {
    const p = await peer((_req, res) => res.writeHead(302, { location: "https://elsewhere.test/" }).end());
    const guarded = createGuardedFetch({ allowHosts: ["127.0.0.1"] });
    const response = await guarded(`http://127.0.0.1:${p.port}/`, { redirect: "manual" });
    expect(response.status).toBe(302);
    expect(p.seen).toHaveLength(1);
  });
});
