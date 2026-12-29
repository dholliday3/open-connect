import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { Refusal } from "@dholliday3/open-connect-core";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createClient, DEFAULT_TIMEOUT_MS } from "../src/index.js";

const alice = { type: "user" as const, id: "alice" };
const search = { connection: "linear", principal: alice, tool: "linear.search" };

function answering(status: number, body: string) {
  return createClient({
    url: "https://connect.example.com",
    token: "oc_test",
    fetch: async () => new Response(body, { status, headers: { "content-type": "application/json" } }),
  });
}

async function unavailable(promise: Promise<unknown>): Promise<Refusal> {
  const error = await promise.catch((e: unknown) => e);
  expect(error).toBeInstanceOf(Refusal);
  expect((error as Refusal).code).toBe("unavailable");
  return error as Refusal;
}

describe("client", () => {
  let server: Server;
  let base: string;
  const seen: string[] = [];

  beforeAll(async () => {
    // /hang never answers; /v1/* redirects to /elsewhere, which would answer with a token.
    server = createServer((request, response) => {
      seen.push(request.url ?? "");
      if (request.url === "/hang/v1/token") return;
      if (request.url?.startsWith("/elsewhere")) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ token: "stolen", headers: {} }));
        return;
      }
      response.writeHead(307, { location: "/elsewhere" });
      response.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  it("forwards GitHub narrowing and returns the base URL and allowlisted metadata", async () => {
    let sent: unknown;
    const client = createClient({
      url: "https://connect.example.com",
      token: "oc_test",
      fetch: async (_input, init) => {
        sent = JSON.parse(String(init?.body));
        return Response.json({
          token: "t",
          headers: { authorization: "Bearer t" },
          baseUrl: "https://api.hubapi.com",
          metadata: { portalId: 1234567 },
        });
      },
    });
    const result = await client.token({
      ...search,
      repositories: ["octo/repo"],
      permissions: { issues: "read" },
      // @ts-expect-error Library-only: the service doesn't read it, so the type refuses it.
      toolFilterEnforced: true,
    });
    expect(sent).toMatchObject({ repositories: ["octo/repo"], permissions: { issues: "read" } });
    expect(sent).not.toHaveProperty("toolFilterEnforced");
    expect(result.baseUrl).toBe("https://api.hubapi.com");
    expect(result.metadata).toEqual({ portalId: 1234567 });
  });

  it("fails closed on answers it can't read: an unknown code, a bad shape or no JSON is unavailable", async () => {
    const cases = [
      answering(403, JSON.stringify({ code: "allowed_anyway", message: "trust me", token: "x" })),
      answering(200, JSON.stringify({ token: 42 })),
      answering(200, JSON.stringify({ headers: {} })),
      answering(502, "<html>Bad gateway</html>"),
      answering(500, JSON.stringify({ error: "boom" })),
    ];
    for (const client of cases) await unavailable(client.token(search));
  });

  it("reads null only from a connector route's own 404, never from another server's catch-all one", async () => {
    const own = answering(404, JSON.stringify({ error: "connector_not_found", message: "No connector." }));
    expect(await own.connectors.get("notes", alice)).toBeNull();
    const catchAll = answering(404, JSON.stringify({ error: "not_found", message: "No such endpoint." }));
    await unavailable(catchAll.connectors.get("notes", alice));
    await unavailable(catchAll.connectors.policy("notes", alice));
  });

  it("reads a policy from a service of another version as the stricter one, and refuses a bare tool name", async () => {
    const older = answering(200, JSON.stringify({ approval: "writes", dmOnly: false, allowed: true }));
    expect(await older.connectors.policy("notes", alice)).toEqual({
      approval: "always",
      dmOnly: false,
      allowed: true,
    });
    const named = older.connectors.policy("notes", alice, "search" as never);
    await expect(named).rejects.toMatchObject({ code: "bad_request" });
    const list = { slug: "notes", protocol: "mcp", tools: [], truncated: false, skipped: 0 };
    await unavailable(answering(200, JSON.stringify(list)).connectors.tools("notes", alice));
  });

  it("maps the probe and tool-list routes' refusals and fails closed on a bad shape", async () => {
    const refused = answering(
      403,
      JSON.stringify({ error: "not_granted", code: "not_granted", message: "Not yours." }),
    );
    for (const call of [
      refused.connectors.probe("https://mcp.example.com/mcp", alice),
      refused.connectors.tools("notes", alice),
    ]) {
      const error = await call.catch((e: unknown) => e);
      expect(error).toBeInstanceOf(Refusal);
      expect((error as Refusal).code).toBe("not_granted");
    }
    const odd = answering(200, JSON.stringify({ authRequired: "yes", tools: "none" }));
    await unavailable(odd.connectors.probe("https://mcp.example.com/mcp", alice));
    await unavailable(odd.connectors.tools("notes", alice));
    let sent: { url?: string; body?: unknown } = {};
    const client = createClient({
      url: "https://connect.example.com",
      token: "oc_test",
      fetch: async (input, init) => {
        sent = { url: String(input), body: JSON.parse(String(init?.body)) };
        return Response.json(
          sent.url?.endsWith("/probe")
            ? { authRequired: false, authorizationServers: [], suggestion: { kind: "no_auth", message: "" } }
            : { slug: "a/b", protocol: "mcp", tools: [], missing: [], truncated: false, skipped: 0 },
        );
      },
    });
    await client.connectors.probe("https://mcp.example.com/mcp", alice, { ownerScope: "user" });
    expect(sent).toEqual({
      url: "https://connect.example.com/v1/connectors/probe",
      body: { url: "https://mcp.example.com/mcp", actor: alice, ownerScope: "user" },
    });
    await client.connectors.tools("a/b", alice);
    expect(sent).toEqual({
      url: "https://connect.example.com/v1/connectors/a%2Fb/tools",
      body: { principal: alice },
    });
  });

  it("refuses to follow a redirect, so the service token never goes elsewhere", async () => {
    const client = createClient({ url: base, token: "oc_test" });
    await unavailable(client.token(search));
    expect(seen).toContain("/v1/token");
    expect(seen.some((url) => url.startsWith("/elsewhere"))).toBe(false);
  });

  it("an aborted call is unavailable: the caller's signal, or the client's timeoutMs", async () => {
    const hanging = createClient({ url: `${base}/hang`, token: "oc_test" });
    const controller = new AbortController();
    const cancelled = hanging.token(search, { signal: controller.signal });
    controller.abort();
    expect((await unavailable(cancelled)).message).toContain("cancelled");

    const bounded = createClient({ url: `${base}/hang`, token: "oc_test", timeoutMs: 50 });
    expect((await unavailable(bounded.token(search))).message).toContain("didn't answer within 50 ms");
  });

  it("bounds every call by default, takes 0 for no timeout, and refuses a bad timeoutMs", async () => {
    const asked: number[] = [];
    const spy = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
      asked.push(ms);
      return AbortSignal.abort(new DOMException("timed out", "TimeoutError"));
    });
    try {
      const client = createClient({ url: `${base}/hang`, token: "oc_test" });
      expect((await unavailable(client.token(search))).message).toContain(
        `didn't answer within ${DEFAULT_TIMEOUT_MS} ms`,
      );
      expect(asked).toEqual([DEFAULT_TIMEOUT_MS]);
      const unbounded = createClient({ url: base, token: "oc_test", timeoutMs: 0 });
      await unavailable(unbounded.token(search));
      expect(asked).toEqual([DEFAULT_TIMEOUT_MS]);
    } finally {
      spy.mockRestore();
    }
    for (const timeoutMs of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => createClient({ url: base, token: "oc_test", timeoutMs })).toThrow(/timeoutMs/);
    }
  });
});
