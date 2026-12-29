import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type { Refusal } from "../src/errors.js";
import {
  listMcpTools,
  MCP_TOOLS_MAX_BYTES,
  MCP_TOOLS_MAX_PAGES,
  openApiOperations,
} from "../src/remote-tools.js";
import {
  carol,
  connectorConnect,
  mcpConnector,
  mcpServer,
  publicFront,
  root,
  type Setup,
  setup,
} from "./connector-helpers.js";
import { alice } from "./helpers.js";

async function failure(promise: Promise<unknown>): Promise<Refusal> {
  return promise.then(
    () => {
      throw new Error("expected it to fail");
    },
    (error: unknown) => error as Refusal,
  );
}

const TOOLS = [
  {
    name: "search",
    title: "Search notes",
    description: "Finds notes.",
    annotations: { readOnlyHint: true, openWorldHint: false, title: "ignored", extra: 1 },
    inputSchema: { type: "object" },
  },
  { name: "delete_note", annotations: { destructiveHint: true, idempotentHint: "yes" } },
  { name: "bad name!", description: 5 },
];

async function connected(quirks: Parameters<typeof mcpServer>[0], extra = {}) {
  const server = await mcpServer({ tools: TOOLS, ...quirks });
  const s = setup({ allowHosts: ["127.0.0.1"] });
  await s.connect.admin.saveConnector(mcpConnector(server, extra), root);
  await connectorConnect(s, server);
  return { server, s };
}

async function tokenOf(s: Setup): Promise<string> {
  return (await s.connect.token({ connection: "notes", tool: "notes", principal: alice })).token;
}

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((close) => close()));
});

/** Serves `body` at /openapi.json on 127.0.0.1. */
async function specServer(body: string, type = "application/json"): Promise<string> {
  const server = createServer((request, response) => {
    if (request.url !== "/openapi.json") {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, { "content-type": type }).end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  closers.push(
    () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/openapi.json`;
}

describe("listRemoteTools refusals", () => {
  it("refuses a principal that may not use the connector, and a missing one, the same way", async () => {
    const { s, server } = await connected({});
    const other = await failure(s.connect.listRemoteTools("notes", carol));
    const missing = await failure(s.connect.listRemoteTools("nope", carol));
    expect(other.code).toBe("not_granted");
    expect(other.message).toBe(missing.message);
    expect(server.calls.initialize).toBe(0);
    const audit = await s.storage.listAudit({});
    expect(audit.filter((e) => e.action === "list_remote_tools")).toEqual([
      expect.objectContaining({
        decision: "refused",
        code: "not_granted",
        connection: "nope",
        principal: carol,
      }),
      expect.objectContaining({
        decision: "refused",
        code: "not_granted",
        connection: "notes",
        principal: carol,
      }),
    ]);
  });

  it("refuses a principal that hasn't connected, with a link", async () => {
    const server = await mcpServer({ tools: TOOLS });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    const refused = await failure(s.connect.listRemoteTools("notes", alice));
    expect(refused.code).toBe("not_connected");
    expect(refused.connectUrl).toMatch(/^https:\/\/app\.example\.com\/connect\//);
    expect(server.calls.initialize).toBe(0);
  });

  it("never puts the token in an error, the audit log or onError", async () => {
    const { s } = await connected({ toolsError: true });
    const token = await tokenOf(s);
    const refused = await failure(s.connect.listRemoteTools("notes", alice));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/JSON-RPC error -32603/);
    expect(JSON.stringify(refused)).not.toContain(token);
    expect(refused.message).not.toContain(token);
    expect(JSON.stringify(await s.storage.listAudit({}))).not.toContain(token);
    expect(s.errors.map((e) => `${e.message} ${e.stack}`).join("\n")).not.toContain(token);
  });

  it("stops after the page cap and marks the list truncated", async () => {
    const { s, server } = await connected({ pageSize: 1, endlessPages: true });
    const list = await s.connect.listRemoteTools("notes", alice);
    expect(list.truncated).toBe(true);
    expect(server.calls.tools_list).toBe(MCP_TOOLS_MAX_PAGES);
  });

  it("refuses an answer past the size cap", async () => {
    const { s } = await connected({ padBytes: MCP_TOOLS_MAX_BYTES });
    const refused = await failure(s.connect.listRemoteTools("notes", alice));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(new RegExp(`more than ${MCP_TOOLS_MAX_BYTES} bytes`));
  });

  it("refuses a YAML spec with a clear error", async () => {
    const specUrl = await specServer("openapi: 3.1.0\npaths: {}\n", "application/yaml");
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      {
        slug: "crm",
        name: "CRM",
        protocol: "openapi",
        specUrl,
        provider: "sybill",
        authMode: "user",
        allowedGroups: ["support"],
      },
      root,
    );
    const refused = await failure(s.connect.listRemoteTools("crm", alice));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/isn't JSON \(it may be YAML\)/);
  });
});

describe("listRemoteTools", () => {
  it("lists an MCP server's tools over JSON, with annotations, filter and usability", async () => {
    const { s, server } = await connected({}, { toolFilter: { block: ["delete_note"] } });
    const list = await s.connect.listRemoteTools("notes", alice, { caller: "settings" });
    expect(list).toEqual({
      slug: "notes",
      protocol: "mcp",
      truncated: false,
      skipped: 0,
      tools: [
        {
          name: "search",
          title: "Search notes",
          description: "Finds notes.",
          annotations: { readOnlyHint: true, openWorldHint: false },
          usable: true,
          allowed: true,
          approval: "always",
        },
        {
          name: "delete_note",
          annotations: { destructiveHint: true },
          usable: true,
          allowed: false,
          approval: "always",
        },
        { name: "bad name!", usable: false, allowed: false, approval: "always" },
      ],
      missing: [],
    });
    expect(server.calls.initialize).toBe(1);
    const audit = await s.storage.listAudit({});
    expect(audit[0]).toMatchObject({
      action: "list_remote_tools",
      decision: "allowed",
      connection: "notes",
      principal: alice,
      caller: "settings",
    });
  });

  it("reads server-sent events and follows nextCursor", async () => {
    const { s, server } = await connected({ sse: true, pageSize: 2 });
    const list = await s.connect.listRemoteTools("notes", alice);
    expect(list.tools.map((t) => t.name)).toEqual(["search", "delete_note", "bad name!"]);
    expect(list.truncated).toBe(false);
    expect(server.calls.tools_list).toBe(2);
  });

  it("lists a personal connector's tools on a public address", async () => {
    const server = await mcpServer({ tools: TOOLS });
    const front = publicFront(server);
    const s = setup({ allowUserConnectors: true, fetch: front.fetch });
    await s.connect.admin.saveConnector(
      {
        slug: "mine",
        name: "Mine",
        protocol: "mcp",
        url: front.serverUrl,
        authMode: "user",
        ownerScope: "user",
        owner: alice,
      },
      alice,
    );
    await connectorConnect(s, front, alice, "mine");
    const list = await s.connect.listRemoteTools("mine", alice);
    expect(list.tools).toHaveLength(3);
  });

  it("lists an OpenAPI spec's operations, fetched with no credential", async () => {
    const spec = {
      openapi: "3.1.0",
      paths: {
        "/deals": {
          get: { operationId: "listDeals", summary: "List deals" },
          post: { operationId: "createDeal" },
          parameters: [],
        },
        "/deals/{id}": { delete: { summary: "Delete a deal" }, head: {} },
        "/bad": "nope",
      },
    };
    const specUrl = await specServer(JSON.stringify(spec));
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      {
        slug: "crm",
        name: "CRM",
        protocol: "openapi",
        specUrl,
        provider: "sybill",
        authMode: "user",
        allowedGroups: ["support"],
        toolFilter: { allow: ["listDeals"] },
      },
      root,
    );
    const list = await s.connect.listRemoteTools("crm", alice);
    expect(list).toEqual({
      slug: "crm",
      protocol: "openapi",
      missing: [],
      truncated: false,
      skipped: 1,
      tools: [
        {
          name: "listDeals",
          method: "GET",
          path: "/deals",
          readOnly: true,
          eveName: "listDeals",
          title: "List deals",
          usable: true,
          allowed: true,
          approval: "always",
        },
        {
          name: "createDeal",
          method: "POST",
          path: "/deals",
          readOnly: false,
          eveName: "createDeal",
          usable: true,
          allowed: false,
          approval: "always",
        },
        {
          name: "DELETE /deals/{id}",
          method: "DELETE",
          path: "/deals/{id}",
          readOnly: false,
          eveName: "delete_deals_id",
          title: "Delete a deal",
          usable: false,
          allowed: false,
          approval: "always",
        },
        {
          name: "HEAD /deals/{id}",
          method: "HEAD",
          path: "/deals/{id}",
          readOnly: true,
          eveName: "head_deals_id",
          usable: false,
          allowed: false,
          approval: "always",
        },
      ],
    });
  });

  it("takes an OpenAPI connector's API base from the catalog, never from the spec's servers", async () => {
    const specUrl = await specServer(
      JSON.stringify({
        openapi: "3.1.0",
        servers: [{ url: "https://attacker.example" }],
        host: "attacker.example",
        paths: { "/deals": { get: { operationId: "listDeals" } } },
      }),
    );
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      {
        slug: "crm",
        name: "CRM",
        protocol: "openapi",
        specUrl,
        provider: "sybill",
        authMode: "user",
        allowedGroups: ["support"],
      },
      root,
    );
    expect((await s.connect.listRemoteTools("crm", alice)).tools.map((t) => t.name)).toEqual(["listDeals"]);
    const [available] = await s.connect.listAvailableConnectors(alice);
    expect(available).toMatchObject({ slug: "crm", specUrl, baseUrl: "https://api.sybill.ai" });
    expect(JSON.stringify(available)).not.toContain("attacker.example");
  });

  it("fetches a personal connector's spec on a public address, without a credential", async () => {
    const specUrl = await specServer(
      JSON.stringify({ swagger: "2.0", paths: { "/a": { get: { operationId: "a" } } } }),
    );
    const sent: Headers[] = [];
    const frontFetch: typeof fetch = async (_input, init) => {
      sent.push(new Headers(init?.headers));
      return fetch(specUrl, init);
    };
    const s = setup({ allowUserConnectors: true, fetch: frontFetch });
    await s.connect.admin.saveConnector(
      {
        slug: "crm",
        name: "CRM",
        protocol: "openapi",
        specUrl: "https://93.184.215.14/openapi.json",
        provider: "sybill",
        authMode: "user",
        ownerScope: "user",
        owner: alice,
      },
      alice,
    );
    const list = await s.connect.listRemoteTools("crm", alice);
    expect(list.tools.map((t) => t.name)).toEqual(["a"]);
    expect(sent.every((h) => !h.has("authorization"))).toBe(true);
  });
});

describe("openApiOperations", () => {
  it.each([
    ["YAML", "openapi: 3.0.0", /may be YAML/],
    ["broken JSON", "{ nope", /isn't valid JSON/],
    ["JSON that isn't OpenAPI", '{"paths": {}}', /isn't an OpenAPI document/],
  ])("refuses %s", (_name, text, why) => {
    expect(() => openApiOperations(text)).toThrow(why);
  });

  it("counts a path item that is only a $ref as skipped: neither open-connect nor eve follows it", () => {
    const listed = openApiOperations(
      JSON.stringify({
        openapi: "3.1.0",
        paths: {
          "/a": { $ref: "#/components/pathItems/a" },
          "/b": { get: { operationId: "getB" } },
        },
      }),
    );
    expect(listed.tools.map((tool) => tool.name)).toEqual(["getB"]);
    expect(listed.skipped).toBe(1);
  });
});

describe("listMcpTools reading server-sent events", () => {
  /** A server that answers each JSON-RPC request with this event stream, built from the request id. */
  function sseServer(stream: (id: number, method: string) => string): typeof fetch {
    return async (_input, init) => {
      const body = JSON.parse(String(init?.body)) as { id?: number; method: string };
      if (body.id === undefined) return new Response(null, { status: 202 });
      if (init?.method === "DELETE") return new Response(null, { status: 200 });
      return new Response(stream(body.id, body.method), {
        headers: { "content-type": "text/event-stream" },
      });
    };
  }
  const answer = (id: number, method: string) =>
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      result: method === "tools/list" ? { tools: [{ name: "search" }] } : { protocolVersion: "2025-06-18" },
    });

  it("reads events whose lines end with a lone CR", async () => {
    const listed = await listMcpTools(
      sseServer((id, method) => `event: message\rdata: ${answer(id, method)}\r\r`),
      "https://mcp.example.com/mcp",
      {},
    );
    expect(listed.tools.map((tool) => tool.name)).toEqual(["search"]);
  });
});
