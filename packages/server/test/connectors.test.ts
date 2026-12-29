import { randomBytes } from "node:crypto";
import {
  CONNECTOR_LIMITS,
  type ConnectorInput,
  largestConnectorInput,
  memoryStorage,
  OpenConnectError,
  type Principal,
  Refusal,
} from "@dholliday3/open-connect";
import { createClient, type OpenConnectClient } from "@dholliday3/open-connect/client";
import { type FakeMcpServer, startFakeMcpServer } from "@dholliday3/open-connect-fake-provider";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkConfig, createService, type Service } from "../src/index.ts";
import { adminBodyLimit } from "../src/limits.ts";

const ORIGIN = "https://connect.example.com";
const WEB_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
const BOT_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
const SECRET = "PLANTED-connector-client-secret-77";
const root: Principal = { type: "user", id: "root" };
const alice: Principal = { type: "user", id: "alice" };
const bob: Principal = { type: "user", id: "bob" };

async function failure(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error("expected it to fail");
    },
    (error: unknown) => error,
  );
}

async function refusal(promise: Promise<unknown>): Promise<Refusal> {
  const error = await failure(promise);
  expect(error).toBeInstanceOf(Refusal);
  return error as Refusal;
}

describe("connectors through the service and the client", () => {
  let mcp: FakeMcpServer;
  let service: Service;
  /** A web UI: may manage connectors and use them. */
  let web: OpenConnectClient;
  /** A bot whose token names connections only: no connectors. */
  let bot: OpenConnectClient;
  const errors: Error[] = [];

  const raw = (path: string, init: RequestInit = {}, token = WEB_TOKEN) =>
    service.fetch(
      new Request(`${ORIGIN}${path}`, {
        ...init,
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      }),
    );

  function notes(extra: Partial<ConnectorInput> = {}): ConnectorInput {
    return {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: mcp.serverUrl,
      authMode: "user",
      allowedGroups: ["support"],
      ...extra,
    };
  }

  async function connectAlice(slug = "notes"): Promise<void> {
    const link = await web.connectUrl({ connection: slug, principal: alice });
    const begun = await service.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    await service.connect.engine.finishConnect(
      new URL(await mcp.approve(begun.url)).searchParams,
      begun.browserNonce,
    );
  }

  beforeAll(async () => {
    mcp = await startFakeMcpServer();
    service = createService({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: ORIGIN,
      connections: {},
      grants: { "open-connect:admin": ["user:root"] },
      groups: { "user:alice": ["support"], "user:bob": ["support"] },
      // The fake MCP server listens on 127.0.0.1, which connectors reach only when it is listed.
      allowHosts: ["127.0.0.1"],
      allowUserConnectors: true,
      definitionsRefreshMs: 0,
      // One test saves a key for a real provider's entry: nothing here may call it.
      checkKeys: false,
      callers: {
        web: { token: WEB_TOKEN, connections: [], connectors: true, manageConnectors: true },
        bot: { token: BOT_TOKEN, connections: [], connectors: false },
      },
      onError: (error) => errors.push(error),
    });
    const fetchVia = (input: RequestInfo | URL, init?: RequestInit) =>
      service.fetch(new Request(input, init));
    web = createClient({ url: ORIGIN, token: WEB_TOKEN, fetch: fetchVia });
    bot = createClient({ url: ORIGIN, token: BOT_TOKEN, fetch: fetchVia });
  });

  afterAll(async () => {
    await mcp.close();
  });

  it("refuses the admin routes to a caller without manageConnectors, and audits it", async () => {
    for (const call of [
      () => bot.connectors.list(root),
      () => bot.connectors.get("notes", root),
      () => bot.connectors.save(notes(), root),
      () => bot.connectors.delete("notes", root),
    ]) {
      const refused = await refusal(call());
      expect(refused.code).toBe("not_granted");
      expect(refused.message).toMatch(/manageConnectors/);
    }
    const audit = await service.connect.audit.list({ limit: 4 });
    expect(audit.every((e) => e.decision === "refused" && e.caller === "bot")).toBe(true);
    expect(await service.connect.engine.storage.listDefinitions()).toEqual([]);
  });

  it("refuses admin calls by an actor without open-connect:admin", async () => {
    for (const call of [
      () => web.connectors.list(alice),
      () => web.connectors.save(notes(), alice),
      () => web.connectors.delete("notes", alice),
    ]) {
      expect((await refusal(call())).code).toBe("not_granted");
    }
  });

  it("takes a person's API key for a connector, though no connection in the config has a form", async () => {
    await web.connectors.save(
      notes({
        slug: "calls",
        protocol: "openapi",
        provider: "sybill",
        specUrl: "https://api.sybill.ai/openapi.json",
        url: undefined,
      }),
      root,
    );
    const session = new URL(await web.connectUrl({ connection: "calls", principal: alice })).search.slice(1);
    const post = (path: string, body: string) =>
      service.fetch(
        new Request(`${ORIGIN}${path}`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", origin: ORIGIN },
          body,
        }),
      );
    const form = /name="form" value="([^"]+)"/.exec(await (await post("/connect/calls", session)).text())![1];
    const saved = await post("/connect/form", `form=${form}&field.apiKey=sk_live_${"a".repeat(40)}`);
    expect(saved.status).toBe(200);
    expect(await web.connections.list({ principal: alice })).toMatchObject([{ connection: "calls" }]);
    await web.connectors.delete("calls", root);
  });

  it("serves the providers and their tool sources to admins only", async () => {
    for (const call of [() => bot.providers.list(root), () => bot.providers.toolSources("linear", root)]) {
      const refused = await refusal(call());
      expect(refused.code).toBe("not_granted");
      expect(refused.message).toMatch(/manageConnectors/);
    }
    for (const call of [() => web.providers.list(alice), () => web.providers.toolSources("linear", alice)]) {
      expect((await refusal(call())).code).toBe("not_granted");
    }
    const audit = await service.connect.audit.list({ limit: 4 });
    expect(audit.map((e) => `${e.action} ${e.decision} ${e.caller}`).sort()).toEqual([
      "provider_list refused bot",
      "provider_list refused web",
      "provider_tool_sources refused bot",
      "provider_tool_sources refused web",
    ]);
    expect((await raw("/v1/providers")).status).toBe(400);

    const { providers } = await web.providers.list(root);
    expect(providers.find((p) => p.name === "linear")).toMatchObject({
      source: "open-connect",
      tools: { best: { kind: "mcp", source: "catalog" } },
    });
    const linear = await web.providers.toolSources("linear", root);
    expect(linear?.toolSources[0]).toMatchObject({
      kind: "mcp",
      url: "https://mcp.linear.app/mcp",
      // The catalog's MCP entry for Linear, whose sign-in a connector reuses.
      connector: { protocol: "mcp", provider: "linear-mcp" },
    });
    expect(await web.providers.toolSources("no-such-provider", root)).toBeNull();
    // Reading suggestions saves nothing.
    expect(await service.connect.engine.storage.listDefinitions()).toEqual([]);
  });

  it("refuses a body whose slug isn't the path's, and a missing actor", async () => {
    const mismatch = await raw("/v1/connectors/other", {
      method: "PUT",
      body: JSON.stringify({ actor: root, connector: notes() }),
    });
    expect(mismatch.status).toBe(400);
    const noActor = await raw("/v1/connectors");
    expect(noActor.status).toBe(400);
  });

  it("saves, reads, lists and deletes a connector, never returning its secret", async () => {
    const saved = await web.connectors.save(
      notes({ clientId: "pre", clientSecret: SECRET, authorizationServer: mcp.url }),
      root,
    );
    expect(saved.connector).toMatchObject({ slug: "notes", hasClientSecret: true, active: true });
    const got = await web.connectors.get("notes", root);
    const listed = await web.connectors.list(root);
    expect(listed.revision).toBe(saved.revision);
    expect(await web.connectors.get("missing", root)).toBeNull();
    expect(await (await raw("/v1/connectors/missing?actor=user:root")).json()).toMatchObject({
      error: "connector_not_found",
    });
    const bodies = [
      JSON.stringify([saved, got, listed]),
      await (await raw("/v1/connectors?actor=user:root")).text(),
      await (await raw("/v1/connectors/notes?actor=user:root")).text(),
      JSON.stringify(await service.connect.audit.list({ limit: 100 })),
      errors.map((e) => `${e.message} ${e.stack}`).join("\n"),
    ];
    for (const body of bodies) expect(body).not.toContain(SECRET);
    expect(await web.connectors.delete("notes", root)).toEqual({ deleted: true, credentialsDeleted: 0 });
    expect(await web.connectors.get("notes", root)).toBeNull();
  });

  it("answers a stale revision with a conflict the client rebuilds", async () => {
    const { revision } = await web.connectors.list(root);
    await web.connectors.save(notes({ slug: "race" }), root, { expectedRevision: revision });
    const error = await failure(
      web.connectors.save(notes({ slug: "race" }), root, { expectedRevision: revision }),
    );
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("conflict");
    await web.connectors.delete("race", root);
  });

  it("answers an invalid connector with a bad request naming the field, never its value", async () => {
    const error = await failure(
      web.connectors.save(notes({ url: "https://10.0.0.1/mcp", clientId: "c", clientSecret: SECRET }), root),
    );
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("bad_request");
    expect((error as Error).message).toMatch(/url is a loopback, private or link-local address/);
    expect((error as Error).message).not.toContain(SECRET);
  });

  it("serves tokens, the tool list, available connectors and the policy to a caller with connectors", async () => {
    await web.connectors.save(
      notes({ toolFilter: { block: ["delete"] }, approval: { default: "once" } }),
      root,
    );
    const [listed] = await web.connectors.available(alice);
    expect(listed).toMatchObject({
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      authMode: "user",
      status: "not_connected",
      canConnect: true,
      ownerScope: "org",
      url: mcp.serverUrl,
      toolFilter: { block: ["delete"] },
      approval: { default: "once" },
      dmOnly: true,
    });
    expect(listed!.credential).toBeUndefined();
    await connectAlice();
    expect((await web.connectors.available(alice))[0]!.status).toBe("connected");
    const token = await web.token({
      connection: "notes",
      principal: alice,
      tool: "notes",
      remoteTool: "search",
    });
    expect(token.token).toMatch(/^mcp_at/);
    expect(
      (
        await refusal(
          web.token({ connection: "notes", principal: alice, tool: "notes", remoteTool: "delete" }),
        )
      ).code,
    ).toBe("not_granted");
    // alsoFor is too: nobody who sends it may think those people were checked.
    const several = await raw("/v1/token", {
      method: "POST",
      body: JSON.stringify({
        connection: "notes",
        principal: alice,
        tool: "notes",
        remoteTool: "search",
        alsoFor: [],
      }),
    });
    expect(several.status).toBe(400);
    // toolFilterEnforced is library-only: the service never forwards it, so naming no tool is refused.
    const unnamed = await raw("/v1/token", {
      method: "POST",
      body: JSON.stringify({
        connection: "notes",
        principal: alice,
        tool: "notes",
        toolFilterEnforced: true,
      }),
    });
    expect(unnamed.status).toBe(403);
    expect(await unnamed.text()).not.toMatch(/mcp_at/);
    expect(await web.listTools(alice)).toEqual(["notes"]);
    expect(await web.connectors.policy("notes", alice, { name: "search" })).toEqual({
      approval: "once",
      dmOnly: true,
      allowed: true,
    });
    expect(await web.connectors.policy("notes", alice, { name: "delete" })).toMatchObject({ allowed: false });
    await web.connectors.save(notes({ approval: { default: "writes" } }), root);
    const asks = async (readOnly?: boolean) =>
      (
        await web.connectors.policy("notes", alice, {
          name: "search",
          ...(readOnly === undefined ? {} : { readOnly }),
        })
      ).approval;
    expect([await asks(true), await asks(false), await asks()]).toEqual(["never", "always", "always"]);
    for (const query of ["remoteTool=search&readOnly=yes", "readOnly=true"]) {
      expect((await raw(`/v1/connectors/notes/policy?principal=user:alice&${query}`)).status).toBe(400);
    }
    // carol isn't in support: no policy for her, the same answer as for a connector that doesn't exist.
    const carol: Principal = { type: "user", id: "carol" };
    const unusable = await refusal(web.connectors.policy("notes", carol));
    const missing = await refusal(web.connectors.policy("missing", alice));
    expect([unusable.code, missing.code]).toEqual(["not_granted", "not_granted"]);
    expect((await raw("/v1/connectors/notes/policy")).status).toBe(400);
    expect((await web.connections.list({ principal: alice })).map((c) => c.connection)).toEqual(["notes"]);

    // The bot's token names no connectors: it gets none of this.
    expect(
      (
        await refusal(
          bot.token({ connection: "notes", principal: alice, tool: "notes", remoteTool: "search" }),
        )
      ).code,
    ).toBe("not_granted");
    expect(await bot.listTools(alice)).toEqual([]);
    expect(await bot.connections.list({ principal: alice })).toEqual([]);
    expect((await refusal(bot.connectors.available(alice))).code).toBe("not_granted");
    expect((await refusal(bot.connectors.policy("notes", alice))).code).toBe("not_granted");
    expect((await refusal(bot.connectUrl({ connection: "notes", principal: alice }))).code).toBe(
      "not_granted",
    );

    expect(await web.connectors.delete("notes", root)).toEqual({ deleted: true, credentialsDeleted: 1 });
    expect(await service.connect.connections.list({ connection: "notes" })).toEqual([]);
  });

  it("refuses the probe and tool routes without their caller flag, and audits it", async () => {
    const probe = await refusal(bot.connectors.probe(mcp.serverUrl, root));
    expect(probe.message).toMatch(/manageConnectors/);
    const tools = await refusal(bot.connectors.tools("notes", alice));
    expect(tools.message).toMatch(/Set connectors/);
    const audit = await service.connect.audit.list({ limit: 2 });
    expect(audit.map((e) => [e.action, e.decision, e.caller])).toEqual([
      ["list_remote_tools", "refused", "bot"],
      ["connector_probe", "refused", "bot"],
    ]);
  });

  it("refuses a probe from a non-admin for an org connector, and bad bodies, before fetching anything", async () => {
    const before = mcp.calls.unauthenticated;
    expect((await refusal(web.connectors.probe(mcp.serverUrl, bob, { ownerScope: "org" }))).code).toBe(
      "not_granted",
    );
    // bob may probe for a personal connector, which never reaches a private address.
    const personal = await failure(web.connectors.probe(mcp.serverUrl, bob));
    expect(personal).toBeInstanceOf(OpenConnectError);
    expect((personal as OpenConnectError).code).toBe("bad_request");
    const post = (body: unknown) =>
      raw("/v1/connectors/probe", { method: "POST", body: JSON.stringify(body) });
    expect((await post({ url: mcp.serverUrl })).status).toBe(400);
    expect((await post({ url: mcp.serverUrl, actor: root, ownerScope: "team" })).status).toBe(400);
    expect((await post({ url: "not a url", actor: root })).status).toBe(400);
    expect((await post({ url: 7, actor: root })).status).toBe(400);
    // The largest probe body is within the route's bound: refused for what it says, not its size.
    const largest = await post({
      url: "\u0001".repeat(CONNECTOR_LIMITS.url),
      actor: { type: "agent", id: "\u0001".repeat(255) },
      ownerScope: "user",
    });
    expect(largest.status).not.toBe(413);
    expect(mcp.calls.unauthenticated).toBe(before);
  });

  it("probes an MCP server for an admin and stores nothing", async () => {
    const result = await web.connectors.probe(mcp.serverUrl, root);
    expect(result).toMatchObject({
      url: mcp.serverUrl,
      authRequired: true,
      authorizationServers: [mcp.url],
      dynamicRegistration: true,
      suggestion: { kind: "dcr" },
    });
    expect(await service.connect.engine.storage.listDefinitions()).toEqual([]);
    const [event] = await service.connect.audit.list({ limit: 1 });
    expect(event).toMatchObject({
      action: "connector_probe",
      decision: "allowed",
      principal: root,
      caller: "web",
    });
  });

  it("lists a connector's remote tools for someone who may use it, and disconnects one person", async () => {
    mcp.quirks.tools = [
      { name: "search", description: "Search notes", annotations: { readOnlyHint: true } },
      { name: "delete", description: "Delete a note" },
      { name: "bad name", description: "Not a tool name" },
    ];
    try {
      await web.connectors.save(notes({ slug: "listed", toolFilter: { block: ["delete"] } }), root);
      const carol: Principal = { type: "user", id: "carol" };
      const refused = [
        await refusal(web.connectors.tools("listed", carol)),
        await refusal(web.connectors.tools("missing", alice)),
      ];
      expect(refused.map((r) => [r.code, r.message])).toEqual([
        ["not_granted", refused[1]!.message],
        ["not_granted", refused[1]!.message],
      ]);
      expect((await raw("/v1/connectors/listed/tools", { method: "POST", body: "{}" })).status).toBe(400);
      // Not connected: the refusal says so, with no token.
      expect((await refusal(web.connectors.tools("listed", alice))).code).toBe("not_connected");
      await connectAlice("listed");
      const list = await web.connectors.tools("listed", alice);
      expect(list).toMatchObject({ slug: "listed", protocol: "mcp", truncated: false });
      expect(list.tools.map((t) => [t.name, t.usable, t.allowed])).toEqual([
        ["search", true, true],
        ["delete", true, false],
        ["bad name", false, false],
      ]);
      expect(JSON.stringify(list)).not.toMatch(/mcp_at|mcp_rt/);

      // The settings page: alice's own status, then her disconnect, which leaves bob's alone.
      const [mine] = await web.connectors.available(alice);
      expect(mine).toMatchObject({ slug: "listed", status: "connected" });
      expect(mine!.credential).toMatchObject({ refreshedAt: null });
      expect(await web.connections.revoke("listed", alice)).toMatchObject({ deleted: true });
      expect((await web.connectors.available(alice))[0]).toMatchObject({ status: "not_connected" });
      expect((await web.connectors.available(alice))[0]!.credential).toBeUndefined();
      expect((await refusal(web.connectors.tools("listed", alice))).code).toBe("not_connected");
    } finally {
      mcp.quirks.tools = [];
      await web.connectors.delete("listed", root);
    }
  });

  it("lets a person manage, and read, only their own personal connector", async () => {
    // allowHosts never applies to a personal connector, so it names a public URL.
    const mine = notes({
      slug: "alices",
      url: "https://mcp.example.com/mcp",
      allowedGroups: [],
      ownerScope: "user",
      owner: alice,
    });
    await web.connectors.save(mine, alice);
    expect((await web.connectors.get("alices", alice))!.owner).toEqual(alice);
    expect((await refusal(web.connectors.get("alices", bob))).code).toBe("not_granted");
    expect((await refusal(web.connectors.delete("alices", bob))).code).toBe("not_granted");
    // A slug that can't be one gets the same answer as someone else's: a non-admin can't tell them apart.
    expect((await raw("/v1/connectors/Not_A_Slug?actor=user:bob")).status).toBe(403);
    expect((await raw("/v1/connectors/Not_A_Slug?actor=user:root")).status).toBe(400);
    expect((await web.connectors.available(bob)).map((c) => c.slug)).toEqual([]);
    expect(await web.connectors.delete("alices", alice)).toMatchObject({ deleted: true });
  });

  it("takes the largest valid connector body and refuses a larger one with 413", async () => {
    const largest = JSON.stringify({ actor: root, connector: largestConnectorInput() });
    expect(Buffer.byteLength(largest)).toBeLessThanOrEqual(adminBodyLimit());
    const fits = await raw(`/v1/connectors/${"x".repeat(63)}`, { method: "PUT", body: largest });
    // Not too large; refused for what it says (its slug doesn't match, its values aren't real).
    expect(fits.status).toBe(400);
    const over = await raw("/v1/connectors/notes", {
      method: "PUT",
      body: JSON.stringify({ actor: root, connector: { slug: "notes", pad: "x".repeat(adminBodyLimit()) } }),
    });
    expect(over.status).toBe(413);
    // The other routes keep their own, smaller bound.
    const token = await raw("/v1/token", {
      method: "POST",
      body: JSON.stringify({ pad: "x".repeat(adminBodyLimit()) }),
    });
    expect(token.status).toBe(413);
  });

  it("needs connections on a caller unless it has connectors", () => {
    const base = { connections: {}, callers: {} as Record<string, unknown> };
    expect(() => checkConfig({ ...base, callers: { a: { token: WEB_TOKEN, connections: [] } } })).toThrow(
      /connections/,
    );
    expect(() =>
      checkConfig({ ...base, callers: { a: { token: WEB_TOKEN, connections: [], connectors: true } } }),
    ).not.toThrow();
    expect(() =>
      checkConfig({ ...base, callers: { a: { token: WEB_TOKEN, connections: ["x"] } }, allowHosts: "x" }),
    ).toThrow(/allowHosts/);
  });
});

describe("POST /v1/connectors/:slug/tools and connect links", () => {
  const LINK_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;
  let mcp: FakeMcpServer;
  let service: Service;
  const post = (path: string, body: unknown, token = WEB_TOKEN) =>
    service.fetch(
      new Request(`${ORIGIN}${path}`, {
        method: path.startsWith("/v1/connectors/") && !path.endsWith("/tools") ? "PUT" : "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify(body),
      }),
    );

  beforeAll(async () => {
    mcp = await startFakeMcpServer();
    service = createService({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      publicUrl: ORIGIN,
      connections: {},
      grants: { "open-connect:admin": ["user:root"] },
      groups: { "user:alice": ["support"] },
      allowHosts: ["127.0.0.1"],
      definitionsRefreshMs: 0,
      callers: {
        web: { token: WEB_TOKEN, connections: [], connectors: true, manageConnectors: true },
        linker: { token: LINK_TOKEN, connections: [], connectors: true, refusalLinks: true },
      },
    });
    const saved = await post("/v1/connectors/notes", {
      actor: root,
      connector: {
        slug: "notes",
        name: "Notes",
        protocol: "mcp",
        url: mcp.serverUrl,
        authMode: "user",
        allowedGroups: ["support"],
      },
    });
    expect(saved.status).toBe(200);
  });
  afterAll(async () => {
    await mcp.close();
  });

  it("puts no connect link in a not_connected refusal for a caller without refusalLinks, like /v1/token", async () => {
    const token = await post("/v1/token", { connection: "notes", principal: alice, tool: "notes" });
    expect(token.status).toBe(409);
    expect(await token.json()).not.toHaveProperty("connectUrl");
    const tools = await post("/v1/connectors/notes/tools", { principal: alice });
    expect(tools.status).toBe(409);
    expect(await tools.json()).not.toHaveProperty("connectUrl");
  });

  it("gives a refusalLinks caller the link and audits it as connect_url with the caller", async () => {
    const tools = await post("/v1/connectors/notes/tools", { principal: alice }, LINK_TOKEN);
    expect(tools.status).toBe(409);
    expect(await tools.json()).toHaveProperty("connectUrl");
    const events = await service.connect.audit.list({ limit: 5 });
    expect(
      events.some(
        (e) =>
          e.action === "connect_url" &&
          e.decision === "allowed" &&
          e.caller === "linker" &&
          e.connection === "notes",
      ),
    ).toBe(true);
  });
});
