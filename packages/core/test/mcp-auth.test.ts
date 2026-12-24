import { describe, expect, it } from "vitest";
import type { ConnectorInput, McpAuth } from "../src/connectors.js";
import { largestConnectorInput, parseConnectorInput } from "../src/connectors.js";
import { memoryStorage } from "../src/storage.js";
import { APP_PRINCIPAL, type Principal } from "../src/types.js";
import {
  carol,
  mcpConnector,
  mcpServer,
  publicFront,
  root,
  SECRET,
  type Setup,
  setup,
} from "./connector-helpers.js";
import { alice, bob } from "./helpers.js";

const KEY = "PLANTED-mcp-key-0123456789";
const ALLOW = { allowHosts: ["127.0.0.1"] };
const TOOLS = [{ name: "search" }, { name: "delete_note" }];

async function failure(promise: Promise<unknown>): Promise<Error & { code: string }> {
  return promise.then(
    () => {
      throw new Error("expected it to fail");
    },
    (error: unknown) => error as Error & { code: string },
  );
}

/** Pastes a key into the connect form, as the connect routes do. */
async function paste(s: Setup, values: Record<string, string>, principal: Principal = alice, slug = "notes") {
  const link = await s.connect.connectUrl({ connection: slug, principal });
  const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "form") throw new Error("expected a form");
  await s.connect.engine.submitForm(begun.formToken, values);
  return begun.fields;
}

const tokenFor = (s: Setup, principal: Principal = alice) =>
  s.connect.token({ connection: "notes", tool: "notes", principal });

describe("MCP connectors that take a pasted key", () => {
  it("stores each person's key through the form and sends it as a bearer token by default", async () => {
    const server = await mcpServer({ keyHeaders: { authorization: `Bearer ${KEY}` }, tools: TOOLS });
    const s = setup(ALLOW);
    const { connector } = await s.connect.admin.saveConnector(
      mcpConnector(server, { mcpAuth: { type: "key" } }),
      root,
    );
    expect(connector).toMatchObject({
      active: true,
      mcpAuth: { type: "key", headers: [{ name: "Authorization", prefix: "Bearer " }] },
    });
    expect((await failure(tokenFor(s))).code).toBe("not_connected");
    expect(await paste(s, { apiKey: KEY })).toEqual([
      { name: "apiKey", title: "API key", secret: true, optional: false },
    ]);
    expect(await tokenFor(s)).toEqual({
      token: KEY,
      headers: { authorization: `Bearer ${KEY}` },
      baseUrl: server.serverUrl,
      metadata: {},
    });
    const listed = await s.connect.listRemoteTools("notes", alice);
    expect(listed.tools.map((tool) => tool.name)).toEqual(["search", "delete_note"]);
    expect(await s.connect.listAvailableConnectors(alice)).toMatchObject([
      { slug: "notes", status: "connected", sendAs: "bearer", url: server.serverUrl },
    ]);
    // bob may use the connector but pasted nothing; carol may not use it.
    expect((await failure(tokenFor(s, bob))).code).toBe("not_connected");
    expect((await failure(tokenFor(s, carol))).code).toBe("not_granted");
  });

  it("sends the key in the named header with its own prefix, or none", async () => {
    for (const [header, expected] of [
      [{ name: "X-Api-Key" }, { "x-api-key": KEY }],
      [{ name: "Authorization" }, { authorization: KEY }],
      [{ name: "Authorization", prefix: "Token token=" }, { authorization: `Token token=${KEY}` }],
    ] as const) {
      const server = await mcpServer({ keyHeaders: expected as Record<string, string>, tools: TOOLS });
      const s = setup(ALLOW);
      await s.connect.admin.saveConnector(
        mcpConnector(server, { mcpAuth: { type: "key", headers: [header] } }),
        root,
      );
      await paste(s, { apiKey: KEY });
      expect((await tokenFor(s)).headers).toEqual(expected);
      expect((await s.connect.listRemoteTools("notes", alice)).tools).toHaveLength(2);
      expect(await s.connect.listAvailableConnectors(alice)).toMatchObject([
        { sendAs: "authorization" in expected ? "authorization" : "headers" },
      ]);
    }
  });

  it("takes a key for each of several headers, labelled on the form", async () => {
    const wanted = { "dd-api-key": "k-1", "dd-application-key": "k-2" };
    const server = await mcpServer({ keyHeaders: wanted, tools: TOOLS });
    const s = setup(ALLOW);
    await s.connect.admin.saveConnector(
      mcpConnector(server, {
        mcpAuth: {
          type: "key",
          headers: [{ name: "DD-API-KEY" }, { name: "DD-APPLICATION-KEY", title: "Application key" }],
        },
      }),
      root,
    );
    const missing = await failure(paste(s, { apiKey: "k-1" }));
    expect(missing).toMatchObject({ code: "bad_request", message: "Application key is required." });
    expect((await paste(s, { apiKey: "k-1", key2: "k-2" })).map((f) => f.title)).toEqual([
      "DD-API-KEY",
      "Application key",
    ]);
    expect((await tokenFor(s)).headers).toEqual(wanted);
  });

  it("shares an admin's key through an app connector, and gives no link to anyone else", async () => {
    const server = await mcpServer({ keyHeaders: { authorization: `Bearer ${KEY}` } });
    const s = setup(ALLOW);
    await s.connect.admin.saveConnector(
      mcpConnector(server, { authMode: "app", mcpAuth: { type: "key" } }),
      root,
    );
    await paste(s, { apiKey: KEY }, APP_PRINCIPAL);
    expect((await tokenFor(s, alice)).token).toBe(KEY);
    expect((await tokenFor(s, bob)).token).toBe(KEY);
    expect((await failure(tokenFor(s, carol))).code).toBe("not_granted");
  });

  it("cleans up what people paste, and refuses what a header can't carry without repeating it", async () => {
    const server = await mcpServer({ keyHeaders: { authorization: `Bearer ${KEY}` } });
    const s = setup(ALLOW);
    await s.connect.admin.saveConnector(mcpConnector(server, { mcpAuth: { type: "key" } }), root);
    for (const pasted of [`  ${KEY}\n`, `Bearer ${KEY}`, `bearer  ${KEY} `]) {
      await paste(s, { apiKey: pasted });
      expect((await tokenFor(s)).headers).toEqual({ authorization: `Bearer ${KEY}` });
    }
    for (const pasted of [`${KEY}\nsecond line`, `${KEY}\u2026`]) {
      const error = await failure(paste(s, { apiKey: pasted }));
      expect(error.code).toBe("bad_request");
      expect(error.message).not.toContain(KEY);
    }
  });

  it("never sends the key to another host the server redirects to", async () => {
    const other = await mcpServer({ noAuth: true });
    const server = await mcpServer({ redirectTo: other.serverUrl });
    const s = setup(ALLOW);
    await s.connect.admin.saveConnector(mcpConnector(server, { mcpAuth: { type: "key" } }), root);
    await paste(s, { apiKey: KEY });
    const error = await failure(s.connect.listRemoteTools("notes", alice));
    expect(error.code).toBe("provider_error");
    expect(JSON.stringify(error)).not.toContain(KEY);
    expect(other.mcpRequests).toEqual([]);
  });

  it("keeps a key the server turns down out of the error, the audit log and storage", async () => {
    const server = await mcpServer({ keyHeaders: { "x-api-key": "another" } });
    const storage = memoryStorage();
    const s = setup({ ...ALLOW, storage });
    await s.connect.admin.saveConnector(
      mcpConnector(server, { mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }] } }),
      root,
    );
    await s.connect.engine
      .saveCredentials({ connection: "notes", principal: alice, credentials: { apiKey: KEY } })
      .catch((error: unknown) => expect(String(error)).not.toContain(KEY));
    const error = await failure(s.connect.listRemoteTools("notes", alice));
    const seen = JSON.stringify([
      error,
      error.message,
      s.errors.map(String),
      await storage.listAudit(),
      await storage.listCredentials({}),
      await storage.listDefinitions(),
      await s.connect.listAvailableConnectors(alice),
      await s.connect.connections.list(),
    ]);
    expect(seen).not.toContain(KEY);
  });

  it("drops the stored keys when the URL or the header changes, not when a label does", async () => {
    const server = await mcpServer({ noAuth: true });
    const s = setup(ALLOW);
    const save = (mcpAuth: McpAuth | undefined, extra: Partial<ConnectorInput> = {}) =>
      s.connect.admin.saveConnector(
        mcpConnector(server, { ...(mcpAuth ? { mcpAuth } : {}), ...extra }),
        root,
      );
    const first = await save({ type: "key" });
    await paste(s, { apiKey: KEY });
    const label: McpAuth = {
      type: "key",
      headers: [{ name: "authorization", prefix: "Bearer ", title: "Token" }],
    };
    expect((await save(label)).connector.id).toBe(first.connector.id);
    expect((await tokenFor(s)).token).toBe(KEY);
    for (const [mcpAuth, extra] of [
      [{ type: "key", headers: [{ name: "X-Api-Key" }] }, {}],
      [{ type: "key" }, { url: `${server.serverUrl}/other` }],
      [undefined, {}],
    ] as [McpAuth | undefined, Partial<ConnectorInput>][]) {
      await save({ type: "key" });
      await paste(s, { apiKey: KEY });
      const before = (await s.connect.admin.getConnector("notes"))!.id;
      expect((await save(mcpAuth, extra)).connector.id).not.toBe(before);
      expect(await s.storage.listCredentials({ connection: "notes" })).toEqual([]);
    }
  });

  it("lets a person paste a key for their own connector on a public address", async () => {
    const server = await mcpServer({ keyHeaders: { authorization: `Bearer ${KEY}` }, tools: TOOLS });
    const front = publicFront(server);
    const s = setup({ allowUserConnectors: true, fetch: front.fetch });
    const mine: Partial<ConnectorInput> = {
      url: front.serverUrl,
      allowedGroups: [],
      ownerScope: "user",
      owner: alice,
      mcpAuth: { type: "key" },
    };
    await s.connect.admin.saveConnector(mcpConnector(server, mine), alice);
    await paste(s, { apiKey: KEY });
    expect((await s.connect.listRemoteTools("notes", alice)).tools).toHaveLength(2);
    expect((await failure(tokenFor(s, bob))).code).toBe("not_granted");
    // The same address rules as any personal connector: never an internal one, whatever allowHosts says.
    const internal = await failure(
      s.connect.admin.saveConnector(
        { ...mcpConnector(server, mine), slug: "inside", url: server.serverUrl },
        alice,
      ),
    );
    expect(internal.code).toBe("bad_request");
  });

  it("reuses a catalog MCP entry that takes an API key", async () => {
    const s = setup();
    const input: ConnectorInput = {
      slug: "render",
      name: "Render",
      protocol: "mcp",
      provider: "render-mcp",
      authMode: "user",
      allowedGroups: ["support"],
    };
    await s.connect.admin.saveConnector(input, root);
    await s.connect.engine
      .saveCredentials({ connection: "render", principal: alice, credentials: { apiKey: KEY } })
      .catch(() => undefined);
    expect(await s.connect.listAvailableConnectors(alice)).toMatchObject([
      { url: "https://mcp.render.com/mcp", sendAs: "bearer" },
    ]);
    const elsewhere = await failure(
      s.connect.admin.saveConnector({ ...input, url: "https://example.com/mcp" }, root),
    );
    expect(elsewhere.message).toContain("Leave url out");
    const api = await failure(s.connect.admin.saveConnector({ ...input, provider: "sendgrid" }, root));
    expect(api.message).toContain("must be a catalog MCP entry");
  });
});

describe("MCP connectors with no sign-in", () => {
  it("lists tools and hands out an empty credential, after the grant check and with an audit row", async () => {
    const server = await mcpServer({ noAuth: true, tools: TOOLS });
    const s = setup(ALLOW);
    await s.connect.admin.saveConnector(
      mcpConnector(server, { authMode: "app", mcpAuth: { type: "none" }, toolFilter: { allow: ["search"] } }),
      root,
    );
    expect(await s.connect.listAvailableConnectors(alice)).toMatchObject([
      { status: "connected", canConnect: false, sendAs: "none", url: server.serverUrl, dmOnly: false },
    ]);
    const request = { connection: "notes", tool: "notes", remoteTool: "search" };
    expect(await s.connect.token({ ...request, principal: alice })).toEqual({
      token: "",
      headers: {},
      baseUrl: server.serverUrl,
      metadata: {},
    });
    expect((await failure(s.connect.token({ ...request, principal: carol }))).code).toBe("not_granted");
    expect(
      (await failure(s.connect.token({ ...request, principal: alice, remoteTool: "delete_note" }))).code,
    ).toBe("not_granted");
    const rows = (await s.storage.listAudit()).filter((event) => event.action === "token");
    expect(rows.map((event) => event.decision)).toEqual(["refused", "refused", "allowed"]);
    expect((await s.connect.listRemoteTools("notes", alice)).tools).toMatchObject([
      { name: "search", allowed: true },
      { name: "delete_note", allowed: false },
    ]);
    expect(server.mcpRequests.every((headers) => headers.authorization === undefined)).toBe(true);
    expect(
      (await failure(s.connect.connectUrl({ connection: "notes", principal: APP_PRINCIPAL }))).code,
    ).toBe("bad_request");
  });

  it("says a server that wants sign-in after all wants it", async () => {
    const server = await mcpServer();
    const s = setup(ALLOW);
    await s.connect.admin.saveConnector(mcpConnector(server, { mcpAuth: { type: "none" } }), root);
    const error = await failure(s.connect.listRemoteTools("notes", alice));
    expect(error).toMatchObject({ code: "provider_error" });
    expect(error.message).toContain("this connector sends no credential");
  });
});

describe("mcpAuth: refusals", () => {
  const base = {
    slug: "notes",
    name: "Notes",
    protocol: "mcp",
    url: "https://mcp.example.com/mcp",
    authMode: "user",
  };
  const parse = (extra: Record<string, unknown>) => () => parseConnectorInput({ ...base, ...extra });
  const key = (...headers: unknown[]) => ({ mcpAuth: { type: "key", headers } });

  it("refuses a shape it can't use, naming the field", () => {
    expect(parse({ mcpAuth: { type: "query" } })).toThrow(/mcpAuth must be/);
    expect(parse({ mcpAuth: { type: "none", headers: [] } })).toThrow(/other than type/);
    expect(parse(key())).toThrow(/1 to 5 headers/);
    expect(parse(key({ name: "X Key" }))).toThrow(/headers\[0\]\.name/);
    expect(parse(key({ name: "a" }, { name: "A" }))).toThrow(/twice/);
    expect(parse(key({ name: "X-Key", value: SECRET }))).toThrow(/other than name, prefix, title/);
    expect(parse(key({ name: "X-Key", value: SECRET }))).not.toThrow(SECRET);
  });

  it("refuses a header the MCP connection sets itself", () => {
    for (const name of ["Host", "Content-Type", "Mcp-Session-Id", "Cookie", "Connection"]) {
      expect(parse(key({ name }))).toThrow(/sets itself/);
    }
  });

  it("refuses a prefix that would fill a template or run into the key", () => {
    for (const prefix of ["${apiKey} ", "a || b ", "x\r\ny: "]) {
      expect(parse(key({ name: "X-Key", prefix }))).toThrow(/printable ASCII/);
    }
    expect(parse(key({ name: "Authorization", prefix: "Bearer" }))).toThrow(/End it with a space/);
  });

  it("refuses mcpAuth beside a provider, OAuth client fields, or on an openapi connector", () => {
    const none = { mcpAuth: { type: "none" } };
    expect(parse({ ...none, provider: "linear-mcp" })).toThrow(/no provider/);
    expect(parse({ ...none, url: undefined, provider: "linear-mcp" })).toThrow(/no provider/);
    expect(parse({ ...none, clientId: "c" })).toThrow(/clientId is for OAuth/);
    expect(
      parse({
        ...none,
        protocol: "openapi",
        url: undefined,
        specUrl: "https://e.com/s.json",
        provider: "sybill",
      }),
    ).toThrow(/for mcp connectors/);
  });

  it("refuses scopes, which a pasted key doesn't carry", async () => {
    const server = await mcpServer({ noAuth: true });
    const s = setup(ALLOW);
    for (const type of ["key", "none"] as const) {
      const error = await failure(
        s.connect.admin.saveConnector(mcpConnector(server, { mcpAuth: { type }, scopes: ["read"] }), root),
      );
      expect(error.message).toContain("carry no scopes");
    }
  });

  it("counts mcpAuth in the largest connector the service must read", () => {
    expect(largestConnectorInput()).toHaveProperty("mcpAuth.headers.length", 5);
  });
});
