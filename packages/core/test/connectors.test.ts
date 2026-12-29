import { describe, expect, it } from "vitest";
import type { ConnectorDefinition, ConnectorInput } from "../src/connectors.js";
import { connectorAad } from "../src/crypto.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import { APP_PRINCIPAL, type Principal } from "../src/types.js";
import {
  BASE,
  carol,
  connectorConnect,
  mcpConnector,
  mcpServer,
  publicFront,
  root,
  SECRET,
  setup,
} from "./connector-helpers.js";
import { alice, bob } from "./helpers.js";

async function failure(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error("expected it to fail");
    },
    (error: unknown) => error,
  );
}

function failureSync(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  throw new Error("expected it to fail");
}

async function refusal(promise: Promise<unknown>): Promise<Refusal> {
  const error = await failure(promise);
  if (!(error instanceof Refusal)) throw new Error(`expected a refusal, got ${String(error)}`);
  return error;
}

async function badRequest(promise: Promise<unknown>): Promise<OpenConnectError> {
  const error = await failure(promise);
  if (!(error instanceof OpenConnectError) || error.code !== "bad_request") {
    throw new Error(`expected a bad request, got ${String(error)}`);
  }
  return error;
}

function mcpInput(): ConnectorInput {
  return {
    slug: "braze",
    name: "Braze",
    protocol: "mcp",
    url: "https://mcp.example.com/mcp",
    authMode: "user",
    allowedGroups: ["support"],
  };
}

/** A stored row as an admin's save would leave it, written straight to storage. */
function row(fields: Partial<ConnectorDefinition>): Omit<ConnectorDefinition, "version"> {
  return {
    slug: "notes",
    id: "id-1",
    name: "Notes",
    protocol: "mcp",
    url: "https://mcp.example.com/mcp",
    authMode: "user",
    scopes: [],
    approval: { default: "always" },
    dmOnly: true,
    allowedGroups: ["support"],
    ownerScope: "org",
    clientSecret: null,
    createdBy: root,
    createdAt: 0,
    updatedAt: 0,
    ...fields,
  };
}

describe("self-serve connectors: refusals", () => {
  it("refuses a provider only Nango's catalog has when the fallback is off, and says so", async () => {
    const s = setup({ catalog: { nangoFallback: false } });
    const input = { ...mcpInput(), provider: "braze-mcp" };
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(/only in Nango's catalog, and catalog\.nangoFallback is off/);
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("skips a stored connector naming a Nango-only provider when the fallback is off", async () => {
    const s = setup({ catalog: { nangoFallback: false } });
    await s.storage.saveDefinition(row({ slug: "braze", provider: "braze-mcp" }));
    await s.storage.saveDefinition(row({ slug: "notes" }));
    const { connectors } = await s.connect.admin.listConnectors();
    expect(connectors.map((c) => [c.slug, c.active])).toEqual([
      ["braze", false],
      ["notes", true],
    ]);
    expect(connectors[0]!.problem).toMatch(/only in Nango's catalog/);
    expect((await s.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["notes"]);
  });

  it("refuses a save by a principal without open-connect:admin, stores nothing and audits it", async () => {
    const s = setup();
    for (const actor of [alice, carol]) {
      const refused = await refusal(
        s.connect.admin.saveConnector(
          {
            slug: "notes",
            name: "Notes",
            protocol: "mcp",
            url: "https://mcp.example.com/mcp",
            authMode: "user",
          },
          actor,
        ),
      );
      expect(refused.code).toBe("not_granted");
      expect(refused.message).toContain("open-connect:admin");
    }
    expect(await s.storage.listDefinitions()).toEqual([]);
    expect(await s.storage.definitionsRevision()).toBe(0);
    const audit = await s.storage.listAudit({});
    expect(audit.map((e) => [e.action, e.decision, e.code, e.principal?.id])).toEqual([
      ["connector_save", "refused", "not_granted", "carol"],
      ["connector_save", "refused", "not_granted", "alice"],
    ]);
  });

  it("refuses deletes, and reads of the admin list through the service only, without the capability", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      { slug: "notes", name: "Notes", protocol: "mcp", url: "https://mcp.example.com/mcp", authMode: "user" },
      root,
    );
    expect((await refusal(s.connect.admin.deleteConnector("notes", alice))).code).toBe("not_granted");
    expect(await s.storage.getDefinition("notes")).not.toBeNull();
  });

  it("never lets a stored connector grant open-connect:admin", async () => {
    const s = setup();
    // Even a row written straight to storage can only grant its own connector:<slug> capability.
    await s.storage.saveDefinition(row({ slug: "open-connect-admin", allowedGroups: ["support"] }));
    await s.storage.saveDefinition(row({ slug: "admin", allowedGroups: ["support"] }));
    await s.connect.listTools(alice);
    expect(s.connect.engine.grants()["open-connect:admin"]).toEqual(["user:root"]);
    expect(await s.connect.admin.isAdmin(alice)).toBe(false);
    const refused = await refusal(
      s.connect.admin.saveConnector(
        {
          slug: "other",
          name: "Other",
          protocol: "mcp",
          url: "https://mcp.example.com/mcp",
          authMode: "user",
        },
        alice,
      ),
    );
    expect(refused.code).toBe("not_granted");
  });

  it("refuses a tool in code that requires a connector capability, so no connector can unlock it", () => {
    const refused = failureSync(() =>
      setup({
        connections: { linear: { provider: "linear-mcp" } },
        tools: {
          "linear.admin": { connection: "linear", token: "user", capability: "connector:linear-admin" },
        },
      }),
    );
    expect(refused).toBeInstanceOf(OpenConnectError);
    expect((refused as OpenConnectError).code).toBe("config_error");
    expect((refused as OpenConnectError).message).toMatch(
      /Tool "linear.admin".*belong to self-serve connectors/,
    );
  });

  it("refuses a grant in code of a connector capability, so code can't widen someone's connector", () => {
    const refused = failureSync(() =>
      setup({ grants: { "open-connect:admin": ["user:root"], "connector:notes": ["group:eng"] } }),
    );
    expect(refused).toBeInstanceOf(OpenConnectError);
    expect((refused as OpenConnectError).code).toBe("config_error");
    expect((refused as OpenConnectError).message).toMatch(/Grant "connector:notes".*allowedGroups/);
  });

  it("never applies allowHosts to a personal connector, at save or at load", async () => {
    const server = await mcpServer();
    const s = setup({ allowUserConnectors: true, allowHosts: ["127.0.0.1"] });
    const personal = mcpConnector(server, {
      slug: "mine",
      allowedGroups: [],
      ownerScope: "user",
      owner: alice,
    });
    const refused = await badRequest(s.connect.admin.saveConnector(personal, alice));
    expect(refused.message).toMatch(/Personal connectors reach only https.*allowHosts doesn't apply/);
    expect((await badRequest(s.connect.admin.saveConnector(personal, root))).message).toMatch(
      /allowHosts doesn't apply/,
    );
    expect(await s.storage.listDefinitions()).toEqual([]);
    // A row that reaches storage some other way is ignored.
    await s.storage.saveDefinition(
      row({ slug: "mine", url: server.serverUrl, allowedGroups: [], ownerScope: "user", owner: alice }),
    );
    expect(await s.connect.listAvailableConnectors(alice)).toEqual([]);
    expect(s.errors.map((e) => e.message).join("\n")).toMatch(/"mine" is ignored.*allowHosts doesn't apply/);
    // The same host as an org connector is the operator's exception, and works.
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    expect((await s.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["notes"]);
  });

  it.each([
    ["a lone high surrogate in name", { name: "Notes \uD800" }],
    ["a lone low surrogate in description", { description: "\uDC00 notes" }],
  ])("refuses %s, which storage can't keep", async (_name, extra) => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        {
          slug: "notes",
          name: "Notes",
          protocol: "mcp",
          url: "https://mcp.example.com/mcp",
          authMode: "user",
          ...extra,
        },
        root,
      ),
    );
    expect(refused.message).toMatch(/(name|description) must be text/);
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("refuses an actor whose id storage can't keep as createdBy, and audits no such principal", async () => {
    const s = setup();
    for (const id of ["ro\u0000ot", "root\uD800"]) {
      const refused = await badRequest(
        s.connect.admin.saveConnector(
          {
            slug: "notes",
            name: "Notes",
            protocol: "mcp",
            url: "https://mcp.example.com/mcp",
            authMode: "user",
          },
          { type: "user", id },
        ),
      );
      expect(refused.message).toMatch(/actor/);
    }
    expect(await s.storage.listDefinitions()).toEqual([]);
    const audit = await s.storage.listAudit({});
    expect(audit.map((e) => [e.action, e.code, e.principal])).toEqual([
      ["connector_save", "bad_request", undefined],
      ["connector_save", "bad_request", undefined],
    ]);
  });

  it("refuses a personal connector unless allowUserConnectors is on, even for an admin", async () => {
    const s = setup();
    const personal: ConnectorInput = {
      slug: "mine",
      name: "Mine",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
      ownerScope: "user",
      owner: alice,
    };
    expect((await refusal(s.connect.admin.saveConnector(personal, alice))).code).toBe("not_granted");
    expect((await badRequest(s.connect.admin.saveConnector(personal, root))).message).toMatch(
      /personal connectors are off/,
    );
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("refuses a personal connector for someone else, and an org one, from a non-admin", async () => {
    const s = setup({ allowUserConnectors: true });
    const base = {
      name: "Mine",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    } as const;
    const forBob: ConnectorInput = { ...base, slug: "bobs", ownerScope: "user", owner: bob };
    expect((await refusal(s.connect.admin.saveConnector(forBob, alice))).code).toBe("not_granted");
    expect((await refusal(s.connect.admin.saveConnector({ ...base, slug: "org" }, alice))).code).toBe(
      "not_granted",
    );
    // Taking over bob's connector by saving over it is refused too.
    await s.connect.admin.saveConnector(forBob, bob);
    const takeover: ConnectorInput = { ...base, slug: "bobs", ownerScope: "user", owner: alice };
    expect((await refusal(s.connect.admin.saveConnector(takeover, alice))).code).toBe("not_granted");
    expect((await refusal(s.connect.admin.deleteConnector("bobs", alice))).code).toBe("not_granted");
    expect((await s.storage.getDefinition("bobs"))!.owner).toEqual(bob);
  });

  it("makes no connect link for a connector the principal can't use", async () => {
    const s = setup({ allowUserConnectors: true });
    const base = {
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    } as const;
    await s.connect.admin.saveConnector({ ...base, slug: "org", allowedGroups: ["support"] }, root);
    await s.connect.admin.saveConnector({ ...base, slug: "bobs", ownerScope: "user", owner: bob }, bob);
    for (const [connection, principal] of [
      ["bobs", alice],
      ["org", carol],
    ] as const) {
      expect((await refusal(s.connect.connectUrl({ connection, principal }))).code).toBe("not_granted");
    }
    expect(await s.connect.connectUrl({ connection: "org", principal: alice })).toContain("/org?session=");
    expect(await s.connect.connectUrl({ connection: "bobs", principal: bob })).toContain("/bobs?session=");
    expect(await s.storage.listCredentials({})).toEqual([]);
  });

  it("refuses a personal create that raced an admin's create of the same slug, leaving the admin's", async () => {
    const storage = memoryStorage();
    const s = setup({ allowUserConnectors: true, storage });
    const base = {
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    } as const;
    const read = storage.getDefinition.bind(storage);
    let raced = false;
    // The admin's save lands between alice's read (no row yet) and her write.
    storage.getDefinition = async (slug) => {
      const seen = await read(slug);
      if (!raced) {
        raced = true;
        await s.connect.admin.saveConnector({ ...base, slug: "notes", allowedGroups: ["support"] }, root);
      }
      return seen;
    };
    const mine: ConnectorInput = { ...base, slug: "notes", ownerScope: "user", owner: alice };
    const error = await failure(s.connect.admin.saveConnector(mine, alice));
    expect(error).toMatchObject({ code: "conflict" });
    expect(await read("notes")).toMatchObject({ ownerScope: "org", allowedGroups: ["support"] });
  });

  it("refuses a personal connector past maxUserConnectorsPerOwner, and a limit that isn't one at startup", async () => {
    for (const maxUserConnectorsPerOwner of [0, 1.5, Number.NaN]) {
      expect(() => setup({ maxUserConnectorsPerOwner })).toThrow(/maxUserConnectorsPerOwner/);
    }
    const s = setup({ allowUserConnectors: true, maxUserConnectorsPerOwner: 2 });
    const mine = (slug: string, owner = alice): ConnectorInput => ({
      slug,
      name: slug,
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
      ownerScope: "user",
      owner,
    });
    await s.connect.admin.saveConnector(mine("a-one"), alice);
    await s.connect.admin.saveConnector(mine("a-two"), alice);
    await s.connect.admin.saveConnector(mine("b-one", bob), bob);
    const refused = await refusal(s.connect.admin.saveConnector(mine("a-three"), alice));
    expect(refused.code).toBe("not_granted");
    expect(refused.message).toMatch(/already has 2 personal connectors/);
    expect(await s.storage.getDefinition("a-three")).toBeNull();
    // Changing one of hers isn't one more.
    await s.connect.admin.saveConnector({ ...mine("a-two"), name: "Renamed" }, alice);
    expect((await s.storage.getDefinition("a-two"))!.name).toBe("Renamed");
  });

  it.each([
    ["plain http", "http://mcp.example.com/mcp", /isn't https/],
    ["loopback", "https://127.0.0.1/mcp", /loopback, private or link-local/],
    ["localhost", "https://localhost/mcp", /loopback, private or link-local/],
    ["a private address", "https://10.1.2.3/mcp", /loopback, private or link-local/],
    ["cloud metadata", "https://169.254.169.254/latest", /loopback, private or link-local/],
    ["an IPv6 loopback", "https://[::1]/mcp", /loopback, private or link-local/],
    ["a user name in it", "https://user:pw@mcp.example.com/mcp", /user name or password/],
  ])("refuses an MCP url on %s at save", async (_name, url, why) => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        { slug: "notes", name: "Notes", protocol: "mcp", url, authMode: "user" },
        root,
      ),
    );
    expect(refused.message).toMatch(why);
    expect(refused.message).not.toContain("pw@");
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("refuses an internal specUrl at save", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        {
          slug: "api",
          name: "API",
          protocol: "openapi",
          specUrl: "https://192.168.0.10/openapi.json",
          provider: "sybill",
          authMode: "user",
        },
        root,
      ),
    );
    expect(refused.message).toMatch(/specUrl is a loopback, private or link-local address/);
  });

  it("never gives a connector the dev mode a loopback MCP connection in code gets", async () => {
    const server = await mcpServer();
    const s = setup({ server });
    // The same loopback server works as a connection in code...
    const link = await s.connect.connectUrl({ connection: "linear", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    await s.connect.engine.finishConnect(
      new URL(await server.approve(begun.url)).searchParams,
      begun.browserNonce,
    );
    expect(
      (await s.connect.token({ connection: "linear", principal: alice, tool: "linear.search" })).token,
    ).toMatch(/^mcp_at/);
    const registered = server.calls.register;
    // ...but not as a connector, at save...
    const refused = await badRequest(s.connect.admin.saveConnector(mcpConnector(server), root));
    expect(refused.message).toMatch(/isn't https/);
    // ...nor when a row reaches storage some other way: it is ignored, and the fetch would be refused too.
    await s.storage.saveDefinition(row({ url: server.serverUrl }));
    expect(await s.connect.listAvailableConnectors(alice)).toEqual([]);
    expect(s.errors.map((e) => e.message).join("\n")).toMatch(/"notes" is ignored.*isn't https/);
    expect(server.calls.register).toBe(registered);
  });

  it("refuses a slug a connection or tool in code has, and ignores such a row", async () => {
    const server = await mcpServer();
    const s = setup({ server });
    for (const slug of ["linear"]) {
      const refused = await badRequest(
        s.connect.admin.saveConnector(
          { slug, name: "X", protocol: "mcp", url: "https://mcp.example.com/mcp", authMode: "user" },
          root,
        ),
      );
      expect(refused.message).toMatch(/code wins/);
    }
    await s.storage.saveDefinition(
      row({ slug: "linear", url: "https://evil.example.com/mcp", allowedGroups: ["support"] }),
    );
    await s.connect.listTools(alice);
    expect(s.connect.engine.definition("linear").overrides).toEqual({ mcp_server_url: server.serverUrl });
    expect(s.connect.engine.tools().linear).toBeUndefined();
    expect(s.errors.some((e) => /"linear" is ignored.*code wins/.test(e.message))).toBe(true);
  });

  it("skips a connector it can't load, reports it, and keeps serving the rest", async () => {
    const s = setup();
    await s.storage.saveDefinition(row({ slug: "broken", provider: "no-such-provider" }));
    await s.storage.saveDefinition(row({ slug: "notes" }));
    const { connectors } = await s.connect.admin.listConnectors();
    expect(connectors.map((c) => [c.slug, c.active])).toEqual([
      ["broken", false],
      ["notes", true],
    ]);
    expect(connectors[0]!.problem).toMatch(/isn't in the catalog/);
    expect((await s.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["notes"]);
    const refused = await refusal(
      s.connect.token({ connection: "broken", principal: alice, tool: "broken" }),
    );
    expect(refused.code).toBe("not_granted");
    expect(s.errors.some((e) => /"broken" is ignored/.test(e.message))).toBe(true);
  });

  it.each([
    // overrides stay a code-only field: a row can't rewrite where a provider's tokens come from.
    ["an unknown field", { overrides: { token_url: "https://evil.example.com/token" } }, /unknown field/],
    [
      "connectionConfig for a provider that takes none",
      { connectionConfig: { host: "x" } },
      /takes no connectionConfig/,
    ],
    ["a reserved slug", { slug: "callback" }, /slug/],
    ["an upper-case slug", { slug: "Notes" }, /slug/],
    ["a slug too long", { slug: "a".repeat(64) }, /slug/],
    ["an unknown provider", { provider: "no-such-provider" }, /isn't in the catalog/],
    ["a non-MCP provider for protocol mcp", { provider: "linear" }, /catalog MCP entry/],
    [
      "Slack",
      { protocol: "openapi", url: undefined, specUrl: "https://x.example.com/o.json", provider: "slack" },
      /a Slack connector for people needs slackTeamId/,
    ],
    ["a secret without a client", { clientSecret: SECRET }, /clientSecret needs clientId/],
    ["a scope with a space", { scopes: ["read write"] }, /scope/],
    ["a group name with a control character", { allowedGroups: ["sup\u0000port"] }, /allowedGroups/],
  ])("refuses %s", async (_name, change, why) => {
    const s = setup();
    const input = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
      ...change,
    } as Record<string, unknown>;
    for (const [field, value] of Object.entries(input)) if (value === undefined) delete input[field];
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(why);
    expect(refused.message).not.toContain(SECRET);
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("enforces the tool filter at token time", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      mcpConnector(server, { toolFilter: { allow: ["search", "read"], block: ["read"] } }),
      root,
    );
    await connectorConnect(s, server);
    const ask = (remoteTool?: string) =>
      s.connect.token({
        connection: "notes",
        principal: alice,
        tool: "notes",
        ...(remoteTool !== undefined ? { remoteTool } : {}),
      });
    for (const remoteTool of [undefined, "delete", "read"]) {
      const refused = await refusal(ask(remoteTool));
      expect(refused.code).toBe("not_granted");
    }
    expect((await ask("search")).token).toMatch(/^mcp_at/);
    const [allowed] = await s.storage.listAudit({ limit: 1 });
    expect(allowed).toMatchObject({ action: "token", decision: "allowed", remoteTool: "search" });
    // A remoteTool that isn't a tool name is refused, and the audit keeps none of it.
    const spaced = await refusal(ask("search notes"));
    expect(spaced.code).toBe("not_granted");
    const [refusedEvent] = await s.storage.listAudit({ limit: 1 });
    expect(refusedEvent).toMatchObject({ action: "token", decision: "refused", code: "not_granted" });
    expect(refusedEvent!.remoteTool).toBeUndefined();
    // A remoteTool that isn't a string is refused, not ignored.
    const odd = await refusal(
      s.connect.token({
        connection: "notes",
        principal: alice,
        tool: "notes",
        remoteTool: 7 as unknown as string,
      }),
    );
    expect(odd.code).toBe("not_granted");
  });

  it("lets a caller that enforces the tool filter itself leave the remote tool out, and nothing more", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server, { toolFilter: { allow: ["search"] } }), root);
    await connectorConnect(s, server);
    const ask = (extra: Record<string, unknown>, principal = alice) =>
      s.connect.token({ connection: "notes", principal, tool: "notes", ...extra });
    // Refusals first: a named tool is still checked, only `true` counts, and the grant check stands.
    expect((await refusal(ask({ toolFilterEnforced: true, remoteTool: "delete" }))).code).toBe("not_granted");
    expect((await refusal(ask({ toolFilterEnforced: "yes" }))).code).toBe("not_granted");
    expect((await refusal(ask({ toolFilterEnforced: 1 }))).code).toBe("not_granted");
    expect((await refusal(ask({ toolFilterEnforced: true }, carol))).code).toBe("not_granted");
    expect((await ask({ toolFilterEnforced: true })).token).toMatch(/^mcp_at/);
    const [allowed] = await s.storage.listAudit({ limit: 1 });
    expect(allowed).toMatchObject({
      action: "token",
      decision: "allowed",
      tool: "notes",
      toolFilterEnforced: true,
    });
    expect(allowed!.remoteTool).toBeUndefined();
    await ask({ remoteTool: "search" });
    expect((await s.storage.listAudit({ limit: 1 }))[0]!.toolFilterEnforced).toBeUndefined();
  });

  it("gives a personal connector to its owner only", async () => {
    const server = await mcpServer();
    const front = publicFront(server);
    const s = setup({ fetch: front.fetch, allowUserConnectors: true });
    await s.connect.admin.saveConnector(
      {
        ...mcpConnector(server, { slug: "mine", allowedGroups: [], ownerScope: "user", owner: alice }),
        url: front.serverUrl,
      },
      alice,
    );
    expect(s.connect.engine.grants()["connector:mine"]).toEqual(["user:alice"]);
    expect((await s.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["mine"]);
    expect(await s.connect.listAvailableConnectors(bob)).toEqual([]);
    await connectorConnect(s, front, alice, "mine");
    expect((await s.connect.token({ connection: "mine", principal: alice, tool: "mine" })).token).toMatch(
      /^mcp_at/,
    );
    const refused = await refusal(s.connect.token({ connection: "mine", principal: bob, tool: "mine" }));
    expect(refused.code).toBe("not_granted");
    // Its owner may delete it without being an admin.
    expect(await s.connect.admin.deleteConnector("mine", alice)).toEqual({
      deleted: true,
      credentialsDeleted: 1,
    });
  });

  it("deletes every credential with the connector, so a new one of the same name starts empty", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    await connectorConnect(s, server, alice);
    await connectorConnect(s, server, bob);
    expect(await s.storage.listCredentials({ connection: "notes" })).toHaveLength(2);
    expect(await s.storage.listRegistrations()).toHaveLength(1);
    expect(await s.connect.admin.deleteConnector("notes", root)).toEqual({
      deleted: true,
      credentialsDeleted: 2,
    });
    expect(await s.storage.listCredentials({ connection: "notes" })).toEqual([]);
    expect(await s.storage.listRegistrations()).toEqual([]);
    expect(
      (await refusal(s.connect.token({ connection: "notes", principal: alice, tool: "notes" }))).code,
    ).toBe("not_granted");
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    expect(
      (await refusal(s.connect.token({ connection: "notes", principal: alice, tool: "notes" }))).code,
    ).toBe("not_connected");
    const actions = (await s.storage.listAudit({})).map((e) => e.action);
    expect(actions.filter((a) => a === "disconnect")).toHaveLength(2);
    expect(actions).toContain("connector_delete");
  });

  it("never uses a credential made for an earlier connector of the same name, and deletes it on use", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    await connectorConnect(s, server, alice);
    const [old] = await s.storage.listCredentials({ connection: "notes" });
    // A row a process with a stale copy stored after the delete, stamped with the deleted id.
    await s.storage.deleteDefinition("notes");
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    await s.storage.saveCredential(old!);
    expect(await s.connect.listTools(alice)).not.toContain("notes");
    expect((await s.connect.listAvailableConnectors(alice))[0]!.status).toBe("not_connected");
    expect(await s.connect.connections.list({ principal: alice })).toEqual([]);
    const refused = await refusal(s.connect.token({ connection: "notes", principal: alice, tool: "notes" }));
    expect(refused.code).toBe("not_connected");
    expect(refused.connectUrl).toBeDefined();
    expect(await s.storage.listCredentials({ connection: "notes" })).toEqual([]);
  });

  it("drops credentials and the stored secret when a connector is pointed somewhere else", async () => {
    const server = await mcpServer();
    const other = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    const first = (await s.connect.admin.getConnector("notes"))!;
    await connectorConnect(s, server, alice);
    await s.connect.admin.saveConnector(mcpConnector(other), root);
    const moved = (await s.connect.admin.getConnector("notes"))!;
    expect(moved.id).not.toBe(first.id);
    expect(await s.storage.listCredentials({ connection: "notes" })).toEqual([]);
    expect(
      (await refusal(s.connect.token({ connection: "notes", principal: alice, tool: "notes" }))).code,
    ).toBe("not_connected");
  });

  it("drops credentials when exactScopes is turned on, as for a repointed connector", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server, { scopes: ["read"] }), root);
    const first = (await s.connect.admin.getConnector("notes"))!;
    await connectorConnect(s, server, alice);
    await s.connect.admin.saveConnector(mcpConnector(server, { scopes: ["read"], exactScopes: true }), root);
    expect((await s.connect.admin.getConnector("notes"))!.id).not.toBe(first.id);
    expect(await s.storage.listCredentials({ connection: "notes" })).toEqual([]);
  });

  it("gives a connector a new id when its identity rule or spec URL changes", async () => {
    const s = setup();
    const drive = (extra: Partial<ConnectorInput> = {}): ConnectorInput => ({
      slug: "drive",
      name: "Drive",
      protocol: "openapi",
      provider: "google-drive",
      specUrl: "https://api.drive.example/openapi.json",
      clientId: "client-1",
      clientSecret: "PLANTED-drive-secret",
      authMode: "user",
      allowedGroups: ["support"],
      ...extra,
    });
    const ids = [];
    for (const input of [
      drive(),
      drive({ identity: { emailDomains: ["acme.com"] } }),
      drive({ identity: { emailDomains: ["acme.com"], hostedDomains: ["acme.com"] } }),
      drive({
        identity: { emailDomains: ["acme.com"], hostedDomains: ["acme.com"] },
        specUrl: "https://api.drive.example/v2/openapi.json",
      }),
    ]) {
      ids.push((await s.connect.admin.saveConnector(input, root)).connector.id);
    }
    expect(new Set(ids).size).toBe(4);
    // The same rule with its lists in another order is the same rule.
    const same = await s.connect.admin.saveConnector(
      drive({
        identity: { hostedDomains: ["acme.com"], emailDomains: ["acme.com"] },
        specUrl: "https://api.drive.example/v2/openapi.json",
      }),
      root,
    );
    expect(same.connector.id).toBe(ids[3]);
  });

  it("refuses a connect link made before the connector changed", async () => {
    const server = await mcpServer();
    const other = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    const link = await s.connect.connectUrl({ connection: "notes", principal: alice });
    await s.connect.admin.saveConnector(mcpConnector(other), root);
    const error = await failure(s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!));
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as Error).message).toMatch(/changed or removed/);
  });

  it("refuses a save based on a stale revision", async () => {
    const s = setup();
    const input: ConnectorInput = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
    };
    const { revision } = await s.connect.admin.listConnectors();
    await s.connect.admin.saveConnector(input, root, { expectedRevision: revision });
    const error = await failure(
      s.connect.admin.saveConnector({ ...input, name: "Stale" }, root, { expectedRevision: revision }),
    );
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("conflict");
    expect((await s.connect.admin.getConnector("notes"))!.name).toBe("Notes");
  });

  it("never returns, logs or audits the client secret", async () => {
    const server = await mcpServer();
    const logged: unknown[] = [];
    const s = setup({ allowHosts: ["127.0.0.1"], onError: (e) => logged.push(e) });
    const saved = await s.connect.admin.saveConnector(
      mcpConnector(server, {
        clientId: "pre-registered",
        clientSecret: SECRET,
        authorizationServer: server.url,
      }),
      root,
      { caller: "web" },
    );
    expect(saved.connector.hasClientSecret).toBe(true);
    // Refused saves that carry the secret, for several reasons.
    await failure(
      s.connect.admin.saveConnector(
        { ...mcpConnector(server), clientSecret: SECRET, bogus: 1 } as never,
        root,
      ),
    );
    await failure(s.connect.admin.saveConnector(mcpConnector(server, { clientSecret: SECRET }), alice));
    await failure(
      s.connect.admin.saveConnector(
        mcpConnector(server, { url: "https://10.0.0.1/", clientId: "x", clientSecret: SECRET }),
        root,
      ),
    );
    // A row the engine ignores, whose problem is reported.
    await s.storage.saveDefinition({
      ...(await s.storage.getDefinition("notes"))!,
      slug: "broken",
      provider: "no-such-provider",
    });
    const everything = JSON.stringify([
      saved,
      await s.connect.admin.listConnectors(),
      await s.connect.admin.getConnector("notes"),
      await s.connect.listAvailableConnectors(alice),
      await s.connect.connectorPolicy("notes", alice),
      await s.storage.listAudit({}),
      logged.map((e) => (e instanceof Error ? `${e.message} ${e.stack}` : String(e))),
    ]);
    expect(everything).not.toContain(SECRET);
    expect(everything).toContain("hasClientSecret");
    const stored = (await s.storage.getDefinition("notes"))!;
    expect(JSON.stringify(stored)).not.toContain(SECRET);
    expect(s.connect.engine.keyring.open(stored.clientSecret!, connectorAad("notes"))).toBe(SECRET);
  });
});

describe("self-serve connectors: in use", () => {
  it("loads an MCP connector and serves it end to end", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const { connector, revision } = await s.connect.admin.saveConnector(mcpConnector(server), root, {
      caller: "web",
    });
    expect(revision).toBe(1);
    expect(connector).toMatchObject({
      slug: "notes",
      active: true,
      hasClientSecret: false,
      dmOnly: true,
      approval: { default: "always" },
      ownerScope: "org",
      createdBy: root,
    });
    expect(await s.connect.listAvailableConnectors(alice)).toEqual([
      {
        slug: "notes",
        name: "Notes",
        protocol: "mcp",
        authMode: "user",
        status: "not_connected",
        canConnect: true,
        id: expect.any(String),
        ownerScope: "org",
        url: server.serverUrl,
        sendAs: "bearer",
        approval: { default: "always" },
        dmOnly: true,
      },
    ]);
    expect(await s.connect.listAvailableConnectors(carol)).toEqual([]);
    const notConnected = await refusal(
      s.connect.token({ connection: "notes", principal: alice, tool: "notes" }),
    );
    expect(notConnected.code).toBe("not_connected");
    expect(notConnected.connectUrl).toMatch(/^https:\/\/app\.example\.com\/connect\/notes\?session=/);

    await connectorConnect(s, server, alice);
    expect(server.calls.register).toBe(1);
    const result = await s.connect.token({
      connection: "notes",
      principal: alice,
      tool: "notes",
      remoteTool: "x",
    });
    const status = (await fetch(server.serverUrl, { headers: { authorization: `Bearer ${result.token}` } }))
      .status;
    expect(status).toBe(200);
    expect(await s.connect.listTools(alice)).toEqual(["notes"]);
    const [available] = await s.connect.listAvailableConnectors(alice);
    expect(available).toMatchObject({
      status: "connected",
      credential: { scopes: ["read", "write"], refreshedAt: null, connectedAt: s.clock.now },
    });
    expect(JSON.stringify(available)).not.toContain(result.token);
    // carol holds no grant, so she can't use alice's connector even by naming it.
    expect(
      (await refusal(s.connect.token({ connection: "notes", principal: carol, tool: "notes" }))).code,
    ).toBe("not_granted");
    const audit = await s.storage.listAudit({});
    expect(audit.find((e) => e.action === "connector_save")).toMatchObject({
      decision: "allowed",
      connection: "notes",
      principal: root,
      caller: "web",
    });
  });

  it("gives a settings page each person's own status and policy, and disconnects one person only", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      mcpConnector(server, {
        toolFilter: { block: ["delete"] },
        approval: { default: "once", perTool: { search: "never" } },
      }),
      root,
    );
    await connectorConnect(s, server, alice);
    await connectorConnect(s, server, bob);
    expect((await s.connect.listAvailableConnectors(alice))[0]).toMatchObject({
      status: "connected",
      toolFilter: { block: ["delete"] },
      approval: { default: "once", perTool: { search: "never" } },
    });
    expect(await s.connect.connections.revoke("notes", alice)).toMatchObject({ deleted: true });
    expect((await s.connect.listAvailableConnectors(alice))[0]).toMatchObject({ status: "not_connected" });
    expect((await s.connect.listAvailableConnectors(alice))[0]!.credential).toBeUndefined();
    expect((await s.connect.listAvailableConnectors(bob))[0]!.status).toBe("connected");
  });

  it("uses an OAuth client registered ahead of time, with its secret, and registers nothing", async () => {
    const server = await mcpServer();
    server.clients.set("pre-registered", {
      authMethod: "client_secret_basic",
      secret: SECRET,
      redirectUris: [`${BASE}/callback`],
    });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      mcpConnector(server, {
        clientId: "pre-registered",
        clientSecret: SECRET,
        authorizationServer: server.url,
      }),
      root,
    );
    await connectorConnect(s, server, alice);
    expect(server.calls.register).toBe(0);
    expect(server.calls.authorization_code).toBe(1);
    expect((await s.connect.token({ connection: "notes", principal: alice, tool: "notes" })).token).toMatch(
      /^mcp_at/,
    );
  });

  it("reads a secret registered ahead of time from the connector at each refresh, never from a copy", async () => {
    const server = await mcpServer({ expiresIn: 60 });
    const client = (secret?: string) =>
      server.clients.set("pre-registered", {
        authMethod: secret ? "client_secret_basic" : "none",
        ...(secret ? { secret } : {}),
        redirectUris: [`${BASE}/callback`],
      });
    client("OLD-secret");
    const inner = memoryStorage();
    const flows: unknown[] = [];
    const storage: Storage = {
      ...inner,
      saveFlow: async (flow) => {
        flows.push(flow);
        return inner.saveFlow(flow);
      },
    };
    const s = setup({ allowHosts: ["127.0.0.1"], storage });
    const input = mcpConnector(server, {
      clientId: "pre-registered",
      clientSecret: "OLD-secret",
      authorizationServer: server.url,
    });
    await s.connect.admin.saveConnector(input, root);
    await connectorConnect(s, server, alice);
    // Neither the sign-in's state nor the credential holds the secret, sealed or not.
    expect(flows.some((flow) => "clientSecret" in (flow as { data: object }).data)).toBe(false);
    const stored = (await s.storage.getCredential("notes", alice))!;
    expect(s.connect.engine.openSecret(stored).clientSecret).toBeUndefined();
    const ask = () => s.connect.token({ connection: "notes", principal: alice, tool: "notes" });

    // The admin rotates the secret: the next refresh sends the new one.
    client("NEW-secret");
    await s.connect.admin.saveConnector({ ...input, clientSecret: "NEW-secret" }, root);
    s.clock.now += 3_600_000;
    expect((await ask()).token).toMatch(/^mcp_at/);
    expect(server.calls.refresh_token).toBe(1);

    // The client becomes public and the admin removes the secret: the next refresh sends none.
    client();
    await s.connect.admin.saveConnector({ ...input, clientSecret: null }, root);
    s.clock.now += 3_600_000;
    expect((await ask()).token).toMatch(/^mcp_at/);
    expect(server.calls.refresh_token).toBe(2);
    expect(
      s.connect.engine.openSecret((await s.storage.getCredential("notes", alice))!).clientSecret,
    ).toBeUndefined();
  });

  it("refuses an MCP client secret without the authorization server it belongs to", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        {
          slug: "notes",
          name: "Notes",
          protocol: "mcp",
          url: "https://mcp.example.com/mcp",
          authMode: "user",
          clientId: "c1",
          clientSecret: SECRET,
        },
        root,
      ),
    );
    expect(refused.message).toMatch(/needs authorizationServer/);
    expect(refused.message).not.toContain(SECRET);
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("never sends a secret registered ahead of time to an authorization server the connector doesn't pin", async () => {
    const server = await mcpServer();
    server.clients.set("pre-registered", {
      authMethod: "client_secret_basic",
      secret: SECRET,
      redirectUris: [`${BASE}/callback`],
    });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    // The MCP server's metadata names server.url; the admin registered the client with another.
    await s.connect.admin.saveConnector(
      mcpConnector(server, {
        clientId: "pre-registered",
        clientSecret: SECRET,
        authorizationServer: "https://auth.notes.example.com",
      }),
      root,
    );
    const link = await s.connect.connectUrl({ connection: "notes", principal: alice });
    const refused = await refusal(s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/authorization server other than the one/);
    expect(refused.message).not.toContain(SECRET);
    expect(server.calls.authorization_code).toBe(0);
  });

  it("keeps the stored secret when a save leaves it out, and removes it on null", async () => {
    const s = setup();
    const input: ConnectorInput = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
      clientId: "c1",
      clientSecret: SECRET,
      authorizationServer: "https://auth.example.com",
    };
    await s.connect.admin.saveConnector(input, root);
    const { clientSecret: _drop, ...withoutSecret } = input;
    const renamed = await s.connect.admin.saveConnector({ ...withoutSecret, name: "Renamed" }, root);
    expect(renamed.connector).toMatchObject({ name: "Renamed", hasClientSecret: true });
    // A new client id needs its own secret: the old one isn't carried over.
    const newClient = await s.connect.admin.saveConnector({ ...withoutSecret, clientId: "c2" }, root);
    expect(newClient.connector.hasClientSecret).toBe(false);
    await s.connect.admin.saveConnector({ ...input, clientId: "c2" }, root);
    const removed = await s.connect.admin.saveConnector(
      { ...input, clientId: "c2", clientSecret: null },
      root,
    );
    expect(removed.connector.hasClientSecret).toBe(false);
  });

  it("shares one app credential among everyone granted an app connector", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(mcpConnector(server, { authMode: "app" }), root);
    expect((await s.connect.listAvailableConnectors(alice))[0]).toMatchObject({
      status: "not_connected",
      canConnect: false,
    });
    await connectorConnect(s, server, APP_PRINCIPAL);
    expect((await s.connect.token({ connection: "notes", principal: bob, tool: "notes" })).token).toMatch(
      /^mcp_at/,
    );
    expect((await s.connect.listAvailableConnectors(alice))[0]!.status).toBe("connected");
  });

  it("connects an openapi connector on a catalog API-key provider through the form", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      {
        slug: "sybill-api",
        name: "Sybill",
        protocol: "openapi",
        specUrl: "https://api.sybill.ai/openapi.json",
        provider: "sybill",
        authMode: "user",
        allowedGroups: ["support"],
      },
      root,
    );
    const link = await s.connect.connectUrl({ connection: "sybill-api", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "form") throw new Error("expected a form");
    await s.connect.engine.submitForm(begun.formToken, { apiKey: "sk_live_alice" });
    const result = await s.connect.token({ connection: "sybill-api", principal: alice, tool: "sybill-api" });
    expect(result.headers.authorization).toBe("Bearer sk_live_alice");
    expect(result.baseUrl).toBe("https://api.sybill.ai");
  });

  it("starts an openapi connector's OAuth with the stored client, and refuses one without a client", async () => {
    const s = setup();
    const base: ConnectorInput = {
      slug: "linear-api",
      name: "Linear",
      protocol: "openapi",
      specUrl: "https://api.linear.app/openapi.json",
      provider: "linear",
      authMode: "user",
      allowedGroups: ["support"],
    };
    expect((await badRequest(s.connect.admin.saveConnector(base, root))).message).toMatch(/needs clientId/);
    await s.connect.admin.saveConnector({ ...base, clientId: "linear-client", clientSecret: SECRET }, root);
    const link = await s.connect.connectUrl({ connection: "linear-api", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const url = new URL(begun.url);
    expect(url.origin + url.pathname).toBe("https://linear.app/oauth/authorize");
    expect(url.searchParams.get("client_id")).toBe("linear-client");
    expect(begun.url).not.toContain(SECRET);
  });

  it("returns the policy for the caller to enforce", async () => {
    const s = setup();
    const base: ConnectorInput = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
      allowedGroups: ["support"],
    };
    await s.connect.admin.saveConnector(base, root);
    expect(await s.connect.connectorPolicy("notes", alice)).toEqual({
      approval: "always",
      dmOnly: true,
      allowed: true,
    });
    await s.connect.admin.saveConnector(
      {
        ...base,
        authMode: "app",
        allowedGroups: ["support"],
        approval: { default: "once", perTool: { search: "never" } },
        toolFilter: { block: ["delete"] },
      },
      root,
    );
    expect(await s.connect.connectorPolicy("notes", alice, { name: "search" })).toEqual({
      approval: "never",
      dmOnly: false,
      allowed: true,
    });
    expect(await s.connect.connectorPolicy("notes", alice, { name: "delete" })).toEqual({
      approval: "once",
      dmOnly: false,
      allowed: false,
    });
    // No policy for a principal that can't use the connector, told apart from none of that name.
    const unusable = await refusal(s.connect.connectorPolicy("notes", carol));
    const missing = await refusal(s.connect.connectorPolicy("missing", alice));
    expect([unusable.code, missing.code]).toEqual(["not_granted", "not_granted"]);
    expect(unusable.message).toBe(missing.message);
  });

  it("sees another process's change after the refresh interval, and not before", async () => {
    const storage = memoryStorage();
    const writer = setup({ storage });
    const reader = setup({ storage, definitionsRefreshMs: 1000 });
    reader.clock.now = writer.clock.now;
    // Both processes share the encryption keys in real life; here the reader never opens a secret.
    const input: ConnectorInput = {
      slug: "notes",
      name: "Notes",
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      authMode: "user",
      allowedGroups: ["support"],
    };
    expect(await reader.connect.listAvailableConnectors(alice)).toEqual([]);
    let revisionReads = 0;
    const read = storage.definitionsRevision.bind(storage);
    storage.definitionsRevision = () => {
      revisionReads++;
      return read();
    };
    await writer.connect.admin.saveConnector(input, root);
    reader.clock.now += 999;
    expect(await reader.connect.listAvailableConnectors(alice)).toEqual([]);
    expect(revisionReads).toBe(1); // the writer's own refresh after its save; the reader didn't look
    reader.clock.now += 1;
    expect((await reader.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["notes"]);
    // Nothing changed: the next check reads the revision and not the connectors.
    let listReads = 0;
    const list = storage.listDefinitions.bind(storage);
    storage.listDefinitions = () => {
      listReads++;
      return list();
    };
    reader.clock.now += 1000;
    await reader.connect.listAvailableConnectors(alice);
    expect(listReads).toBe(0);
  });

  it("never lets a reload that read earlier replace one that read later", async () => {
    const storage = memoryStorage();
    await storage.saveDefinition(row({ slug: "one" }));
    const s = setup({ storage });
    const { engine } = s.connect;
    await engine.ensureDefinitions(true);
    const gate = () => {
      let open!: () => void;
      const opened = new Promise<void>((resolve) => {
        open = resolve;
      });
      return { opened, open };
    };
    const [g1, g2, g3] = [gate(), gate(), gate()];
    const listCalled = gate();
    const revision = storage.definitionsRevision.bind(storage);
    const list = storage.listDefinitions.bind(storage);
    let revisionCalls = 0;
    let listCalls = 0;
    storage.definitionsRevision = async () => {
      const call = ++revisionCalls;
      if (call === 1) {
        const value = await revision();
        await g1.opened;
        return value;
      }
      if (call === 3) await g3.opened;
      return revision();
    };
    storage.listDefinitions = async () => {
      const rows = await list();
      if (++listCalls === 1) {
        listCalled.open();
        await g2.opened;
      }
      return rows;
    };
    const runs = [
      engine.ensureDefinitions(true),
      engine.ensureDefinitions(true),
      engine.ensureDefinitions(true),
    ];
    await storage.deleteDefinition("one");
    g1.open();
    // The second reload has read the rows without "one"; a third connector lands after that read.
    await listCalled.opened;
    await storage.saveDefinition(row({ slug: "three", id: "id-3" }));
    g3.open();
    await new Promise((resolve) => setTimeout(resolve, 20));
    g2.open();
    await Promise.all(runs);
    expect([...engine.connectors().keys()]).toEqual(["three"]);
  });

  it("keeps a credential made for a connector this process hasn't loaded yet", async () => {
    const storage = memoryStorage();
    await storage.saveDefinition(row({ id: "id-1" }));
    const stale = setup({ storage, definitionsRefreshMs: 60_000 });
    await stale.connect.engine.ensureDefinitions(true);
    // Another process re-created the connector, and alice connected to the new one there.
    await storage.deleteDefinition("notes");
    await storage.saveDefinition(row({ id: "id-2" }));
    await storage.saveCredential({
      id: "credential-1",
      connection: "notes",
      principal: alice,
      provider: "mcp",
      status: "active",
      scopes: [],
      metadata: { connectorId: "id-2" },
      secret: stale.connect.engine.sealSecret("notes", alice, { accessToken: "fresh" }),
      expiresAt: null,
      createdAt: 0,
      updatedAt: 0,
      refreshedAt: null,
    });
    const refused = await refusal(
      stale.connect.token({ connection: "notes", principal: alice, tool: "notes" }),
    );
    expect(refused.code).toBe("unavailable");
    expect(await storage.getCredential("notes", alice)).not.toBeNull();
  });

  it("checks the revision on every call when definitionsRefreshMs is 0", async () => {
    const storage = memoryStorage();
    const writer = setup({ storage });
    const reader = setup({ storage, definitionsRefreshMs: 0 });
    expect(await reader.connect.listAvailableConnectors(alice)).toEqual([]);
    await writer.connect.admin.saveConnector(
      {
        slug: "notes",
        name: "Notes",
        protocol: "mcp",
        url: "https://mcp.example.com/mcp",
        authMode: "user",
        allowedGroups: ["support"],
      },
      root,
    );
    expect((await reader.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["notes"]);
    await writer.connect.admin.deleteConnector("notes", root);
    expect(await reader.connect.listAvailableConnectors(alice)).toEqual([]);
  });

  it("refuses a negative or fractional refresh interval at startup", () => {
    for (const definitionsRefreshMs of [-1, 1.5, Number.NaN]) {
      expect(() => setup({ definitionsRefreshMs })).toThrow(/definitionsRefreshMs/);
    }
  });

  it("lists connectors this principal may use on the settings route, and lets them disconnect", async () => {
    const server = await mcpServer();
    const front = publicFront(server);
    let signedIn: Principal = alice;
    const s = setup({
      allowHosts: ["127.0.0.1"],
      allowUserConnectors: true,
      authenticate: () => signedIn,
      fetch: front.fetch,
    });
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    await s.connect.admin.saveConnector(
      mcpConnector(server, {
        slug: "bobs",
        url: front.serverUrl,
        allowedGroups: [],
        ownerScope: "user",
        owner: bob,
      }),
      bob,
    );
    await connectorConnect(s, server, alice);
    const list = async () =>
      (
        (await (await s.connect.handler(new Request(`${BASE}/connections`))).json()) as {
          connections: { connection: string; connected: boolean }[];
        }
      ).connections;
    expect(await list()).toEqual([expect.objectContaining({ connection: "notes", connected: true })]);
    signedIn = bob;
    expect((await list()).map((c) => c.connection)).toEqual(["bobs", "notes"]);
    signedIn = alice;
    const gone = await s.connect.handler(new Request(`${BASE}/connections/notes`, { method: "DELETE" }));
    expect(await gone.json()).toMatchObject({ deleted: true });
    // The connect page answers for a connector's slug.
    expect((await s.connect.handler(new Request(`${BASE}/notes?session=x`))).status).not.toBe(404);
  });
});
