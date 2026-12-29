import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  type ApprovalMode,
  type ConnectorInput,
  memoryStorage,
  type OpenConnect,
  openConnect,
  type Principal,
} from "@dholliday3/open-connect";
import { type FakeMcpServer, startFakeMcpServer } from "@dholliday3/open-connect-fake-provider";
import type { AuthorizationDefinition, ConnectionAuthResolver, DynamicContext } from "eve/connections";
import type { ApprovalContext, ApprovalStatus } from "eve/tools/approval";
import { afterEach, describe, expect, it } from "vitest";
import {
  type ConnectorConnectionsOptions,
  connectorConnections,
  openConnectAuth,
  type UnavailableConnector,
} from "../extension/lib/runtime.js";

const root: Principal = { type: "user", id: "root" };
const APP: Principal = { type: "app", id: "app" };
const READ = { readOnlyHint: true };

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((close) => close()));
});

function setup() {
  const errors: Error[] = [];
  const clock = { now: Date.parse("2026-12-29T00:00:00Z") };
  const connect = openConnect({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: Buffer.alloc(32, 7).toString("base64") } },
    baseUrl: "https://agent.example.com/connect",
    allowBearerLinks: true,
    connections: {},
    grants: { "open-connect:admin": ["user:root"] },
    groups: ({ id }) => (id === "ada" || id === "bob" ? ["team"] : []),
    onError: (error) => errors.push(error),
    now: () => new Date(clock.now),
    definitionsRefreshMs: 0,
    allowHosts: ["127.0.0.1"],
    checkKeys: false,
  });
  return { connect, errors, clock };
}

async function mcp(quirks: Parameters<typeof startFakeMcpServer>[0] = {}): Promise<FakeMcpServer> {
  const server = await startFakeMcpServer({ noAuth: true, ...quirks });
  closers.push(() => server.close());
  return server;
}

const save = (connect: OpenConnect, extra: Partial<ConnectorInput>) =>
  connect.admin.saveConnector(
    {
      slug: "issues",
      name: "Issues",
      protocol: "mcp",
      authMode: "app",
      allowedGroups: ["team"],
      ...(extra.protocol === "openapi" ? {} : { mcpAuth: { type: "none" } }),
      ...extra,
    },
    root,
  );

const person = (id: string) => ({
  attributes: {},
  authenticator: "test",
  issuer: "test",
  principalId: id,
  principalType: "user",
});

/** A turn as eve gives it to a resolver, with a memo that caches like eve's. */
function turn(id = "ada", joined: string[] = [], turnId = "t1") {
  const cache = new Map<string, unknown>();
  const auth = person(id);
  return {
    session: {
      id: "s1",
      auth: {
        current: auth,
        initiator: auth,
        ...(joined.length > 0 ? { steeredBy: joined.map(person) } : {}),
      },
    },
    conversation: { space: { id: "c1", type: "shared" } },
    turn: { id: turnId, status: "running", input: [] },
    memo: async (key: unknown, fn: () => unknown) => {
      const k = JSON.stringify(key);
      if (!cache.has(k)) cache.set(k, JSON.parse(JSON.stringify(await fn())));
      return cache.get(k);
    },
  } as unknown as Pick<DynamicContext, "session" | "conversation" | "turn" | "memo">;
}

interface Offered {
  tools?: { allow?: string[]; block?: string[] };
  approval: (ctx: ApprovalContext) => ApprovalStatus | Promise<ApprovalStatus>;
  auth?: ConnectionAuthResolver;
  headers?: (ctx: unknown) => Promise<Record<string, string>>;
}

async function offered(connect: OpenConnect, options: ConnectorConnectionsOptions = {}, slug = "issues") {
  const set = await connectorConnections(connect, turn(), options);
  return (set as unknown as Record<string, Offered>)[slug]!;
}

/** What eve does with a tool: whether its filter offers it, then what the policy answers. */
async function verdict(definition: Offered, name: string, annotations?: object, slug = "issues") {
  const { allow, block } = definition.tools ?? {};
  if (allow ? !allow.includes(name) : block?.includes(name)) return "blocked";
  const status = await definition.approval({
    toolName: `${slug}__${name}`,
    ...(annotations ? { toolAnnotations: annotations } : {}),
  } as unknown as ApprovalContext);
  return status === "not-applicable" ? "never" : "asks";
}

describe("what eve enforces for a server that renames its tools", () => {
  const before = [{ name: "list", annotations: READ }, { name: "save" }, { name: "delete" }];
  const after = [{ name: "List", annotations: READ }, { name: "Save" }, { name: "Delete" }];

  const modes: ApprovalMode[] = ["never", "once", "writes", "always"];
  const rules = [undefined, "allow", "ask", "block"] as const;
  it.each(modes.flatMap((mode) => rules.map((newTools) => [mode, newTools] as const)))(
    "is what listRemoteTools says, with default %s and newTools %s",
    async (mode, newTools) => {
      const { connect } = setup();
      const server = await mcp({ tools: [...before, ...after] });
      await save(connect, {
        url: server.serverUrl,
        toolFilter: { block: ["delete"] },
        approval: { default: mode, perTool: { save: "always" } },
        ...(newTools ? { reviewedTools: before.map((tool) => tool.name), newTools } : {}),
      });
      const definition = await offered(connect);
      const { tools } = await connect.listRemoteTools("issues", { type: "user", id: "ada" });
      expect(tools).toHaveLength(6);
      for (const tool of tools) {
        const said = !tool.allowed ? "blocked" : tool.approval === "never" ? "never" : "asks";
        expect([tool.name, await verdict(definition, tool.name, tool.annotations)]).toEqual([
          tool.name,
          said,
        ]);
      }
      if (newTools === "ask") expect(await verdict(definition, "Delete")).toBe("asks");
      if (newTools === "block") expect(await verdict(definition, "Delete")).toBe("blocked");
    },
  );
});

describe("mode writes on an OpenAPI connector, whose methods eve doesn't tell", () => {
  async function billing(spec: string, approval: ConnectorInput["approval"]) {
    const s = setup();
    const served = { spec, reads: 0 };
    const server = createServer((_request, response) => {
      served.reads++;
      response.writeHead(200, { "content-type": "application/json" }).end(served.spec);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    closers.push(() => new Promise((resolve) => server.close(resolve)));
    const specUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/openapi.json`;
    await save(s.connect, {
      protocol: "openapi",
      provider: "sybill",
      authMode: "user",
      dmOnly: false,
      specUrl,
      approval,
    });
    return { ...s, served, definition: await offered(s.connect) };
  }
  const spec = JSON.stringify({
    openapi: "3.1.0",
    paths: {
      "/invoices": { get: { operationId: "invoices.list" }, post: { operationId: "invoices.create" } },
      "/invoices/{id}": { head: {}, delete: {} },
      "/a": { get: { operationId: "a.b" }, delete: { operationId: "a_b" } },
    },
  });

  it("asks before everything but a GET or HEAD, by eve's names, reading the spec once a minute", async () => {
    const { definition, served, clock } = await billing(spec, {
      default: "writes",
      perTool: { "invoices.create": "never" },
    });
    for (const [name, said] of [
      ["invoices_list", "never"],
      ["invoices_create", "never"],
      ["head_invoices_id", "never"],
      ["delete_invoices_id", "asks"],
      // Either could be the DELETE: eve gives one of the two the name and the other a "_2".
      ["a_b", "asks"],
      ["a_b_2", "asks"],
      ["unheard_of", "asks"],
    ]) {
      expect([name, await verdict(definition, name!)]).toEqual([name, said]);
    }
    expect(served.reads).toBe(1);
    // The GET becomes a DELETE: a minute later it asks.
    served.spec = JSON.stringify({
      openapi: "3.1.0",
      paths: { "/invoices": { delete: { operationId: "invoices.list" } } },
    });
    clock.now += 60_000;
    expect(await verdict(definition, "invoices_list")).toBe("asks");
  });

  it("asks every time when the spec can't be read, and says why", async () => {
    const { definition, errors } = await billing("openapi: 3.1.0", { default: "writes" });
    expect(await verdict(definition, "invoices_list")).toBe("asks");
    expect(errors.map((e) => e.message).join()).toContain("isn't JSON");
  });
});

describe("the host's own approval rule", () => {
  async function ruled(approval: ConnectorConnectionsOptions["approval"]) {
    const s = setup();
    const server = await mcp();
    await save(s.connect, {
      url: server.serverUrl,
      approval: { default: "never", perTool: { save: "once" } },
    });
    const definition = await offered(s.connect, { ...(approval ? { approval } : {}) });
    const ask = (toolName: string, toolInput: object = {}) =>
      definition.approval({ toolName, toolInput } as unknown as ApprovalContext);
    return { ...s, definition, ask };
  }

  it("gets the whole connector and open-connect's own policy, and has the last word", async () => {
    const { ask } = await ruled((connector, base) =>
      connector.approval.default !== "never"
        ? undefined
        : (ctx) =>
            (ctx.toolInput as { author?: string }).author === "someone else"
              ? { type: "denied", reason: "It edits only its own comments." }
              : base(ctx),
    );
    expect(await ask("issues__edit", { author: "someone else" })).toEqual({
      type: "denied",
      reason: "It edits only its own comments.",
    });
    expect(await ask("issues__edit", { author: "me" })).toBe("not-applicable");
    expect(await ask("issues__save")).toBe("user-approval");
  });

  it("falls back to open-connect's policy when it answers nothing", async () => {
    expect(await (await ruled(() => undefined)).ask("issues__save")).toBe("user-approval");
    expect(await (await ruled(() => () => undefined)).ask("issues__save")).toBe("user-approval");
  });

  it("keeps eve's object form, with the request guarded", async () => {
    const prompt = () => "Really?";
    const { definition } = await ruled((_, base) => ({ prompt, request: base }));
    const approval = definition.approval as unknown as { prompt: unknown; request: Offered["approval"] };
    expect(approval.prompt).toBe(prompt);
    expect(await approval.request({ toolName: "issues__save" } as never)).toBe("user-approval");
  });

  it.each([
    [
      "the rule throws",
      () => {
        throw new Error("rule broke");
      },
    ],
    [
      "its policy throws",
      () => () => {
        throw new Error("rule broke");
      },
    ],
    ["its policy rejects", () => async () => Promise.reject(new Error("rule broke"))],
    ["it returns something that isn't a policy", (async () => () => "approved") as never],
  ])("refuses the call when %s", async (_, rule) => {
    const { definition, errors } = await ruled(rule);
    const approval = definition.approval as unknown as Offered["approval"] & {
      request?: Offered["approval"];
    };
    const status = await (approval.request ?? approval)({ toolName: "issues__list" } as never);
    expect(status).toMatchObject({ type: "denied" });
    expect(JSON.stringify(status)).not.toContain("rule broke");
    expect(errors).toHaveLength(1);
  });
});

describe("a shared connector in a turn other people joined", () => {
  const KEY = "PLANTED-key-0123456789";

  async function shared(extra: Partial<ConnectorInput> = {}) {
    const s = setup();
    const server = await mcp({ noAuth: false, keyHeaders: { authorization: `Bearer ${KEY}` } });
    await save(s.connect, { url: server.serverUrl, mcpAuth: { type: "key" }, ...extra });
    await s.connect.engine.saveCredentials({
      connection: "issues",
      principal: APP,
      credentials: { apiKey: KEY },
    });
    return s;
  }
  type Token = AuthorizationDefinition & { getToken: () => Promise<{ token: string }> };
  async function tokenFor(definition: Offered, id: string, joined: string[]) {
    const auth = (await definition.auth!(turn(id, joined) as never)) as Token;
    return auth.getToken().then(
      ({ token }) => token,
      (error: { reason: string }) => error.reason,
    );
  }

  it("is refused unless the host allows it and everyone in the turn may use the connector", async () => {
    const { connect } = await shared();
    const off = await offered(connect);
    expect(await tokenFor(off, "ada", [])).toBe(KEY);
    expect(await tokenFor(off, "ada", ["bob"])).toBe("turn_steered");

    const on = await offered(connect, { allowJoinedTurns: true });
    expect(await tokenFor(on, "ada", ["bob"])).toBe(KEY);
    expect(await tokenFor(on, "ada", ["bob", "carol"])).toBe("turn_steered");
    expect(await tokenFor(on, "carol", ["bob"])).toBe("turn_steered");

    const unmapped = await offered(connect, {
      allowJoinedTurns: ({ slug }) => slug === "issues",
      principal: (caller) => ("id" in caller && caller.id === "ada" ? { type: "user", id: "ada" } : null),
    });
    expect(await tokenFor(unmapped, "ada", ["bob"])).toBe("turn_steered");
  });

  it("goes by the same rule when the credential is sent as headers, and never for a person's own", async () => {
    const mcpAuth = { type: "key" as const, headers: [{ name: "X-Api-Key" }] };
    const headers = async (connect: OpenConnect, joined: string[]) =>
      (await offered(connect, { allowJoinedTurns: true })).headers!(turn("ada", joined));
    const { connect } = await shared({ mcpAuth });
    expect(await headers(connect, ["bob"])).toEqual({ "x-api-key": KEY });
    await expect(headers(connect, ["carol"])).rejects.toMatchObject({ reason: "turn_steered" });

    const own = await shared({ mcpAuth, authMode: "user", dmOnly: false });
    await own.connect.engine.saveCredentials({
      connection: "issues",
      principal: { type: "user", id: "ada" },
      credentials: { apiKey: KEY },
    });
    expect(await headers(own.connect, [])).toEqual({ "x-api-key": KEY });
    await expect(headers(own.connect, ["bob"])).rejects.toMatchObject({ reason: "turn_steered" });
  });

  it("goes by the same rule for a connection in code", async () => {
    const { connect } = await shared();
    const code = openConnect({
      ...connect.engine.options,
      connections: { keyed: { provider: "render-mcp" } },
      tools: { "keyed.use": { connection: "keyed", token: "bot", capability: "keyed" } },
      grants: { keyed: ["group:team"] },
    });
    await code.engine.saveCredentials({
      connection: "keyed",
      principal: APP,
      credentials: { apiKey: KEY },
    });
    for (const [allowJoinedTurns, joined, said] of [
      [undefined, ["bob"], "turn_steered"],
      [true, ["bob"], KEY],
      [true, ["carol"], "turn_steered"],
    ] as const) {
      const auth = openConnectAuth(code, {
        connection: "keyed",
        tool: "keyed.use",
        ...(allowJoinedTurns ? { allowJoinedTurns } : {}),
      }) as ConnectionAuthResolver;
      expect(await tokenFor({ auth } as Offered, "ada", [...joined])).toBe(said);
    }
  });
});

describe("connectors something is wrong with", () => {
  /** Lets what the resolver didn't wait for run. */
  const settle = () => new Promise((resolve) => setTimeout(resolve));

  async function told(
    source: Parameters<typeof connectorConnections>[0],
    options: ConnectorConnectionsOptions = {},
  ) {
    const problems: UnavailableConnector[] = [];
    const ctx = turn();
    const run = () =>
      connectorConnections(source, ctx, { onUnavailable: (p) => void problems.push(p), ...options });
    const set = await run();
    // eve asks again before the turn's next model call.
    await run();
    await settle();
    return { set: Object.keys(set ?? {}), problems };
  }

  it("offers a shared connector nobody connected, tells the host once a turn, and can leave it out", async () => {
    const { connect } = setup();
    const server = await mcp({ noAuth: false });
    await save(connect, { url: server.serverUrl, mcpAuth: { type: "key" } });
    const { set, problems } = await told(connect);
    expect(set).toEqual(["issues"]);
    expect(problems).toEqual([
      {
        connector: { slug: "issues", name: "Issues" },
        reason: "not_connected",
        offered: true,
        message: expect.stringContaining("An admin must connect it"),
      },
    ]);
    const out = await told(connect, { offerDisconnected: false });
    expect(out.set).toEqual([]);
    expect(out.problems).toMatchObject([{ reason: "not_connected", offered: false }]);

    // With no callback of the host's it goes to onError, so nothing is left out without a word.
    const { errors } = setup();
    const quiet = openConnect({ ...connect.engine.options, onError: (error) => errors.push(error) });
    await connectorConnections(quiet, turn());
    await settle();
    expect(errors.map((e) => e.message)).toEqual([expect.stringContaining('connector "issues"')]);
  });

  it("tells of a credential that stopped working", async () => {
    const { connect } = setup();
    const server = await mcp({ noAuth: false });
    await save(connect, { url: server.serverUrl, mcpAuth: { type: "key" } });
    await connect.engine.saveCredentials({
      connection: "issues",
      principal: APP,
      credentials: { apiKey: "key" },
    });
    expect((await told(connect)).problems).toEqual([]);
    const row = (await connect.engine.storage.getCredential("issues", APP))!;
    await connect.engine.storage.saveCredential({ ...row, status: "revoked" });
    expect((await told(connect)).problems).toMatchObject([{ reason: "reconsent_required", offered: true }]);
  });

  it("tells when no connector can be offered: open-connect, its database or the caller's mapping failed", async () => {
    const broken = await told(() => Promise.reject(new Error("no key")));
    expect(broken).toMatchObject({ set: [], problems: [{ reason: "unavailable", offered: false }] });
    expect(broken.problems[0]!.error?.message).toBe("no key");
    expect(broken.problems[0]!.connector).toBeUndefined();

    const { connect } = setup();
    const principal = () => {
      throw new Error("directory down");
    };
    expect((await told(connect, { principal })).problems).toMatchObject([{ reason: "unavailable" }]);
    connect.listAvailableConnectors = () => Promise.reject(new Error("database down"));
    expect((await told(connect)).problems).toMatchObject([
      { reason: "unavailable", error: { message: "database down" } },
    ]);
  });

  it("tells of a connector set up wrong, and of none left out on purpose", async () => {
    const { connect } = setup();
    const server = await mcp();
    await save(connect, { url: server.serverUrl });
    await save(connect, { url: server.serverUrl, slug: "1st" });
    await save(connect, { url: server.serverUrl, slug: "private", dmOnly: true });
    await save(connect, { url: server.serverUrl, slug: "theirs", allowedGroups: ["other"] });
    await save(connect, { url: server.serverUrl, slug: "hidden" });
    // One this process can't load: its host isn't allowed here.
    const strict = openConnect({ ...connect.engine.options, allowHosts: [] });
    expect((await told(strict)).problems.map((p) => [p.connector?.slug, p.reason])).toEqual(
      ["1st", "hidden", "issues", "private", "theirs"].map((slug) => [slug, "config_error"]),
    );

    const filter: ConnectorConnectionsOptions["filter"] = ({ slug }) => {
      if (slug === "issues") throw new Error("filter broke");
      return slug !== "hidden";
    };
    const { set, problems } = await told(connect, { filter });
    expect(set).toEqual([]);
    expect(problems.map((p) => [p.connector?.slug, p.reason, p.error?.message])).toEqual([
      ["1st", "config_error", undefined],
      ["issues", "config_error", "filter broke"],
    ]);
  });

  it("goes on when the host's callback fails", async () => {
    const { connect, errors } = setup();
    const server = await mcp({ noAuth: false });
    await save(connect, { url: server.serverUrl, mcpAuth: { type: "key" } });
    const { set } = await told(connect, {
      onUnavailable: () => Promise.reject(new Error("pager down")),
    });
    expect(set).toEqual(["issues"]);
    expect(errors.map((e) => e.message)).toEqual(["pager down"]);
  });
});
