import {
  type ConnectorInput,
  type OpenConnect,
  OpenConnectError,
  openConnect,
  type Principal,
} from "@dholliday3/open-connect";
import type { AuthorizationDefinition, ConnectionAuthResolver } from "eve/connections";
import type { ApprovalContext } from "eve/tools/approval";
import { describe, expect, it, vi } from "vitest";
import {
  type ConnectorConnectionsOptions,
  connectorConnections,
  openConnectAuth,
  type UnavailableConnector,
} from "../extension/lib/runtime.js";
import {
  APP,
  mcp,
  type Offered,
  offered,
  openApi,
  openApiConnector,
  save,
  setup,
  specServer,
  turn,
} from "./rules-helpers.js";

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
    class Rule {
      prompt = prompt;
      constructor(readonly request: Offered["approval"]) {}
      // On the class, not on the object.
      response() {
        return { status: "allowed" as const };
      }
    }
    const { definition } = await ruled((_, base) => new Rule(base));
    const approval = definition.approval as unknown as Rule;
    expect(approval.prompt).toBe(prompt);
    expect(approval.response()).toEqual({ status: "allowed" });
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
    ["it answers with a promise", (async () => () => "approved") as never],
    ["it answers with a promise that rejects", (() => Promise.reject(new Error("rule broke"))) as never],
    ["it returns a policy's answer, not a policy", (() => ({ type: "denied", reason: "no" })) as never],
    ["it returns a string", (() => "user-approval") as never],
    [
      "its object has a part eve doesn't know",
      ((_: unknown, base: unknown) => ({ request: base, extra: 1 })) as never,
    ],
    [
      "its prompt isn't a function",
      ((_: unknown, base: unknown) => ({ request: base, prompt: "Sure?" })) as never,
    ],
    ["its policy answers null", () => () => null as never],
    ["its policy answers a word eve doesn't know", () => () => "allow" as never],
    ["its policy answers a type eve doesn't know", () => () => ({ type: "deny" }) as never],
    [
      "its policy gives a reason with an ask",
      () => () => ({ type: "user-approval", reason: "why" }) as never,
    ],
    [
      "it throws a string",
      () => {
        throw "rule broke";
      },
    ],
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

describe("a host rule and a blocked tool", () => {
  it("can't run what the connector blocks", async () => {
    const { connect } = setup();
    const { url } = await specServer(openApi({ "/a": { post: { operationId: "things.list" } } }));
    await save(connect, {
      ...openApiConnector(url),
      reviewedTools: ["things_list"],
      newTools: "block",
      approval: { default: "never" },
    });
    const definition = await offered(connect, { approval: () => () => "not-applicable" });
    // eve's filter lets it through: the new operation has a reviewed one's name.
    const status = await definition.approval({ toolName: "issues__things_list" } as never);
    expect(status).toMatchObject({ type: "denied" });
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
    // Carol's own grant is what's missing, so writing again wouldn't help.
    expect(await tokenFor(on, "carol", ["bob"])).toBe("not_granted");
    // A service that joins isn't the person whose id it happens to have.
    const service = turn("ada", ["bob"]) as unknown as { session: { auth: { steeredBy: object[] } } };
    service.session.auth.steeredBy = [{ ...service.session.auth.steeredBy[0], principalType: "service" }];
    const auth = (await on.auth!(service as never)) as Token;
    await expect(auth.getToken()).rejects.toMatchObject({ reason: "turn_steered" });

    const chosen = await offered(connect, { allowJoinedTurns: () => false });
    expect(await tokenFor(chosen, "ada", ["bob"])).toBe("turn_steered");

    const unmapped = await offered(connect, {
      allowJoinedTurns: ({ slug }) => slug === "issues",
      principal: (caller) => ("id" in caller && caller.id === "ada" ? { type: "user", id: "ada" } : null),
    });
    expect(await tokenFor(unmapped, "ada", ["bob"])).toBe("turn_steered");
  });

  it("holds nothing against the caller when looking up someone who joined fails", async () => {
    const { connect } = await shared();
    let down = false;
    const flaky = openConnect({
      ...connect.engine.options,
      groups: ({ id }) => {
        if (down && id === "bob") throw new Error("directory down");
        return ["team"];
      },
    });
    const definition = await offered(flaky, { allowJoinedTurns: true });
    expect(await tokenFor(definition, "ada", [])).toBe(KEY);
    const auth = (await definition.auth!(turn("ada") as never)) as Token & { evict: () => Promise<void> };
    await auth.evict();
    down = true;
    expect(await tokenFor(definition, "ada", ["bob"])).toBe("unavailable");
    expect(await tokenFor(definition, "ada", [])).toBe(KEY);
  });

  it("says a failed mapping may pass, rather than that someone may not use it", async () => {
    const { connect } = await shared();
    const definition = await offered(connect, {
      allowJoinedTurns: true,
      principal: (who) => {
        if ("id" in who && who.id === "bob") throw new Error("directory down");
        return { type: "user", id: "ada" };
      },
    });
    expect(await tokenFor(definition, "ada", ["bob"])).toBe("unavailable");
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
    const unwanted = await told(connect, { offerDisconnected: false, filter: () => false });
    expect(unwanted).toEqual({ set: [], problems: [] });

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
    const unset = new OpenConnectError("config_error", "The key isn't set.");
    expect((await told(() => Promise.reject(unset))).problems).toMatchObject([
      { reason: "config_error", message: "The key isn't set." },
    ]);
    const printed = vi.spyOn(console, "error").mockImplementation(() => {});
    await connectorConnections(() => Promise.reject(unset), turn());
    await settle();
    expect(printed.mock.calls).toEqual([["open-connect: The key isn't set."]]);
    printed.mockRestore();

    const { connect } = setup();
    const principal = () => {
      throw "directory down";
    };
    expect((await told(connect, { principal })).problems).toMatchObject([
      { reason: "unavailable", error: { message: "directory down" } },
    ]);
    connect.listAvailableConnectors = () => Promise.reject(new Error("database down"));
    expect((await told(connect)).problems).toMatchObject([
      { reason: "unavailable", error: { message: "database down" } },
    ]);
  });

  /** Rewrites a stored connector's URL to one no process may call. */
  async function repoint({ engine: { storage } }: OpenConnect, slug: string) {
    const { version: _, ...row } = (await storage.getDefinition(slug))!;
    await storage.saveDefinition({ ...row, url: "https://10.0.0.1/mcp" }, {});
  }

  it("gives a name to a connector that works before one that doesn't, and tells of each once", async () => {
    const { connect } = setup();
    const open = await mcp();
    const keyed = await mcp({ noAuth: false });
    await save(connect, { slug: "a-old", url: keyed.serverUrl, mcpAuth: { type: "key" } });
    await save(connect, { slug: "b-new", url: open.serverUrl });
    const problems: UnavailableConnector[] = [];
    const set = await connectorConnections(connect, turn(), {
      connectionName: () => "tracker",
      onUnavailable: (p) => void problems.push(p),
    });
    await settle();
    expect(set!.tracker).toMatchObject({ instanceKey: expect.stringContaining("open-connect:b-new:") });
    expect(problems).toMatchObject([
      { connector: { slug: "a-old" }, reason: "config_error", offered: false },
    ]);
  });

  it("tells again next turn", async () => {
    const { connect } = setup();
    const server = await mcp({ noAuth: false });
    await save(connect, { url: server.serverUrl, mcpAuth: { type: "key" } });
    const onUnavailable = vi.fn();
    const first = turn();
    for (const ctx of [first, first, { ...first, turn: { id: "t2" } } as typeof first]) {
      await connectorConnections(connect, ctx, { onUnavailable });
    }
    await settle();
    expect(onUnavailable).toHaveBeenCalledTimes(2);
  });

  it("holds the same in the process that goes on after an approval", async () => {
    // eve refuses the approved call when what the turn's memos hold has changed.
    const { connect } = setup();
    const server = await mcp();
    await save(connect, { url: server.serverUrl });
    await save(connect, {
      url: "https://elsewhere.example.com/mcp",
      slug: "wrong",
      mcpAuth: { type: "none" },
    });
    await repoint(connect, "wrong");
    const used: string[] = [];
    const base = turn();
    const memo = (key: string[], fn: () => unknown) => {
      used.push(JSON.stringify(key));
      return base.memo(key, fn as () => null);
    };
    const ctx = { ...base, memo } as unknown as typeof base;
    const onUnavailable = vi.fn();
    await connectorConnections(connect, ctx, { onUnavailable });
    const before = used.splice(0);
    expect(before).toHaveLength(2);
    await connectorConnections(openConnect(connect.engine.options), ctx, { onUnavailable });
    expect(used).toEqual(before);
    await settle();
    expect(onUnavailable).toHaveBeenCalledTimes(1);
  });

  it("tells a person of their own connector only where personal ones are offered", async () => {
    const { connect } = setup();
    const mine = openConnect({ ...connect.engine.options, allowUserConnectors: true });
    const ada: Principal = { type: "user", id: "ada" };
    await mine.admin.saveConnector(
      {
        slug: "mine",
        name: "Mine",
        protocol: "mcp",
        url: "https://93.184.215.14/mcp",
        authMode: "user",
        ownerScope: "user",
        owner: ada,
      },
      ada,
    );
    await repoint(mine, "mine");
    expect((await told(mine)).problems).toEqual([]);
    expect((await told(mine, { includePersonal: true })).problems).toMatchObject([
      { connector: { slug: "mine" }, reason: "config_error" },
    ]);
    const others = vi.fn();
    await connectorConnections(mine, turn("bob"), { includePersonal: true, onUnavailable: others });
    await settle();
    expect(others).not.toHaveBeenCalled();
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
      onUnavailable: () => Promise.reject("pager down"),
    });
    expect(set).toEqual(["issues"]);
    expect(errors.map((e) => e.message)).toEqual(["pager down"]);
    // One that never answers doesn't hold up the turn.
    const hung = await told(connect, { onUnavailable: () => new Promise(() => {}) });
    expect(hung.set).toEqual(["issues"]);
  });

  it("leaves a person's own connector to eve, which asks them to connect", async () => {
    const { connect } = setup();
    const server = await mcp({ noAuth: false });
    await save(connect, { url: server.serverUrl, authMode: "user", dmOnly: false, mcpAuth: { type: "key" } });
    expect(await told(connect, { offerDisconnected: false })).toEqual({ set: ["issues"], problems: [] });
  });

  it.each(["filter", "allowJoinedTurns", "connectionName"])(
    "leaves a connector out when %s answers with a promise",
    async (option) => {
      const { connect } = setup();
      const server = await mcp();
      await save(connect, { url: server.serverUrl });
      // biome-ignore lint/suspicious/noThenProperty: a promise of another library's, such as a query builder.
      for (const promise of [() => Promise.reject(new Error("late")), () => ({ then: () => undefined })]) {
        const { set, problems } = await told(connect, { [option]: promise });
        expect(set).toEqual([]);
        expect(problems).toMatchObject([{ reason: "config_error", offered: false }]);
        expect(problems[0]!.error?.message).toContain(`connectors.${option} must answer at once`);
      }
    },
  );
});
