import {
  type ApprovalMode,
  type ApprovalPolicy,
  type ConnectorInput,
  type NewToolsMode,
  openApiToolName,
  openConnect,
} from "@dholliday3/open-connect";
import type { ApprovalContext } from "eve/tools/approval";
import { describe, expect, it, vi } from "vitest";
import { approvalFor, connectorConnection, toolFilterFor } from "../extension/lib/runtime.js";
import { eveTools, type Paths } from "./eve-operations.js";
import {
  mcp,
  type Offered,
  offered,
  openApi,
  openApiConnector,
  READ,
  save,
  setup,
  specServer,
} from "./rules-helpers.js";

// eve's once() asks like always() the first time, so here it says which of the two it is.
vi.mock("eve/tools/approval", async (original) => ({
  ...(await original<typeof import("eve/tools/approval")>()),
  once: () => () => "once",
}));

const alice = { type: "user", id: "ada" } as const;
const MODES: ApprovalMode[] = ["never", "once", "writes", "always"];
const NEW_TOOLS: (NewToolsMode | undefined)[] = [undefined, "allow", "ask", "block"];
const MATRIX = MODES.flatMap((mode) => NEW_TOOLS.map((newTools) => [mode, newTools] as const));
const STRICT = ["never", "once", "always", "blocked"];

/** What eve does with a tool, by the names its filter goes by: whether it's offered, then what the policy says. */
async function verdict(definition: Offered, names: string[], annotations?: object, slug = "issues") {
  const { allow, block } = definition.operations ?? definition.tools ?? {};
  const has = (list: string[]) => names.some((name) => list.includes(name));
  if (allow ? !has(allow) : block && has(block)) return "blocked";
  const status = await definition.approval({
    toolName: `${slug}__${names[0]}`,
    ...(annotations ? { toolAnnotations: annotations } : {}),
  } as unknown as ApprovalContext);
  if (status === "not-applicable") return "never";
  if (status === "user-approval") return "always";
  return typeof status === "object" && status.type === "denied" ? "blocked" : String(status);
}

describe("what eve enforces is what listRemoteTools says", () => {
  const before = [{ name: "list", annotations: READ }, { name: "save" }, { name: "delete" }];
  const after = [
    { name: "List", annotations: READ },
    { name: "Save" },
    { name: "Delete" },
    { name: "Purge", annotations: READ },
    { name: "Odd", annotations: { readOnlyHint: "true" } },
  ];

  it.each(MATRIX)("for an MCP server, with default %s and newTools %s", async (mode, newTools) => {
    const { connect } = setup();
    const server = await mcp({ tools: [...before, ...after] });
    await save(connect, {
      url: server.serverUrl,
      toolFilter: { block: ["delete"] },
      approval: { default: mode, perTool: { save: "always", Purge: "always" } },
      ...(newTools ? { reviewedTools: before.map((tool) => tool.name), newTools } : {}),
    });
    const definition = await offered(connect);
    const { tools } = await connect.listRemoteTools("issues", alice);
    expect(tools).toHaveLength(8);
    for (const { name, allowed, approval } of tools) {
      // As the server sends it: open-connect's list leaves out an annotation that isn't true or false.
      const { annotations } = [...before, ...after].find((tool) => tool.name === name) as {
        annotations?: object;
      };
      expect([name, await verdict(definition, [name], annotations)]).toEqual([
        name,
        allowed ? approval : "blocked",
      ]);
    }
    if (newTools === "ask") expect(await verdict(definition, ["Delete"])).toBe("always");
    if (newTools === "block") expect(await verdict(definition, ["Delete"])).toBe("blocked");
    // A new tool's own `always` holds even when the server calls it read-only.
    if (newTools !== "block") expect(await verdict(definition, ["Purge"], READ)).toBe("always");
  });

  // Settings name operations both ways: by operationId, and by the name eve shows.
  const approval = (mode: ApprovalMode): ApprovalPolicy => ({
    default: mode,
    perTool: { "invoices.create": "always", export_all: "always", get_report_id: "always", keep: "never" },
  });
  const paths: Paths = {
    "/invoices": { get: { operationId: "invoices.list" }, post: { operationId: "invoices.create" } },
    "/invoices/{id}": { delete: { operationId: "invoices.delete" } },
    "/report/{id}": { get: {} },
    "/export": { get: { operationId: "export.all" } },
    "/keep": { post: { operationId: "keep" } },
    "/added": { get: { operationId: "added.read" }, post: { operationId: "added.write" } },
  };

  it.each(MATRIX)("for an OpenAPI API, with default %s and newTools %s", async (mode, newTools) => {
    const { connect } = setup();
    const { url } = await specServer(openApi(paths));
    await save(connect, {
      ...openApiConnector(url),
      toolFilter: { block: ["invoices_delete"] },
      approval: approval(mode),
      ...(newTools
        ? {
            reviewedTools: ["invoices.list", "invoices.create", "invoices.delete", "export.all", "keep"],
            newTools,
          }
        : {}),
    });
    const definition = await offered(connect);
    const { tools, missing } = await connect.listRemoteTools("issues", alice);
    expect(missing).toEqual([]);
    const said = Object.fromEntries(tools.map((t) => [t.name, t.allowed ? t.approval : "blocked"]));
    const enforced: Record<string, string> = {};
    for (const { name, id, method, path } of eveTools(paths)) {
      enforced[id ?? `${method} ${path}`] = await verdict(definition, id ? [name, id] : [name]);
    }
    // open-connect can't take a name like "GET /report/{id}", so it never says such an operation is allowed.
    delete said["GET /report/{id}"];
    const report = enforced["GET /report/{id}"];
    delete enforced["GET /report/{id}"];
    expect(report).toBe(newTools === "block" ? "blocked" : "always");
    expect(said["invoices.delete"]).toBe("blocked");
    expect(said["export.all"]).toBe("always");
    if (newTools === "ask" || newTools === "block" || mode === "writes") expect(enforced).toEqual(said);
    // A renamed operation of a connector from before these settings goes on asking wherever it did.
    for (const [tool, enforces] of Object.entries(enforced)) {
      expect([tool, STRICT.indexOf(enforces) >= STRICT.indexOf(said[tool]!)]).toEqual([tool, true]);
    }
  });
});

describe("approvalFor and toolFilterFor", () => {
  it("take the admin's own settings as well as the ones listAvailableConnectors returns", async () => {
    for (const [newTools, said] of [
      ["ask", "always"],
      ["block", "blocked"],
    ] as const) {
      const settings = {
        slug: "issues",
        protocol: "mcp" as const,
        approval: { default: "never" as const },
        reviewedTools: ["a"],
        newTools,
      };
      const filter = toolFilterFor(settings);
      const definition = { approval: approvalFor(settings), ...(filter ? { tools: filter } : {}) } as Offered;
      expect([await verdict(definition, ["a"]), await verdict(definition, ["Renamed"])]).toEqual([
        "never",
        said,
      ]);
      expect(await verdict({ approval: definition.approval }, ["Renamed"])).toBe(said);
    }
  });
});

describe("a connection that shares its mount's name", () => {
  it("asks when a tool's name could be a reviewed one's or a new one's", async () => {
    // Up to eve 1.25 this is the mount `issues`, its connection `issues` and the tool `a`.
    const settings = { slug: "issues", protocol: "mcp" as const, approval: { default: "never" as const } };
    const policy = approvalFor({ ...settings, reviewedTools: ["a"], newTools: "block" }, "issues", {
      mounted: true,
    });
    const ask = (toolName: string) => policy({ toolName } as ApprovalContext);
    expect([await ask("issues__issues__a"), await ask("issues__a")]).toEqual([
      "user-approval",
      "not-applicable",
    ]);
    expect(await ask("issues__issues__b")).toMatchObject({ type: "denied" });
  });

  it("refuses a blocked OpenAPI operation, which only one reading of the name finds", async () => {
    const settings = {
      slug: "issues",
      protocol: "openapi" as const,
      approval: { default: "never" as const },
      reviewedTools: ["things_list"],
      newTools: "block" as const,
    };
    const operations = async () => ({
      operations: [{ name: "things.list", eveName: "things_list", readOnly: false }],
    });
    const policy = approvalFor(settings, "issues", { mounted: true, operations });
    const ask = (toolName: string) => policy({ toolName } as ApprovalContext);
    expect(await ask("issues__issues__things_list")).toMatchObject({ type: "denied" });
    expect(await ask("issues__issues__unheard_of")).toBe("user-approval");
  });
});

describe("an OpenAPI operation eve names otherwise", () => {
  async function api(paths: object | string, extra: Partial<ConnectorInput>) {
    const s = setup();
    const served = await specServer(typeof paths === "string" ? paths : openApi(paths));
    await save(s.connect, { ...openApiConnector(served.url), ...extra });
    const definition = await offered(s.connect);
    return { ...s, served, ask: (name: string, id = name) => verdict(definition, [name, id]) };
  }
  const billing = {
    "/invoices": { get: { operationId: "invoices.list" }, post: { operationId: "invoices.create" } },
    "/invoices/{id}": { head: {}, delete: {} },
    "/a": { get: { operationId: "a.b" }, delete: { operationId: "a_b" } },
  };

  it("runs a GET or HEAD unasked in mode writes, by the spec, read once a minute", async () => {
    const { ask, served, clock } = await api(billing, {
      approval: { default: "writes", perTool: { "invoices.create": "never" } },
    });
    for (const [name, said] of [
      ["invoices_list", "never"],
      ["invoices_create", "never"],
      ["head_invoices_id", "never"],
      ["delete_invoices_id", "always"],
      // eve gives the first of the two the name, and the other, the DELETE, a "_2".
      ["a_b", "never"],
      ["a_b_2", "always"],
      ["unheard_of", "always"],
    ]) {
      expect([name, await ask(name!)]).toEqual([name, said]);
    }
    expect(served.reads).toBe(1);
    // The GET becomes a DELETE: a minute later it asks.
    served.spec = openApi({ "/invoices": { delete: { operationId: "invoices.list" } } });
    clock.now += 60_000;
    expect(await ask("invoices_list")).toBe("always");
  });

  it("asks when the spec can't be read, except for a tool whose own mode doesn't need it, and says why", async () => {
    const { ask, errors } = await api("openapi: 3.1.0", {
      approval: { default: "writes", perTool: { keep: "once" } },
    });
    expect([await ask("invoices_list"), await ask("keep")]).toEqual(["always", "once"]);
    expect(errors.map((e) => e.message).join()).toContain("isn't JSON");
  });

  it.each([
    ["ask", "always"],
    ["block", "blocked"],
  ] as const)(
    "never lets a new one in under a reviewed one's name, with newTools %s",
    async (newTools, said) => {
      // eve calls the POST things_list, the name of the reviewed GET.
      const added = { "/a": { post: { operationId: "things.list" } } };
      const rules = {
        reviewedTools: ["things_list"],
        newTools,
        approval: { default: "always", perTool: { things_list: "never" } },
      } satisfies Partial<ConnectorInput>;
      const alone = await api(added, rules);
      expect(await alone.ask("things_list", "things.list")).toBe(said);
      // With both in the spec the new one has the name, and the reviewed one a "_2".
      const both = await api({ ...added, "/b": { get: { operationId: "things_list" } } }, rules);
      expect(await both.ask("things_list", "things.list")).toBe(said);
      expect(await both.ask("things_list_2", "things_list")).toBe("never");
    },
  );

  it("keeps a block on the name eve gave it, `_2` included", async () => {
    const paths = {
      "/a": { get: { operationId: "x" } },
      "/b": { delete: { operationId: "x." } },
      "/c": { delete: { operationId: "report.delete" } },
    };
    const names = { reviewedTools: ["x", "x.", "report.delete"], newTools: "block" as const };
    for (const extra of [
      { toolFilter: { block: ["x_2", "report_delete"] }, ...names },
      { toolFilter: { allow: ["x", "x.", "report.delete"], block: ["x_2", "report_delete"] } },
    ]) {
      const { ask, connect } = await api(paths, { approval: { default: "never" }, ...extra });
      expect(await ask("x_2", "x.")).toBe("blocked");
      expect(await ask("report_delete", "report.delete")).toBe("blocked");
      const { tools, missing } = await connect.listRemoteTools("issues", alice);
      expect(tools.find((tool) => tool.name === "report.delete")?.allowed).toBe(false);
      expect(missing).toEqual([]);
    }
  });

  it("lets a block win where eve gives a blocked operation another's name", async () => {
    // eve calls the DELETE report_delete, and the GET that is named so report_delete_2.
    const paths = {
      "/r": { delete: { operationId: "report.delete" } },
      "/s": { get: { operationId: "report_delete" } },
    };
    const reviewed = { reviewedTools: ["report.delete", "report_delete"], newTools: "block" as const };
    for (const extra of [
      { toolFilter: { block: ["report.delete"] }, ...reviewed },
      { toolFilter: { allow: ["report_delete"], block: ["report.delete"] } },
    ]) {
      const { ask } = await api(paths, { approval: { default: "never" }, ...extra });
      expect(await ask("report_delete", "report.delete")).toBe("blocked");
    }
    // The other way round the name is the GET's own, and the DELETE has a `_2`.
    const turned = { "/s": paths["/s"], "/r": paths["/r"] };
    const { ask, connect } = await api(turned, {
      approval: { default: "never" },
      toolFilter: { block: ["report_delete"] },
    });
    expect(await ask("report_delete_2", "report.delete")).toBe("never");
    const { tools } = await connect.listRemoteTools("issues", alice);
    expect(tools.map((tool) => tool.allowed)).toEqual([false, true]);
  });

  it("doesn't widen an allow list by reviewing tools", async () => {
    const paths = { "/a": { get: { operationId: "a_b" } }, "/b": { delete: { operationId: "a.b" } } };
    const { ask, connect } = await api(paths, {
      approval: { default: "never" },
      toolFilter: { allow: ["a_b"] },
      reviewedTools: ["a_b", "a.b"],
      newTools: "block",
    });
    expect([await ask("a_b"), await ask("a_b_2", "a.b")]).toEqual(["never", "blocked"]);
    // open-connect's own token goes by the operationId, and guesses no other name for it.
    const refused = connect.token({
      connection: "issues",
      tool: "issues",
      principal: alice,
      remoteTool: "a.b",
    });
    await expect(refused).rejects.toMatchObject({ code: "not_granted" });
  });

  it("asks where the spec can't be read and eve's allow list may let a blocked operation in", async () => {
    const { ask } = await api("openapi: 3.1.0", {
      approval: { default: "never" },
      toolFilter: { allow: ["report_delete", "x"], block: ["report.delete"] },
    });
    expect([await ask("report_delete", "report.delete"), await ask("x")]).toEqual(["always", "never"]);
  });

  it("does what listRemoteTools says for any spec and settings, however the names collide", async () => {
    let seed = 11;
    const pick = <T>(from: readonly T[]): T => {
      seed = (seed * 48271) % 2147483647;
      return from[seed % from.length]!;
    };
    const long = "y".repeat(64);
    const ids = [
      "x",
      "x.",
      "x_2",
      "x_2_2",
      "x_3",
      "a.b",
      "a_b",
      "a b",
      "DELETE /x",
      "DELETE_x",
      "delete_p1",
      "...",
      long,
      `${long}.z`,
      undefined,
    ];
    const named = [
      "x",
      "x.",
      "x_2",
      "x_2_2",
      "x_3",
      "a.b",
      "a_b",
      "a_b_2",
      "DELETE_x",
      "delete_p1",
      "get_p2",
      `${"y".repeat(62)}_2`,
    ];
    const some = (from: string[], odds: number) => from.filter(() => pick([...Array(odds).keys()]) === 0);
    const perTool = () => {
      const seen = new Set<string>();
      const own = some(named, 3).filter(
        (name) => !seen.has(openApiToolName(name)) && seen.add(openApiToolName(name)),
      );
      return Object.fromEntries(own.map((name) => [name, pick(MODES)]));
    };
    const { connect } = setup();
    const served = await specServer(openApi({}));
    let same = 0;
    const stricter: { name: string; id: string; others: string[] }[] = [];
    for (let round = 0; round < 400; round++) {
      const paths: Paths = {};
      for (let p = 0; p < 5; p++) {
        const item: Paths[string] = {};
        // Not in eve's order, which is what counts.
        for (const method of ["patch", "options", "head", "delete", "post", "get"]) {
          const operationId = pick(ids);
          if (pick([true, false, false])) item[method] = operationId === undefined ? {} : { operationId };
        }
        paths[`/p${p}`] = item;
      }
      served.spec = openApi(paths);
      const newTools = pick(NEW_TOOLS);
      const [allow, block] = [some(named, 2), some(named, 4)];
      const settings: Partial<ConnectorInput> = {
        toolFilter: pick([undefined, { allow }, { block }, { allow, block }]),
        approval: { default: pick(MODES), perTool: perTool() },
        ...(newTools ? { newTools, reviewedTools: some(named, 2) } : {}),
      };
      // Another query string is another spec, so none is remembered from the round before.
      await save(connect, { ...openApiConnector(`${served.url}?${round}`), ...settings });
      const definition = await offered(connect);
      const { tools, missing } = await connect.listRemoteTools("issues", alice);
      const eve = eveTools(paths);
      const exact =
        settings.approval!.default === "writes" ||
        Object.values(settings.approval!.perTool!).includes("writes") ||
        (newTools !== undefined && newTools !== "allow");
      for (const { name, id, method, path } of eve) {
        const tool = tools.find((t) => t.method === method && t.path === path)!;
        expect(tool.eveName).toBe(name);
        const enforced = await verdict(definition, id ? [name, id] : [name]);
        // One with no usable name is never said to be allowed, whatever eve does with it.
        const said = tool.allowed || !tool.usable ? tool.approval : "blocked";
        const about = { paths, settings, name, id, said, enforced };
        expect({ ...about, ok: STRICT.indexOf(enforced) >= STRICT.indexOf(said) }).toEqual({
          ...about,
          ok: true,
        });
        if (exact && tool.usable) {
          if (enforced === said) same++;
          else
            stricter.push({
              name,
              id: id!,
              others: [...eve.map((t) => t.id ?? ""), ...(settings.reviewedTools ?? [])],
            });
        }
      }
      const known = new Set([...eve.map((t) => t.name), ...tools.map((t) => t.name)]);
      expect(missing.filter((name) => known.has(name))).toEqual([]);
    }
    expect(same).toBeGreaterThan(2_000);
    // Stricter only where eve's name for the operation has a "_2", or is another operation's or reviewed tool's own.
    for (const { name, id, others } of stricter) {
      const own = openApiToolName(id);
      const shared = name !== own || others.some((other) => other !== id && openApiToolName(other) === own);
      expect({ name, id, shared }).toEqual({ name, id, shared: true });
    }
  });

  it("goes by a setting for eve's own name: with `_2`, and for an operation with no operationId", async () => {
    const paths = {
      "/a": { get: { operationId: "x" } },
      "/b": { get: { operationId: "x." } },
      "/r/{id}": { get: {} },
    };
    const { ask, connect } = await api(paths, {
      approval: { default: "writes", perTool: { x_2: "always", get_r_id: "once" } },
    });
    expect([await ask("x", "x"), await ask("x_2", "x."), await ask("get_r_id")]).toEqual([
      "never",
      "always",
      "once",
    ]);
    const { tools } = await connect.listRemoteTools("issues", alice);
    expect(tools.find((tool) => tool.path === "/r/{id}")?.approval).toBe("once");
  });

  it("asks for the stricter of what the name and the operation say, for a connector without the new settings", async () => {
    const { ask, served } = await api(
      { "/r": { delete: { operationId: "report.delete" } }, "/l": { get: { operationId: "list.all" } } },
      { approval: { default: "always", perTool: { report_delete: "never", "list.all": "never" } } },
    );
    // The first is set by the name eve shows, as 0.2 had it; the second by an operationId eve changes.
    expect([await ask("report_delete"), await ask("list_all")]).toEqual(["never", "always"]);
    expect(served.reads).toBe(1);
    const plain = await api("{}", { approval: { default: "never" } });
    expect(await plain.ask("anything")).toBe("never");
    expect(plain.served.reads).toBe(0);
  });

  it("asks about a name open-connect's copy of the spec doesn't hold, once tools are reviewed", async () => {
    const { ask } = await api(
      { "/a": { get: { operationId: "a" } } },
      {
        approval: { default: "never" },
        toolFilter: { allow: ["a", "b"] },
        reviewedTools: ["a", "b"],
        newTools: "block",
      },
    );
    expect([await ask("a"), await ask("b")]).toEqual(["never", "always"]);
  });

  it("goes by the last spec it read when it can't read it again", async () => {
    const { ask, served, clock } = await api(
      { "/a": { delete: { operationId: "a.b" } }, "/b": { get: { operationId: "a_b" } } },
      { approval: { default: "never" }, reviewedTools: ["a_b"], newTools: "block" },
    );
    const { spec } = served;
    expect(await ask("a_b", "a.b")).toBe("blocked");
    for (const body of ["<html>", "<html>", spec]) {
      served.spec = body;
      clock.now += 60_000;
      expect(await ask("a_b", "a.b")).toBe("blocked");
    }
  });

  it("asks what the name alone would, too, once the last spec it read may be out of date", async () => {
    const writes = await api({ "/a": { get: { operationId: "x" } } }, { approval: { default: "writes" } });
    expect(await writes.ask("x")).toBe("never");
    writes.served.spec = "openapi: 3.1.0";
    writes.clock.now += 60_000;
    expect(await writes.ask("x")).toBe("always");

    // An allow list and a block list from before the new settings: only then is the name in doubt.
    const both = await api(
      { "/r": { get: { operationId: "report_delete" } } },
      { approval: { default: "never" }, toolFilter: { allow: ["report_delete"], block: ["report.delete"] } },
    );
    expect(await both.ask("report_delete")).toBe("never");
    both.served.spec = "openapi: 3.1.0";
    both.clock.now += 60_000;
    expect(await both.ask("report_delete")).toBe("always");
  });

  it("asks for a reviewed tool whose name in eve is another reviewed tool's, when it can't read the spec", async () => {
    const { ask } = await api("openapi: 3.1.0", {
      approval: { default: "always", perTool: { x: "never" } },
      reviewedTools: ["x.", "x"],
    });
    expect(await ask("x")).toBe("always");
  });

  it("goes by a mode under eve's name for a reviewed tool", async () => {
    const { ask, connect } = await api(
      { "/i": { get: { operationId: "invoices.list" } } },
      {
        approval: { default: "always", perTool: { invoices_list: "never" } },
        reviewedTools: ["invoices.list"],
      },
    );
    expect(await ask("invoices_list", "invoices.list")).toBe("never");
    const { tools } = await connect.listRemoteTools("issues", alice);
    expect(tools[0]?.approval).toBe("never");
  });

  it("says once, not every minute, that a spec can't be read", async () => {
    const { ask, errors, clock, served } = await api("openapi: 3.1.0", { approval: { default: "writes" } });
    for (let minute = 0; minute < 3; minute++) {
      await ask("x");
      clock.now += 60_000;
    }
    expect([served.reads, errors.length]).toEqual([3, 1]);
  });

  it("reads an operationId that looks like a method and a path as either", async () => {
    const { ask } = await api(
      { "/x": { delete: { operationId: "DELETE /x" } }, "/y": { get: { operationId: "DELETE_x" } } },
      { approval: { default: "writes" } },
    );
    expect(await ask("DELETE_x", "DELETE /x")).toBe("always");
  });

  it("reads the spec of the connector eve was given, in a process that hasn't loaded it either", async () => {
    const s = setup();
    const get = await specServer(openApi({ "/x": { get: { operationId: "x" } } }));
    const del = await specServer(openApi({ "/x": { delete: { operationId: "x" } } }));
    const writes = { approval: { default: "writes" as const } };
    await save(s.connect, { ...openApiConnector(get.url), ...writes });
    const [known] = await s.connect.listAvailableConnectors(alice);
    const cold = connectorConnection(openConnect(s.connect.engine.options), known!) as unknown as Offered;
    expect(await verdict(cold, ["x"])).toBe("never");
    // Pointed at another spec mid-turn: what eve holds is no longer the stored connector.
    await save(s.connect, { ...openApiConnector(del.url), ...writes });
    const [now] = await s.connect.listAvailableConnectors(alice);
    const held = connectorConnection(openConnect(s.connect.engine.options), now!) as unknown as Offered;
    await save(s.connect, { ...openApiConnector(get.url), ...writes });
    expect(await verdict(held, ["x"])).toBe("always");
    // The spec read for one address isn't used for the next, however soon.
    const { connect } = s;
    const listed = async () => {
      const [connector] = await connect.listAvailableConnectors(alice);
      return connectorConnection(connect, connector!) as unknown as Offered;
    };
    expect(await verdict(await listed(), ["x"])).toBe("never");
    await save(connect, { ...openApiConnector(del.url), ...writes });
    expect(await verdict(await listed(), ["x"])).toBe("always");
  });
});
