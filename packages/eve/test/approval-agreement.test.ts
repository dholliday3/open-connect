import {
  type ApprovalMode,
  type ApprovalPolicy,
  type ConnectorInput,
  type NewToolsMode,
  openConnect,
} from "@dholliday3/open-connect";
import type { ApprovalContext } from "eve/tools/approval";
import { describe, expect, it, vi } from "vitest";
import { approvalFor, connectorConnection, toolFilterFor } from "../extension/lib/runtime.js";
import { namedByEve } from "./eve-operations.js";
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
    for (const { name, allowed, approval, annotations } of tools) {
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
  const spec = openApi({
    "/invoices": { get: { operationId: "invoices.list" }, post: { operationId: "invoices.create" } },
    "/invoices/{id}": { delete: { operationId: "invoices.delete" } },
    "/report/{id}": { get: {} },
    "/export": { get: { operationId: "export.all" } },
    "/keep": { post: { operationId: "keep" } },
    "/added": { get: { operationId: "added.read" }, post: { operationId: "added.write" } },
  });

  it.each(MATRIX)("for an OpenAPI API, with default %s and newTools %s", async (mode, newTools) => {
    const { connect } = setup();
    const { url } = await specServer(spec);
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
    for (const [tool, eveName] of namedByEve(tools))
      enforced[tool] = await verdict(definition, [eveName, tool]);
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
      // Either could be the DELETE: eve gives one of the two the name and the other a "_2".
      ["a_b", "always"],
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
      // With both in the spec the name could be either's.
      const both = await api({ ...added, "/b": { get: { operationId: "things_list" } } }, rules);
      expect(await both.ask("things_list", "things.list")).toBe("always");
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
    // The other way round: the block names the GET, and the DELETE has its name with `_2`.
    const turned = { "/s": paths["/s"], "/r": paths["/r"] };
    const { ask, connect } = await api(turned, {
      approval: { default: "never" },
      toolFilter: { block: ["report_delete"] },
    });
    expect(await ask("report_delete_2", "report.delete")).toBe("blocked");
    const { tools } = await connect.listRemoteTools("issues", alice);
    expect(tools.map((tool) => tool.allowed)).toEqual([false, false]);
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
    // listRemoteTools says always for the first, since report_delete could be another's operationId.
    expect([await ask("report_delete"), await ask("list_all")]).toEqual(["always", "always"]);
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
