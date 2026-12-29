import { describe, expect, it } from "vitest";
import { toolRules } from "../src/connectors.js";
import {
  type ApprovalMode,
  type ConnectorInput,
  type Principal,
  settleApproval,
  strictestApproval,
  type ToolSettings,
  toolPolicy,
} from "../src/index.js";
import { connectorConnect, mcpConnector, mcpServer, root, type Setup, setup } from "./connector-helpers.js";
import { alice } from "./helpers.js";

const READ = { readOnlyHint: true };
const BEFORE = [{ name: "list_issues", annotations: READ }, { name: "save_issue" }, { name: "delete_issue" }];
const RENAMED = [{ name: "ListIssues", annotations: READ }, { name: "SaveIssue" }, { name: "DeleteIssue" }];

/** A connector with a blocked tool and a per-tool approval, saved while the server had BEFORE. */
async function saved(extra: Partial<ConnectorInput>) {
  const server = await mcpServer({ tools: BEFORE });
  const s = setup({ allowHosts: ["127.0.0.1"] });
  await s.connect.admin.saveConnector(
    mcpConnector(server, {
      toolFilter: { block: ["delete_issue"] },
      approval: { default: "never", perTool: { save_issue: "always" } },
      ...extra,
    }),
    root,
  );
  await connectorConnect(s, server);
  return { s, server };
}

/** What each listed tool comes to: "blocked", or when it asks. */
async function verdicts(s: Setup): Promise<Record<string, string>> {
  const { tools } = await s.connect.listRemoteTools("notes", alice);
  const out: Record<string, string> = {};
  for (const tool of tools) {
    const policy = await s.connect.connectorPolicy("notes", alice, {
      name: tool.name,
      readOnly: tool.annotations?.readOnlyHint === true,
    });
    expect({ allowed: tool.allowed, approval: tool.approval }).toEqual({
      allowed: policy.allowed,
      approval: policy.approval,
    });
    out[tool.name] = tool.allowed ? tool.approval : "blocked";
  }
  return out;
}

const names = BEFORE.map((tool) => tool.name);

describe("a server that renames its tools", () => {
  it.each([
    [{}, { ListIssues: "never", SaveIssue: "never", DeleteIssue: "never" }],
    [{ reviewedTools: names }, { ListIssues: "never", SaveIssue: "always", DeleteIssue: "always" }],
    [
      { reviewedTools: names, newTools: "ask" },
      { ListIssues: "never", SaveIssue: "always", DeleteIssue: "always" },
    ],
    [
      { reviewedTools: names, newTools: "block" },
      { ListIssues: "blocked", SaveIssue: "blocked", DeleteIssue: "blocked" },
    ],
    [
      { reviewedTools: names, newTools: "allow" },
      { ListIssues: "never", SaveIssue: "never", DeleteIssue: "never" },
    ],
  ] as [Partial<ConnectorInput>, Record<string, string>][])("with %j", async (extra, after) => {
    const { s, server } = await saved(extra);
    expect(await verdicts(s)).toEqual({
      list_issues: "never",
      save_issue: "always",
      delete_issue: "blocked",
    });
    server.quirks.tools = RENAMED;
    expect(await verdicts(s)).toEqual(after);

    const token = (remoteTool: string) =>
      s.connect.token({ connection: "notes", tool: "notes", principal: alice, remoteTool });
    if (extra.newTools === "block") {
      await expect(token("SaveIssue")).rejects.toMatchObject({ code: "not_granted" });
    } else await expect(token("SaveIssue")).resolves.toBeDefined();

    const list = await s.connect.listRemoteTools("notes", alice);
    expect(list.missing).toEqual(extra.reviewedTools ? [...names].sort() : ["delete_issue", "save_issue"]);
    expect(list.tools.map((tool) => tool.new)).toEqual(
      extra.reviewedTools ? [true, true, true] : [undefined, undefined, undefined],
    );
    // A list cut short can't show that a name is gone.
    server.quirks.endlessPages = true;
    expect(await s.connect.listRemoteTools("notes", alice)).toMatchObject({ missing: [], truncated: true });
  });

  it("counts a tool that only the rules name as new", async () => {
    const { s, server } = await saved({
      reviewedTools: ["list_issues"],
      toolFilter: { allow: ["list_issues", "SaveIssue"] },
      approval: { default: "never", perTool: { SaveIssue: "never", list_issues: "once" } },
    });
    server.quirks.tools = [...BEFORE, ...RENAMED];
    expect(await verdicts(s)).toMatchObject({ list_issues: "once", SaveIssue: "always" });
  });

  it("gives every caller the same rules, and an admin their own settings back", async () => {
    const { s } = await saved({ reviewedTools: names, newTools: "block" });
    const [available] = await s.connect.listAvailableConnectors(alice);
    expect(available).toMatchObject({
      toolFilter: { allow: ["list_issues", "save_issue"], block: ["delete_issue"] },
      reviewedTools: names,
      newTools: "block",
    });
    expect(await s.connect.admin.getConnector("notes")).toMatchObject({
      toolFilter: { block: ["delete_issue"] },
      reviewedTools: names,
      newTools: "block",
    });
  });

  it.each([
    [{ newTools: "block" }, "newTools needs reviewedTools"],
    [{ reviewedTools: [], newTools: "refuse" }, 'newTools must be "allow", "ask" or "block"'],
    [{ reviewedTools: ["a", "a"] }, "lists a value twice"],
  ])("refuses to save %j", async (extra, message) => {
    await expect(saved(extra as Partial<ConnectorInput>)).rejects.toThrow(message);
  });
});

describe("approval mode writes", () => {
  it("asks before a tool unless the server marks it read-only", async () => {
    const { s, server } = await saved({ toolFilter: undefined, approval: { default: "writes" } });
    server.quirks.tools = [
      { name: "read", annotations: READ },
      { name: "write", annotations: { readOnlyHint: false } },
      { name: "silent" },
      { name: "odd", annotations: { readOnlyHint: "true" } },
      { name: "bad name", annotations: READ },
    ];
    expect(await verdicts(s)).toEqual({
      read: "never",
      write: "always",
      silent: "always",
      odd: "always",
      // open-connect can't name it, so neither the list nor the policy says it is allowed.
      "bad name": "blocked",
    });
    // A caller that doesn't say whether the tool reads is told to ask.
    expect((await s.connect.connectorPolicy("notes", alice, { name: "read" })).approval).toBe("always");
    await expect(s.connect.connectorPolicy("notes", alice, "read" as never)).rejects.toMatchObject({
      code: "bad_request",
    });
  });

  it("combines modes into one that asks whenever either would", () => {
    const modes: ApprovalMode[] = ["never", "once", "writes", "always"];
    const table = modes.map((a) => modes.map((b) => strictestApproval(a, b)));
    expect(table).toEqual([
      ["never", "once", "writes", "always"],
      ["once", "once", "always", "always"],
      ["writes", "always", "writes", "always"],
      ["always", "always", "always", "always"],
    ]);
    expect(strictestApproval("never", "later" as ApprovalMode)).toBe("always");
  });
});

describe("a shared token asked for on behalf of several people", () => {
  const bob: Principal = { type: "user", id: "bob" };
  const carol: Principal = { type: "user", id: "carol" };

  it("needs the grant from each of them, and is never a person's own", async () => {
    const server = await mcpServer({ noAuth: true });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      mcpConnector(server, { mcpAuth: { type: "none" }, authMode: "app" }),
      root,
    );
    await s.connect.admin.saveConnector(mcpConnector(server, { slug: "own" }), root);
    const ask = (connection: string, alsoFor: Principal[]) =>
      s.connect.token({ connection, tool: connection, principal: alice, alsoFor });
    await expect(ask("notes", [bob])).resolves.toBeDefined();
    for (const others of [[carol], [bob, carol], [{ type: "robot", id: "bob" } as unknown as Principal]]) {
      await expect(ask("notes", others)).rejects.toMatchObject({ code: "not_granted" });
    }
    await expect(ask("notes", [carol])).rejects.toMatchObject({ alsoFor: true });
    const other = s.connect.token({ connection: "notes", tool: "notes", principal: carol, alsoFor: [bob] });
    await expect(other).rejects.toMatchObject({ code: "not_granted", alsoFor: undefined });
    await expect(ask("own", [bob])).rejects.toMatchObject({ code: "not_granted" });
  });
});

describe("the rules a caller gets", () => {
  it("decide the same as the admin's own settings, for any of them", () => {
    // Every tool here has a name eve changes or could mistake for another's.
    const tools = ["a.b", "a_b", "c", "DELETE /x"].flatMap((name) =>
      [true, false].map((readOnly) => ({ name, readOnly })),
    );
    const modes: ApprovalMode[] = ["never", "once", "writes", "always"];
    let seed = 7;
    const pick = <T>(from: readonly T[]): T => {
      seed = (seed * 48271) % 2147483647;
      return from[seed % from.length]!;
    };
    const some = (from: string[]) => from.filter(() => pick([true, false]));
    const all = ["a.b", "a_b", "c", "DELETE_x"];
    for (let i = 0; i < 5_000; i++) {
      const settings: ToolSettings = {
        protocol: pick(["mcp", "openapi"]),
        toolFilter: pick([
          undefined,
          { allow: some(all) },
          { block: some(all) },
          { allow: some(all), block: some(all) },
        ]),
        approval: {
          default: pick(modes),
          perTool: Object.fromEntries(some(all).map((name) => [name, pick(modes)])),
        },
        ...pick([{}, { reviewedTools: some(all.slice(0, 3)), newTools: pick(["allow", "ask", "block"]) }]),
      };
      const own = toolPolicy(settings);
      const given = toolPolicy({ ...settings, ...toolRules(settings) });
      const plain = toolPolicy({ ...settings, reviewedTools: undefined, newTools: undefined });
      for (const tool of [undefined, ...tools]) {
        const strict = { never: 0, once: 1, always: 2 };
        // eve calls both a.b and a_b "a_b", so a reviewed a_b can only make a.b stricter for a caller.
        // So can a mode set for a.b as a_b, where nothing says the two are one operation.
        const underEve = !Object.hasOwn(settings.approval.perTool!, "a.b") && settings.approval.perTool!.a_b;
        const shared = tool?.name === "a.b" && (settings.reviewedTools?.includes("a_b") || underEve);
        if (!shared) expect({ settings, tool, ...given(tool) }).toEqual({ settings, tool, ...own(tool) });
        expect(strict[given(tool).approval]).toBeGreaterThanOrEqual(strict[own(tool).approval]);
        expect(given(tool).allowed).toBe(own(tool).allowed);
        if (settings.protocol === "mcp" && tool) {
          // By name alone, which is all a caller of its own may do with them.
          const { toolFilter, approval } = toolRules(settings);
          const byName = toolPolicy({ protocol: "mcp", approval, ...(toolFilter ? { toolFilter } : {}) })(
            tool,
          );
          expect({ settings, tool, ...byName }).toMatchObject({ allowed: own(tool).allowed });
          if (byName.allowed) expect(byName.approval).toBe(own(tool).approval);
        }
        // Setting reviewedTools never makes a tool freer.
        expect(strict[own(tool).approval]).toBeGreaterThanOrEqual(strict[plain(tool).approval]);
        if (own(tool).allowed) expect(plain(tool).allowed).toBe(true);
      }
    }
    expect(settleApproval("later" as ApprovalMode, true)).toBe("always");
  });
});

describe("a stored connector whose tool rules this version can't read", () => {
  it.each([
    { reviewedTools: { v: 2 } },
    { reviewedTools: null, newTools: "block" },
    { newTools: "block" },
    { reviewedTools: ["a"], newTools: "hide" },
    { toolFilter: { allow: "a" } },
    { approval: null },
  ])("is ignored with a reason, and the others go on: %j", async (odd) => {
    const { s } = await saved({});
    const { version: _, ...row } = (await s.storage.getDefinition("notes"))!;
    await s.storage.saveDefinition({ ...row, ...odd, slug: "odd" } as never);
    expect((await s.connect.listAvailableConnectors(alice)).map((c) => c.slug)).toEqual(["notes"]);
    expect(await s.connect.admin.getConnector("odd")).toMatchObject({
      active: false,
      problem: expect.stringContaining("can't read its toolFilter"),
    });
  });
});

describe("names the settings hold that an OpenAPI spec no longer has", () => {
  it("counts eve's names for an operation as there", async () => {
    const spec = {
      openapi: "3.1.0",
      paths: {
        "/a": { get: { operationId: "a.b" }, post: { operationId: "a_b" } },
        "/r/{id}": { get: {} },
        // eve cuts a name at 64 characters before it adds "_2", and skips one that is taken.
        "/l": { get: { operationId: `${"y".repeat(64)}.a` }, post: { operationId: `${"y".repeat(64)}.b` } },
        "/x": { get: { operationId: "x" }, put: { operationId: "x_2" }, post: { operationId: "x." } },
      },
    };
    const s = setup({ fetch: async () => Response.json(spec), allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      {
        slug: "notes",
        name: "Notes",
        protocol: "openapi",
        provider: "sybill",
        specUrl: "http://127.0.0.1/openapi.json",
        authMode: "user",
        allowedGroups: ["support"],
        toolFilter: { allow: ["a.b", "a_b_2", "gone"], block: ["get_r_id", `${"y".repeat(62)}_2`, "x_3"] },
        approval: { default: "never", perTool: { a_b: "always", lost: "once" } },
        reviewedTools: ["a.b", "old"],
      },
      root,
    );
    expect((await s.connect.listRemoteTools("notes", alice)).missing).toEqual(["gone", "lost", "old"]);
  });
});
