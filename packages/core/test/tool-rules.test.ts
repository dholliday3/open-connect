import { describe, expect, it } from "vitest";
import {
  type ApprovalMode,
  type ConnectorInput,
  openApiOperationToolName,
  type Principal,
  strictestApproval,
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
    expect(available?.toolFilter).toEqual({ allow: ["list_issues", "save_issue"] });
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
    ];
    expect(await verdicts(s)).toEqual({ read: "never", write: "always", silent: "always", odd: "always" });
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
    await expect(ask("own", [bob])).rejects.toMatchObject({ code: "not_granted" });
  });
});

describe("openApiOperationToolName", () => {
  it("takes the operationId, else the method and path", () => {
    const named = (name: string) => openApiOperationToolName({ name, method: "GET", path: "/a/{id}/b-c" });
    expect(named("things.list")).toBe("things_list");
    expect(named("GET /a/{id}/b-c")).toBe("get_a_id_b_c");
    expect(named("...")).toBe("get_a_id_b_c");
  });
});
