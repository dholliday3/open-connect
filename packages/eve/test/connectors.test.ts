import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  type AvailableConnector,
  type ConnectorInput,
  memoryStorage,
  type OpenConnect,
  type OpenConnectOptions,
  openApiToolName,
  openConnect,
  type Principal,
  type Storage,
} from "@dholliday3/open-connect";
import { type FakeMcpServer, startFakeMcpServer } from "@dholliday3/open-connect-fake-provider";
import {
  type AuthorizationDefinition,
  type ConnectionAuthResolver,
  type DynamicConnectionDefinition,
  type DynamicContext,
  type InteractiveAuthorizationDefinition,
  isConnectionAuthorizationFailedError,
  isConnectionAuthorizationRequiredError,
} from "eve/connections";
import type { ApprovalContext } from "eve/tools/approval";
import { afterEach, describe, expect, it } from "vitest";
import {
  allowedIn,
  approvalFor,
  connectorConnection,
  connectorConnections,
  openConnectCredentials,
  type PrincipalMapper,
  toolFilterFor,
} from "../extension/lib/runtime.js";

const BASE = "https://agent.example.com/connect";
const root: Principal = { type: "user", id: "root" };
// eve's Slack channel names a person `slack:<team>:<user>`.
const ALICE = "slack:T1:U1";
const CAROL = "slack:T1:U3";
const alice: Principal = { type: "user", id: ALICE };

const servers: FakeMcpServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

interface Setup {
  connect: OpenConnect;
  storage: Storage;
  errors: Error[];
  lists: { count: number };
}

function setup(extra: Partial<OpenConnectOptions> = {}): Setup {
  const storage = memoryStorage();
  const errors: Error[] = [];
  const connect = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: Buffer.alloc(32, 7).toString("base64") } },
    baseUrl: BASE,
    allowBearerLinks: true,
    connections: {},
    tools: {},
    grants: { "open-connect:admin": ["user:root"] },
    groups: (principal) => (principal.id === ALICE ? ["support"] : []),
    onError: (error) => errors.push(error),
    definitionsRefreshMs: 0,
    ...extra,
  });
  const lists = { count: 0 };
  const list = connect.listAvailableConnectors;
  connect.listAvailableConnectors = (principal) => {
    lists.count += 1;
    return list(principal);
  };
  return { connect, storage, errors, lists };
}

function connector(extra: Partial<ConnectorInput> = {}): ConnectorInput {
  return {
    slug: "notes",
    name: "Notes",
    description: "Team notes",
    protocol: "mcp",
    url: "https://mcp.notes.example/mcp",
    authMode: "user",
    allowedGroups: ["support"],
    dmOnly: false,
    ...extra,
  };
}

/** "none": eve reports no space for the conversation. */
type Space = "direct" | "shared" | "none";

/** The part of eve's DynamicContext the helper reads, with a memo that caches like eve's. */
function dynamicContext(
  principalId: string | null,
  space: Space = "direct",
  turn = "turn-1",
): Pick<DynamicContext, "session" | "conversation" | "turn" | "memo"> & { keys: unknown[] } {
  const auth =
    principalId === null
      ? null
      : {
          attributes: {},
          authenticator: "slack-webhook",
          issuer: "slack:T1",
          principalId,
          principalType: "user",
        };
  const cache = new Map<string, unknown>();
  const keys: unknown[] = [];
  return {
    keys,
    session: { id: "s1", auth: { current: auth, initiator: auth } },
    ...(space === "none" ? {} : { conversation: { space: { id: "c1", type: space } } }),
    turn: { id: turn, status: "running", input: [] },
    memo: (async (key: unknown, fn: (occurrence: unknown) => unknown) => {
      keys.push(key);
      const k = JSON.stringify(key);
      if (!cache.has(k)) cache.set(k, JSON.parse(JSON.stringify(await fn({}))));
      return cache.get(k);
    }) as DynamicContext["memo"],
  } as unknown as Pick<DynamicContext, "session" | "conversation" | "turn" | "memo"> & { keys: unknown[] };
}

function approvalContext(toolName: string): ApprovalContext {
  return { toolName } as unknown as ApprovalContext;
}

interface Defined {
  url?: string;
  spec?: unknown;
  baseUrl?: string;
  description: string;
  instanceKey?: string;
  tools?: unknown;
  operations?: unknown;
  auth?: unknown;
  approval?: unknown;
}

function defined(definition: DynamicConnectionDefinition | undefined): Defined {
  expect(definition).toBeDefined();
  return definition as unknown as Defined;
}

async function thrown(promise: Promise<unknown>): Promise<Error> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(Error);
  return error as Error;
}

describe("connectorConnections refusals", () => {
  it("offers nothing to a caller the mapping refuses, fails or doesn't know, and nothing ungranted", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector(), root);
    // A turn with no caller is eve's app, which isn't granted the connector.
    expect(await connectorConnections(s.connect, dynamicContext(null))).toEqual({});
    // A person without the grant.
    expect(await connectorConnections(s.connect, dynamicContext(CAROL))).toEqual({});
    // A mapping that refuses, returns something that isn't a principal, or throws.
    const refuse: PrincipalMapper = () => null;
    expect(await connectorConnections(s.connect, dynamicContext(ALICE), { principal: refuse })).toBeNull();
    const odd: PrincipalMapper = () => ({ type: "robot", id: "x" }) as unknown as Principal;
    expect(await connectorConnections(s.connect, dynamicContext(ALICE), { principal: odd })).toBeNull();
    const failing: PrincipalMapper = () => {
      throw new Error("directory down: PLANTED-secret");
    };
    expect(await connectorConnections(s.connect, dynamicContext(ALICE), { principal: failing })).toBeNull();
    expect(s.errors.map((e) => e.message)).toContain("directory down: PLANTED-secret");
  });

  it("offers nothing when the connector list can't be read, rather than failing the turn", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector(), root);
    s.connect.listAvailableConnectors = () => Promise.reject(new Error("database down"));
    expect(await connectorConnections(s.connect, dynamicContext(ALICE))).toBeNull();
    expect(s.errors.map((e) => e.message)).toContain("database down");
  });

  it("leaves a DM-only connector out of a shared conversation and one eve doesn't describe", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector({ dmOnly: true }), root);
    expect(await connectorConnections(s.connect, dynamicContext(ALICE, "shared"))).toEqual({});
    expect(await connectorConnections(s.connect, dynamicContext(ALICE, "none"))).toEqual({});
    expect(Object.keys((await connectorConnections(s.connect, dynamicContext(ALICE, "direct")))!)).toEqual([
      "notes",
    ]);
    expect(allowedIn({ dmOnly: true }, "direct")).toBe(true);
    expect(allowedIn({ dmOnly: true }, "shared")).toBe(false);
    expect(allowedIn({ dmOnly: true }, undefined)).toBe(false);
    expect(allowedIn({ dmOnly: false }, "shared")).toBe(true);
  });

  it("leaves out personal connectors unless the host opts in, and a shared connector nobody connected", async () => {
    const s = setup({ allowUserConnectors: true });
    await s.connect.admin.saveConnector(
      connector({ slug: "mine", ownerScope: "user", owner: alice, allowedGroups: [] }),
      alice,
    );
    await s.connect.admin.saveConnector(connector({ slug: "shared-notes", authMode: "app" }), root);
    expect(await connectorConnections(s.connect, dynamicContext(ALICE))).toEqual({});
    const opted = await connectorConnections(s.connect, dynamicContext(ALICE), { includePersonal: true });
    expect(Object.keys(opted!)).toEqual(["mine"]);
    // The host's own filter applies after the built-in checks.
    expect(
      await connectorConnections(s.connect, dynamicContext(ALICE), {
        includePersonal: true,
        filter: (c) => c.slug !== "mine",
      }),
    ).toEqual({});
  });
});

describe("approvalFor", () => {
  const policy = approvalFor({
    slug: "notes",
    approval: { default: "never", perTool: { delete_note: "always", tag_note: "once" } },
  });

  it("asks every time for a tool that isn't this connection's, whatever the default", () => {
    expect(policy(approvalContext("other__search"))).toBe("user-approval");
    expect(policy(approvalContext("search"))).toBe("user-approval");
    expect(policy(approvalContext("notesx__search"))).toBe("user-approval");
  });

  it("uses a tool's own mode, else the default, and eve's own policies for each", () => {
    expect(policy(approvalContext("notes__search"))).toBe("not-applicable");
    expect(policy(approvalContext("notes__delete_note"))).toBe("user-approval");
    // eve's once() asks when it has no record of an earlier approval.
    expect(policy(approvalContext("notes__tag_note"))).toBe("user-approval");
    // A name that only looks like an object key doesn't pick up a mode.
    expect(policy(approvalContext("notes__constructor"))).toBe("not-applicable");
    const renamed = approvalFor({ slug: "notes", approval: { default: "always" } }, "team-notes");
    expect(renamed(approvalContext("notes__search"))).toBe("user-approval");
    const never = approvalFor({ slug: "notes", approval: { default: "never" } }, "team-notes");
    expect(never(approvalContext("team-notes__search"))).toBe("not-applicable");
  });
  // Regression: inside an extension mount eve names the tool `<mount>__<connection>__<tool>`, so every tool
  // fell to "always" and `never` and `once` were lost.
  it("reads the tool's name after the mount's prefix when the connection comes from an extension", () => {
    const mounted = approvalFor(
      { slug: "notes", approval: { default: "never", perTool: { delete_note: "always" } } },
      "notes",
      { mounted: true },
    );
    expect(mounted(approvalContext("connect__notes__search"))).toBe("not-applicable");
    expect(mounted(approvalContext("connect__notes__delete_note"))).toBe("user-approval");
    // eve 1.26 leaves the mount's name out.
    expect(mounted(approvalContext("notes__search"))).toBe("not-applicable");
    expect(mounted(approvalContext("notes__delete_note"))).toBe("user-approval");
    // A mount and a connection both named notes: the stricter of the two readings.
    expect(mounted(approvalContext("notes__notes__delete_note"))).toBe("user-approval");
    // Under another connection it asks every time.
    expect(mounted(approvalContext("connect__other__search"))).toBe("user-approval");
    expect(mounted(approvalContext("Connect__notes__search"))).toBe("user-approval");
  });
});

/** eve's own OpenAPI naming (not exported), which decides `ctx.toolName` for an OpenAPI tool. */
interface EveOperations {
  operationName(operation: { operationId?: string }, method: string, path: string): string;
  uniqueName(name: string, taken: Set<string>): string;
}
/** Where eve keeps that module: 1.9 and 1.16 differ. */
const EVE_OPERATIONS_PATHS = [
  "runtime/connections/openapi-operations.js",
  "connections/runtime/openapi-operations.js",
];
const eveRoot = dirname(createRequire(import.meta.url).resolve("eve"));
const eveOperationsPath = EVE_OPERATIONS_PATHS.map((p) => join(eveRoot, p)).find((p) => existsSync(p));
if (!eveOperationsPath) throw new Error("eve's openapi-operations module moved; add its path here");
const eveOperations = (await import(pathToFileURL(eveOperationsPath).href)) as EveOperations;

/** eve's names for these operationIds, in order, as one spec would get them. */
function eveNames(operationIds: string[]): string[] {
  const taken = new Set<string>();
  return operationIds.map((operationId, i) =>
    eveOperations.uniqueName(eveOperations.operationName({ operationId }, "post", `/op${i}`), taken),
  );
}

describe("approvalFor on eve's OpenAPI tool names", () => {
  it("asks before an operation eve renamed when the admin set it to always", () => {
    const policy = approvalFor({
      slug: "billing",
      approval: { default: "never", perTool: { "invoices.delete": "always" } },
    });
    const [name] = eveNames(["invoices.delete"]);
    expect(name).toBe("invoices_delete");
    expect(policy(approvalContext(`billing__${name}`))).toBe("user-approval");
    expect(policy(approvalContext("billing__invoices_list"))).toBe("not-applicable");
  });

  it("names operations the way eve does", () => {
    const ids = ["a.b", "a_b", "--x--", "a..b", "über.list", "x".repeat(70), `${"y".repeat(63)}.z`, "ok-1"];
    const taken = new Set<string>();
    for (const id of ids) {
      expect(openApiToolName(id)).toBe(
        eveOperations.uniqueName(eveOperations.operationName({ operationId: id }, "get", "/x"), taken),
      );
      taken.clear();
    }
  });

  it("lets a renamed name be no looser than the default, since another operation could carry it", () => {
    const policy = approvalFor({
      slug: "billing",
      protocol: "openapi",
      approval: { default: "always", perTool: { "invoices.list": "never", search: "never" } },
    });
    // eve keeps "search", so its own mode applies; "invoices_list" could be another operation's own ID.
    expect(policy(approvalContext("billing__search"))).toBe("not-applicable");
    expect(policy(approvalContext("billing__invoices_list"))).toBe("user-approval");
  });

  it("gives a name eve made unique with _N the strictest mode it could stand for", () => {
    const policy = approvalFor({
      slug: "billing",
      protocol: "openapi",
      approval: { default: "never", perTool: { "a.b": "always", [`${"y".repeat(63)}.z`]: "always" } },
    });
    // A spec with "a_b" before "a.b": eve gives "a.b" the name "a_b_2".
    const [first, second] = eveNames(["a_b", "a.b"]);
    expect(second).toBe("a_b_2");
    expect(policy(approvalContext(`billing__${first}`))).toBe("user-approval");
    expect(policy(approvalContext(`billing__${second}`))).toBe("user-approval");
    // A long name cut at 64 keeps its suffix inside the 64.
    const [, long] = eveNames([`${"y".repeat(63)}.q`, `${"y".repeat(63)}.z`]);
    expect(policy(approvalContext(`billing__${long}`))).toBe("user-approval");
    expect(policy(approvalContext("billing__other_2"))).toBe("not-applicable");
  });

  it("reads an MCP connector's names as written: eve doesn't rename MCP tools", () => {
    const policy = approvalFor({
      slug: "notes",
      protocol: "mcp",
      approval: { default: "always", perTool: { "notes.search": "never" } },
    });
    expect(policy(approvalContext("notes__notes.search"))).toBe("not-applicable");
    expect(policy(approvalContext("notes__notes_search"))).toBe("user-approval");
  });

  it("refuses at save OpenAPI per-tool names eve would make one, or can't use", async () => {
    const s = setup();
    const billing = (perTool: Record<string, "always" | "never">) =>
      connector({
        slug: "billing",
        protocol: "openapi",
        provider: "sybill",
        url: undefined,
        specUrl: "https://api.billing.example/openapi.json",
        approval: { default: "always", perTool },
      });
    await expect(
      s.connect.admin.saveConnector(billing({ "a.b": "never", a_b: "always" }), root),
    ).rejects.toMatchObject({ code: "bad_request" });
    await expect(s.connect.admin.saveConnector(billing({ "...": "never" }), root)).rejects.toMatchObject({
      code: "bad_request",
    });
    // The same names on an MCP connector are two tools.
    await expect(
      s.connect.admin.saveConnector(
        connector({ approval: { default: "always", perTool: { "a.b": "never", a_b: "always" } } }),
        root,
      ),
    ).resolves.toBeDefined();
  });
});

describe("toolFilterFor", () => {
  it("turns open-connect's allow and block lists into eve's one list", () => {
    expect(toolFilterFor({})).toBeUndefined();
    expect(toolFilterFor({ toolFilter: {} })).toBeUndefined();
    expect(toolFilterFor({ toolFilter: { allow: ["a", "b"], block: ["b"] } })).toEqual({ allow: ["a"] });
    expect(toolFilterFor({ toolFilter: { allow: ["b"], block: ["b"] } })).toEqual({ allow: [] });
    expect(toolFilterFor({ toolFilter: { block: ["c"] } })).toEqual({ block: ["c"] });
  });
});

describe("connectorConnections names", () => {
  it("names connections with the host's connectionName, so they can't take a static connection's place", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector({ approval: { default: "always" } }), root);
    const set = (await connectorConnections(s.connect, dynamicContext(ALICE), {
      connectionName: (c) => `oc-${c.slug}`,
    }))!;
    expect(Object.keys(set)).toEqual(["oc-notes"]);
    // Approval reads eve's tool name under the new connection name.
    const approval = defined(set["oc-notes"]).approval as (ctx: ApprovalContext) => unknown;
    expect(approval(approvalContext("oc-notes__search"))).toBe("user-approval");
  });

  it("leaves out a connector whose name eve won't take or that's already used, and says so", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector({ slug: "1notes" }), root);
    await s.connect.admin.saveConnector(connector({ slug: "notes" }), root);
    // The default name is the slug; eve's names start with a letter.
    expect(Object.keys((await connectorConnections(s.connect, dynamicContext(ALICE)))!)).toEqual(["notes"]);
    expect(s.errors.map((e) => e.message).join("\n")).toContain('connector "1notes" left out');
    // Two connectors mapped to one name: the second is left out.
    const same = await connectorConnections(s.connect, dynamicContext(ALICE, undefined, "turn-2"), {
      connectionName: () => "shared",
    });
    expect(Object.keys(same!)).toEqual(["shared"]);
    // A name that's too long, or a naming function that throws.
    const long = await connectorConnections(s.connect, dynamicContext(ALICE, undefined, "turn-3"), {
      connectionName: (c) => `a${"x".repeat(64)}${c.slug}`,
    });
    expect(long).toEqual({});
    const failing = await connectorConnections(s.connect, dynamicContext(ALICE, undefined, "turn-4"), {
      connectionName: () => {
        throw new Error("naming broke");
      },
    });
    expect(failing).toEqual({});
    expect(s.errors.map((e) => e.message)).toContain("naming broke");
  });
});

describe("connectorConnections from an extension", () => {
  it("leaves out a connector whose name a configured connection takes, and approves under the mount's prefix", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector({ approval: { default: "never" } }), root);
    await s.connect.admin.saveConnector(connector({ slug: "wiki", approval: { default: "never" } }), root);
    const set = (await connectorConnections(() => s.connect, dynamicContext(ALICE), {
      mounted: true,
      reserved: ["notes"],
    }))!;
    expect(Object.keys(set)).toEqual(["wiki"]);
    expect(s.errors.map((e) => e.message).join("\n")).toContain('connector "notes" left out');
    const approval = defined(set.wiki).approval as (ctx: ApprovalContext) => unknown;
    expect(approval(approvalContext("connect__wiki__search"))).toBe("not-applicable");
  });

  it("offers nothing, rather than failing the turn, when open-connect can't be built", async () => {
    const broken = () => {
      throw new Error("OPEN_CONNECT_KEY isn't set");
    };
    expect(await connectorConnections(broken, dynamicContext(ALICE))).toBeNull();
  });
});

describe("connectorConnections", () => {
  it("reads the list once per turn and caller through eve's memo", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(connector(), root);
    const ctx = dynamicContext(ALICE);
    await connectorConnections(s.connect, ctx);
    await connectorConnections(s.connect, ctx);
    expect(s.lists.count).toBe(1);
    expect(ctx.keys[0]).toEqual(["open-connect:connectors", `user:${ALICE}`, "turn-1"]);
  });

  it("gives eve an MCP connection with the connector's URL, id, filter, approval and open-connect auth", async () => {
    const s = setup();
    const { connector: saved } = await s.connect.admin.saveConnector(
      connector({
        toolFilter: { allow: ["search", "delete"], block: ["delete"] },
        approval: { default: "always", perTool: { search: "never" } },
      }),
      root,
    );
    const set = (await connectorConnections(s.connect, dynamicContext(ALICE)))!;
    const notes = defined(set.notes);
    expect(notes).toMatchObject({
      url: "https://mcp.notes.example/mcp",
      description: "Team notes",
      instanceKey: `open-connect:notes:${saved.id}`,
      tools: { allow: ["search"] },
    });
    expect(typeof notes.approval).toBe("function");
    const approval = notes.approval as (ctx: ApprovalContext) => unknown;
    expect(approval(approvalContext("notes__search"))).toBe("not-applicable");
    expect(approval(approvalContext("notes__other"))).toBe("user-approval");
    const auth = notes.auth as InteractiveAuthorizationDefinition;
    expect(auth.principalType).toBe("user");
    expect(auth.displayName).toBe("Notes");
    // The connector changes: so does its instance key.
    await s.connect.admin.deleteConnector("notes", root);
    const { connector: again } = await s.connect.admin.saveConnector(connector(), root);
    expect(again.id).not.toBe(saved.id);
  });

  it("gives eve an OpenAPI connection with the spec URL and the filter as operations", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      connector({
        slug: "billing",
        name: "Billing",
        description: undefined,
        protocol: "openapi",
        provider: "sybill",
        url: undefined,
        specUrl: "https://api.billing.example/openapi.json",
        toolFilter: { block: ["refund"] },
      }),
      root,
    );
    const set = (await connectorConnections(s.connect, dynamicContext(ALICE)))!;
    expect(defined(set.billing)).toMatchObject({
      spec: "https://api.billing.example/openapi.json",
      // The provider's API, from the catalog: never a server the spec names.
      baseUrl: "https://api.sybill.ai",
      description: "Billing",
      operations: { block: ["refund"] },
    });
  });

  it("offers no OpenAPI connector without the provider's base URL", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      connector({
        slug: "billing",
        protocol: "openapi",
        provider: "sybill",
        url: undefined,
        specUrl: "https://api.billing.example/openapi.json",
      }),
      root,
    );
    const [available] = await s.connect.listAvailableConnectors(alice);
    expect(available?.baseUrl).toBe("https://api.sybill.ai");
    const { baseUrl: _, ...withoutBase } = available!;
    expect(connectorConnection(s.connect, withoutBase)).toBeNull();
  });
});

describe("connector auth", () => {
  async function connected(): Promise<{ s: Setup; server: FakeMcpServer; available: AvailableConnector }> {
    const server = await startFakeMcpServer();
    servers.push(server);
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(
      connector({ url: server.serverUrl, toolFilter: { allow: ["search"] } }),
      root,
    );
    const [available] = await s.connect.listAvailableConnectors(alice);
    return { s, server, available: available! };
  }

  function interactive(s: Setup, available: AvailableConnector): InteractiveAuthorizationDefinition {
    const definition = defined(connectorConnection(s.connect, available) ?? undefined);
    return definition.auth as InteractiveAuthorizationDefinition;
  }

  it("asks eve for a sign-in until the person connects, then gives the token though eve names no remote tool", async () => {
    const { s, server, available } = await connected();
    const auth = interactive(s, available);
    const who = { type: "user", id: ALICE, issuer: "slack:T1" } as const;
    const needed = await thrown(auth.getToken({ principal: who } as Parameters<typeof auth.getToken>[0]));
    expect(isConnectionAuthorizationRequiredError(needed)).toBe(true);
    const started = await auth.startAuthorization!({
      principal: who,
      callbackUrl: "https://agent.example.com/eve/v1/connections/notes/callback/a1/h1",
    } as Parameters<NonNullable<typeof auth.startAuthorization>>[0]);
    const link = (started as { challenge: { url: string } }).challenge.url;
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(await server.approve(begun.url));
    await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const token = await auth.getToken({ principal: who } as Parameters<typeof auth.getToken>[0]);
    expect(token.token).toMatch(/^mcp_at/);
    const [event] = await s.storage.listAudit({ limit: 1 });
    expect(event).toMatchObject({ action: "token", decision: "allowed", tool: "notes" });
  });

  it("refuses the token on the next call once the grant goes, with no token in the error", async () => {
    const { s, available } = await connected();
    const auth = interactive(s, available);
    const who = { type: "user", id: CAROL, issuer: "slack:T1" } as const;
    const refused = await thrown(auth.getToken({ principal: who } as Parameters<typeof auth.getToken>[0]));
    expect(isConnectionAuthorizationFailedError(refused)).toBe(true);
    expect(refused.message).not.toMatch(/mcp_at|mcp_rt/);
  });

  it("checks a shared connector's grant against the caller, not the app", async () => {
    const server = await startFakeMcpServer();
    servers.push(server);
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(connector({ url: server.serverUrl, authMode: "app" }), root);
    const [available] = await s.connect.listAvailableConnectors(alice);
    const resolver = defined(connectorConnection(s.connect, available!) ?? undefined)
      .auth as ConnectionAuthResolver;
    expect(typeof resolver).toBe("function");
    const ctx = (id: string) =>
      ({
        session: {
          id: "s1",
          auth: {
            current: {
              attributes: {},
              authenticator: "slack-webhook",
              issuer: "slack:T1",
              principalId: id,
              principalType: "user",
            },
          },
        },
      }) as unknown as Parameters<ConnectionAuthResolver>[0];
    const forCarol = (await resolver(ctx(CAROL))) as AuthorizationDefinition & {
      getToken: () => Promise<unknown>;
    };
    const refused = await thrown(forCarol.getToken());
    expect(isConnectionAuthorizationFailedError(refused)).toBe(true);
    expect((refused as Error & { reason?: string }).reason).toBe("not_granted");
    const forAlice = (await resolver(ctx(ALICE))) as AuthorizationDefinition & {
      getToken: () => Promise<unknown>;
    };
    // Granted, but nobody connected the shared credential.
    const missing = await thrown(forAlice.getToken());
    expect((missing as Error & { reason?: string }).reason).toBe("not_connected");
  });
});

describe("connectors whose credential isn't an OAuth token", () => {
  const KEY = "PLANTED-key-0123456789";
  const who = { type: "user", id: ALICE, issuer: "slack:T1" } as const;
  type HeadersFn = (ctx: unknown) => Promise<Record<string, string>>;

  function turn(id: string | null, steered = false) {
    const { session } = dynamicContext(id) as unknown as { session: { auth: Record<string, unknown> } };
    if (steered) session.auth.steeredBy = [session.auth.current];
    return { session };
  }

  async function offered(extra: Partial<ConnectorInput>, quirks: Parameters<typeof startFakeMcpServer>[0]) {
    const server = await startFakeMcpServer(quirks);
    servers.push(server);
    const s = setup({ allowHosts: ["127.0.0.1"] });
    await s.connect.admin.saveConnector(connector({ url: server.serverUrl, ...extra }), root);
    const [available] = await s.connect.listAvailableConnectors(alice);
    const definition = defined(connectorConnection(s.connect, available!) ?? undefined) as Defined & {
      headers?: HeadersFn;
    };
    return { s, server, definition };
  }

  it("sends a shared key in its own header with no eve auth, after the caller's grant check", async () => {
    const { s, definition } = await offered(
      { authMode: "app", mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }] } },
      { keyHeaders: { "x-api-key": KEY } },
    );
    expect(definition.auth).toBeUndefined();
    const missing = await thrown(definition.headers!(turn(ALICE)));
    expect(isConnectionAuthorizationFailedError(missing)).toBe(true);
    await s.connect.engine.saveCredentials({
      connection: "notes",
      principal: { type: "app", id: "app" },
      credentials: { apiKey: KEY },
    });
    expect(await definition.headers!(turn(ALICE))).toEqual({ "x-api-key": KEY });
    for (const refused of [turn(CAROL), turn(null), turn(ALICE, true)]) {
      const error = await thrown(definition.headers!(refused));
      expect(isConnectionAuthorizationFailedError(error)).toBe(true);
      expect(error.message).not.toContain(KEY);
    }
  });

  it("keeps eve's sign-in for a person's own key in another header, and never gives eve a bearer token", async () => {
    const { s, definition } = await offered(
      { mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }] } },
      { keyHeaders: { "x-api-key": KEY } },
    );
    const auth = (await (definition.auth as ConnectionAuthResolver)(
      turn(ALICE) as never,
    )) as InteractiveAuthorizationDefinition;
    const call = { principal: who } as Parameters<typeof auth.getToken>[0];
    expect(isConnectionAuthorizationRequiredError(await thrown(auth.getToken(call)))).toBe(true);
    expect(isConnectionAuthorizationRequiredError(await thrown(definition.headers!(turn(ALICE))))).toBe(true);
    const started = (await auth.startAuthorization!({
      principal: who,
      callbackUrl: "https://agent.example.com/eve/v1/connections/notes/callback/a1/h1",
    } as Parameters<NonNullable<typeof auth.startAuthorization>>[0])) as { challenge: { url: string } };
    const session = new URL(started.challenge.url).searchParams.get("session")!;
    const begun = await s.connect.engine.beginConnect(session);
    if (begun.kind !== "form") throw new Error("expected a form");
    await s.connect.engine.submitForm(begun.formToken, { apiKey: KEY });
    const done = await auth.completeAuthorization!({
      principal: who,
      callback: { params: {}, method: "GET" },
    } as unknown as Parameters<NonNullable<typeof auth.completeAuthorization>>[0]);
    // Already expired, so eve asks getToken (which has none to give) rather than send it.
    expect(done).toEqual({ token: "", expiresAt: 1 });
    expect(isConnectionAuthorizationRequiredError(await thrown(auth.getToken(call)))).toBe(true);
    expect(await definition.headers!(turn(ALICE))).toEqual({ "x-api-key": KEY });
  });

  it("asks a person to connect first when eve can't start the sign-in (another Authorization scheme)", async () => {
    const mcpAuth = { type: "key", headers: [{ name: "Authorization", prefix: "Token " }] } as const;
    const { s, definition } = await offered(
      { mcpAuth: { type: "key", headers: [...mcpAuth.headers] } },
      { keyHeaders: { authorization: `Token ${KEY}` } },
    );
    expect(definition.auth).toBeUndefined();
    const error = await thrown(definition.headers!(turn(ALICE)));
    expect(isConnectionAuthorizationFailedError(error)).toBe(true);
    expect(error.message).toMatch(/connect it on this app's connections page/);
    await s.connect.engine.saveCredentials({
      connection: "notes",
      principal: alice,
      credentials: { apiKey: KEY },
    });
    expect(await definition.headers!(turn(ALICE))).toEqual({ authorization: `Token ${KEY}` });
    // Someone else joined the turn: eve has no auth here to refuse with, so the bridge does.
    expect(await thrown(definition.headers!(turn(ALICE, true)))).toMatchObject({ reason: "turn_steered" });
  });

  it("checks the grant and audits a server with no sign-in, and sends it nothing", async () => {
    const { s, definition } = await offered({ mcpAuth: { type: "none" } }, { noAuth: true });
    expect(definition.auth).toBeUndefined();
    expect(await definition.headers!(turn(ALICE))).toEqual({});
    expect(isConnectionAuthorizationFailedError(await thrown(definition.headers!(turn(CAROL))))).toBe(true);
    expect((await s.storage.listAudit({ limit: 2 })).map((e) => [e.action, e.decision])).toEqual([
      ["token", "refused"],
      ["token", "allowed"],
    ]);
  });

  it("does the same for connections in code, from their catalog entry", async () => {
    const connect = openConnect({
      ...setup().connect.engine.options,
      connections: {
        keyed: {
          provider: "render-mcp",
          overrides: { proxy: { base_url: "https://x.example", headers: { "x-api-key": "${apiKey}" } } },
        },
      },
      tools: { "keyed.use": { connection: "keyed", token: "app", capability: "keyed" } },
      grants: { keyed: ["group:support"] },
    });
    await connect.engine.saveCredentials({
      connection: "keyed",
      principal: { type: "app", id: "app" },
      credentials: { apiKey: KEY },
    });
    const options = { connection: "keyed", tool: "keyed.use", perPerson: false } as const;
    // A function, as the extension passes it: open-connect is built on first use.
    const made = openConnectCredentials(async () => connect, { ...options, sendAs: "headers" });
    expect(made.auth).toBeUndefined();
    expect(await (made.headers as HeadersFn)(turn(ALICE))).toEqual({ "x-api-key": KEY });
    const broken = openConnectCredentials(() => Promise.reject(new Error(`boom ${KEY}`)), {
      ...options,
      sendAs: "headers",
    });
    const error = await thrown((broken.headers as HeadersFn)(turn(ALICE)));
    expect(isConnectionAuthorizationFailedError(error)).toBe(true);
    expect(error.message).not.toContain(KEY);
  });
});
