// Drives the built agent as a deploy runs it (node .output/server/index.mjs), against fake MCP servers on
// 127.0.0.1 and a real Postgres: each kind of MCP credential, a key or token the server turns down, and the
// daily audit clean-up; and the rules for tools: a server that renames them, approval before writes, the
// host's own rule, an approval that comes after a restart, turns other people join, and a connector nobody
// connected. No provider and no real model is contacted. It fails if a key or token shows up in anything the
// model was sent, the event stream, the agent's log, or a request to another server.
// Needs OPEN_CONNECT_TEST_DATABASE_URL (a transaction-mode pooler URL works), and `pnpm run build` first.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openConnect, type Principal } from "@dholliday3/open-connect";
import { migrate, postgresStorage } from "@dholliday3/open-connect/postgres";
import {
  type FakeMcpServer,
  type McpQuirks,
  startFakeMcpServer,
} from "@dholliday3/open-connect-fake-provider";
import pg from "pg";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
if (!url) throw new Error("Set OPEN_CONNECT_TEST_DATABASE_URL.");
const PORT = Number(process.env.CHECK_PORT ?? 4411);
const DEV_PORT = PORT + 1;
const AGENT = `http://127.0.0.1:${PORT}`;
const schema = `oc_agent_${randomBytes(4).toString("hex")}`;
const key = randomBytes(32).toString("base64");
const files = await mkdtemp(join(tmpdir(), "oc-agent-"));
const modelLog = join(files, "model.jsonl");
const unavailableLog = join(files, "unavailable.jsonl");
const joinedFile = join(files, "joined");
await Promise.all([modelLog, unavailableLog].map((file) => writeFile(file, "")));
const eveVersion = createRequire(import.meta.url)("eve/package.json").version as string;

const ADA: Principal = { type: "user", id: "ada" };
const APP: Principal = { type: "app", id: "app" };
const ROOT: Principal = { type: "user", id: "root" };
/** Everything that must stay out of sight. Tokens the fake OAuth server issues are added as they appear. */
const secrets = new Set<string>();
const planted = (name: string) => {
  const value = `PLANTED-${name}-${randomBytes(12).toString("hex")}`;
  secrets.add(value);
  return value;
};

function expect(what: string, actual: unknown, wanted: unknown): void {
  const ok = wanted instanceof RegExp ? wanted.test(String(actual)) : actual === wanted;
  if (!ok) throw new Error(`${what}: expected ${wanted}, got ${actual}`);
  console.log(`ok: ${what}`);
}

const pool = new pg.Pool({ connectionString: url, max: 3 });
const servers: FakeMcpServer[] = [];
const children: ChildProcess[] = [];
let log = "";
let streams = "";

const TOOL = { name: "search", description: "Search", inputSchema: { type: "object" } };
async function mcp(quirks: Partial<McpQuirks> = {}): Promise<FakeMcpServer> {
  const server = await startFakeMcpServer({ tools: [TOOL], ...quirks });
  servers.push(server);
  return server;
}

async function start(args: string[], port: number, ready: string): Promise<ChildProcess> {
  const child = spawn(process.execPath, args, {
    env: {
      ...process.env,
      PORT: String(port),
      OPEN_CONNECT_DATABASE_URL: url,
      OPEN_CONNECT_SCHEMA: schema,
      OPEN_CONNECT_KEY: key,
      AGENT_URL: `http://127.0.0.1:${port}`,
      WORKFLOW_LOCAL_BASE_URL: `http://127.0.0.1:${port}`,
      MODEL_LOG: modelLog,
      UNAVAILABLE_LOG: unavailableLog,
      JOINED_FILE: joinedFile,
    },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
  children.push(child);
  for (const stream of [child.stdout!, child.stderr!]) stream.on("data", (chunk) => (log += chunk));
  for (let i = 0; i < 300; i++) {
    const up = await fetch(`http://127.0.0.1:${port}${ready}`).catch(() => undefined);
    if (up?.ok) return child;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`The agent didn't start on port ${port}.`);
}

const as = (user: string) => ({ "x-test-user": user, "content-type": "application/json" });

/** One message in a new session, as this user; returns the turn's events as text. */
async function say(user: string, message: string): Promise<string> {
  return read(`${await session(user, message)}/stream`, as(user));
}

async function session(user: string, message: string): Promise<string> {
  const created = await fetch(`${AGENT}/eve/v1/session`, {
    method: "POST",
    headers: as(user),
    body: JSON.stringify({ message }),
  });
  const { sessionId } = (await created.json()) as { sessionId: string };
  if (!sessionId) throw new Error(`No session: ${created.status}`);
  return `${AGENT}/eve/v1/session/${sessionId}`;
}

/** Ada asks for something, and before the agent gets to it someone else joins her turn. */
async function joined(message: string, by: string): Promise<string> {
  await rm(joinedFile, { force: true });
  const room = `${AGENT}/rooms/${randomBytes(4).toString("hex")}`;
  const post = async (user: string, text: string) => {
    const answer = await fetch(room, {
      method: "POST",
      headers: as(user),
      body: JSON.stringify({ message: text }),
    });
    return (await answer.json()) as { sessionId: string };
  };
  const { sessionId } = await post("ada", message);
  await until(`the model to read "${message}"`, async () =>
    (await readFile(modelLog, "utf8")).includes(message),
  );
  await post(by, "and hurry");
  await writeFile(joinedFile, "");
  return read(`${AGENT}/rooms/stream/${sessionId}`, {});
}

async function until(what: string, done: () => boolean | Promise<boolean>): Promise<void> {
  for (let i = 0; i < 100; i++) {
    if (await done()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Waited 10 seconds for ${what}.`);
}

/** A session's events as text, up to the first that matches `end`. */
async function read(
  url: string,
  headers: Record<string, string>,
  end = /"type":"turn\.(settled|paused)"/,
): Promise<string> {
  const stream = await fetch(url, { headers, signal: AbortSignal.timeout(20_000) });
  let text = "";
  const decoder = new TextDecoder();
  for await (const chunk of stream.body!) {
    text += decoder.decode(chunk as Uint8Array, { stream: true });
    if (end.test(text)) break;
  }
  streams += text;
  return text;
}

try {
  await migrate(pool, { schema });
  // The admin's side, in another process than the agent: both share only Postgres and the key.
  const admin = openConnect({
    storage: postgresStorage(pool, { schema }),
    encryptionKeys: { current: "k1", keys: { k1: key } },
    baseUrl: `${AGENT}/eve/v1/open-connect`,
    allowBearerLinks: true,
    connections: {},
    groups: ({ id }) => (id === ROOT.id ? [] : ["team"]),
    grants: { "open-connect:admin": ["user:root"] },
    allowHosts: ["127.0.0.1"],
    definitionsRefreshMs: 0,
  });
  const save = async (slug: string, server: FakeMcpServer, extra: object) =>
    admin.admin.saveConnector(
      {
        slug,
        name: slug,
        protocol: "mcp",
        url: server.serverUrl,
        authMode: "user",
        allowedGroups: ["team"],
        dmOnly: false,
        approval: { default: "never" },
        ...extra,
      },
      ROOT,
    );
  const paste = (connection: string, principal: Principal, apiKey: string) =>
    admin.engine.saveCredentials({ connection, principal, credentials: { apiKey } });

  const keys = { header: planted("header"), bearer: planted("bearer"), shared: planted("shared") };
  const header = await mcp({ keyHeaders: { "x-api-key": keys.header } });
  const bearer = await mcp({ keyHeaders: { authorization: `Bearer ${keys.bearer}` } });
  const shared = await mcp({ keyHeaders: { authorization: `Token ${keys.shared}` } });
  const open = await mcp({ noAuth: true, noResourceMetadata: true });
  const oauth = await mcp();
  const notes = await mcp({ noAuth: true, noResourceMetadata: true });
  const elsewhere = await mcp({ noAuth: true });
  await save("header-key", header, { mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }] } });
  await save("bearer-key", bearer, { mcpAuth: { type: "key" } });
  await save("shared-key", shared, {
    authMode: "app",
    mcpAuth: { type: "key", headers: [{ name: "Authorization", prefix: "Token " }] },
  });
  await save("open", open, { mcpAuth: { type: "none" }, authMode: "app" });
  await save("notes", notes, { mcpAuth: { type: "none" }, authMode: "app" });
  await save("oauth", oauth, {});
  await paste("header-key", ADA, keys.header);
  await paste("bearer-key", ADA, keys.bearer);
  await paste("shared-key", APP, keys.shared);
  const link = await admin.connectUrl({ connection: "oauth", principal: ADA });
  const begun = await admin.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  const callback = new URL(await oauth.approve(begun.url));
  await admin.engine.finishConnect(callback.searchParams, begun.browserNonce);

  const agent = () => start([".output/server/index.mjs"], PORT, "/eve/v1/health");
  const running = await agent();

  for (const [slug, server, name, value] of [
    ["header-key", header, "x-api-key", keys.header],
    ["bearer-key", bearer, "authorization", `Bearer ${keys.bearer}`],
    ["shared-key", shared, "authorization", `Token ${keys.shared}`],
    ["open", open, "authorization", undefined],
    ["oauth", oauth, "authorization", /^Bearer mcp_at_/],
  ] as const) {
    const said = await say("ada", `call ${slug}`);
    expect(`${slug}: the tool ran and its answer reached the model`, said, /search ran with/);
    expect(`${slug}: the server was called once`, server.calls.tools_call, 1);
    expect(`${slug}: with its credential`, server.mcpRequests.at(-1)![name], value);
  }

  // The agent's own notes__list tool and a connector whose slug is `notes`.
  expect("a slug the agent already uses: named apart", await say("ada", "call notes-app"), /search ran with/);

  // Someone else: asked to connect, and never given ada's key. The shared key and the open server work.
  for (const slug of ["header-key", "bearer-key", "oauth"]) {
    const calls = servers.reduce((sum, server) => sum + server.calls.tools_call, 0);
    const said = await say("bob", `call ${slug}`);
    expect(`${slug}: another person gets a link of their own`, said, /open-connect\/[a-z-]+\?session=/);
    expect(
      `${slug}: and no call is made for them`,
      servers.reduce((sum, server) => sum + server.calls.tools_call, 0),
      calls,
    );
  }
  expect("shared-key: another person may use it", await say("bob", "call shared-key"), /ran with/);

  // Tools a server renamed after someone set the rules for them, and what asks first.
  const READ = { readOnlyHint: true };
  const tool = (name: string, annotations?: object) => ({
    ...TOOL,
    name,
    ...(annotations ? { annotations } : {}),
  });
  const original = [tool("list_issues", READ), tool("save_issue"), tool("delete_issue")];
  const renamed = [tool("ListIssues", READ), tool("SaveIssue"), tool("DeleteIssue")];
  const PAUSED = /"type":"turn\.paused"/;
  const rules = {
    authMode: "app",
    mcpAuth: { type: "none" },
    toolFilter: { block: ["delete_issue"] },
    approval: { default: "never", perTool: { save_issue: "always" } },
  };
  const reviewedTools = original.map(({ name }) => name);
  for (const [slug, extra, asks, blocked] of [
    ["issues", { reviewedTools }, ["SaveIssue", "DeleteIssue"], []],
    ["locked", { reviewedTools, newTools: "block" }, [], ["ListIssues", "SaveIssue", "DeleteIssue"]],
    ["writes", { approval: { default: "writes" } }, ["SaveIssue", "DeleteIssue"], []],
    ["loose", {}, [], []],
  ] as [string, object, string[], string[]][]) {
    const server = await mcp({ noAuth: true, noResourceMetadata: true, tools: original });
    await save(slug, server, { ...rules, ...extra });
    if (slug !== "writes") {
      expect(
        `${slug}: a reviewed tool set to always asks`,
        await say("ada", `call ${slug} save_issue`),
        PAUSED,
      );
      const refused = await say("ada", `call ${slug} delete_issue`);
      expect(
        `${slug}: a blocked tool isn't there`,
        PAUSED.test(refused) || server.calls.tools_call > 0,
        false,
      );
    }
    server.quirks.tools = renamed;
    for (const { name } of renamed) {
      const calls = server.calls.tools_call;
      const said = await say("ada", `call ${slug} ${name}`);
      const what = PAUSED.test(said) ? "asks" : server.calls.tools_call > calls ? "ran" : "blocked";
      const wanted = asks.includes(name) ? "asks" : blocked.includes(name) ? "blocked" : "ran";
      expect(`${slug}: ${name}, after the rename`, what, wanted);
    }
  }

  // The same for an OpenAPI connector: eve says nothing of a method, so open-connect reads the spec. The API is on
  // a host that doesn't exist, so a call that isn't asked about fails instead.
  const operation = (operationId: string) => ({ operationId, responses: { 200: { description: "ok" } } });
  const spec = {
    openapi: "3.0.0",
    info: { title: "Billing", version: "1" },
    paths: { "/invoices": { get: operation("invoices.list"), post: operation("invoices.create") } },
  };
  const specServer = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(spec));
  });
  await new Promise<void>((resolve) => specServer.listen(0, "127.0.0.1", resolve));
  specServer.unref();
  await admin.admin.saveConnector(
    {
      slug: "billing",
      name: "billing",
      protocol: "openapi",
      specUrl: `http://127.0.0.1:${(specServer.address() as AddressInfo).port}/openapi.json`,
      provider: "growthbook",
      connectionConfig: { apiHost: "billing.invalid" },
      authMode: "app",
      allowedGroups: ["team"],
      approval: { default: "writes" },
    },
    ROOT,
  );
  await admin.engine.saveCredentials({
    connection: "billing",
    principal: APP,
    credentials: { apiKey: planted("billing") },
  });
  const listed = await say("ada", "call billing invoices_list");
  expect("billing: a GET runs without asking", PAUSED.test(listed), false);
  expect("billing: and only its host was missing", listed, /billing\.invalid|fetch failed|ENOTFOUND/);
  expect("billing: a POST asks", await say("ada", "call billing invoices_create"), PAUSED);

  // The host's own rule, in agent/extensions/connect.ts.
  const ruled = await mcp({ noAuth: true, noResourceMetadata: true });
  await save("ruled", ruled, { mcpAuth: { type: "none" }, authMode: "app" });
  expect(
    "ruled: denied, with the rule's reason",
    await say("ada", "call ruled search theirs"),
    /own comments/,
  );
  expect(
    "ruled: denied when the rule throws",
    await say("ada", "call ruled search broken"),
    /own rule for ruled failed/,
  );
  expect("ruled: neither reached the server", ruled.calls.tools_call, 0);
  expect(
    "ruled: any other call goes by the connector's settings",
    await say("ada", "call ruled"),
    /search ran with/,
  );

  // A person approves once the agent runs in another process, as after a deploy or on another instance. eve
  // refuses the call when anything the turn remembered has changed, and a connector the agent can't load (its
  // host isn't in the agent's allowHosts) is something to remember.
  const approved = await mcp({ noAuth: true, noResourceMetadata: true });
  await save("approved", approved, {
    mcpAuth: { type: "none" },
    authMode: "app",
    approval: { default: "always" },
  });
  const other = openConnect({ ...admin.engine.options, allowHosts: ["localhost"] });
  await other.admin.saveConnector(
    {
      slug: "wrong",
      name: "wrong",
      protocol: "mcp",
      url: "http://localhost:9/mcp",
      mcpAuth: { type: "none" },
      authMode: "app",
      allowedGroups: ["team"],
    },
    ROOT,
  );
  const approving = await session("ada", "call approved");
  const asked = await read(`${approving}/stream`, as("ada"));
  expect("approved: asks first", asked, PAUSED);
  // unmeasured: eve writes the paused step down just after it says so, and runs one it hadn't again.
  await new Promise((resolve) => setTimeout(resolve, 2_000));
  process.kill(-running.pid!, "SIGTERM");
  await until("the agent to stop", () => running.exitCode !== null || running.signalCode !== null);
  await agent();
  const interactionId = /"interactionId":"([^"]+)"/.exec(asked)?.[1];
  const answer = await fetch(approving, {
    method: "POST",
    headers: as("ada"),
    body: JSON.stringify({ answers: [{ interactionId, optionId: "approve" }] }),
  });
  expect("approved: the answer is taken after a restart", answer.ok, true);
  expect(
    "approved: and the call runs",
    await read(`${approving}/stream`, as("ada"), /"type":"turn\.settled"/),
    /search ran with/,
  );
  expect("approved: once", approved.calls.tools_call, 1);
  await admin.admin.deleteConnector("wrong", ROOT);

  // A shared credential nobody connected: the agent can say so, and the host is told once a turn.
  const broken = await mcp({ keyHeaders: { "x-api-key": "unset" } });
  await save("broken", broken, {
    authMode: "app",
    mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }] },
  });
  await writeFile(unavailableLog, "");
  expect(
    "broken: the agent learns what's wrong",
    await say("ada", "call broken"),
    /isn't connected for this app/,
  );
  const told = (await readFile(unavailableLog, "utf8"))
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line));
  expect(
    "broken: the host is told once",
    told.map((p) => `${p.connector.slug} ${p.reason} ${p.offered}`).join(),
    "broken not_connected true",
  );
  await admin.admin.deleteConnector("broken", ROOT);

  // eve lets someone else's message join a turn from 1.4.0.
  if (!/^1\.[0-3]\./.test(eveVersion)) {
    const steered = /can't be used until the caller sends a message/;
    const together = await joined("pause then shared-key search", "bob");
    expect("a turn bob joined: the shared key still works", together, /search ran with/);
    expect(
      "a turn zoe joined, who may not use it: refused",
      await joined("pause then shared-key search a", "zoe"),
      steered,
    );
    expect(
      "a turn bob joined: refused where the host doesn't allow it",
      await joined("pause then open search", "bob"),
      steered,
    );
  }

  // The provider ends every session early. eve retries with a token made from the refresh token.
  const lastToken = () => oauth.mcpRequests.findLast((request) => request.authorization)!.authorization!;
  const before = lastToken();
  secrets.add(before.slice("Bearer ".length));
  oauth.endAccessTokens();
  await pool.query(
    `UPDATE "${schema}".credentials SET updated_at = updated_at - interval '5 minutes' WHERE connection = 'oauth'`,
  );
  const again = await say("ada", "call oauth");
  expect("a token turned down: the call still works, with no sign-in", again, /search ran with/);
  expect("a token turned down: one refresh", oauth.calls.refresh_token, 1);
  const after = lastToken();
  secrets.add(after.slice("Bearer ".length));
  expect("a token turned down: another token was sent", after !== before, true);

  // The server drops the key. Its 401 repeats what it was sent.
  header.quirks.keyHeaders = { "x-api-key": "another" };
  bearer.quirks.keyHeaders = { authorization: "another" };
  for (const slug of ["header-key", "bearer-key"]) {
    const said = await say("ada", `call ${slug}`);
    expect(`${slug}: a key turned down asks for another`, said, /open-connect\/[a-z-]+\?session=/);
  }
  // The server sends its callers elsewhere.
  shared.quirks.redirectTo = elsewhere.serverUrl;
  await say("ada", "call shared-key");
  expect("a redirect to another server isn't followed", elsewhere.mcpRequests.length, 0);

  const audit = await pool.query(
    `SELECT connection, count(*)::int AS n FROM "${schema}".audit_events
     WHERE action = 'token' AND decision = 'allowed' GROUP BY connection ORDER BY connection`,
  );
  expect(
    "every connection's calls are audited, the open server's too",
    audit.rows.map((row) => row.connection).join(),
    "approved,bearer-key,billing,header-key,issues,locked,loose,notes,oauth,open,ruled,shared-key,writes",
  );

  // `eve start` runs schedules by the clock; `eve dev` has a route that runs one now.
  await pool.query(
    `INSERT INTO "${schema}".audit_events (at, action, decision)
     SELECT now() - interval '91 days', 'token', 'allowed' FROM generate_series(1, 2500)`,
  );
  const total = async () =>
    (await pool.query(`SELECT count(*)::int AS n FROM "${schema}".audit_events`)).rows[0].n as number;
  const rows = await total();
  await start(
    ["node_modules/eve/bin/eve.js", "dev", "--port", String(DEV_PORT), "--no-ui"],
    DEV_PORT,
    "/eve/v1/health",
  );
  const ran = await fetch(`http://127.0.0.1:${DEV_PORT}/eve/v1/dev/schedules/connect__audit-retention`, {
    method: "POST",
  });
  expect("the daily schedule is registered and runs", ran.status, 200);
  for (let i = 0; i < 50 && (await total()) > rows - 2500; i++) await new Promise((r) => setTimeout(r, 100));
  expect("and deletes the audit events past retentionDays, no others", await total(), rows - 2500);

  const seenByModel = await readFile(modelLog, "utf8");
  expect("the model was asked", seenByModel.length > 0, true);
  const own = new Map([
    [header, [keys.header]],
    [bearer, [keys.bearer]],
    [shared, [keys.shared]],
  ]);
  for (const secret of secrets) {
    const name = secret.split("-").slice(0, 2).join("-");
    if (seenByModel.includes(secret)) throw new Error(`The model saw ${name}.`);
    if (streams.includes(secret)) throw new Error(`The event stream holds ${name}.`);
    if (log.includes(secret)) throw new Error(`The agent's log holds ${name}.`);
    for (const server of servers) {
      if (server === oauth && secret.startsWith("mcp_at_")) continue;
      if (own.get(server)?.includes(secret)) continue;
      if (JSON.stringify(server.mcpRequests).includes(secret)) throw new Error(`Another server got ${name}.`);
    }
  }
  console.log(
    `ok: none of ${secrets.size} keys and tokens reached the model, the stream, the log or another server`,
  );
} catch (error) {
  console.error(log);
  throw error;
} finally {
  for (const child of children) {
    try {
      process.kill(-child.pid!, "SIGKILL");
    } catch {
      // Already gone.
    }
  }
  await Promise.all(servers.map((server) => server.close()));
  await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
  await pool.end();
}
