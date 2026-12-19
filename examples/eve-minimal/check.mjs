// Checks the built agent the way a deploy runs it: node .output/server/index.mjs. No provider is contacted.
// 1. No env vars: the server starts and the connect route answers 503.
// 2. With them: the tables are created on first use, the connect routes answer, a person without the grant is
//    refused a token, and a connect link walks through eve's routing to the provider's authorize URL.
// Needs OPEN_CONNECT_TEST_DATABASE_URL (a transaction-mode pooler URL works).
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import pg from "pg";

const url = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
if (!url) throw new Error("Set OPEN_CONNECT_TEST_DATABASE_URL.");
const schema = `oc_minimal_${randomBytes(4).toString("hex")}`;
const ENV = [
  "OPEN_CONNECT_EXAMPLE_CHECK",
  "OPEN_CONNECT_DATABASE_URL",
  "OPEN_CONNECT_KEY",
  "OPEN_CONNECT_SCHEMA",
  "AGENT_URL",
  "LINEAR_CLIENT_ID",
  "LINEAR_CLIENT_SECRET",
  "WORKFLOW_LOCAL_BASE_URL",
  "VERCEL_URL",
  "VERCEL_ENV",
];

async function serve(port, env) {
  const clean = { ...process.env };
  for (const key of ENV) delete clean[key];
  const child = spawn(process.execPath, [".output/server/index.mjs"], {
    env: { ...clean, PORT: String(port), ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (c) => (log += c));
  child.stderr.on("data", (c) => (log += c));
  for (let i = 0; i < 100 && !log.includes("Listening"); i++) await new Promise((r) => setTimeout(r, 100));
  return { child, log: () => log };
}

function expect(what, actual, wanted) {
  const ok = wanted instanceof RegExp ? wanted.test(String(actual)) : actual === wanted;
  if (!ok) throw new Error(`${what}: expected ${wanted}, got ${actual}`);
  console.log(`ok: ${what}`);
}

const bare = await serve(4401, {});
try {
  const answer = await fetch("http://127.0.0.1:4401/eve/v1/open-connect/linear");
  expect("no env vars, connect route", answer.status, 503);
  expect("no env vars, the reason stays in the log", (await answer.json()).error, "unavailable");
  expect(
    "no env vars, the agent still serves",
    (await fetch("http://127.0.0.1:4401/eve/v1/health")).status,
    200,
  );
  expect(
    "the check route is off unless asked for",
    (await fetch("http://127.0.0.1:4401/eve/v1/check/link")).status,
    404,
  );
} catch (error) {
  console.error(bare.log());
  throw error;
} finally {
  bare.child.kill();
}

const base = "http://127.0.0.1:4402";
const live = await serve(4402, {
  OPEN_CONNECT_EXAMPLE_CHECK: "1",
  OPEN_CONNECT_DATABASE_URL: url,
  OPEN_CONNECT_SCHEMA: schema,
  OPEN_CONNECT_KEY: randomBytes(32).toString("base64"),
  AGENT_URL: base,
  LINEAR_CLIENT_ID: "check-client-id",
  LINEAR_CLIENT_SECRET: "check-client-secret",
});
const db = new pg.Pool({ connectionString: url, max: 1 });
try {
  const missing = await fetch(`${base}/eve/v1/open-connect/linear`);
  expect("connect link without its session", missing.status, 400);
  expect("open-connect's own page", await missing.text(), /missing its session/);
  const { rows } = await db.query("select count(*)::int as n from pg_tables where schemaname = $1", [schema]);
  expect("tables created on first use", rows[0].n > 0, true);

  const token = async (principal) =>
    (await (await fetch(`${base}/eve/v1/check/token?principal=${encodeURIComponent(principal)}`)).json())
      .refused;
  expect("a token for someone without the grant", await token("slack:T1:U9"), "not_granted");
  expect("a token for a granted person who hasn't connected", await token("slack:T1:U1"), "not_connected");

  const { link } = await (await fetch(`${base}/eve/v1/check/link?principal=slack:T1:U1`)).json();
  expect(
    "the link is on the agent's own URL",
    link,
    new RegExp(`^${base}/eve/v1/open-connect/linear\\?session=`),
  );
  const page = await (await fetch(link)).text();
  const session = /name="session" value="([^"]+)"/.exec(page)?.[1];
  expect("the link's page holds a Continue form", typeof session, "string");
  const crossSite = await fetch(`${base}/eve/v1/open-connect/linear`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://evil.example" },
    body: new URLSearchParams({ session }),
  });
  expect("Continue from another site", crossSite.status, 403);
  const forward = await fetch(`${base}/eve/v1/open-connect/linear`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ session }),
  });
  const to = new URL(/content="0;url=([^"]+)"/.exec(await forward.text())[1].replaceAll("&#38;", "&"));
  expect(
    "Continue goes to Linear's authorize URL",
    `${to.origin}${to.pathname}`,
    "https://linear.app/oauth/authorize",
  );
  expect(
    "with the callback under the agent's URL",
    to.searchParams.get("redirect_uri"),
    `${base}/eve/v1/open-connect/callback`,
  );
  expect("with PKCE", to.searchParams.get("code_challenge_method"), "S256");
  expect("and a state cookie", forward.headers.getSetCookie().length, 1);
  const replay = await fetch(`${base}/eve/v1/open-connect/linear`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ session }),
  });
  expect("the same link a second time", replay.status, 400);
  const forged = await fetch(
    `${base}/eve/v1/open-connect/callback?code=x&state=${to.searchParams.get("state")}`,
  );
  expect("a callback without the browser's cookie", forged.status, 400);
} catch (error) {
  console.error(live.log());
  throw error;
} finally {
  live.child.kill();
  await db.query(`drop schema if exists "${schema}" cascade`).catch(() => {});
  await db.end();
}
