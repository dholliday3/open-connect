import {
  CLIENT_ID,
  type FakeProvider,
  type Quirks,
  startFakeMcpServer,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it, vi } from "vitest";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { OpenConnectOptions, Principal } from "../src/types.js";
import { alice, bob, fakeOverrides, key } from "./helpers.js";

const BASE = "https://app.example.com/connect";
const RETURN = "https://app.example.com/settings";

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

interface Setup {
  oc: OpenConnect;
  storage: Storage;
  clock: { now: number };
  provider: FakeProvider;
  errors: Error[];
}

async function setup(quirks: Partial<Quirks> = {}, extra: Partial<OpenConnectOptions> = {}): Promise<Setup> {
  fake = await startFakeProvider(quirks);
  const provider = fake;
  const storage = extra.storage ?? memoryStorage();
  const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
  const errors: Error[] = [];
  const { connections, ...rest } = extra;
  const oc = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: BASE,
    connections: {
      linear: {
        provider: "linear",
        clientId: CLIENT_ID,
        clientSecret: provider.quirks.clientSecret,
        scopes: ["read"],
        overrides: { ...fakeOverrides(provider), revoke_url: `${provider.url}/revoke` },
      },
      posthog: { provider: "posthog", connectionConfig: { subdomain: "us" } },
      ...connections,
    },
    tools: {
      "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "linear:read" },
      "posthog.query": { connection: "posthog", token: "user", capability: "posthog:read" },
    },
    grants: { "linear:read": ["user:alice", "user:bob"], "posthog:read": ["user:alice"] },
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
    allowBearerLinks: true,
    ...rest,
  });
  return { oc, storage, clock, provider, errors };
}

/** A browser: keeps cookies by path, the way a real one does, and nothing else. */
class Browser {
  readonly cookies = new Map<string, { value: string; path: string }>();
  constructor(readonly extraHeaders: Record<string, string> = {}) {}

  async fetch(handler: (r: Request) => Promise<Response>, url: string, init: RequestInit = {}) {
    const path = new URL(url).pathname;
    const sent = [...this.cookies]
      .filter(([, c]) => c.path === "/" || path === c.path || path.startsWith(`${c.path}/`))
      .map(([name, c]) => `${name}=${c.value}`)
      .join("; ");
    const headers = new Headers(init.headers);
    for (const [k, v] of Object.entries(this.extraHeaders)) headers.set(k, v);
    if (sent) headers.set("cookie", sent);
    const response = await handler(new Request(url, { ...init, headers }));
    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(";").map((p) => p.trim());
      const [name, value] = [pair!.slice(0, pair!.indexOf("=")), pair!.slice(pair!.indexOf("=") + 1)];
      const cookiePath = attrs.find((a) => a.startsWith("Path="))?.slice(5) ?? "/";
      if (attrs.includes("Max-Age=0")) this.cookies.delete(name);
      else this.cookies.set(name, { value, path: cookiePath });
    }
    return response;
  }

  /** Opens a connect link the way a person does: the link shows a Continue button, and they press it. */
  async open(handler: (r: Request) => Promise<Response>, url: string) {
    const shown = await this.fetch(handler, url);
    if (shown.status !== 200) return shown;
    const html = await shown.text();
    const action = /<form method="post" action="([^"]+)"/.exec(html)?.[1];
    const session = /name="session" value="([^"]+)"/.exec(html)?.[1];
    if (!action || !session) throw new Error(`expected a Continue page, got: ${html}`);
    return this.fetch(handler, unescapeHtml(action), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ session: unescapeHtml(session) }).toString(),
    });
  }
}

/** The provider URL a forward page sends the browser to (its meta refresh). */
async function providerUrl(response: Response): Promise<string> {
  expect(response.status).toBe(200);
  const html = await response.clone().text();
  const match = /http-equiv="refresh" content="0;url=([^"]+)"/.exec(html);
  if (!match) throw new Error(`expected a forward page, got: ${html}`);
  return unescapeHtml(match[1]!);
}

function unescapeHtml(value: string): string {
  return value.replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)));
}

function link(
  oc: OpenConnect,
  principal: Principal = alice,
  connection = "linear",
  returnTo: string | null = RETURN,
) {
  return oc.connectUrl({ connection, principal, ...(returnTo ? { returnTo } : {}) });
}

/** Opens a connect link in a browser and clicks Allow (or Deny). Returns the callback response. */
async function consent(s: Setup, browser: Browser, url: string, deny = false) {
  const start = await browser.open(s.oc.handler, url);
  const callback = await s.provider.approve(await providerUrl(start), { deny });
  return { start, callback, response: await browser.fetch(s.oc.handler, callback) };
}

describe("connect routes refuse what they must", () => {
  it("won't make a link whose return_to is on another origin", async () => {
    const s = await setup();
    const error = await link(s.oc, alice, "linear", "https://evil.example/steal").catch((e) => e);
    expect(error).toBeInstanceOf(OpenConnectError);
    expect(error.code).toBe("bad_request");
  });

  it("won't finish a sign-in in a browser that didn't start it", async () => {
    const s = await setup();
    // Alice starts; the callback URL is replayed in another browser (a login-CSRF or a stolen link).
    const alices = new Browser();
    const start = await alices.open(s.oc.handler, await link(s.oc));
    const callback = await s.provider.approve(await providerUrl(start));
    const other = await new Browser().fetch(s.oc.handler, callback);
    expect(other.status).toBe(400);
    expect(other.headers.get("location")).toBeNull();
    expect(await other.text()).toContain("different browser");
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
    // The state was used once, so even Alice's own browser can't finish it now.
    const late = await alices.fetch(s.oc.handler, callback);
    expect(late.status).toBe(400);
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });

  it("won't take a browser cookie from another connect flow", async () => {
    const s = await setup();
    const browser = new Browser();
    const first = await browser.open(s.oc.handler, await link(s.oc));
    const second = await browser.open(s.oc.handler, await link(s.oc));
    // Swap the two cookies' values: each callback now finds the other flow's nonce.
    const [a, b] = [...browser.cookies.values()];
    [a!.value, b!.value] = [b!.value, a!.value];
    const callback = await s.provider.approve(await providerUrl(first));
    expect((await browser.fetch(s.oc.handler, callback)).status).toBe(400);
    expect(second.status).toBe(200);
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });

  it("opens a link only once", async () => {
    const s = await setup();
    const url = await link(s.oc);
    expect((await new Browser().open(s.oc.handler, url)).status).toBe(200);
    const again = await new Browser().open(s.oc.handler, url);
    expect(again.status).toBe(400);
    expect(await again.text()).toContain("expired or was already used");
  });

  it("won't open a link past its lifetime", async () => {
    const s = await setup();
    const url = await link(s.oc);
    s.clock.now += 10 * 60 * 1000;
    expect((await new Browser().open(s.oc.handler, url)).status).toBe(400);
  });

  it("won't open a link under another connection's path, and keeps the link", async () => {
    const s = await setup();
    const url = await link(s.oc);
    const response = await new Browser().open(
      s.oc.handler,
      url.replace("/connect/linear?", "/connect/posthog?"),
    );
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("doesn&#39;t match its connection");
    expect((await new Browser().open(s.oc.handler, url)).status).toBe(200);
  });

  it("with authenticate, opens a link only for the person it was made for, and keeps it for them", async () => {
    let signedIn: Principal | null = bob;
    const s = await setup({}, { authenticate: () => signedIn, allowBearerLinks: false });
    const url = await link(s.oc, alice);
    const asBob = await new Browser().open(s.oc.handler, url);
    expect(asBob.status).toBe(400);
    expect(await asBob.text()).toContain("made for someone else");
    signedIn = null;
    const signedOut = await new Browser().open(s.oc.handler, url);
    expect(signedOut.status).toBe(400);
    expect(await signedOut.text()).toContain("Sign in");
    // Neither refusal used the link up: Alice opens the same link and connects.
    signedIn = alice;
    const { response } = await consent(s, new Browser(), url);
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`${RETURN}?connected=linear`);
  });

  it("won't finish a connect for someone other than who started it", async () => {
    // A cookie planted in Bob's browser, or Bob following Alice's callback: the callback checks who's signed in.
    let signedIn: Principal | null = alice;
    const s = await setup({}, { authenticate: () => signedIn, allowBearerLinks: false });
    const browser = new Browser();
    const start = await browser.open(s.oc.handler, await link(s.oc, alice));
    const callback = await s.provider.approve(await providerUrl(start));
    signedIn = bob;
    const response = await browser.fetch(s.oc.handler, callback);
    expect(response.status).toBe(400);
    expect(response.headers.get("location")).toBeNull();
    expect(await response.text()).toContain("someone other than who started");
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
    expect(await s.oc.connections.list({ principal: bob })).toEqual([]);
  });

  it("doesn't use a link up when it's only fetched, as a link preview or a server-side redirect would", async () => {
    const s = await setup();
    const url = await link(s.oc);
    for (let i = 0; i < 3; i++) {
      const shown = await new Browser().fetch(s.oc.handler, url);
      expect(shown.status).toBe(200);
      expect(await shown.text()).toContain("Continue");
    }
    const { response } = await consent(s, new Browser(), url);
    expect(response.headers.get("location")).toBe(`${RETURN}?connected=linear`);
  });

  it("forwards to the provider with a page, since form-action would block a redirect after the form", async () => {
    const s = await setup();
    const start = await new Browser().open(s.oc.handler, await link(s.oc));
    const target = new URL(await providerUrl(start));
    expect(target.origin).toBe(new URL(s.provider.url).origin);
    expect(start.headers.get("location")).toBeNull();
    expect(start.headers.getSetCookie()).toHaveLength(1);
    // The Continue page's own form posts only to open-connect's origin.
    const shown = await new Browser().fetch(s.oc.handler, await link(s.oc));
    expect(shown.headers.get("content-security-policy")).toContain("form-action https://app.example.com;");
  });

  it("refuses a connect or form POST sent from another site", async () => {
    const s = await setup();
    const session = new URL(await link(s.oc)).searchParams.get("session")!;
    const post = (path: string, body: Record<string, string>, headers: Record<string, string>) =>
      s.oc.handler(
        new Request(`${BASE}/${path}`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
          body: new URLSearchParams(body).toString(),
        }),
      );
    expect((await post("linear", { session }, { origin: "https://evil.example" })).status).toBe(403);
    expect((await post("linear", { session }, { "sec-fetch-site": "cross-site" })).status).toBe(403);
    expect((await post("form", { form: "x" }, { origin: "https://evil.example" })).status).toBe(403);
    // A sandboxed or privacy-stripped page sends Origin: null; without Sec-Fetch-Site to vouch, refuse.
    expect((await post("linear", { session }, { origin: "null" })).status).toBe(403);
    expect(
      (await post("linear", { session }, { origin: "null", "sec-fetch-site": "same-site" })).status,
    ).toBe(403);
    // Refused before the session was touched: our own Continue page can still use it. Browsers send
    // Origin: null from it (its Referrer-Policy is no-referrer) with Sec-Fetch-Site: same-origin.
    expect(
      (await post("linear", { session }, { origin: "null", "sec-fetch-site": "same-origin" })).status,
    ).toBe(200);
  });

  it("says so when nobody is signed in at the callback", async () => {
    let signedIn: Principal | null = alice;
    const s = await setup({}, { authenticate: () => signedIn, allowBearerLinks: false });
    const browser = new Browser();
    const start = await browser.open(s.oc.handler, await link(s.oc, alice));
    const callback = await s.provider.approve(await providerUrl(start));
    signedIn = null;
    const response = await browser.fetch(s.oc.handler, callback);
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("SameSite=Lax");
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });

  it("won't serve the connect routes without authenticate unless bearer links are allowed", async () => {
    const s = await setup({}, { allowBearerLinks: undefined });
    let error: unknown;
    try {
      void s.oc.handler;
    } catch (e) {
      error = e;
    }
    expect(error).toMatchObject({ code: "config_error" });
    // Apps that never mount the routes still work: tokens and connect URLs don't need either option.
    expect(await link(s.oc)).toContain("/connect/linear?session=");
  });

  it("refuses connection names that clash with its routes or aren't path-safe", async () => {
    for (const name of ["callback", "form", "connections", "a/b", "", "../x", "x y"]) {
      await expect(
        setup(
          {},
          { connections: { [name]: { provider: "posthog", connectionConfig: { subdomain: "us" } } } },
        ),
      ).rejects.toMatchObject({ code: "config_error" });
      await fake?.close();
      fake = undefined;
    }
  });

  it("answers 404 for paths it doesn't own", async () => {
    const s = await setup();
    for (const url of [
      `${BASE}/nope?session=x`,
      "https://app.example.com/other",
      "https://app.example.com/connectx/linear",
      `${BASE}/linear/extra`,
      `${BASE}/__proto__?session=x`,
    ]) {
      expect((await s.oc.handler(new Request(url))).status, url).toBe(404);
    }
    expect((await s.oc.handler(new Request(`${BASE}/callback`, { method: "POST" }))).status).toBe(404);
  });

  it("sends the person back with connect_error when they click Deny, and stores nothing", async () => {
    const s = await setup();
    const { response } = await consent(s, new Browser(), await link(s.oc), true);
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`${RETURN}?connect_error=access_denied&connection=linear`);
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });

  it("sends the person back with connect_error=provider_error when the code exchange fails, and shows no provider text", async () => {
    const s = await setup({ errorBodyEcho: "SECRET-ECHO" });
    s.provider.quirks.clientSecret = "the-provider-wants-another";
    const { response } = await consent(s, new Browser(), await link(s.oc));
    const location = response.headers.get("location")!;
    expect(location).toBe(`${RETURN}?connect_error=provider_error&connection=linear`);
    expect(location).not.toContain("SECRET-ECHO");
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });

  it("shows a page, not a redirect, when a flow without return_to fails", async () => {
    const s = await setup({ errorBodyEcho: "SECRET-ECHO" });
    s.provider.quirks.clientSecret = "the-provider-wants-another";
    const { response } = await consent(s, new Browser(), await link(s.oc, alice, "linear", null));
    expect(response.status).toBe(502);
    expect(await response.text()).not.toContain("SECRET-ECHO");
  });

  it("hides unexpected errors behind a generic page and reports them", async () => {
    const storage = memoryStorage();
    const s = await setup({}, { storage });
    const url = await link(s.oc);
    vi.spyOn(storage, "takeFlow").mockRejectedValueOnce(new Error("connection to db-internal:5432 refused"));
    const response = await new Browser().open(s.oc.handler, url);
    expect(response.status).toBe(500);
    const body = await response.text();
    expect(body).not.toContain("db-internal");
    expect(s.errors.map((e) => e.message)).toEqual(["connection to db-internal:5432 refused"]);
  });
});

describe("connecting through the routes", () => {
  it("connects, refreshes and disconnects", async () => {
    const s = await setup({ expiresIn: 3600 });
    const browser = new Browser();
    const { start, response } = await consent(s, browser, await link(s.oc));

    const cookie = start.headers.getSetCookie()[0]!;
    // Over https the cookie is __Host- prefixed, so a sibling subdomain or plain http can't plant one.
    expect(cookie).toMatch(
      /^__Host-oc_[A-Za-z0-9_-]{16}=[^;]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/,
    );
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`${RETURN}?connected=linear`);
    expect(browser.cookies.size).toBe(0);

    const first = await s.oc.token({ connection: "linear", principal: alice, tool: "linear.search" });
    s.clock.now += 3600 * 1000;
    const second = await s.oc.token({ connection: "linear", principal: alice, tool: "linear.search" });
    expect(second.token).not.toBe(first.token);
    expect(s.provider.calls.refresh_token).toBe(1);

    await s.oc.connections.revoke("linear", alice);
    expect(s.provider.calls.revoke).toBe(1);
    const refused = await s.oc
      .token({ connection: "linear", principal: alice, tool: "linear.search" })
      .catch((e) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused.code).toBe("not_connected");
  });

  it("connects an MCP server found by discovery and registration, and hands out its token", async () => {
    const mcp = await startFakeMcpServer();
    try {
      const s = await setup(
        {},
        {
          connections: { mcp: { provider: "linear-mcp", overrides: { mcp_server_url: mcp.serverUrl } } },
          tools: { "mcp.read": { connection: "mcp", token: "user", capability: "mcp:read" } },
          grants: { "mcp:read": ["user:alice"] },
        },
      );
      const browser = new Browser();
      const start = await browser.open(s.oc.handler, await link(s.oc, alice, "mcp"));
      const authorize = new URL(await providerUrl(start));
      expect(authorize.origin).toBe(mcp.url);
      const response = await browser.fetch(s.oc.handler, await mcp.approve(authorize.toString()));
      expect(response.status).toBe(303);
      expect(response.headers.get("location")).toBe(`${RETURN}?connected=mcp`);

      const { token, headers } = await s.oc.token({ connection: "mcp", principal: alice, tool: "mcp.read" });
      expect((await fetch(mcp.serverUrl, { headers })).status).toBe(200);
      expect(headers.authorization).toBe(`Bearer ${token}`);
      expect(mcp.calls.register).toBe(1);
    } finally {
      await mcp.close();
    }
  });

  it("keeps a connect that worked when the audit write after it fails", async () => {
    const storage = memoryStorage();
    const s = await setup({}, { storage });
    const url = await link(s.oc);
    vi.spyOn(storage, "appendAudit").mockRejectedValueOnce(new Error("audit table full"));
    const { response } = await consent(s, new Browser(), url);
    expect(response.headers.get("location")).toBe(`${RETURN}?connected=linear`);
    expect(await s.oc.connections.list({ principal: alice })).toHaveLength(1);
    expect(s.errors.map((e) => e.message)).toEqual(["audit table full"]);
  });

  it("shows a page when there is no return_to", async () => {
    const s = await setup();
    const { response } = await consent(s, new Browser(), await link(s.oc, alice, "linear", null));
    expect(response.status).toBe(200);
    expect(await response.text()).toContain("linear is connected");
  });

  it("drops Secure from the cookie only when baseUrl is http", async () => {
    const s = await setup({}, { baseUrl: "http://localhost:3000/api/connect" });
    const start = await new Browser().open(
      s.oc.handler,
      await s.oc.connectUrl({ connection: "linear", principal: alice }),
    );
    expect(start.headers.getSetCookie()[0]).toMatch(
      /Path=\/api\/connect\/callback; Max-Age=600; HttpOnly; SameSite=Lax$/,
    );
  });

  it("puts safety headers on every page", async () => {
    const s = await setup();
    const start = await new Browser().open(s.oc.handler, await link(s.oc));
    const form = await new Browser().open(s.oc.handler, await link(s.oc, alice, "posthog"));
    for (const response of [start, form]) {
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(response.headers.get("referrer-policy")).toBe("no-referrer");
      expect(response.headers.get("x-frame-options")).toBe("DENY");
    }
    expect(form.headers.get("content-security-policy")).toBe(
      "default-src 'none'; style-src 'unsafe-inline'; form-action https://app.example.com; frame-ancestors 'none'; base-uri 'none'",
    );
  });
});

describe("the API-key form", () => {
  async function openForm(s: Setup, browser = new Browser()) {
    const response = await browser.open(s.oc.handler, await link(s.oc, alice, "posthog"));
    expect(response.status).toBe(200);
    const html = await response.text();
    const token = /name="form" value="([^"]+)"/.exec(html)![1]!;
    return { html, token };
  }

  function post(s: Setup, body: Record<string, string>, type = "application/x-www-form-urlencoded") {
    return s.oc.handler(
      new Request(`${BASE}/form`, {
        method: "POST",
        headers: { "content-type": type },
        body: new URLSearchParams(body).toString(),
      }),
    );
  }

  it("shows a password field posting to its own origin", async () => {
    const s = await setup();
    const { html } = await openForm(s);
    expect(html).toContain(`action="${BASE}/form"`);
    expect(html).toMatch(/name="field\.apiKey" type="password"/);
  });

  it("shows the form again with the same token for a bad value, never echoing the value", async () => {
    const s = await setup();
    const { token } = await openForm(s);
    const bad = await post(s, { form: token, "field.apiKey": "not-a-key<script>" });
    expect(bad.status).toBe(400);
    const html = await bad.text();
    expect(html).toContain(`value="${token}"`);
    expect(html).not.toContain("not-a-key");
    const good = await post(s, { form: token, "field.apiKey": "phx_abc123" });
    expect(good.status).toBe(303);
    expect(good.headers.get("location")).toBe(`${RETURN}?connected=posthog`);
    const result = await s.oc.token({ connection: "posthog", principal: alice, tool: "posthog.query" });
    expect(result.token).toBe("phx_abc123");
  });

  it("takes a form token once", async () => {
    const s = await setup();
    const { token } = await openForm(s);
    expect((await post(s, { form: token, "field.apiKey": "phx_abc123" })).status).toBe(303);
    const replay = await post(s, { form: token, "field.apiKey": "phx_other" });
    expect(replay.status).toBe(400);
    expect(await replay.text()).not.toContain("phx_");
    const result = await s.oc.token({ connection: "posthog", principal: alice, tool: "posthog.query" });
    expect(result.token).toBe("phx_abc123");
  });

  it("refuses a body that isn't a form, and a missing or expired token", async () => {
    const s = await setup();
    const { token } = await openForm(s);
    expect((await post(s, { form: token }, "application/json")).status).toBe(415);
    expect((await post(s, { "field.apiKey": "phx_abc123" })).status).toBe(400);
    s.clock.now += 10 * 60 * 1000;
    expect((await post(s, { form: token, "field.apiKey": "phx_abc123" })).status).toBe(400);
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });
});

describe("listing and disconnecting", () => {
  it("is off without authenticate", async () => {
    const s = await setup();
    expect((await s.oc.handler(new Request(`${BASE}/connections`))).status).toBe(404);
    expect((await s.oc.handler(new Request(`${BASE}/connections/linear`, { method: "DELETE" }))).status).toBe(
      404,
    );
  });

  it("needs someone signed in", async () => {
    const s = await setup({}, { authenticate: () => null });
    expect((await s.oc.handler(new Request(`${BASE}/connections`))).status).toBe(401);
    expect((await s.oc.handler(new Request(`${BASE}/connections/linear`, { method: "DELETE" }))).status).toBe(
      401,
    );
  });

  it("lists every connection for the signed-in person only, and no secrets", async () => {
    let signedIn: Principal = alice;
    const s = await setup({}, { authenticate: () => signedIn });
    await consent(s, new Browser(), await link(s.oc, alice));
    const response = await s.oc.handler(new Request(`${BASE}/connections`));
    const body = await response.text();
    expect(response.headers.get("content-type")).toBe("application/json");
    const listed = JSON.parse(body).connections;
    expect(
      listed.map((c: { connection: string; connected: boolean }) => [c.connection, c.connected]),
    ).toEqual([
      ["linear", true],
      ["posthog", false],
    ]);
    const [stored] = s.provider.accessTokens.keys();
    expect(body).not.toContain(stored!);
    signedIn = bob;
    const bobs = JSON.parse(
      await (await s.oc.handler(new Request(`${BASE}/connections`))).text(),
    ).connections;
    expect(bobs.every((c: { connected: boolean }) => !c.connected)).toBe(true);
  });

  it("disconnects only the signed-in person's own connection, and revokes it", async () => {
    let signedIn: Principal = alice;
    const s = await setup({}, { authenticate: () => signedIn });
    await consent(s, new Browser(), await link(s.oc, alice));
    signedIn = bob;
    // Bob can't name Alice: the principal comes from his session, not the request.
    const asBob = await s.oc.handler(new Request(`${BASE}/connections/linear`, { method: "DELETE" }));
    expect(await asBob.json()).toEqual({ deleted: false, revokedAtProvider: false });
    expect(await s.oc.connections.list({ principal: alice })).toHaveLength(1);
    signedIn = alice;
    const asAlice = await s.oc.handler(
      new Request(`${BASE}/connections/linear`, {
        method: "DELETE",
        headers: { origin: "https://app.example.com" },
      }),
    );
    expect(await asAlice.json()).toEqual({ deleted: true, revokedAtProvider: true });
    expect(await s.oc.connections.list({ principal: alice })).toEqual([]);
  });

  it("won't disconnect for a page on another origin", async () => {
    const s = await setup({}, { authenticate: () => alice });
    await consent(s, new Browser(), await link(s.oc, alice));
    const response = await s.oc.handler(
      new Request(`${BASE}/connections/linear`, {
        method: "DELETE",
        headers: { origin: "https://evil.example" },
      }),
    );
    expect(response.status).toBe(403);
    expect(await s.oc.connections.list({ principal: alice })).toHaveLength(1);
  });

  it("answers 404 for a connection that isn't configured", async () => {
    const s = await setup({}, { authenticate: () => alice });
    const response = await s.oc.handler(new Request(`${BASE}/connections/constructor`, { method: "DELETE" }));
    expect(response.status).toBe(404);
  });
});
