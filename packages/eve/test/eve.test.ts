import {
  APP_PRINCIPAL,
  memoryStorage,
  type OpenConnect,
  OpenConnectError,
  type OpenConnectOptions,
  openConnect,
  type Principal,
  type Storage,
} from "@dholliday3/open-connect";
import {
  CLIENT_ID,
  type FakeProvider,
  type Quirks,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import {
  type AuthorizationDefinition,
  type ConnectionAuthDefinition,
  type ConnectionAuthResolver,
  type ConnectionPrincipal,
  defineMcpClientConnection,
  type InteractiveAuthorizationDefinition,
  isConnectionAuthorizationFailedError,
  isConnectionAuthorizationRequiredError,
} from "eve/connections";
import { afterEach, describe, expect, it } from "vitest";
import { groupsFromAccess, openConnectAuth, type PrincipalMapper } from "../extension/lib/runtime.js";

const BASE = "https://agent.example.com/connect";
const MCP = { url: "https://mcp.linear.app/mcp" };
const CALLBACK = "https://agent.example.com/eve/v1/connections/linear/callback/attempt1/hook1";

// eve's Slack channel names a person `slack:<team>:<user>` with issuer `slack:<team>`.
const alice: ConnectionPrincipal = { type: "user", id: "slack:T1:U1", issuer: "slack:T1" };
const bob: ConnectionPrincipal = { type: "user", id: "slack:T1:U2", issuer: "slack:T1" };
const ocAlice: Principal = { type: "user", id: "slack:T1:U1" };

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

interface Setup {
  connect: OpenConnect;
  storage: Storage;
  provider: FakeProvider;
  clock: { now: number };
  /** The agent's access groups: group name → members. Edited in place, like a config reload. */
  access: { support: string[] };
  options: OpenConnectOptions;
}

async function setup(quirks: Partial<Quirks> = {}, extra: Partial<OpenConnectOptions> = {}): Promise<Setup> {
  fake = await startFakeProvider(quirks);
  const provider = fake;
  const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
  const access = { support: ["slack:T1:U1"] };
  const storage = memoryStorage();
  const options: OpenConnectOptions = {
    storage,
    encryptionKeys: { current: "k1", keys: { k1: Buffer.alloc(32, 7).toString("base64") } },
    baseUrl: BASE,
    allowBearerLinks: true,
    connections: {
      linear: {
        provider: "linear",
        clientId: CLIENT_ID,
        clientSecret: provider.quirks.clientSecret,
        overrides: {
          authorization_url: `${provider.url}/authorize`,
          token_url: `${provider.url}/token`,
          authorization_params: {},
          default_scopes: [],
          scope_separator: " ",
          disable_pkce: false,
        },
      },
    },
    tools: {
      "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear:read" },
      "linear.write": {
        connection: "linear",
        scopes: ["read", "write"],
        token: "user",
        capability: "linear:write",
      },
      "linear.triage": { connection: "linear", scopes: ["read"], token: "bot", capability: "linear:triage" },
    },
    grants: {
      "linear:read": ["group:support"],
      "linear:write": ["group:support"],
      "linear:triage": ["group:support"],
    },
    groups: groupsFromAccess(access),
    now: () => new Date(clock.now),
    ...extra,
  };
  return { connect: openConnect(options), storage, provider, clock, access, options };
}

/** The interactive auth, resolved for a turn `current` started. */
function userAuth(
  connect: OpenConnect,
  tool = "linear.read",
  principal?: PrincipalMapper,
  current: ConnectionPrincipal | AuthContext = alice,
): InteractiveAuthorizationDefinition {
  const auth = openConnectAuth(connect, { connection: "linear", tool, ...(principal ? { principal } : {}) });
  const resolved = typeof auth === "function" ? auth(session(current)) : auth;
  if (!("startAuthorization" in resolved)) throw new Error("expected interactive auth");
  return resolved as InteractiveAuthorizationDefinition;
}

type AuthContext = NonNullable<Parameters<ConnectionAuthResolver>[0]["session"]["auth"]["current"]>;

// eve's Slack channel names a bot message's author `slack:<team>:bot:<id>`, as a service.
const slackBot: AuthContext = {
  attributes: { author_type: "bot", user_id: "B1" },
  authenticator: "slack-webhook",
  issuer: "slack:T1",
  principalId: "slack:T1:bot:B1",
  principalType: "service",
};
// What eve's schedules run as (`appAuth`).
const scheduleAuth: AuthContext = {
  attributes: {},
  authenticator: "app",
  principalId: "eve:app",
  principalType: "runtime",
};

/** eve's session context, as a resolver sees it: who called this turn, and who steered it. */
function session(
  current: ConnectionPrincipal | AuthContext | null,
  steered = false,
): Parameters<ConnectionAuthResolver>[0] {
  const auth =
    current === null || "principalType" in current
      ? current
      : current.type === "user"
        ? {
            attributes: {},
            authenticator: "slack-webhook",
            issuer: current.issuer,
            principalId: current.id,
            principalType: "user",
          }
        : null;
  return {
    session: {
      id: "s1",
      auth: { current: auth, initiator: auth, ...(steered ? { steeredBy: [auth] } : {}) },
    },
  } as unknown as Parameters<ConnectionAuthResolver>[0];
}

async function appAuth(
  connect: OpenConnect,
  current: ConnectionPrincipal | AuthContext | null,
  steered = false,
  principal?: PrincipalMapper,
): Promise<AuthorizationDefinition> {
  const auth = openConnectAuth(connect, {
    connection: "linear",
    tool: "linear.triage",
    ...(principal ? { principal } : {}),
  });
  if (typeof auth !== "function") throw new Error("expected a resolver");
  return auth(session(current, steered));
}

async function thrown(promise: Promise<unknown>): Promise<Error> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(Error);
  return error as Error;
}

/** A browser that keeps cookies, opening a connect link and following it to eve's callback. */
async function signIn(s: Setup, link: string): Promise<URL> {
  const jar = new Map<string, string>();
  const go = async (url: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (jar.size) headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    const response = await s.connect.handler(new Request(url, { ...init, headers }));
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(";")[0]!;
      jar.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
    }
    return response;
  };
  const unescapeHtml = (v: string) => v.replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c)));
  const page = await (await go(link)).text();
  const action = unescapeHtml(/<form method="post" action="([^"]+)"/.exec(page)![1]!);
  const session = unescapeHtml(/name="session" value="([^"]+)"/.exec(page)![1]!);
  const forward = await (
    await go(action, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ session }).toString(),
    })
  ).text();
  const authorize = unescapeHtml(/http-equiv="refresh" content="0;url=([^"]+)"/.exec(forward)![1]!);
  const callback = await go(await s.provider.approve(authorize));
  expect(callback.status).toBe(303);
  return new URL(callback.headers.get("location")!);
}

/** An admin connects the app's shared credential. */
async function connectApp(s: Setup): Promise<void> {
  const link = await s.connect.connectUrl({ connection: "linear", principal: APP_PRINCIPAL });
  const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  const callback = new URL(await s.provider.approve(begun.url));
  await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
}

/** eve's interactive sign-in: start, the person connects, eve's callback, complete. */
async function connectThroughEve(
  s: Setup,
  auth: InteractiveAuthorizationDefinition,
  who: ConnectionPrincipal,
) {
  const { challenge } = await auth.startAuthorization({
    principal: who,
    connection: MCP,
    callbackUrl: CALLBACK,
  });
  const back = await signIn(s, challenge.url!);
  return { challenge, back, complete: () => completeWith(auth, who, back) };
}

function completeWith(auth: InteractiveAuthorizationDefinition, who: ConnectionPrincipal, back: URL) {
  return auth.completeAuthorization({
    principal: who,
    connection: MCP,
    callbackUrl: CALLBACK,
    callback: { params: Object.fromEntries(back.searchParams), method: "GET" },
  });
}

describe("refusals", () => {
  it("refuses a person without the grant with a final error and no token, even when connected", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    await connectThroughEve(s, auth, bob);
    const error = await thrown(auth.getToken({ principal: bob, connection: MCP }));
    expect(isConnectionAuthorizationFailedError(error)).toBe(true);
    expect(isConnectionAuthorizationRequiredError(error)).toBe(false);
    expect(error).toMatchObject({ reason: "not_granted", retryable: false, connectionName: "linear" });
    expect(error.message).toContain("linear:read");
  });

  it("takes the tool away on the next call when the grant goes, and audits the refusal", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    await auth.getToken({ principal: alice, connection: MCP });

    // The agent's config/access.ts drops alice from the group that holds the grant.
    s.access.support = [];
    const error = await thrown(auth.getToken({ principal: alice, connection: MCP }));
    expect(error).toMatchObject({ reason: "not_granted", retryable: false });
    const [last] = await s.connect.audit.list({ limit: 1 });
    expect(last).toMatchObject({
      action: "token",
      decision: "refused",
      code: "not_granted",
      connection: "linear",
      tool: "linear.read",
      principal: ocAlice,
    });

    // The same when the config drops the grant itself and the app restarts on the same storage.
    s.access.support = ["slack:T1:U1"];
    const restarted = openConnect({ ...s.options, grants: { "linear:read": [] } });
    const again = await thrown(userAuth(restarted).getToken({ principal: alice, connection: MCP }));
    expect(again).toMatchObject({ reason: "not_granted" });
    expect((await restarted.audit.list({ limit: 1 }))[0]).toMatchObject({
      decision: "refused",
      code: "not_granted",
    });
  });

  it("asks eve for a sign-in when the person isn't connected, with a link that returns to eve", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    const error = await thrown(auth.getToken({ principal: alice, connection: MCP }));
    expect(isConnectionAuthorizationRequiredError(error)).toBe(true);
    expect(error).toMatchObject({ connectionName: "linear" });

    const { challenge, back } = await connectThroughEve(s, auth, alice);
    expect(challenge.url).toMatch(/^https:\/\/agent\.example\.com\/connect\/linear\?session=/);
    expect(challenge).toMatchObject({ displayName: "Linear", expiresAt: "2026-12-17T00:10:00.000Z" });
    expect(`${back.origin}${back.pathname}`).toBe(CALLBACK);
    expect(back.searchParams.get("connected")).toBe("linear");
  });

  it("never gives one person another's token", async () => {
    const s = await setup();
    s.access.support.push("slack:T1:U2");
    const auth = userAuth(s.connect);
    const { back } = await connectThroughEve(s, auth, alice);

    const error = await thrown(auth.getToken({ principal: bob, connection: MCP }));
    expect(isConnectionAuthorizationRequiredError(error)).toBe(true);
    // Bob's eve callback, reached through Alice's connect: eve reads the token again as Bob.
    const finished = await thrown(completeWith(auth, bob, back));
    expect(finished).toMatchObject({ reason: "not_connected", retryable: false });
  });

  it("refuses the shared token to a caller without the grant, a turn with no person and a steered turn", async () => {
    const s = await setup();
    const shared = async (who: ConnectionPrincipal | null, steered = false) =>
      (await appAuth(s.connect, who, steered)).getToken({ principal: { type: "app" }, connection: MCP });

    // An admin connects the shared credential, so a refusal never sends the model a link for it.
    const notConnected = await thrown(shared(alice));
    expect(isConnectionAuthorizationRequiredError(notConnected)).toBe(false);
    expect(notConnected).toMatchObject({ reason: "not_connected", retryable: false });

    await connectApp(s);
    expect(await thrown(shared(bob))).toMatchObject({ reason: "not_granted", retryable: false });
    expect(await thrown(shared(null))).toMatchObject({ reason: "not_granted", retryable: false });
    expect(await thrown(shared(alice, true))).toMatchObject({ reason: "turn_steered", retryable: false });
    expect(s.provider.accessTokens.has((await shared(alice)).token)).toBe(true);
  });

  it("refuses the shared token to a caller that isn't a person unless the app maps it", async () => {
    const s = await setup();
    await connectApp(s);
    const shared = async (who: AuthContext | null, principal?: PrincipalMapper) =>
      (await appAuth(s.connect, who, false, principal)).getToken({
        principal: { type: "app" },
        connection: MCP,
      });

    // A Slack bot's message is not the app: with no mapping it is refused, even once app:app holds the grant.
    s.access.support.push("app:app");
    expect(await thrown(shared(slackBot))).toMatchObject({ reason: "principal_required", retryable: false });
    expect(await thrown(shared(slackBot, () => null))).toMatchObject({ reason: "principal_required" });

    // Mapped, it is checked as the principal the app chose, with eve's own id and type.
    const seen: unknown[] = [];
    const asAgent: PrincipalMapper = (who) => {
      seen.push(who);
      return who.type === "service" ? { type: "agent", id: "triage-bot" } : null;
    };
    expect(await thrown(shared(slackBot, asAgent))).toMatchObject({ reason: "not_granted" });
    s.access.support.push("agent:triage-bot");
    expect(s.provider.accessTokens.has((await shared(slackBot, asAgent)).token)).toBe(true);
    expect(seen[0]).toMatchObject({ type: "service", principalType: "service", id: "slack:T1:bot:B1" });

    // Only a turn with no caller, or eve's schedule identity, is the app.
    expect(s.provider.accessTokens.has((await shared(null)).token)).toBe(true);
    expect(s.provider.accessTokens.has((await shared(scheduleAuth)).token)).toBe(true);
  });

  it("fails closed when the principal mapping fails, without passing its error to the model", async () => {
    const reported: Error[] = [];
    const s = await setup({}, { onError: (error) => reported.push(error) });
    await connectApp(s);
    const leak = "db password hunter2";
    const throws: PrincipalMapper = () => {
      throw new Error(leak);
    };
    const errors = [
      await thrown(
        userAuth(s.connect, "linear.read", throws).getToken({ principal: alice, connection: MCP }),
      ),
      await thrown(
        (await appAuth(s.connect, alice, false, throws)).getToken({
          principal: { type: "app" },
          connection: MCP,
        }),
      ),
    ];
    for (const error of errors) {
      expect(error).toMatchObject({ reason: "unavailable", retryable: true });
      expect(`${error.message} ${JSON.stringify(error)}`).not.toContain(leak);
    }
    expect(reported.map((e) => e.message)).toEqual([leak, leak]);

    const nobody = userAuth(s.connect, "linear.read", () => null);
    expect(await thrown(nobody.getToken({ principal: alice, connection: MCP }))).toMatchObject({
      reason: "principal_required",
      retryable: false,
    });
  });

  it("hands the mapping the login eve authenticated, so one person's logins share a connection", async () => {
    const s = await setup();
    s.access.support = ["ana"];
    const slack: AuthContext = {
      attributes: { user_name: "ana" },
      authenticator: "slack-webhook",
      issuer: "slack:T1",
      principalId: "slack:T1:U1",
      principalType: "user",
    };
    const web: AuthContext = { ...slack, authenticator: "oidc", issuer: "https://id.example.com" };
    // A directory finds people by the whole login: the same id from another sign-in is someone else.
    const byLogin: PrincipalMapper = ({ login }) => {
      const known = [slack, web].some(
        (one) =>
          one.authenticator === login?.authenticator &&
          one.issuer === login.issuer &&
          one.principalId === login.principalId &&
          one.attributes === login.attributes,
      );
      return known ? { type: "user", id: "ana" } : null;
    };
    const principalOf = (login: AuthContext): ConnectionPrincipal => ({
      type: "user",
      id: login.principalId,
      issuer: login.issuer!,
      attributes: login.attributes,
    });
    const fromSlack = userAuth(s.connect, "linear.read", byLogin, slack);
    await (await connectThroughEve(s, fromSlack, principalOf(slack))).complete();
    const fromWeb = userAuth(s.connect, "linear.read", byLogin, web);
    expect((await fromWeb.getToken({ principal: principalOf(web), connection: MCP })).token).toBeTruthy();
    expect(await s.connect.connections.list()).toMatchObject([{ principal: { type: "user", id: "ana" } }]);

    // eve asks for another person than the turn's: this login isn't theirs, so it isn't passed.
    const other = fromSlack.getToken({ principal: principalOf(web), connection: MCP });
    expect(await thrown(other)).toMatchObject({ reason: "principal_required" });

    // The shared token's caller comes with it too, a person or not.
    await connectApp(s);
    const seen: unknown[] = [];
    const record: PrincipalMapper = (who) => {
      seen.push(who.login);
      return byLogin(who);
    };
    for (const current of [slack, slackBot]) {
      const auth = await appAuth(s.connect, current, false, record);
      await auth.getToken({ principal: { type: "app" }, connection: MCP }).catch(() => undefined);
    }
    expect(seen).toEqual([slack, slackBot]);
  });

  it("never mints a sign-in link that binds a person's account to a principal that isn't a user", async () => {
    const s = await setup();
    for (const mapped of [APP_PRINCIPAL, { type: "agent", id: "triage-bot" } as const]) {
      const auth = userAuth(s.connect, "linear.read", () => mapped);
      expect(await thrown(auth.getToken({ principal: alice, connection: MCP }))).toMatchObject({
        reason: "principal_required",
        retryable: false,
      });
      const start = auth.startAuthorization({ principal: alice, connection: MCP, callbackUrl: CALLBACK });
      expect(await thrown(start)).toMatchObject({ reason: "principal_required" });
    }
  });

  it("starts no sign-in for a connection nobody connects through a link, as a config error", async () => {
    const s = await setup();
    const linear = s.options.connections.linear!;
    const cc = openConnect({
      ...s.options,
      connections: { linear: { ...linear, overrides: { ...linear.overrides, auth_mode: "OAUTH2_CC" } } },
    });
    const start = userAuth(cc).startAuthorization({
      principal: alice,
      connection: MCP,
      callbackUrl: CALLBACK,
    });
    const error = await thrown(start);
    expect(error).toMatchObject({ reason: "config_error", retryable: false });
    expect(error.message).toContain("no connect link");
  });

  it("refuses eve's callback URL when its origin isn't allowed, as a config error", async () => {
    const s = await setup();
    const start = userAuth(s.connect).startAuthorization({
      principal: alice,
      connection: MCP,
      callbackUrl: "https://agent-git-preview.vercel.app/eve/v1/connections/linear/callback/a/h",
    });
    const error = await thrown(start);
    expect(error).toMatchObject({ reason: "config_error", retryable: false });
    expect(error.message).toContain("allowedReturnOrigins");
  });

  it("passes only a well-formed connect_error code through as the reason", async () => {
    const s = await setup();
    const odd = "Bearer at_123 <b>";
    const back = new URL(CALLBACK);
    back.searchParams.set("connect_error", odd);
    const error = await thrown(completeWith(userAuth(s.connect), alice, back));
    expect(error).toMatchObject({ reason: "provider_error", retryable: false });
    expect(`${error.message} ${JSON.stringify(error)}`).not.toContain("at_123");
  });

  it("asks for a sign-in when the person's connection lacks a scope, and stops after one", async () => {
    const s = await setup({ grantOnly: ["read"] });
    const auth = userAuth(s.connect, "linear.write");
    const { complete } = await connectThroughEve(s, auth, alice);
    const finished = await thrown(complete());
    expect(finished).toMatchObject({ reason: "missing_scope", retryable: false });
    expect(finished.message).toContain("write");
    expect(
      isConnectionAuthorizationRequiredError(
        await thrown(auth.getToken({ principal: alice, connection: MCP })),
      ),
    ).toBe(true);
  });

  it("fails retryably on a provider error and finally when the person declined", async () => {
    const s = await setup({ failRefresh: true });
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    s.clock.now += 2 * 3600 * 1000;
    const error = await thrown(auth.getToken({ principal: alice, connection: MCP }));
    expect(error).toMatchObject({ reason: "provider_error", retryable: true });

    const declined = new URL(`${CALLBACK}?connect_error=access_denied&connection=linear`);
    expect(await thrown(completeWith(auth, alice, declined))).toMatchObject({
      reason: "access_denied",
      retryable: false,
    });
  });

  it("puts no token or secret in any error", async () => {
    const secret = "provider-said-at_leaked";
    const s = await setup({ failRefresh: true, errorBodyEcho: secret });
    const auth = userAuth(s.connect);
    const errors: Error[] = [];
    errors.push(await thrown(auth.getToken({ principal: alice, connection: MCP })));
    const { token } = await (await connectThroughEve(s, auth, alice)).complete();
    s.clock.now += 2 * 3600 * 1000;
    errors.push(await thrown(auth.getToken({ principal: alice, connection: MCP })));
    errors.push(
      await thrown(userAuth(s.connect, "linear.write").getToken({ principal: bob, connection: MCP })),
    );
    errors.push(
      await thrown(
        (await appAuth(s.connect, alice)).getToken({ principal: { type: "app" }, connection: MCP }),
      ),
    );

    const issued = [token, ...s.provider.accessTokens.keys(), ...s.provider.refreshTokens.keys()];
    for (const error of errors) {
      const text = `${error.message} ${JSON.stringify(error)}`;
      for (const value of [...issued, secret, s.provider.quirks.clientSecret, "session="]) {
        expect(text).not.toContain(value);
      }
    }
  });
});

describe("eve's connection auth", () => {
  it("returns eve's token shape with expiresAt in milliseconds, and eve accepts both definitions", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    const completed = await (await connectThroughEve(s, auth, alice)).complete();
    const result = await auth.getToken({ principal: alice, connection: MCP });
    expect(result).toEqual({ token: completed.token, expiresAt: s.clock.now + 3600 * 1000 });
    expect(s.provider.accessTokens.has(result.token)).toBe(true);

    const app: ConnectionAuthDefinition = openConnectAuth(s.connect, {
      connection: "linear",
      tool: "linear.triage",
    });
    for (const definition of [auth, app]) {
      expect(() =>
        defineMcpClientConnection({ ...MCP, description: "Linear", auth: definition }),
      ).not.toThrow();
    }
  });

  it("refuses at startup a tool that isn't defined or is on another connection", async () => {
    const s = await setup();
    expect(() => openConnectAuth(s.connect, { connection: "linear", tool: "linear.nope" })).toThrow(
      OpenConnectError,
    );
    const other = openConnect({
      ...s.options,
      connections: { ...s.options.connections, notion: { provider: "notion" } },
      tools: { "notion.search": { connection: "notion", token: "user", capability: "notion:read" } },
    });
    expect(() => openConnectAuth(other, { connection: "linear", tool: "notion.search" })).toThrow(/notion/);
  });
});

/** What eve does on a 401 (docs/connections/mcp.mdx): `evict`, then `getToken` again, then one retry. */
describe("a token the provider turned down", () => {
  const OLD_ENOUGH = 5 * 60_000;

  it("is replaced on eve's retry, with no new sign-in", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    const first = await auth.getToken({ principal: alice, connection: MCP });
    s.clock.now += OLD_ENOUGH;
    await auth.evict!({ principal: alice, connection: MCP });
    const second = await auth.getToken({ principal: alice, connection: MCP });
    expect(second.token).not.toBe(first.token);
    expect(s.provider.calls.refresh_token).toBe(1);
    // Only that once: the next call uses the new token as it is.
    s.clock.now += OLD_ENOUGH;
    expect((await auth.getToken({ principal: alice, connection: MCP })).token).toBe(second.token);
    expect(s.provider.calls.refresh_token).toBe(1);
  });

  it("costs one refresh when several calls got the same 401 at once", async () => {
    const s = await setup({ tokenDelayMs: 20 });
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    s.clock.now += OLD_ENOUGH;
    const retry = async () => {
      await auth.evict!({ principal: alice, connection: MCP });
      return (await auth.getToken({ principal: alice, connection: MCP })).token;
    };
    const tokens = await Promise.all([retry(), retry(), retry()]);
    expect(new Set([...tokens, await retry()]).size).toBe(1);
    expect(s.provider.calls.refresh_token).toBe(1);
  });

  it("is the one eve had: a leftover evict costs a later good token nothing", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    const call = { principal: alice, connection: MCP };
    const first = await auth.getToken(call);
    s.clock.now += OLD_ENOUGH;
    // eve evicts, and the turn ends before it asks again; the host refreshes meanwhile.
    await auth.evict!(call);
    await auth.evict!(call);
    const fresh = await s.connect.token({
      connection: "linear",
      principal: ocAlice,
      tool: "linear.read",
      rejectedToken: first.token,
    });
    s.clock.now += OLD_ENOUGH;
    expect((await auth.getToken(call)).token).toBe(fresh.token);
    s.clock.now += OLD_ENOUGH;
    expect((await auth.getToken(call)).token).toBe(fresh.token);
    expect(s.provider.calls.refresh_token).toBe(1);
  });

  it("isn't given out again while the provider can't make another", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    const call = { principal: alice, connection: MCP };
    const first = await auth.getToken(call);
    s.clock.now += OLD_ENOUGH;
    await auth.evict!(call);
    s.provider.quirks.failRefresh = true;
    const asked = s.provider.calls.refresh_token ?? 0;
    for (const _ of [1, 2, 3]) {
      expect(await thrown(auth.getToken(call))).toMatchObject({ reason: "provider_error", retryable: true });
    }
    // The provider isn't asked on every call, nor is the token held back for good: the 401 may have passed.
    expect(s.provider.calls.refresh_token).toBe(asked + 1);
    s.clock.now += 61_000;
    expect((await auth.getToken(call)).token).toBe(first.token);
    s.provider.quirks.failRefresh = false;
    await auth.evict!(call);
    expect((await auth.getToken(call)).token).not.toBe(first.token);
  });

  it("asks for a sign-in when the refresh is refused too", async () => {
    const s = await setup();
    const auth = userAuth(s.connect);
    await (await connectThroughEve(s, auth, alice)).complete();
    s.clock.now += OLD_ENOUGH;
    s.provider.quirks.rejectRefresh = true;
    await auth.evict!({ principal: alice, connection: MCP });
    const error = await thrown(auth.getToken({ principal: alice, connection: MCP }));
    expect(isConnectionAuthorizationRequiredError(error)).toBe(true);
  });

  it("is replaced for the shared credential too, and only for whoever got the 401", async () => {
    const s = await setup();
    await connectApp(s);
    const auth = await appAuth(s.connect, slackBot, false, () => ocAlice);
    const first = await auth.getToken({ principal: { type: "app" }, connection: MCP });
    s.clock.now += OLD_ENOUGH;
    await auth.evict!({ principal: { type: "app" }, connection: MCP });
    expect((await auth.getToken({ principal: { type: "app" }, connection: MCP })).token).not.toBe(
      first.token,
    );
    expect(s.provider.calls.refresh_token).toBe(1);
  });

  it("evict never throws, whoever eve names", async () => {
    const s = await setup();
    const nobody = userAuth(s.connect, "linear.read", () => null);
    await nobody.evict!({ principal: alice, connection: MCP });
    const error = await thrown(nobody.getToken({ principal: alice, connection: MCP }));
    expect(isConnectionAuthorizationFailedError(error)).toBe(true);
  });
});

describe("openConnectAuth with a getter, as at build time", () => {
  it("builds nothing until a token is asked for, then refuses with the config_error, not a TypeError", async () => {
    let calls = 0;
    const auth = openConnectAuth(
      () => {
        calls += 1;
        // What core does when OPEN_CONNECT_KEY isn't set.
        return openConnect({
          ...({} as OpenConnectOptions),
          storage: memoryStorage(),
          baseUrl: BASE,
          connections: {},
          encryptionKeys: { current: "k1", keys: { k1: undefined as unknown as string } },
        });
      },
      { connection: "linear", tool: "linear.read" },
    );
    expect(calls).toBe(0);
    if (typeof auth !== "function") throw new Error("expected a resolver");
    const resolved = await auth(session(alice));
    expect(calls).toBe(1);
    if (!("getToken" in resolved)) throw new Error("expected getToken");
    const error = await thrown(
      Promise.resolve().then(() => resolved.getToken({ principal: alice, connection: MCP } as never)),
    );
    expect(isConnectionAuthorizationFailedError(error)).toBe(true);
    expect(error).toMatchObject({ reason: "config_error", retryable: false });
    expect(error.message).toContain('Encryption key "k1" isn\'t set');
  });

  it("behaves as the instance does once built: interactive for a person's own token", async () => {
    const s = await setup();
    const auth = openConnectAuth(() => s.connect, { connection: "linear", tool: "linear.read" });
    if (typeof auth !== "function") throw new Error("expected a resolver");
    const resolved = (await auth(session(alice))) as InteractiveAuthorizationDefinition;
    expect(resolved.principalType).toBe("user");
    const error = await thrown(resolved.getToken({ principal: alice, connection: MCP }));
    expect(isConnectionAuthorizationRequiredError(error)).toBe(true);
  });
});

describe("groupsFromAccess", () => {
  it("reads a principal key as that principal only, and any other member as a bare user id", async () => {
    const groups = groupsFromAccess({
      bots: ["agent:triage-bot"],
      people: ["U1", "user:U2"],
      apps: ["app:app"],
    });
    expect(await groups({ type: "agent", id: "triage-bot" })).toEqual(["bots"]);
    expect(await groups({ type: "user", id: "agent:triage-bot" })).toEqual([]);
    expect(await groups({ type: "user", id: "U1" })).toEqual(["people"]);
    expect(await groups({ type: "user", id: "U2" })).toEqual(["people"]);
    expect(await groups({ type: "agent", id: "U1" })).toEqual([]);
    expect(await groups(APP_PRINCIPAL)).toEqual(["apps"]);
  });
});
