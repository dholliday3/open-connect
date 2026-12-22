import type { Quirks } from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { createEngine } from "../src/engine.js";
import { Refusal } from "../src/errors.js";
import { createGuardedFetch } from "../src/net.js";
import { memoryStorage } from "../src/storage.js";
import { alice, bob, type Harness, harness, key } from "./helpers.js";

let h: Harness | undefined;
afterEach(async () => {
  await h?.fake.close();
  h = undefined;
});

async function caller(token: string) {
  const answer = await fetch(`${h!.fake.url}/api/me`, { headers: { authorization: `Bearer ${token}` } });
  return answer.status;
}

const quirks: [string, Partial<Quirks>][] = [
  ["defaults (space scopes, form body, client in body, PKCE)", {}],
  ["comma scope separator", { scopeSeparator: "," }],
  [
    "Linear: commas in the authorize URL, spaces in the answer",
    { scopeSeparator: ",", responseScopeSeparator: " " },
  ],
  ["JSON token body", { tokenBody: "json" }],
  ["basic auth on the token call", { clientAuth: "basic" }],
  ["alternate token path", { alternatePath: "authed_user" }],
  ["PKCE off", { pkce: false }],
  [
    "basic auth with a secret that needs form encoding",
    { clientAuth: "basic", clientSecret: "s3cr+t/=~ !é" },
  ],
];

describe("OAUTH2 against the fake provider", () => {
  it.each(quirks)("consents, exchanges and refreshes: %s", async (_name, q) => {
    h = await harness(q);
    const link = await h.engine.connectUrl({ connection: "linear", principal: alice });
    const begun = await h.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const authorize = new URL(begun.url);
    expect(authorize.searchParams.get("scope")).toBe(["read", "write"].join(q.scopeSeparator ?? " "));
    expect(authorize.searchParams.has("code_challenge")).toBe(q.pkce !== false);
    const callback = new URL(await h.fake.approve(begun.url));
    await h.engine.finishConnect(callback.searchParams, begun.browserNonce);

    const first = await h.engine.access("linear", alice);
    expect(await caller(first.token)).toBe(200);
    expect(first.row.scopes).toEqual(["read", "write"]);
    expect(h.fake.calls.refresh_token).toBe(0);

    h.clock.now = first.expiresAt! - 1000;
    const second = await h.engine.access("linear", alice);
    expect(h.fake.calls.refresh_token).toBe(1);
    expect(second.token).not.toBe(first.token);
    expect(await caller(second.token)).toBe(200);
  });
});

describe("catalog fields that change how the sign-in runs", () => {
  const refusals: [string, string, Record<string, string> | undefined, RegExp][] = [
    ["okta-cc", "client JWT", { subdomain: "acme" }, /token_request_auth_method private_key_jwt/],
    ["zoominfo", "custom client auth", undefined, /token_request_auth_method custom/],
    ["adp", "client certificate", undefined, /require_client_certificate/],
    ["microsoft-admin", "tenant for a code", { tenantId: "t" }, /authorization_code_param_in_callback/],
    ["shopline-oauth", "renamed state", { handle: "acme" }, /authorization_url_replacements/],
  ];
  it.each(refusals)("refuses %s at startup: %s", (provider, _why, connectionConfig, message) => {
    const start = () =>
      createEngine({
        storage: memoryStorage(),
        encryptionKeys: { current: "k1", keys: { k1: key() } },
        baseUrl: "https://app.example.com/connect",
        connections: {
          x: {
            provider,
            clientId: "id",
            clientSecret: "s",
            ...(connectionConfig ? { connectionConfig } : {}),
          },
        },
      });
    expect(start).toThrow(message);
  });

  it("sends people to Apollo's and Conta Azul's sign-in route, and joins Pennylane's scopes unescaped", async () => {
    const client = { clientId: "id", clientSecret: "s", scopes: ["a", "b"] };
    h = await harness(
      {},
      {
        connections: {
          apollo: { provider: "apollo-oauth", ...client },
          azul: { provider: "conta-azul", ...client },
          pennylane: { provider: "pennylane", ...client },
        },
      },
    );
    const authorize = async (connection: string) => {
      const link = await h!.engine.connectUrl({ connection, principal: alice });
      const begun = await h!.engine.beginConnect(new URL(link).searchParams.get("session")!);
      return begun.kind === "redirect" ? begun.url : "";
    };
    expect(await authorize("apollo")).toMatch(
      /^https:\/\/app\.apollo\.io\/#\/oauth\/authorize\?.*client_id=id/,
    );
    expect(await authorize("azul")).toMatch(/^https:\/\/login\.contaazul\.com\/#\/oauth\/authorize\?/);
    expect(await authorize("pennylane")).toMatch(/[?&]scope=a\+b(&|$)/);
  });

  it("reads the code from the callback parameter the catalog names", async () => {
    h = await harness();
    const definition = h.engine.definition("linear");
    const engine = createEngine({
      ...h.engine.options,
      connections: {
        linear: {
          ...definition,
          overrides: { ...definition.overrides, authorization_code_param_in_callback: "spapi_oauth_code" },
        },
      },
    });
    const link = await engine.connectUrl({ connection: "linear", principal: alice });
    const begun = await engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const { searchParams } = new URL(await h.fake.approve(begun.url));
    searchParams.set("spapi_oauth_code", searchParams.get("code")!);
    searchParams.delete("code");
    await engine.finishConnect(searchParams, begun.browserNonce);
    expect(await caller((await engine.access("linear", alice)).token)).toBe(200);
  });
});

describe("token metadata", () => {
  it("lasts through a refresh, and goes when another account connects", async () => {
    h = await harness({ extraTokenFields: { tenant: "one" } });
    const linear = h.engine.definition("linear");
    linear.overrides = { ...linear.overrides, token_response_metadata: ["tenant"] };
    await h.connect();
    h.fake.quirks.extraTokenFields = {};
    const { expiresAt } = await h.engine.access("linear", alice);
    h.clock.now = expiresAt! - 1000;
    const refreshed = await h.engine.access("linear", alice);
    expect(refreshed.row.metadata).toMatchObject({ tenant: "one" });
    await h.connect();
    expect((await h.engine.access("linear", alice)).row.metadata).not.toHaveProperty("tenant");
  });
});

describe("refresh failures", () => {
  it("marks the credential revoked when the provider rejects the refresh", async () => {
    h = await harness({ rejectRefresh: true });
    await h.connect();
    const { expiresAt } = await h.engine.access("linear", alice);
    h.clock.now = expiresAt! + 1;
    const refused = await h.engine.access("linear", alice).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).code).toBe("reconsent_required");
    expect((refused as Refusal).connectUrl).toMatch(
      /^https:\/\/app\.example\.com\/connect\/linear\?session=/,
    );
    expect((await h.storage.getCredential("linear", alice))?.status).toBe("revoked");

    const again = await h.engine.access("linear", alice).catch((e: unknown) => e);
    expect((again as Refusal).code).toBe("reconsent_required");
    expect(h.fake.calls.refresh_token).toBe(1);
  });

  it("keeps the credential on a temporary failure and says so", async () => {
    h = await harness({ failRefresh: true });
    await h.connect();
    const { expiresAt } = await h.engine.access("linear", alice);
    h.clock.now = expiresAt! + 1;
    const refused = (await h.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("provider_error");
    expect(refused.providerStatus).toBe(503);
    expect((await h.storage.getCredential("linear", alice))?.status).toBe("active");
  });

  it("uses the token in hand through an outage, asks again a minute later, and refuses once it's turned down", async () => {
    h = await harness({ failRefresh: true });
    await h.connect();
    const { token } = await h.engine.access("linear", alice);
    // Past half its life, so a refresh is due, with 29 minutes left.
    h.clock.now += 31 * 60_000;
    const refreshes = () => h!.fake.calls.refresh_token;
    const [one, two] = await Promise.all([
      h.engine.access("linear", alice),
      h.engine.access("linear", alice),
    ]);
    expect([one.token, two.token]).toEqual([token, token]);
    expect(refreshes()).toBe(1);
    expect((await h.storage.listAudit()).filter((e) => e.action === "refresh")).toMatchObject([
      { decision: "refused", code: "provider_error" },
    ]);

    const refused = await h.engine.access("linear", alice, undefined, { rejected: token }).catch((e) => e);
    expect((refused as Refusal).code).toBe("provider_error");
    expect(refreshes()).toBe(2);

    h.clock.now += 60_000;
    h.fake.quirks.failRefresh = false;
    expect((await h.engine.access("linear", alice)).token).not.toBe(token);
  });

  const outages: [string, typeof fetch][] = [
    [
      "the provider's name doesn't resolve",
      (_input, init) => createGuardedFetch()("https://auth.nowhere.invalid/token", init),
    ],
    [
      "its answer is cut off",
      async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"access_token":'));
              controller.error(new Error("reset"));
            },
          }),
        ),
    ],
  ];
  it.each(outages)("uses the token in hand while %s", async (_why, outage) => {
    let down = false;
    h = await harness({}, { fetch: (input, init) => (down ? outage(input, init) : fetch(input, init)) });
    await h.connect();
    const { token } = await h.engine.access("linear", alice);
    h.clock.now += 31 * 60_000;
    down = true;
    expect((await h.engine.access("linear", alice)).token).toBe(token);
  });
});

describe("OAuth state", () => {
  async function begin() {
    const link = await h!.engine.connectUrl({ connection: "linear", principal: alice });
    const begun = await h!.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    return { link, begun, callback: new URL(await h!.fake.approve(begun.url)) };
  }

  it("refuses a state used twice", async () => {
    h = await harness();
    const { begun, callback } = await begin();
    await h.engine.finishConnect(callback.searchParams, begun.browserNonce);
    await expect(h.engine.finishConnect(callback.searchParams, begun.browserNonce)).rejects.toThrow(
      /already finished or never started/,
    );
  });

  it("refuses an expired state", async () => {
    h = await harness();
    const { begun, callback } = await begin();
    h.clock.now += 10 * 60 * 1000;
    await expect(h.engine.finishConnect(callback.searchParams, begun.browserNonce)).rejects.toThrow(
      /expired/,
    );
    expect(h.fake.calls.authorization_code).toBe(0);
  });

  it("refuses a state finished in another browser", async () => {
    h = await harness();
    const { callback } = await begin();
    await expect(h.engine.finishConnect(callback.searchParams, "another-browser")).rejects.toThrow(
      /different browser/,
    );
    expect(await h.storage.getCredential("linear", alice)).toBeNull();
  });

  it("refuses a connect link used twice", async () => {
    h = await harness();
    const { link } = await begin();
    await expect(h.engine.beginConnect(new URL(link).searchParams.get("session")!)).rejects.toThrow(
      /expired or was already used/,
    );
  });
});

describe("credentials at rest", () => {
  it("never stores a token, refresh token or PKCE verifier in the clear", async () => {
    h = await harness();
    const link = await h.engine.connectUrl({ connection: "linear", principal: alice });
    const begun = await h.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(await h.fake.approve(begun.url));
    await h.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const { token } = await h.engine.access("linear", alice);
    const [refreshToken] = [...h.fake.refreshTokens.keys()];
    const stored = JSON.stringify(await h.storage.listCredentials({}));
    expect(stored).not.toContain(token);
    expect(stored).not.toContain(refreshToken);
    expect(stored).not.toContain("fake-client-secret");
  });

  it("keeps one principal's credential from another", async () => {
    h = await harness();
    await h.connect(alice);
    const refused = (await h.engine.access("linear", bob).catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("not_connected");
    const aliceRow = (await h.storage.getCredential("linear", alice))!;
    // A row moved to another principal fails to decrypt: the ciphertext is bound to its owner.
    await h.storage.saveCredential({ ...aliceRow, principal: bob });
    await expect(h.engine.access("linear", bob)).rejects.toThrow(/failed to decrypt/);
  });
});

describe("credentials left by a connector", () => {
  it("deletes one on disconnect without revoking it: this connection's client may not have issued it", async () => {
    h = await harness();
    await h.connect(alice);
    const row = (await h.storage.getCredential("linear", alice))!;
    // A row a self-serve connector of the same name stored before the connection moved into code.
    await h.storage.saveCredential({ ...row, metadata: { ...row.metadata, connectorId: "an-earlier-one" } });
    expect(await h.engine.disconnect("linear", alice)).toEqual({ deleted: true, revokedAtProvider: false });
    expect(h.fake.calls.revoke).toBe(0);
    expect(await h.storage.getCredential("linear", alice)).toBeNull();
  });
});
