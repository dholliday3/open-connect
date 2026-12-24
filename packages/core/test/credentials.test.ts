import { CLIENT_ID, CLIENT_SECRET, startFakeProvider } from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Keyring } from "../src/crypto.js";
import { createEngine, REJECTED_MIN_AGE_MS } from "../src/engine.js";
import { Refusal } from "../src/errors.js";
import { createGuardedFetch } from "../src/net.js";
import { PROVIDER_TIMEOUT_MS } from "../src/provider-http.js";
import { memoryStorage } from "../src/storage.js";
import { APP_PRINCIPAL } from "../src/types.js";
import { alice, bob, fakeOverrides, type Harness, harness, key } from "./helpers.js";

let h: Harness | undefined;
afterEach(async () => {
  await h?.fake.close();
  h = undefined;
});

describe("encryption keys", () => {
  it("decrypts under an old key after a new one becomes current", () => {
    const k1 = key();
    const old = new Keyring({ current: "k1", keys: { k1 } });
    const sealed = old.seal("secret", "row-1");
    const rotated = new Keyring({ current: "k2", keys: { k1, k2: key() } });
    expect(rotated.open(sealed, "row-1")).toBe("secret");
    expect(rotated.seal("secret", "row-1").keyId).toBe("k2");
    expect(() => new Keyring({ current: "k2", keys: { k2: key() } }).open(sealed, "row-1")).toThrow(
      /key "k1", which isn't configured/,
    );
  });
});

describe("options read from env vars that aren't set", () => {
  const base = () => ({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {},
  });
  const refusal = (options: Record<string, unknown>) => {
    try {
      createEngine({ ...base(), ...options } as never);
    } catch (error) {
      return error;
    }
    throw new Error("createEngine accepted the options");
  };

  it.each([
    [
      "an unset key",
      { encryptionKeys: { current: "k1", keys: { k1: undefined } } },
      /Encryption key "k1" isn't set/,
    ],
    ["no encryptionKeys", { encryptionKeys: undefined }, /encryptionKeys is required/],
    ["an unset baseUrl", { baseUrl: undefined }, /baseUrl is required/],
    ["a baseUrl with no scheme", { baseUrl: "agent.example.com/connect" }, /baseUrl must be an absolute/],
    [
      "an unset return origin",
      { allowedReturnOrigins: ["https://ok.example.com", undefined] },
      /allowedReturnOrigins/,
    ],
    ["no storage", { storage: undefined }, /storage is required/],
  ])("refuses %s with a config_error, not a TypeError", (_name, options, message) => {
    const error = refusal(options);
    expect(error).toMatchObject({ name: "OpenConnectError", code: "config_error" });
    expect((error as Error).message).toMatch(message);
  });

  it("doesn't echo a bad URL, which could be a swapped secret", () => {
    const error = refusal({ baseUrl: "postgres://open_connect:hunter2-password@db.example.com/app" });
    expect(error).toMatchObject({ code: "config_error" });
    expect((error as Error).message).not.toContain("hunter2");
  });
});

describe("API keys and basic auth", () => {
  const engine = () =>
    createEngine({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: key() } },
      baseUrl: "https://app.example.com/connect",
      connections: {
        posthog: { provider: "posthog", connectionConfig: { subdomain: "us" } },
        bamboohr: { provider: "bamboohr-basic", connectionConfig: { subdomain: "acme" } },
      },
    });

  it("checks an API key against the catalog pattern and builds the provider's header", async () => {
    const e = engine();
    await expect(
      e.saveCredentials({ connection: "posthog", principal: alice, credentials: { apiKey: "not-a-key" } }),
    ).rejects.toThrow(/API Key doesn't look right/);
    await e.saveCredentials({
      connection: "posthog",
      principal: alice,
      credentials: { apiKey: "phx_abc123" },
    });
    const result = await e.access("posthog", alice);
    expect(result.token).toBe("phx_abc123");
    expect(result.headers.authorization).toBe("Bearer phx_abc123");
  });

  it("fills a hidden basic-auth field from the catalog and returns a Basic header", async () => {
    const e = engine();
    const key40 = "59d783083fb25565aba21744e6bba90de8634de0";
    await e.saveCredentials({ connection: "bamboohr", principal: alice, credentials: { username: key40 } });
    const result = await e.access("bamboohr", alice);
    expect(result.headers.authorization).toBe(`Basic ${Buffer.from(`${key40}:x`).toString("base64")}`);
  });

  it("takes credentials through a single-use form session", async () => {
    const e = engine();
    const link = await e.connectUrl({ connection: "posthog", principal: alice });
    const begun = await e.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "form") throw new Error("expected a form");
    expect(begun.fields.map((f) => f.name)).toEqual(["apiKey"]);
    await expect(e.submitForm(begun.formToken, { apiKey: "wrong" })).rejects.toThrow(/doesn't look right/);
    await e.submitForm(begun.formToken, { apiKey: "phx_abc123" });
    await expect(e.submitForm(begun.formToken, { apiKey: "phx_abc123" })).rejects.toThrow(/already sent/);
  });
});

describe("client credentials", () => {
  it("fetches a token for the app and fetches again when it is about to expire", async () => {
    h = await harness({}, {});
    const engine = createEngine({
      ...h.engine.options,
      connections: {
        service: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          scopes: ["read"],
          overrides: { ...fakeOverrides(h.fake), auth_mode: "OAUTH2_CC" },
        },
      },
    });
    const first = await engine.access("service", alice);
    expect(first.row.principal).toEqual(APP_PRINCIPAL);
    await engine.access("service", alice);
    expect(h.fake.calls.client_credentials).toBe(1);
    h.clock.now = first.expiresAt! - 1;
    await engine.access("service", alice);
    expect(h.fake.calls.client_credentials).toBe(2);
  });
});

describe("a token the provider turned down", () => {
  it("refreshes at most once a minute however often a caller reports the token it was just given", async () => {
    h = await harness();
    await h.connect();
    h.clock.now += REJECTED_MIN_AGE_MS;
    const first = await h.engine.access("linear", alice, undefined, {
      rejected: (await h.engine.access("linear", alice)).token,
    });
    const before = h.fake.calls.refresh_token;
    // A caller retrying a 401 in a loop: each reports the token it was just handed.
    let held = first.token;
    for (let i = 0; i < 5; i++) {
      held = (await h.engine.access("linear", alice, undefined, { rejected: held })).token;
      h.clock.now += 1000;
    }
    expect(held).toBe(first.token);
    expect(h.fake.calls.refresh_token).toBe(before);
    h.clock.now += REJECTED_MIN_AGE_MS;
    expect((await h.engine.access("linear", alice, undefined, { rejected: held })).token).not.toBe(held);
    expect(h.fake.calls.refresh_token).toBe(before + 1);
  });

  it("refreshes when the caller reports the held token, and ignores any other", async () => {
    h = await harness();
    await h.connect();
    h.clock.now += REJECTED_MIN_AGE_MS;
    const first = await h.engine.access("linear", alice);
    const before = h.fake.calls.refresh_token;
    expect((await h.engine.access("linear", alice, undefined, { rejected: "some-other-token" })).token).toBe(
      first.token,
    );
    expect(h.fake.calls.refresh_token).toBe(before);
    const renewed = await h.engine.access("linear", alice, undefined, { rejected: first.token });
    expect(renewed.token).not.toBe(first.token);
    expect(h.fake.calls.refresh_token).toBe(before + 1);
  });

  it("can't renew an API key: hands back the same one", async () => {
    const e = createEngine({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: key() } },
      baseUrl: "https://app.example.com/connect",
      connections: { posthog: { provider: "posthog", connectionConfig: { subdomain: "us" } } },
    });
    await e.saveCredentials({
      connection: "posthog",
      principal: alice,
      credentials: { apiKey: "phx_abc123" },
    });
    const result = await e.access("posthog", alice, undefined, { rejected: "phx_abc123" });
    expect(result.token).toBe("phx_abc123");
  });
});

describe("disconnect", () => {
  it("revokes at the provider, then deletes the credential", async () => {
    h = await harness();
    await h.connect();
    const { token } = await h.engine.access("linear", alice);
    expect(await h.engine.disconnect("linear", alice)).toEqual({ deleted: true, revokedAtProvider: true });
    expect(h.fake.refreshTokens.size).toBe(0);
    expect(await h.storage.getCredential("linear", alice)).toBeNull();
    expect(token).toBeTruthy();
  });
});

describe("disconnect with the catalog's own revoke URL", () => {
  it("posts the token to the revoke URL the owned entry names", async () => {
    const fake = await startFakeProvider({ pkce: false });
    try {
      const { revoke_url: _fakeRevoke, ...overrides } = fakeOverrides(fake);
      const BOX_REVOKE = "https://api.box.com/oauth2/revoke";
      const seen: string[] = [];
      const engine = createEngine({
        storage: memoryStorage(),
        encryptionKeys: { current: "k1", keys: { k1: key() } },
        baseUrl: "https://app.example.com/connect",
        connections: {
          box: { provider: "box", clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, overrides },
        },
        // Nothing leaves the machine: Box's revoke URL is answered by the fake.
        fetch: (input, init) => {
          const url = String(input);
          if (url === BOX_REVOKE) seen.push(url);
          return fetch(url === BOX_REVOKE ? `${fake.url}/revoke` : input, init);
        },
      });
      const link = await engine.connectUrl({ connection: "box", principal: alice });
      const begun = await engine.beginConnect(new URL(link).searchParams.get("session")!);
      if (begun.kind !== "redirect") throw new Error("expected a redirect");
      await engine.finishConnect(new URL(await fake.approve(begun.url)).searchParams, begun.browserNonce);
      expect(await engine.disconnect("box", alice)).toEqual({ deleted: true, revokedAtProvider: true });
      expect(seen).toEqual([BOX_REVOKE]);
      expect(fake.calls.revoke).toBe(1);
    } finally {
      await fake.close();
    }
  });
});

describe("a revoke that can't be sent", () => {
  it("doesn't stop a disconnect when the revoke URL's name no longer resolves", async () => {
    const errors: Error[] = [];
    let gone = false;
    h = await harness(
      {},
      {
        // As a self-serve connector's fetch does.
        fetch: (input, init) =>
          gone ? createGuardedFetch()("https://auth.nowhere.invalid/revoke", init) : fetch(input, init),
        onError: (error) => errors.push(error),
      },
    );
    await h.connect();
    gone = true;
    expect(await h.engine.disconnect("linear", alice)).toEqual({ deleted: true, revokedAtProvider: false });
    expect(await h.storage.getCredential("linear", alice)).toBeNull();
    expect(errors.map((error) => error.message)).toEqual([expect.stringContaining("didn't resolve")]);
  });
});

describe("a dropped encryption key", () => {
  it("doesn't stop a person disconnecting, or connecting a Google account again", async () => {
    h = await harness();
    await h.connect();
    const errors: Error[] = [];
    const engine = createEngine({
      ...h.engine.options,
      encryptionKeys: { current: "k2", keys: { k2: key() } },
      connections: {
        ...h.engine.options.connections,
        google: { provider: "google", clientId: CLIENT_ID, clientSecret: "s" },
      },
      onError: (error) => errors.push(error),
    });
    const row = (await h.storage.getCredential("linear", alice))!;
    await h.storage.saveCredential({ ...row, connection: "google", provider: "google" });
    const link = await engine.connectUrl({ connection: "google", principal: alice });
    const begun = await engine.beginConnect(new URL(link).searchParams.get("session")!);
    expect(begun.kind).toBe("redirect");

    expect(await engine.disconnect("linear", alice)).toEqual({ deleted: true, revokedAtProvider: false });
    expect(errors.map((error) => error.message)).toEqual([
      expect.stringContaining('key "k1"'),
      expect.stringContaining('key "k1"'),
    ]);
  });
});

describe("a client-credentials token sealed with a dropped key", () => {
  it("is replaced by another, since the connection's own client can mint one", async () => {
    h = await harness();
    const linear = h.engine.definition("linear");
    const service = (id: string) =>
      createEngine({
        ...h!.engine.options,
        encryptionKeys: { current: id, keys: { [id]: key() } },
        connections: { linear: { ...linear, overrides: { ...linear.overrides, auth_mode: "OAUTH2_CC" } } },
      });
    await service("k1").access("linear", APP_PRINCIPAL);
    const after = service("k2");
    const minted = await after.access("linear", APP_PRINCIPAL);
    expect((await after.access("linear", APP_PRINCIPAL)).token).toBe(minted.token);
    expect(h.fake.calls.client_credentials).toBe(2);
  });
});

describe("a database write that fails once", () => {
  it("doesn't lose the refresh token the provider just replaced", async () => {
    h = await harness();
    await h.connect();
    const { expiresAt } = await h.engine.access("linear", alice);
    h.clock.now = expiresAt! + 1;
    const save = h.storage.saveCredential.bind(h.storage);
    let failures = 1;
    h.storage.saveCredential = async (row) => {
      if (failures-- > 0) throw new Error("Connection terminated unexpectedly");
      return save(row);
    };
    expect((await h.engine.access("linear", alice)).token).toBeTruthy();
    expect(h.fake.calls.refresh_token).toBe(1);
  });

  it("doesn't turn a saved key or a disconnect into an error when only its audit row fails", async () => {
    const errors: Error[] = [];
    h = await harness(
      {},
      {
        connections: { sybill: { provider: "sybill" } },
        checkKeys: false,
        onError: (error) => errors.push(error),
      },
    );
    h.storage.appendAudit = async () => {
      throw new Error("audit is down");
    };
    await h.engine.saveCredentials({
      connection: "sybill",
      principal: alice,
      credentials: { apiKey: "sk_live_abc" },
    });
    expect(await h.engine.disconnect("sybill", alice)).toMatchObject({ deleted: true });
    expect(errors.map((error) => error.message)).toEqual(["audit is down", "audit is down"]);
  });
});

describe("credential locks", () => {
  it("gives up on a refresh the provider never answers, as provider_error, and frees the lock", async () => {
    h = await harness();
    await h.connect();
    // The provider timeout, shortened for the test: the code asks for PROVIDER_TIMEOUT_MS.
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    const asked: number[] = [];
    let hang = true;
    const spy = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
      asked.push(ms);
      return timeout(hang && ms === PROVIDER_TIMEOUT_MS ? 30 : ms);
    });
    const engine = createEngine({
      ...h.engine.options,
      fetch: (url, init) => {
        if (!hang || !String(init?.body).includes("grant_type=refresh_token")) return fetch(url, init);
        // Never answers; ends only when open-connect's own signal aborts.
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
        });
      },
    });
    try {
      const { expiresAt } = await engine.access("linear", alice);
      h.clock.now = expiresAt! + 1;
      const refused = (await engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
      expect(refused).toBeInstanceOf(Refusal);
      expect(refused.code).toBe("provider_error");
      expect(asked).toContain(PROVIDER_TIMEOUT_MS);
      const row = (await h.storage.getCredential("linear", alice))!;
      expect(row.status).toBe("active");
      const secret = engine.openSecret(row);
      const seen = JSON.stringify([refused.message, refused.toJSON(), await h.storage.listAudit()]);
      for (const value of [secret.accessToken, secret.refreshToken, h.fake.quirks.clientSecret])
        expect(seen).not.toContain(value);
      // The lock was released: the next call refreshes at once.
      hang = false;
      const renewed = await engine.access("linear", alice);
      expect(renewed.token).not.toBe(secret.accessToken);
    } finally {
      spy.mockRestore();
    }
  });

  it("doesn't let a refresh in flight bring back a disconnected credential", async () => {
    h = await harness();
    await h.connect();
    let release = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const engine = createEngine({
      ...h.engine.options,
      fetch: async (url, init) => {
        if (String(init?.body).includes("grant_type=refresh_token")) await gate;
        return fetch(url, init);
      },
    });
    const { expiresAt } = await engine.access("linear", alice);
    h.clock.now = expiresAt! + 1;
    const refreshing = engine.access("linear", alice);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const disconnecting = engine.disconnect("linear", alice);
    release();
    await refreshing;
    await disconnecting;
    expect(await h.storage.getCredential("linear", alice)).toBeNull();
  });
});

describe("connect links", () => {
  it("refuses a link opened by someone other than the principal it names", async () => {
    h = await harness();
    const link = await h.engine.connectUrl({ connection: "linear", principal: alice });
    const session = new URL(link).searchParams.get("session")!;
    await expect(h.engine.beginConnect(session, { principal: bob })).rejects.toThrow(/made for someone else/);
  });
});

describe("redaction", () => {
  it("never puts secrets from a failed provider call into the refusal or the audit log", async () => {
    h = await harness({ failRefresh: true, errorBodyEcho: "SECRET-IN-BODY" });
    await h.connect();
    const [refreshToken] = [...h.fake.refreshTokens.keys()];
    const { expiresAt } = await h.engine.access("linear", alice);
    h.clock.now = expiresAt! + 1;
    const refused = (await h.engine.access("linear", alice).catch((e: unknown) => e)) as Refusal;
    expect(refused).toBeInstanceOf(Refusal);
    const visible = JSON.stringify([
      refused.message,
      refused.toJSON(),
      String(refused.stack),
      await h.storage.listAudit(),
    ]);
    for (const secret of ["SECRET-IN-BODY", CLIENT_SECRET, refreshToken!])
      expect(visible).not.toContain(secret);
  });

  it("never puts the code, verifier or client secret from a failed exchange into the refusal", async () => {
    h = await harness({ errorBodyEcho: "SECRET-IN-BODY" });
    const engine = createEngine({
      ...h.engine.options,
      connections: {
        linear: {
          provider: "linear",
          clientId: CLIENT_ID,
          clientSecret: "wrong-secret",
          overrides: fakeOverrides(h.fake),
        },
      },
    });
    const link = await engine.connectUrl({ connection: "linear", principal: alice });
    const begun = await engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(await h.fake.approve(begun.url));
    const refused = (await engine
      .finishConnect(callback.searchParams, begun.browserNonce)
      .catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("provider_error");
    expect(refused.providerStatus).toBe(401);
    const visible = JSON.stringify([refused.message, refused.toJSON(), await h.storage.listAudit()]);
    for (const secret of ["SECRET-IN-BODY", "wrong-secret", callback.searchParams.get("code")!]) {
      expect(visible).not.toContain(secret);
    }
  });
});
