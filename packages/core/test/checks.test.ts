import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeProvider,
  type Quirks,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { type CredentialRow, memoryStorage, type Storage } from "../src/storage.js";
import { APP_PRINCIPAL, type OpenConnectOptions, type Principal, type TokenRequest } from "../src/types.js";
import { alice, bob, fakeOverrides, key } from "./helpers.js";

const triageBot: Principal = { type: "agent", id: "triage-bot" };

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

interface Setup {
  connect: OpenConnect;
  storage: Storage;
  clock: { now: number };
  /** Connects a principal through the fake provider's consent screen. */
  consent(principal: Principal, scopes?: string[]): Promise<void>;
}

async function setup(quirks: Partial<Quirks> = {}, extra: Partial<OpenConnectOptions> = {}): Promise<Setup> {
  fake = await startFakeProvider(quirks);
  const provider = fake;
  const { connections, tools, grants, ...rest } = extra;
  const storage = extra.storage ?? memoryStorage();
  const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
  const connect = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {
      linear: {
        provider: "linear",
        clientId: CLIENT_ID,
        clientSecret: provider.quirks.clientSecret,
        scopes: ["read"],
        overrides: fakeOverrides(provider),
      },
      ...connections,
    },
    tools: {
      "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "linear:read" },
      "linear.create_issue": {
        connection: "linear",
        scopes: ["read", "write"],
        token: "user",
        capability: "linear:write",
      },
      ...tools,
    },
    grants: {
      "linear:read": ["user:alice", "user:bob", "group:support"],
      "linear:write": ["user:alice"],
      ...grants,
    },
    groups: (principal) => (principal.id === "triage-bot" ? ["support"] : []),
    now: () => new Date(clock.now),
    ...rest,
  });
  return {
    connect,
    storage,
    clock,
    async consent(principal, scopes) {
      const link = await connect.connectUrl({
        connection: "linear",
        principal,
        ...(scopes ? { scopes } : {}),
      });
      const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
      if (begun.kind !== "redirect") throw new Error("expected a redirect");
      const callback = new URL(await provider.approve(begun.url));
      await connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    },
  };
}

async function refusal(promise: Promise<unknown>): Promise<Refusal> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(Refusal);
  return error as Refusal;
}

const search = (principal: Principal): TokenRequest => ({
  connection: "linear",
  principal,
  tool: "linear.search",
});

describe("refusals (design §3)", () => {
  it("refuses a principal without the grant, before any lookup", async () => {
    const s = await setup();
    await s.consent(alice);
    const r = await refusal(
      s.connect.token({ connection: "linear", principal: bob, tool: "linear.create_issue" }),
    );
    expect(r.code).toBe("not_granted");
    expect(r.message).toContain("linear:write");
    // Bob is refused even with a lookup that would fail: nothing past the grant check runs.
    s.storage.getCredential = async () => {
      throw new Error("looked up a credential");
    };
    const again = await refusal(
      s.connect.token({ connection: "linear", principal: bob, tool: "linear.create_issue" }),
    );
    expect(again.code).toBe("not_granted");
  });

  it("refuses an unknown tool, a tool on another connection and a malformed principal", async () => {
    const s = await setup();
    await s.consent(alice);
    expect((await refusal(s.connect.token({ ...search(alice), tool: "linear.delete_all" }))).code).toBe(
      "not_granted",
    );
    expect((await refusal(s.connect.token({ ...search(alice), connection: "github" }))).code).toBe(
      "not_granted",
    );
    expect((await refusal(s.connect.token({ ...search(alice), tool: "constructor" }))).code).toBe(
      "not_granted",
    );
    for (const principal of [{ type: "user", id: "" }, { type: "admin", id: "alice" }, undefined]) {
      const r = await refusal(s.connect.token({ ...search(alice), principal: principal as Principal }));
      expect(r.code).toBe("not_granted");
    }
  });

  it("names the missing scopes and links to reconnect when the user granted fewer", async () => {
    const s = await setup({ grantOnly: ["read"] });
    await s.consent(alice);
    const r = await refusal(
      s.connect.token({ connection: "linear", principal: alice, tool: "linear.create_issue" }),
    );
    expect(r.code).toBe("missing_scope");
    expect(r.missingScopes).toEqual(["write"]);
    expect(r.connectUrl).toMatch(/^https:\/\/app\.example\.com\/connect\/linear\?session=/);
    // The read tool still works with the same credential.
    expect((await s.connect.token(search(alice))).token).toBeTruthy();
  });

  it("checks scopes before refreshing, so a refusal never spends a refresh", async () => {
    const s = await setup({ grantOnly: ["read"], expiresIn: 60 });
    await s.consent(alice);
    s.clock.now += 3_600_000;
    await refusal(s.connect.token({ connection: "linear", principal: alice, tool: "linear.create_issue" }));
    expect(fake!.calls.refresh_token).toBe(0);
  });

  it("refuses with a connect link when the principal hasn't connected", async () => {
    const s = await setup();
    const r = await refusal(s.connect.token(search(bob)));
    expect(r.code).toBe("not_connected");
    expect(r.connectUrl).toMatch(/session=/);
  });

  it("never hands one principal another's credential", async () => {
    const s = await setup();
    await s.consent(alice);
    expect((await refusal(s.connect.token(search(bob)))).code).toBe("not_connected");
    const mine = (await s.connect.token(search(alice))).token;
    await s.consent(bob);
    const theirs = (await s.connect.token(search(bob))).token;
    expect(theirs).not.toBe(mine);
    expect((await s.connect.token(search(alice))).token).toBe(mine);
    await s.connect.connections.revoke("linear", bob);
    expect((await refusal(s.connect.token(search(bob)))).code).toBe("not_connected");
    expect((await s.connect.token(search(alice))).token).toBe(mine);
  });

  it("asks for consent again once the provider revokes the refresh token", async () => {
    const s = await setup({ rejectRefresh: true, expiresIn: 60 });
    await s.consent(alice);
    s.clock.now += 3_600_000;
    const r = await refusal(s.connect.token(search(alice)));
    expect(r.code).toBe("reconsent_required");
    expect(r.connectUrl).toMatch(/session=/);
    expect((await refusal(s.connect.token(search(alice)))).code).toBe("reconsent_required");
    expect(fake!.calls.refresh_token).toBe(1);
  });

  it("refuses with unavailable when storage is down, and leaks nothing about it", async () => {
    const broken = memoryStorage();
    const s = await setup({}, { storage: broken });
    await s.consent(alice);
    broken.getCredential = async () => {
      throw new Error("connect ECONNREFUSED postgres://admin:hunter2@db:5432/app");
    };
    const r = await refusal(s.connect.token(search(alice)));
    expect(r.code).toBe("unavailable");
    expect(JSON.stringify(r)).not.toContain("hunter2");
    expect((await refusal(s.connect.listTools(alice))).code).toBe("unavailable");
  });

  it("refuses with unavailable when the group lookup fails", async () => {
    const s = await setup(
      {},
      {
        groups: () => {
          throw new Error("directory down");
        },
      },
    );
    expect((await refusal(s.connect.token(search(triageBot)))).code).toBe("unavailable");
  });

  it("rejects tools on connections that don't exist at startup", async () => {
    fake = await startFakeProvider();
    expect(() =>
      openConnect({
        storage: memoryStorage(),
        encryptionKeys: { current: "k1", keys: { k1: key() } },
        baseUrl: "https://app.example.com/connect",
        connections: {},
        tools: { x: { connection: "nope", token: "user", capability: "c" } },
      }),
    ).toThrow(/isn't defined/);
  });
});

describe("grants", () => {
  it("grants through a group", async () => {
    const s = await setup();
    await s.consent(triageBot);
    expect((await s.connect.token(search(triageBot))).token).toBeTruthy();
    expect((await refusal(s.connect.token({ ...search(triageBot), tool: "linear.create_issue" }))).code).toBe(
      "not_granted",
    );
  });
});

describe("listTools", () => {
  it("lists only tools that would get a token now, without calling the provider", async () => {
    const s = await setup({ grantOnly: ["read"] });
    expect(await s.connect.listTools(alice)).toEqual([]);
    await s.consent(alice);
    expect(await s.connect.listTools(alice)).toEqual(["linear.search"]);
    expect(await s.connect.listTools(bob)).toEqual([]);
    await s.consent(bob);
    expect(await s.connect.listTools(bob)).toEqual(["linear.search"]);
    expect(fake!.calls.refresh_token).toBe(0);
  });
});

describe("audit", () => {
  it("records every decision with the tool, principal and caller, and no secret", async () => {
    const s = await setup();
    await s.consent(alice);
    const ok = await s.connect.token({ ...search(alice), caller: "svc:triage-bot" });
    await refusal(s.connect.token({ connection: "linear", principal: bob, tool: "linear.create_issue" }));
    const events = await s.connect.audit.list({ limit: 10 });
    const tokenEvents = events.filter((e) => e.action === "token");
    expect(tokenEvents).toEqual([
      expect.objectContaining({
        decision: "refused",
        code: "not_granted",
        tool: "linear.create_issue",
        principal: bob,
      }),
      expect.objectContaining({
        decision: "allowed",
        tool: "linear.search",
        principal: alice,
        caller: "svc:triage-bot",
      }),
    ]);
    expect(JSON.stringify(events)).not.toContain(ok.token);
  });
});

describe("connections", () => {
  it("lists without secrets and revokes", async () => {
    const s = await setup();
    await s.consent(alice);
    const ok = await s.connect.token(search(alice));
    const list = await s.connect.connections.list({ principal: alice });
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({
      connection: "linear",
      principal: alice,
      status: "active",
      scopes: ["read", "write"],
    });
    expect(JSON.stringify(list)).not.toContain(ok.token);
    expect(JSON.stringify(list)).not.toContain("secret");
    for (const refresh of fake!.refreshTokens.keys()) expect(JSON.stringify(list)).not.toContain(refresh);
    await s.connect.connections.revoke("linear", alice);
    expect((await refusal(s.connect.token(search(alice)))).code).toBe("not_connected");
  });
});

describe("shared credentials (bot and app tokens)", () => {
  const botTools = {
    "linear.bot_read": {
      connection: "linear",
      scopes: ["read"],
      token: "bot" as const,
      capability: "linear:read",
    },
    "linear.bot_write": {
      connection: "linear",
      scopes: ["read", "write"],
      token: "bot" as const,
      capability: "linear:read",
    },
  };

  it("never puts a connect link for the shared credential in a refusal", async () => {
    const s = await setup({ grantOnly: ["read"] }, { tools: botTools });
    const r = await refusal(
      s.connect.token({ connection: "linear", principal: bob, tool: "linear.bot_read" }),
    );
    expect(r.code).toBe("not_connected");
    expect(r.connectUrl).toBeUndefined();
    expect(r.message).toContain("admin");

    await s.consent(APP_PRINCIPAL);
    const shared = await s.connect.token({ connection: "linear", principal: bob, tool: "linear.bot_read" });
    expect(
      (await s.connect.token({ connection: "linear", principal: alice, tool: "linear.bot_read" })).token,
    ).toBe(shared.token);
    const missing = await refusal(
      s.connect.token({ connection: "linear", principal: bob, tool: "linear.bot_write" }),
    );
    expect(missing.code).toBe("missing_scope");
    expect(missing.missingScopes).toEqual(["write"]);
    expect(missing.connectUrl).toBeUndefined();
  });

  it("asks an admin, with no link, when the shared credential is revoked", async () => {
    const s = await setup({ rejectRefresh: true, expiresIn: 60 }, { tools: botTools });
    await s.consent(APP_PRINCIPAL);
    s.clock.now += 3_600_000;
    const r = await refusal(
      s.connect.token({ connection: "linear", principal: bob, tool: "linear.bot_read" }),
    );
    expect(r.code).toBe("reconsent_required");
    expect(r.connectUrl).toBeUndefined();
  });

  it("mints client-credentials tokens on demand and lists their tools", async () => {
    const cc = await startFakeProvider();
    try {
      const s = await setup(
        {},
        {
          connections: {
            service: {
              provider: "linear",
              clientId: CLIENT_ID,
              clientSecret: CLIENT_SECRET,
              scopes: ["read"],
              overrides: { ...fakeOverrides(cc), auth_mode: "OAUTH2_CC" },
            },
          },
          tools: {
            "service.read": { connection: "service", scopes: ["read"], token: "app", capability: "svc" },
          },
          grants: { svc: ["user:alice"] },
        },
      );
      expect(await s.connect.listTools(alice)).toContain("service.read");
      expect(await s.connect.listTools(bob)).not.toContain("service.read");
      const first = await s.connect.token({ connection: "service", principal: alice, tool: "service.read" });
      expect(first.token).toBeTruthy();
      expect(cc.calls.client_credentials).toBe(1);
      const [row] = await s.storage.listCredentials({ connection: "service" });
      expect(row?.principal).toEqual(APP_PRINCIPAL);
      expect(
        (await refusal(s.connect.token({ connection: "service", principal: bob, tool: "service.read" })))
          .code,
      ).toBe("not_granted");
      // Expired: still listed and connected, since the next token() mints another.
      s.clock.now = first.expiresAt! + 1;
      expect(await s.connect.listTools(alice)).toContain("service.read");
      // Nothing for a person to connect: no link from connectUrl, none in a refusal.
      await expect(s.connect.connectUrl({ connection: "service", principal: alice })).rejects.toMatchObject({
        code: "bad_request",
      });
    } finally {
      await cc.close();
    }
  });
});

describe("client credentials when the tools change", () => {
  const service = (cc: FakeProvider, scopes: string[], shared: { storage: Storage; keys: string }) =>
    setup(
      {},
      {
        storage: shared.storage,
        encryptionKeys: { current: "k1", keys: { k1: shared.keys } },
        connections: {
          service: {
            provider: "linear",
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            overrides: { ...fakeOverrides(cc), auth_mode: "OAUTH2_CC" },
          },
        },
        tools: { "service.use": { connection: "service", scopes, token: "app", capability: "svc" } },
        grants: { svc: ["user:alice"] },
      },
    );
  const use: TokenRequest = { connection: "service", principal: alice, tool: "service.use" };

  it("mints a token with a scope a tool gained, and asks once for one the provider doesn't grant", async () => {
    const cc = await startFakeProvider();
    try {
      const shared = { storage: memoryStorage(), keys: key() };
      const before = await service(cc, ["read"], shared);
      const first = await before.connect.token(use);
      await fake!.close();
      const after = await service(cc, ["read", "write"], shared);
      expect(await after.connect.listTools(alice)).toEqual(["service.use"]);
      expect((await after.connect.token(use)).token).not.toBe(first.token);
      expect(cc.calls.client_credentials).toBe(2);

      cc.quirks.grantOnly = ["read", "write"];
      await fake!.close();
      const denied = await service(cc, ["read", "write", "admin"], shared);
      for (let i = 0; i < 2; i++) {
        const refused = await refusal(denied.connect.token(use));
        expect(refused).toMatchObject({ code: "missing_scope", missingScopes: ["admin"] });
        // There is no connect flow to send an admin to.
        expect(refused.message).not.toContain("connect the shared connection");
      }
      expect(cc.calls.client_credentials).toBe(3);
      expect(await denied.connect.listTools(alice)).toEqual([]);

      // An admin allows it at the provider: the token's next renewal finds out, though this is the only tool.
      delete cc.quirks.grantOnly;
      denied.clock.now += 3_600_000;
      expect(await denied.connect.listTools(alice)).toEqual(["service.use"]);
      expect((await denied.connect.token(use)).token).toBeTruthy();
    } finally {
      await cc.close();
    }
  });
});

describe("a connection in code that changes provider", () => {
  it("never uses, refreshes or revokes a credential the earlier provider issued", async () => {
    const shared = { storage: memoryStorage(), encryptionKeys: { current: "k1", keys: { k1: key() } } };
    const before = await setup({}, shared);
    await before.consent(alice);
    await fake!.close();
    const after = await setup(
      {},
      {
        ...shared,
        connections: {
          linear: {
            provider: "notion",
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            get overrides() {
              return fakeOverrides(fake!);
            },
          },
        },
      },
    );
    const refused = await refusal(after.connect.token(search(alice)));
    expect(refused.code).toBe("reconsent_required");
    expect(refused.connectUrl).toBeDefined();
    after.clock.now += 3_600_000;
    expect((await refusal(after.connect.token(search(alice)))).code).toBe("reconsent_required");
    expect(await after.connect.listTools(alice)).toEqual([]);
    expect(fake!.calls.refresh_token).toBe(0);
    // Kept, so naming the first provider again brings it back.
    expect((await after.storage.getCredential("linear", alice))?.status).toBe("active");
    expect(await after.connect.connections.revoke("linear", alice)).toEqual({
      deleted: true,
      revokedAtProvider: false,
    });
    expect(fake!.calls.revoke).toBe(0);
  });
});

describe("configuration is checked at startup", () => {
  const base = () => ({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: { linear: { provider: "linear" } },
  });

  it("refuses a token owner other than user, bot or app", () => {
    expect(() =>
      openConnect({
        ...base(),
        tools: { t: { connection: "linear", token: "User" as "user", capability: "c" } },
      }),
    ).toThrow(/use "user", "bot" or "app"/);
    expect(() =>
      openConnect({
        ...base(),
        tools: { t: { connection: "linear", capability: "c" } as never },
      }),
    ).toThrow(/token/);
  });

  it("refuses grants and tools of the wrong shape", () => {
    expect(() => openConnect({ ...base(), grants: { c: "user:alice" as never } })).toThrow(/isn't a list/);
    expect(() =>
      openConnect({
        ...base(),
        tools: { t: { connection: "linear", token: "user", capability: "c", scopes: "read" as never } },
      }),
    ).toThrow(/scopes/);
  });

  it("refuses a connection whose auth mode has no flow here, even with no tools on it", () => {
    const refused = (connections: OpenConnectOptions["connections"]) => {
      try {
        openConnect({ ...base(), connections });
      } catch (error) {
        return error;
      }
      throw new Error("openConnect accepted the connection");
    };
    // Modes with no catalog-declared shape to run, a JWT entry with no JWT template, and APP other than GitHub's.
    const cases: OpenConnectOptions["connections"][] = [
      { aws: { provider: "aws-sigv4" } },
      { crisp: { provider: "crisp-plugin-install" } },
      { custom: { provider: "github-app-oauth" } },
      { app: { provider: "linear", overrides: { auth_mode: "APP" } } },
      { jwt: { provider: "linear", overrides: { auth_mode: "JWT" } } },
      { github: { provider: "github-app", overrides: { auth_mode: "OAUTH2" } } },
    ];
    for (const connections of cases) {
      expect(refused(connections)).toMatchObject({ name: "OpenConnectError", code: "config_error" });
    }
  });
});

describe("races and edge cases", () => {
  it("refuses, and mints nothing, when the credential is deleted while a refresh waits", async () => {
    const s = await setup({ expiresIn: 60 });
    await s.consent(alice);
    s.clock.now += 3_600_000;
    const read = s.storage.getCredential.bind(s.storage);
    let first = true;
    s.storage.getCredential = async (connection, principal) => {
      const row = await read(connection, principal);
      if (first && row) {
        first = false;
        await s.storage.deleteCredential(connection, principal);
      }
      return row;
    };
    expect((await refusal(s.connect.token(search(alice)))).code).toBe("not_connected");
    expect(fake!.calls.client_credentials).toBe(0);
    expect(fake!.calls.refresh_token).toBe(0);
    expect(await s.storage.listCredentials({})).toEqual([]);
  });

  it("checks scopes again on the row it finds under the lock", async () => {
    const s = await setup({ expiresIn: 60 });
    await s.consent(alice);
    s.clock.now += 3_600_000;
    const read = s.storage.getCredential.bind(s.storage);
    let first = true;
    s.storage.getCredential = async (connection, principal) => {
      const row = await read(connection, principal);
      if (first && row) {
        first = false;
        await s.storage.saveCredential({ ...row, scopes: ["read"] } as CredentialRow);
      }
      return row;
    };
    const r = await refusal(
      s.connect.token({ connection: "linear", principal: alice, tool: "linear.create_issue" }),
    );
    expect(r.code).toBe("missing_scope");
    expect(fake!.calls.refresh_token).toBe(0);
  });

  it("turns configuration and decrypt errors into unavailable and reports them to onError", async () => {
    const seen: Error[] = [];
    const s = await setup({}, { onError: (error) => seen.push(error) });
    await s.consent(alice);
    const [row] = await s.storage.listCredentials({ principal: alice });
    await s.storage.saveCredential({ ...row!, secret: { ...row!.secret, keyId: "k9" } });
    const r = await refusal(s.connect.token(search(alice)));
    expect(r.code).toBe("unavailable");
    expect(seen).toHaveLength(1);
    const audit = await s.connect.audit.list({ limit: 1 });
    expect(audit[0]).toMatchObject({ decision: "refused", code: "unavailable" });
  });

  it("leaves out of listTools only the tool whose row or configuration can't be read, and reports it", async () => {
    const errors: Error[] = [];
    const s = await setup(
      {},
      {
        connections: { broken: { provider: "metabase" }, open: { provider: "growthbook" } },
        tools: {
          "broken.use": { connection: "broken", token: "user", capability: "linear:read" },
          "open.use": { connection: "open", token: "user", capability: "linear:read" },
        },
        onError: (error) => errors.push(error),
      },
    );
    await s.consent(alice);
    await s.connect.engine.saveCredentials({
      connection: "open",
      principal: alice,
      credentials: { apiKey: "secret_abc" },
    });
    // An expired credential sealed with a key that was dropped.
    const row = (await s.storage.getCredential("linear", alice))!;
    await s.storage.saveCredential({ ...row, secret: { ...row.secret, keyId: "gone" }, expiresAt: 1 });
    expect(await s.connect.listTools(alice)).toEqual(["open.use"]);
    expect(errors.map((error) => error.message).join("\n")).toMatch(/hostname[\s\S]*"gone"/);

    s.storage.getCredential = async () => {
      throw new Error("storage is down");
    };
    expect((await refusal(s.connect.listTools(alice))).code).toBe("unavailable");
  });

  it("refuses requests whose tool or connection isn't a string", async () => {
    const s = await setup();
    await s.consent(alice);
    const r = await refusal(s.connect.token({ ...search(alice), tool: ["linear.search"] as never }));
    expect(r.code).toBe("not_granted");
  });

  it("passes a provider failure on as provider_error with its status", async () => {
    const s = await setup({ failRefresh: true, expiresIn: 60 });
    await s.consent(alice);
    s.clock.now += 3_600_000;
    const r = await refusal(s.connect.token(search(alice)));
    expect(r.code).toBe("provider_error");
    expect(r.providerStatus).toBe(503);
  });

  it("records the scopes asked for when a reconnect narrows them and the provider omits scope", async () => {
    const s = await setup({ omitScope: true });
    await s.consent(alice);
    expect(
      (await s.connect.token({ connection: "linear", principal: alice, tool: "linear.create_issue" })).token,
    ).toBeTruthy();
    await s.consent(alice, ["read"]);
    expect(
      (
        await refusal(
          s.connect.token({ connection: "linear", principal: alice, tool: "linear.create_issue" }),
        )
      ).code,
    ).toBe("missing_scope");
  });

  it("leaves out of listTools an expired credential with no refresh token, and uses one until it expires", async () => {
    const s = await setup();
    await s.consent(alice);
    const [row] = await s.storage.listCredentials({ principal: alice });
    const secret = s.connect.engine.sealSecret("linear", alice, { accessToken: "plain-access" });
    await s.storage.saveCredential({ ...row!, secret, expiresAt: s.clock.now + 1000 });
    expect((await s.connect.token(search(alice))).token).toBe("plain-access");
    expect(await s.connect.listTools(alice)).toEqual(["linear.create_issue", "linear.search"]);
    s.clock.now += 2000;
    expect(await s.connect.listTools(alice)).toEqual([]);
    expect((await refusal(s.connect.token(search(alice)))).code).toBe("reconsent_required");
  });
});
