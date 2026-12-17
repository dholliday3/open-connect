import { CLIENT_ID, type FakeProvider, type Quirks, startFakeProvider } from "@open-connect/fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { OpenConnectOptions, Principal, TokenRequest } from "../src/types.js";
import { alice, bob, fakeOverrides, key } from "./helpers.js";

const dwight: Principal = { type: "agent", id: "dwight" };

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
  consent(principal: Principal): Promise<void>;
}

async function setup(quirks: Partial<Quirks> = {}, extra: Partial<OpenConnectOptions> = {}): Promise<Setup> {
  fake = await startFakeProvider(quirks);
  const provider = fake;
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
    },
    tools: {
      "linear.search": { connection: "linear", scopes: ["read"], token: "user", capability: "linear:read" },
      "linear.create_issue": {
        connection: "linear",
        scopes: ["read", "write"],
        token: "user",
        capability: "linear:write",
      },
    },
    grants: { "linear:read": ["user:alice", "user:bob", "group:support"], "linear:write": ["user:alice"] },
    groups: (principal) => (principal.id === "dwight" ? ["support"] : []),
    now: () => new Date(clock.now),
    ...extra,
  });
  return {
    connect,
    storage,
    clock,
    async consent(principal) {
      const link = await connect.connectUrl({ connection: "linear", principal });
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
    expect(fake!.calls.refresh_token).toBe(0);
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
    const r = await refusal(s.connect.token(search(bob)));
    expect(r.code).toBe("not_connected");
    const mine = await s.connect.token(search(alice));
    await s.consent(bob);
    const theirs = await s.connect.token(search(bob));
    expect(theirs.token).not.toBe(mine.token);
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
    expect((await refusal(s.connect.token(search(dwight)))).code).toBe("unavailable");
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
    await s.consent(dwight);
    expect((await s.connect.token(search(dwight))).token).toBeTruthy();
    expect((await refusal(s.connect.token({ ...search(dwight), tool: "linear.create_issue" }))).code).toBe(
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
    const ok = await s.connect.token({ ...search(alice), caller: "svc:dwight" });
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
        caller: "svc:dwight",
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
    await s.connect.connections.revoke("linear", alice);
    expect((await refusal(s.connect.token(search(alice)))).code).toBe("not_connected");
  });
});
