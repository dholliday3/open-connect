import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeProvider,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage } from "../src/storage.js";
import { APP_PRINCIPAL, type ConnectionDefinition, type ToolDefinition } from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

let fake: FakeProvider;
beforeEach(async () => {
  // Ramp's entry sends no PKCE (its guide doesn't confirm PKCE for an app with a secret).
  fake = await startFakeProvider({ clientAuth: "basic", pkce: false });
});
afterEach(async () => {
  await fake.close();
});

function make(
  connections: Record<string, ConnectionDefinition>,
  tools: Record<string, ToolDefinition> = {},
): OpenConnect {
  return openConnect({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections,
    tools: {
      ...Object.fromEntries(
        Object.keys(connections).map((name) => [
          `${name}.read`,
          { connection: name, token: "user", capability: "read" },
        ]),
      ),
      ...tools,
    },
    grants: { read: ["user:alice", "user:bob"], admin: ["user:alice"] },
    // These entries name real APIs; key-check.test.ts covers the check, against a local one.
    checkKeys: false,
  });
}

/** Calls the fake provider's key-checking API with what token() returned. */
async function echo(baseUrl: string | undefined, headers: Record<string, string>) {
  const response = await fetch(`${baseUrl}/api/echo`, { headers });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

async function refusalOf(promise: Promise<unknown>): Promise<Refusal> {
  const error = await promise.catch((e: unknown) => e);
  if (!(error instanceof Refusal)) throw new Error(`expected a refusal, got ${String(error)}`);
  return error;
}

describe("API-key providers: refusals", () => {
  it("never returns one principal's key to another", async () => {
    const connect = make({ sybill: { provider: "sybill" } });
    await connect.engine.saveCredentials({
      connection: "sybill",
      principal: alice,
      credentials: { apiKey: "sk_live_alice" },
    });
    const refused = await refusalOf(
      connect.token({ connection: "sybill", principal: bob, tool: "sybill.read" }),
    );
    expect(refused.code).toBe("not_connected");
  });

  it("refuses a key the provider's pattern rejects without repeating it, and never lists a key", async () => {
    const connect = make({
      metabase: { provider: "metabase", connectionConfig: { hostname: "metabase.acme.com" } },
    });
    const bad = await connect.engine
      .saveCredentials({ connection: "metabase", principal: alice, credentials: { apiKey: "secret-not-mb" } })
      .catch((e: unknown) => e);
    expect(bad).toBeInstanceOf(OpenConnectError);
    expect((bad as Error).message).not.toContain("secret-not-mb");
    await connect.engine.saveCredentials({
      connection: "metabase",
      principal: alice,
      credentials: { apiKey: "mb_SeCrEt123=" },
    });
    const seen = JSON.stringify([
      await connect.connections.list({}),
      await connect.audit.list({ limit: 10 }),
    ]);
    expect(seen).not.toContain("mb_SeCrEt123");
  });

  it("fails closed when a self-hosted host is missing", async () => {
    const connect = make({ metabase: { provider: "metabase" } });
    await expect(connect.connectUrl({ connection: "metabase", principal: alice })).rejects.toThrow(
      /connectionConfig\.hostname/,
    );
    const refused = await refusalOf(
      connect.token({ connection: "metabase", principal: alice, tool: "metabase.read" }),
    );
    expect(refused.code).toBe("unavailable");
  });

  it("refuses a self-hosted host that isn't https", async () => {
    const connect = make({
      metabase: { provider: "metabase", connectionConfig: { hostname: "http://metabase.internal" } },
      posthog: {
        provider: "posthog",
        connectionConfig: { subdomain: "us" },
        overrides: { proxy: { base_url: "http://posthog.internal" } },
      },
    });
    await expect(connect.connectUrl({ connection: "metabase", principal: alice })).rejects.toThrow(
      /host name/,
    );
    await expect(connect.connectUrl({ connection: "posthog", principal: alice })).rejects.toThrow(
      /must be an https URL/,
    );
  });
});

describe("API-key providers: keys reach the provider", () => {
  it("PostHog Cloud and self-hosted: a Bearer key on the configured host", async () => {
    fake.apiKeys.add("phx_abc123");
    const connect = make({
      posthog: { provider: "posthog", connectionConfig: { subdomain: "eu" } },
      selfhosted: {
        provider: "posthog",
        connectionConfig: { subdomain: "us" },
        overrides: { proxy: { base_url: fake.url } },
      },
    });
    for (const connection of ["posthog", "selfhosted"]) {
      await connect.engine.saveCredentials({
        connection,
        principal: alice,
        credentials: { apiKey: "phx_abc123" },
      });
    }
    const cloud = await connect.token({ connection: "posthog", principal: alice, tool: "posthog.read" });
    expect(cloud.baseUrl).toBe("https://eu.posthog.com");
    const own = await connect.token({ connection: "selfhosted", principal: alice, tool: "selfhosted.read" });
    expect(await echo(own.baseUrl, own.headers)).toEqual({ status: 200, body: { ok: true, via: "bearer" } });
  });

  it("Metabase: the key in x-api-key, base URL from the hostname", async () => {
    fake.apiKeys.add("mb_abc=");
    const connect = make({
      metabase: { provider: "metabase", connectionConfig: { hostname: "metabase.acme.com" } },
      local: {
        provider: "metabase",
        connectionConfig: { hostname: "x" },
        overrides: { proxy: { base_url: fake.url } },
      },
    });
    for (const connection of ["metabase", "local"]) {
      await connect.engine.saveCredentials({
        connection,
        principal: alice,
        credentials: { apiKey: "mb_abc=" },
      });
    }
    expect(
      (await connect.token({ connection: "metabase", principal: alice, tool: "metabase.read" })).baseUrl,
    ).toBe("https://metabase.acme.com");
    const local = await connect.token({ connection: "local", principal: alice, tool: "local.read" });
    expect(local.headers["x-api-key"]).toBe("mb_abc=");
    expect(await echo(local.baseUrl, local.headers)).toEqual({
      status: 200,
      body: { ok: true, via: "x-api-key" },
    });
  });

  it("ClickHouse Cloud: key id and secret as basic auth, set once for the app", async () => {
    fake.apiKeys.add("KEYID1:SECRET1");
    const connect = make(
      { clickhouse: { provider: "clickhouse", overrides: { proxy: { base_url: fake.url } } } },
      { "clickhouse.admin": { connection: "clickhouse", token: "app", capability: "admin" } },
    );
    const link = await connect.connectUrl({ connection: "clickhouse", principal: APP_PRINCIPAL });
    const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "form") throw new Error("expected a form");
    expect(begun.fields.map((f) => [f.name, f.title, f.secret])).toEqual([
      ["username", "Key ID", false],
      ["password", "Key Secret", true],
    ]);
    await connect.engine.submitForm(begun.formToken, { username: "KEYID1", password: "SECRET1" });
    const result = await connect.token({
      connection: "clickhouse",
      principal: alice,
      tool: "clickhouse.admin",
    });
    expect(await echo(result.baseUrl, result.headers)).toEqual({
      status: 200,
      body: { ok: true, via: "basic" },
    });
    const refused = await refusalOf(
      connect.token({ connection: "clickhouse", principal: bob, tool: "clickhouse.admin" }),
    );
    expect(refused.code).toBe("not_granted");
  });

  it("GrowthBook (not in the catalog): Cloud by default, a self-hosted API host when set", async () => {
    fake.apiKeys.add("secret_abc");
    const connect = make({
      growthbook: { provider: "growthbook" },
      ownhost: { provider: "growthbook", connectionConfig: { apiHost: "growthbook-api.acme.com" } },
      local: { provider: "growthbook", overrides: { proxy: { base_url: fake.url } } },
    });
    for (const connection of ["growthbook", "ownhost", "local"]) {
      await connect.engine.saveCredentials({
        connection,
        principal: alice,
        credentials: { apiKey: "secret_abc" },
      });
    }
    const tokenFor = (connection: string) =>
      connect.token({ connection, principal: alice, tool: `${connection}.read` });
    expect((await tokenFor("growthbook")).baseUrl).toBe("https://api.growthbook.io/api");
    expect((await tokenFor("ownhost")).baseUrl).toBe("https://growthbook-api.acme.com/api");
    const local = await tokenFor("local");
    expect(await echo(local.baseUrl, local.headers)).toEqual({
      status: 200,
      body: { ok: true, via: "bearer" },
    });
  });

  it("Sybill (not in the catalog): an sk_live_ key as a Bearer token", async () => {
    fake.apiKeys.add("sk_live_abc");
    const connect = make({ sybill: { provider: "sybill", overrides: { proxy: { base_url: fake.url } } } });
    await expect(
      connect.engine.saveCredentials({
        connection: "sybill",
        principal: alice,
        credentials: { apiKey: "sk_test_x" },
      }),
    ).rejects.toThrow(/doesn't look right/);
    await connect.engine.saveCredentials({
      connection: "sybill",
      principal: alice,
      credentials: { apiKey: "sk_live_abc" },
    });
    const result = await connect.token({ connection: "sybill", principal: alice, tool: "sybill.read" });
    expect(await echo(result.baseUrl, result.headers)).toEqual({
      status: 200,
      body: { ok: true, via: "bearer" },
    });
  });
});

describe("Ramp", () => {
  it("connects with the catalog's client authentication in a Basic header", async () => {
    const connect = make({
      ramp: {
        provider: "ramp",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        overrides: { authorization_url: `${fake.url}/authorize`, token_url: `${fake.url}/token` },
      },
    });
    const link = await connect.connectUrl({ connection: "ramp", principal: alice });
    const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(await fake.approve(begun.url));
    await connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const result = await connect.token({ connection: "ramp", principal: alice, tool: "ramp.read" });
    expect(fake.accessTokens.has(result.token)).toBe(true);
    expect(result.baseUrl).toBe("https://api.ramp.com");
  });
});
