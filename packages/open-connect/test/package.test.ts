import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { type FakeProvider, startFakeProvider } from "@dholliday3/open-connect-fake-provider";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));

let fake: FakeProvider;
beforeEach(async () => {
  fake = await startFakeProvider();
});
afterEach(async () => {
  await fake.close();
});

describe("the open-connect package", () => {
  it("builds every subpath's dist file from a source file of the same name", () => {
    const pkg = JSON.parse(readFileSync(`${root}/package.json`, "utf8"));
    for (const [subpath, target] of Object.entries<Record<string, string>>(pkg.exports)) {
      if (subpath === "./_internal/*") continue;
      const name = subpath === "." ? "index" : subpath.slice(2);
      expect(target).toEqual({
        "open-connect-source": `./src/${name}.ts`,
        types: `./dist/${name}.d.ts`,
        default: `./dist/${name}.js`,
      });
      expect(existsSync(`${root}/src/${name}.ts`)).toBe(true);
    }
    expect(Object.keys(pkg.exports)).toEqual([".", "./postgres", "./client", "./_internal/*"]);
    expect(pkg.exports["./_internal/*"]).toBe("./dist/_internal/*");
    expect(pkg.bin).toEqual({ "open-connect": "./dist/bin.js" });
  });

  it("serves the README's imports from one package, and hands out a saved API key", async () => {
    const { openConnect, memoryStorage, isRefusal, Refusal } = await import("@dholliday3/open-connect");
    const { postgresStorage, migrate, DEFAULT_SCHEMA } = await import("@dholliday3/open-connect/postgres");
    const { createClient } = await import("@dholliday3/open-connect/client");
    for (const fn of [openConnect, memoryStorage, postgresStorage, migrate, createClient]) {
      expect(fn).toBeTypeOf("function");
    }
    expect(DEFAULT_SCHEMA).toBe("open_connect");

    const alice = { type: "user", id: "alice" } as const;
    fake.apiKeys.add("sk_live_abc");
    const connect = openConnect({
      storage: memoryStorage(),
      encryptionKeys: { current: "k1", keys: { k1: randomBytes(32).toString("base64") } },
      baseUrl: "https://app.example.com/connect",
      connections: { sybill: { provider: "sybill", overrides: { proxy: { base_url: fake.url } } } },
      tools: { "sybill.read": { connection: "sybill", token: "user", capability: "read" } },
      grants: { read: ["user:alice"] },
    });
    await connect.engine.saveCredentials({
      connection: "sybill",
      principal: alice,
      credentials: { apiKey: "sk_live_abc" },
    });
    const result = await connect.token({ connection: "sybill", principal: alice, tool: "sybill.read" });
    const echo = await fetch(`${result.baseUrl}/api/echo`, { headers: result.headers });
    expect({ status: echo.status, body: await echo.json() }).toEqual({
      status: 200,
      body: { ok: true, via: "bearer" },
    });

    // The client's refusals are the same Refusal class the main entry exports.
    const client = createClient({
      url: "http://127.0.0.1:1",
      token: "oc_test",
      fetch: () => Promise.reject(new Error("down")),
    });
    const refused = await client
      .token({ connection: "sybill", principal: alice, tool: "sybill.read" })
      .catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect(isRefusal(refused) && refused.code).toBe("unavailable");
  });
});
