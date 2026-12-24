import { describe, expect, it } from "vitest";
import { catalog, type ProviderSpec } from "../src/catalog.js";
import { misplacedKeyProblem, sendAsOf } from "../src/key-placement.js";
import type { ConnectionDefinition } from "../src/types.js";
import { root, setup } from "./connector-helpers.js";
import { alice } from "./helpers.js";

const KEY = "PLANTEDkey0123456789";

const start = (keyed: ConnectionDefinition) =>
  setup({
    connections: { keyed },
    tools: { "keyed.use": { connection: "keyed", token: "user", capability: "keyed" } },
    grants: { keyed: ["user:alice"], "open-connect:admin": ["user:root"] },
  });

describe("keys the catalog puts outside a header", () => {
  it("refuses them at startup, whatever the auth mode, naming the field", () => {
    for (const [provider, field] of [
      ["canny", "proxy.query.apiKey"],
      ["giphy", "proxy.query.api_key"],
      ["tomtom", "proxy.query.key"],
      ["opencage", "proxy.query.key"],
      ["graphhopper", "proxy.query.key"],
      ["fraudlabs-pro", "proxy.query.key"],
      ["mailboxvalidator", "proxy.query.key"],
      ["rawg-video-games-database", "proxy.query.key"],
      ["webscraping-ai", "proxy.query.api_key"],
      ["classmarker", "proxy.query."],
      ["shopvox", "proxy.query."],
      ["adyntel", "proxy.body.api_key"],
      ["kraken-io", "proxy.body.auth.api_key"],
    ] as const) {
      expect(() => start({ provider }), provider).toThrow(field);
      expect(() => start({ provider }), provider).toThrow(/headers only/);
    }
  });

  it("refuses a self-serve connector for one, so nobody pastes a key that can't work", async () => {
    const s = setup();
    const save = s.connect.admin.saveConnector(
      {
        slug: "maps",
        name: "Maps",
        protocol: "openapi",
        provider: "tomtom",
        specUrl: "https://example.com/openapi.json",
        authMode: "user",
        allowedGroups: ["support"],
      },
      root,
    );
    await expect(save).rejects.toMatchObject({ code: "bad_request" });
    await expect(save).rejects.toThrow(/proxy\.query\.key .*A connector can't use this provider/);
    expect((await s.connect.admin.listConnectors()).connectors).toEqual([]);
  });

  it("ignores a stored connector for one, saying why, rather than handing out an empty credential", async () => {
    const s = setup();
    const input = {
      slug: "notes",
      name: "Notes",
      protocol: "openapi" as const,
      provider: "sybill",
      specUrl: "https://example.com/openapi.json",
      authMode: "user" as const,
      allowedGroups: ["support"],
    };
    await s.connect.admin.saveConnector(input, root);
    const row = (await s.storage.getDefinition("notes"))!;
    await s.storage.saveDefinition({ ...row, provider: "tomtom" });
    expect((await s.connect.admin.listConnectors()).connectors).toMatchObject([
      { active: false, problem: expect.stringMatching(/proxy\.query\.key/) },
    ]);
    await expect(
      s.connect.token({ connection: "notes", tool: "notes", principal: alice }),
    ).rejects.toMatchObject({ code: "not_granted" });
  });

  it("lets a connection in code take the key and place it itself, once it says so", async () => {
    const s = start({ provider: "tomtom", overrides: { proxy: { query: {} } } });
    await s.connect.engine.saveCredentials({
      connection: "keyed",
      principal: alice,
      credentials: { apiKey: KEY },
    });
    const result = await s.connect.token({ connection: "keyed", tool: "keyed.use", principal: alice });
    expect(result).toMatchObject({ token: KEY, headers: {}, baseUrl: "https://api.tomtom.com" });
  });

  it("keeps providers that also take the key in a header, and queries that hold no key", () => {
    for (const name of ["quickbase", "scrapfly", "addressfinder", "haus", "judgeme", "litmos", "minimax"]) {
      expect(misplacedKeyProblem(catalog.spec(name)!), name).toBeUndefined();
    }
  });

  it("leaves no API-key or basic entry whose key is only in a URL or body", () => {
    const left = catalog.names().filter((name) => {
      const spec = catalog.spec(name)!;
      if (spec.auth_mode !== "API_KEY" && spec.auth_mode !== "BASIC") return false;
      if (misplacedKeyProblem(spec)) return false;
      const outside = JSON.stringify([spec.proxy?.query ?? {}, spec.proxy?.body ?? {}]);
      const inHeader = JSON.stringify(spec.proxy?.headers ?? {});
      return /\$\{(apiKey|credentials\.)/.test(outside) && !/\$\{(apiKey|credentials\.)/.test(inHeader);
    });
    expect(left).toEqual([]);
  });
});

describe("sendAsOf", () => {
  const spec = (headers: Record<string, string>, auth_mode: ProviderSpec["auth_mode"] = "API_KEY") =>
    sendAsOf({ display_name: "X", auth_mode, proxy: { headers } });

  it("says how a request carries the credential", () => {
    expect(spec({ authorization: "Bearer ${apiKey}", accept: "a/b" })).toBe("bearer");
    expect(spec({ "x-api-key": "${apiKey}" })).toBe("headers");
    expect(spec({ authorization: "Token ${apiKey}" })).toBe("authorization");
    expect(spec({ authorization: "Bearer ${apiKey}", "x-app": "${credentials.app}" })).toBe("authorization");
    expect(spec({ "x-region": "${connectionConfig.region}" }, "OAUTH2")).toBe("bearer");
    expect(spec({}, "BASIC")).toBe("authorization");
    expect(spec({ accept: "a/b" }, "NONE")).toBe("none");
  });
});
