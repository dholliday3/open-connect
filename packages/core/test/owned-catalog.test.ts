import { readFileSync } from "node:fs";
import { getProvider } from "@nangohq/providers";
import { describe, expect, it } from "vitest";
import { createCatalog, type ProviderSpec, SUPPORTED_AUTH_MODES } from "../src/catalog.js";
import { OpenConnectError } from "../src/errors.js";
import { providersMarkdown } from "../src/providers/catalog/doc.js";
import { GROUPS, OWNED_PROVIDERS } from "../src/providers/catalog/index.js";
import { root, setup } from "./connector-helpers.js";

const entries = Object.entries(OWNED_PROVIDERS);
const URL_FIELDS = ["authorization_url", "token_url", "refresh_url", "revoke_url", "mcp_server_url"] as const;

/** Every `${…}` in a template must be one the loader fills. */
function unfillable(spec: ProviderSpec, template: string, allowed: string[]): string[] {
  const bad: string[] = [];
  for (const [, name] of template.matchAll(/\$\{([^}]*)\}/g)) {
    if (name === undefined) continue;
    const key = name.startsWith("connectionConfig.") ? name.slice("connectionConfig.".length) : undefined;
    if (key !== undefined ? !Object.hasOwn(spec.connection_config ?? {}, key) : !allowed.includes(name))
      bad.push(name);
  }
  return bad;
}

describe("open-connect's own catalog: every entry", () => {
  it("is listed in docs/providers.md as generated (run pnpm providers-doc)", () => {
    const doc = readFileSync(new URL("../../../docs/providers.md", import.meta.url), "utf8");
    expect(doc).toBe(providersMarkdown(OWNED_PROVIDERS));
  });

  it("has a slug used once across the groups", () => {
    const slugs = GROUPS.flatMap((group) => Object.keys(group));
    expect(slugs.length).toBe(new Set(slugs).size);
    for (const slug of slugs) expect(slug).toMatch(/^[a-z0-9][a-z0-9-]*$/);
  });

  it.each(entries)(
    "%s: sources, https URLs, the fields its auth mode needs, fillable templates",
    (slug, entry) => {
      const { spec } = entry;
      expect(entry.source.length, slug).toBeGreaterThan(0);
      for (const url of entry.source) expect(url, slug).toMatch(/^https:\/\/[^/\s]+/);
      if (!entry.verified) expect(entry.note, `${slug} is unverified without a note`).toBeTruthy();
      expect(SUPPORTED_AUTH_MODES).toContain(spec.auth_mode);
      expect(spec.display_name).toBeTruthy();

      const urls: string[] = [];
      for (const field of URL_FIELDS) if (typeof spec[field] === "string") urls.push(spec[field]);
      if (spec.proxy?.base_url) urls.push(spec.proxy.base_url);
      for (const url of urls) {
        for (const alternative of url.split(" || ")) {
          expect(alternative, slug).toMatch(/^(https:\/\/|\$\{connectionConfig\.[A-Za-z0-9_.-]+\})/);
          expect(unfillable(spec, alternative, []), slug).toEqual([]);
        }
      }
      for (const value of Object.values(spec.authorization_params ?? {}))
        expect(unfillable(spec, value, ["random"]), slug).toEqual([]);
      for (const value of Object.values(spec.proxy?.headers ?? {}))
        expect(
          unfillable(spec, value, [
            "apiKey",
            "accessToken",
            ...Object.keys(spec.credentials ?? {}).map((k) => `credentials.${k}`),
          ]),
          slug,
        ).toEqual([]);

      switch (spec.auth_mode) {
        case "OAUTH2":
          expect(spec.authorization_url, slug).toBeTruthy();
          expect(spec.token_url, slug).toBeTruthy();
          break;
        case "OAUTH2_CC":
          expect(spec.token_url, slug).toBeTruthy();
          break;
        case "MCP_OAUTH2":
        case "MCP_OAUTH2_GENERIC":
          expect(spec.mcp_server_url, slug).toBeTruthy();
          break;
        case "API_KEY":
          expect(spec.credentials?.apiKey, slug).toBeTruthy();
          expect(spec.proxy?.base_url, slug).toBeTruthy();
          break;
        case "BASIC":
          expect(spec.credentials?.username ?? spec.credentials?.password, slug).toBeTruthy();
          expect(spec.proxy?.base_url, slug).toBeTruthy();
          break;
        default:
          expect(spec.proxy?.base_url, slug).toBeTruthy();
      }
      // An entry that needs no connection settings resolves as is: no required field, and every URL has
      // an alternative that needs no setting (a value learned per credential doesn't count).
      const required = Object.values(spec.connection_config ?? {}).filter((f) => !f.optional && !f.automated);
      const learned = new Set([
        ...(spec.token_response_metadata ?? []),
        ...Object.entries(spec.connection_config ?? {})
          .filter(([, field]) => field.automated)
          .map(([key]) => key),
      ]);
      const needsSetting = (alternative: string) =>
        [...alternative.matchAll(/\$\{connectionConfig\.([^}]+)\}/g)].some(([, key]) => !learned.has(key!));
      const oneOfRequired = urls.some((url) => url.split(" || ").every(needsSetting));
      if (required.length === 0 && !oneOfRequired)
        expect(createCatalog({ nangoFallback: false }).get(slug).source).toBe("open-connect");
    },
  );
});

describe("the two catalogs", () => {
  it("uses our entry where both have one, and never mixes in Nango's fields", () => {
    expect(getProvider("posthog")).toBeTruthy();
    const posthog = createCatalog().get("posthog", { connectionConfig: { subdomain: "eu" } });
    expect(posthog.source).toBe("open-connect");
    expect(posthog.connection_config?.subdomain?.enum).toEqual(
      OWNED_PROVIDERS.posthog?.spec.connection_config?.subdomain?.enum,
    );
    expect(Object.keys(posthog).sort()).toEqual(
      [...Object.keys(OWNED_PROVIDERS.posthog!.spec), "name", "source"].sort(),
    );
  });

  it("falls back to Nango's catalog by default, and refuses a Nango-only provider when the fallback is off", () => {
    expect(OWNED_PROVIDERS.metabase).toBeUndefined();
    expect(
      createCatalog().get("metabase", { connectionConfig: { hostname: "metabase.acme.com" } }).source,
    ).toBe("nango");
    const off = createCatalog({ nangoFallback: false });
    expect(off.authMode("metabase")).toBeUndefined();
    expect(off.source("metabase")).toBeUndefined();
    let error: unknown;
    try {
      off.get("metabase", { connectionConfig: { hostname: "metabase.acme.com" } });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("config_error");
    expect((error as Error).message).toMatch(/only in Nango's catalog, and catalog\.nangoFallback is off/);
    expect(off.get("linear").source).toBe("open-connect");
  });

  it("refuses a Nango-only connection at startup when the operator turned the fallback off", () => {
    expect(() =>
      setup({
        catalog: { nangoFallback: false },
        connections: {
          metabase: { provider: "metabase", connectionConfig: { hostname: "metabase.acme.com" } },
        },
      }),
    ).toThrow(/catalog\.nangoFallback is off/);
    expect(() =>
      setup({
        connections: {
          metabase: { provider: "metabase", connectionConfig: { hostname: "metabase.acme.com" } },
        },
      }),
    ).not.toThrow();
  });

  it("says which catalog a connector's provider came from in admin reads", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      { slug: "notes", name: "Notes", protocol: "mcp", provider: "linear-mcp", authMode: "user" },
      root,
    );
    await s.connect.admin.saveConnector(
      { slug: "plain", name: "Plain", protocol: "mcp", url: "https://mcp.example.com/mcp", authMode: "user" },
      root,
    );
    const { connectors } = await s.connect.admin.listConnectors();
    expect(Object.fromEntries(connectors.map((c) => [c.slug, c.providerSource]))).toEqual({
      notes: "open-connect",
      plain: undefined,
    });
    expect((await s.connect.admin.getConnector("notes"))?.providerSource).toBe("open-connect");
  });
});
