import { describe, expect, it } from "vitest";
import { createCatalog } from "../src/catalog.js";
import { createEngine } from "../src/engine.js";
import { OpenConnectError } from "../src/errors.js";
import { OWNED_PROVIDERS, PKCE_CONFIRMED } from "../src/providers/catalog/index.js";
import { memoryStorage } from "../src/storage.js";
import { key } from "./helpers.js";

const owned = createCatalog({ nangoFallback: false });

function configError(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("config_error");
    return (error as Error).message;
  }
  throw new Error("expected a config_error");
}

describe("connectionConfig keys an entry doesn't take", () => {
  it("refuses an unknown key, naming the keys the entry takes", () => {
    const message = configError(() =>
      owned.get("posthog", { connectionConfig: { subdomain: "us", subdomian: "eu" } }),
    );
    expect(message).toMatch(/doesn't take connectionConfig "subdomian"/);
    expect(message).toMatch(/It takes: subdomain\./);
  });

  it("refuses any key on an entry that takes none", () => {
    expect(configError(() => owned.get("linear", { connectionConfig: { region: "eu" } }))).toMatch(
      /It takes no connectionConfig\./,
    );
  });

  it("refuses the same key from checkConfigKeys, without filling anything", () => {
    expect(configError(() => owned.checkConfigKeys("sentry", { host: "sentry.io" }))).toMatch(
      /It takes: hostname\./,
    );
    expect(owned.checkConfigKeys("sentry", { hostname: "de.sentry.io" })).toBeUndefined();
  });

  it("refuses a connection in code with an unknown key, at startup", () => {
    const message = configError(() =>
      createEngine({
        storage: memoryStorage(),
        encryptionKeys: { current: "k1", keys: { k1: key() } },
        baseUrl: "https://app.example.com/connect",
        connections: {
          mc: { provider: "mailchimp", clientId: "x", connectionConfig: { datacenter: "us6" } },
        },
      }),
    );
    expect(message).toMatch(
      /Connection "mc": Provider "mailchimp" doesn't take connectionConfig "datacenter"/,
    );
    expect(message).toMatch(/It takes: dc\./);
  });

  it("accepts a key an override's template reads", () => {
    const resolved = owned.get("linear", {
      connectionConfig: { tenant: "acme" },
      overrides: { proxy: { base_url: "https://${connectionConfig.tenant}.example.com" } },
    });
    expect(resolved.proxy?.base_url).toBe("https://acme.example.com");
  });
});

describe("owned entries the review corrected", () => {
  it("gong-oauth sends client credentials with Basic auth and no PKCE", () => {
    expect(owned.get("gong-oauth")).toMatchObject({ token_request_auth_method: "basic", disable_pkce: true });
  });

  it("shopify asks for expiring offline tokens", () => {
    expect(owned.get("shopify", { connectionConfig: { subdomain: "shop" } }).token_params).toMatchObject({
      expiring: "1",
    });
  });

  it("notion pins Notion-Version, and an operator can choose another", () => {
    expect(owned.get("notion").proxy?.headers?.["notion-version"]).toBe(
      "${connectionConfig.notion_version} || 2022-06-28",
    );
    expect(() => owned.get("notion", { connectionConfig: { notion_version: "2026-03-11" } })).not.toThrow();
    expect(() => owned.get("notion", { connectionConfig: { notion_version: "latest" } })).toThrow(
      /notion_version/,
    );
  });

  it("zendesk asks for expiring tokens on the code exchange and refresh", () => {
    const zendesk = owned.get("zendesk", { connectionConfig: { subdomain: "acme" } });
    expect(zendesk.token_params).toMatchObject({ expires_in: "1800" });
    expect(zendesk.refresh_params).toMatchObject({ expires_in: "1800" });
  });

  it("no Google user-OAuth entry revokes by default", () => {
    for (const [slug, entry] of Object.entries(OWNED_PROVIDERS)) {
      if (!slug.startsWith("google") || entry.spec.auth_mode !== "OAUTH2") continue;
      expect(entry.spec.revoke_url, slug).toBeUndefined();
    }
    const optedIn = owned.get("google-drive", {
      overrides: { revoke_url: "https://oauth2.googleapis.com/revoke" },
    });
    expect(optedIn.revoke_url).toBe("https://oauth2.googleapis.com/revoke");
  });

  it("quickbooks has no revoke URL: Intuit's revoke takes a JSON body", () => {
    expect(OWNED_PROVIDERS.quickbooks?.spec.revoke_url).toBeUndefined();
  });

  it("turns PKCE off on every OAuth 2 entry whose provider doesn't confirm it for a confidential client", () => {
    expect(owned.get("slack").disable_pkce).toBe(true);
    for (const slug of ["linkedin", "typeform", "pipedrive", "squareup"]) {
      expect(OWNED_PROVIDERS[slug]?.spec.disable_pkce, slug).toBe(true);
    }
    for (const slug of Object.keys(PKCE_CONFIRMED)) {
      expect(OWNED_PROVIDERS[slug]?.spec.disable_pkce, slug).toBeUndefined();
    }
    expect(OWNED_PROVIDERS.microsoft?.spec.disable_pkce).toBeUndefined();
  });

  it("asks for the refresh scope close, salesforce and xero need", () => {
    expect(owned.get("close").default_scopes).toContain("offline_access");
    expect(owned.get("salesforce").default_scopes).toContain("offline_access");
    expect(owned.get("xero").default_scopes).toEqual(expect.arrayContaining(["offline_access", "openid"]));
  });

  it("keeps Nango's hosts and path depth where existing connections rely on them", () => {
    expect(owned.get("zoom").proxy?.base_url).toBe("https://api.zoom.us/v2");
    expect(owned.get("bamboohr", { connectionConfig: { subdomain: "acme" } }).proxy?.base_url).toBe(
      "https://api.bamboohr.com/api/gateway.php/acme",
    );
    expect(owned.get("one-drive-personal").proxy?.base_url).toBe("https://api.onedrive.com");
    expect(
      owned.get("supabase", { connectionConfig: { projectUrl: "abc.supabase.co" } }).proxy?.base_url,
    ).toBe("https://abc.supabase.co");
    expect(owned.get("supabase-management").proxy?.base_url).toBe("https://api.supabase.com");
    expect(owned.get("mercury-api-key").proxy?.base_url).toBe("https://api.mercury.com");
  });

  it("defers a base URL learned per credential, and falls back where the entry has one", () => {
    const salesforce = owned.get("salesforce");
    expect(salesforce.proxy?.base_url).toBeUndefined();
    expect(
      owned.fillDeferred(salesforce, "proxy.base_url", { instance_url: "https://acme.my.salesforce.com" }),
    ).toBe("https://acme.my.salesforce.com");
    const mailchimp = owned.get("mailchimp");
    expect(mailchimp.proxy?.base_url).toBeUndefined();
    expect(owned.fillDeferred(mailchimp, "proxy.base_url", {})).toBe("https://api.mailchimp.com");
    expect(owned.get("mailchimp", { connectionConfig: { dc: "us6" } }).proxy?.base_url).toBe(
      "https://us6.api.mailchimp.com",
    );
  });

  it("scopes the Supabase MCP servers to a project when given one", () => {
    for (const slug of ["supabase-mcp", "supabase-mcp-oauth"]) {
      expect(owned.get(slug).mcp_server_url, slug).toBe("https://mcp.supabase.com/mcp");
      expect(owned.get(slug, { connectionConfig: { projectRef: "abcdefghij" } }).mcp_server_url, slug).toBe(
        "https://mcp.supabase.com/mcp?project_ref=abcdefghij",
      );
    }
  });

  it("keeps cloudflare-mcp generic and adds Cloudflare's hosted API server under its own name", () => {
    expect(
      owned.get("cloudflare-mcp", { connectionConfig: { mcp_server_url: "https://w.example.com/mcp" } }),
    ).toMatchObject({ auth_mode: "MCP_OAUTH2_GENERIC", mcp_server_url: "https://w.example.com/mcp" });
    expect(owned.get("cloudflare-api-mcp")).toMatchObject({
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.cloudflare.com/mcp",
    });
    expect(owned.get("netlify-mcp").mcp_server_url).toBe("https://mcp.netlify.com/mcp");
  });

  it("keeps render-mcp and supabase-mcp on an access token, with OAuth under -oauth names", () => {
    expect(owned.get("render-mcp").auth_mode).toBe("API_KEY");
    expect(owned.get("supabase-mcp").auth_mode).toBe("API_KEY");
    expect(owned.get("render-mcp-oauth").auth_mode).toBe("MCP_OAUTH2");
    expect(owned.get("supabase-mcp-oauth").auth_mode).toBe("MCP_OAUTH2");
  });

  it("accepts PostHog's ingestion hosts", () => {
    expect(owned.get("posthog", { connectionConfig: { subdomain: "eu.i" } }).proxy?.base_url).toBe(
      "https://eu.i.posthog.com",
    );
  });

  it("sends the version headers callers relied on, each overridable where the provider versions by date", () => {
    expect(owned.get("klaviyo-oauth").proxy?.headers?.revision).toBeDefined();
    expect(owned.get("productboard").proxy?.headers?.["x-version"]).toBe("1");
    expect(owned.get("github-pat").proxy?.headers?.["x-github-api-version"]).toBe(
      "${connectionConfig.version} || 2022-11-28",
    );
    expect(Object.keys(owned.get("postmark").proxy?.headers ?? {})).toEqual(
      expect.arrayContaining(["accept", "content-type"]),
    );
    expect(owned.get("harvest").proxy?.headers?.["user-agent"]).toBeDefined();
  });

  it("refuses a Salesforce hostname that isn't a My Domain or login host", () => {
    expect(() =>
      owned.get("salesforce", { connectionConfig: { hostname: "acme.lightning.force.com" } }),
    ).toThrow(/hostname/);
    expect(() =>
      owned.get("salesforce", { connectionConfig: { hostname: "acme.my.salesforce.com" } }),
    ).not.toThrow();
  });
});
