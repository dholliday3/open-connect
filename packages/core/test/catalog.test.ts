import { describe, expect, it } from "vitest";
import { catalog } from "../src/index.js";
import { parseTokenResponse } from "../src/provider-http.js";

describe("catalog", () => {
  it("loads the first providers with the right auth mode and URLs", () => {
    expect(catalog.get("linear")).toMatchObject({
      auth_mode: "OAUTH2",
      authorization_url: "https://linear.app/oauth/authorize",
      token_url: "https://api.linear.app/oauth/token",
      scope_separator: ",",
    });
    expect(catalog.get("notion")).toMatchObject({
      auth_mode: "OAUTH2",
      authorization_url: "https://api.notion.com/v1/oauth/authorize",
      token_url: "https://api.notion.com/v1/oauth/token",
      body_format: "json",
    });
    expect(catalog.get("slack")).toMatchObject({
      auth_mode: "OAUTH2",
      authorization_url: "https://slack.com/oauth/v2/authorize",
      token_url: "https://slack.com/api/oauth.v2.access",
      alternate_access_token_response_path: "authed_user",
    });
    expect(catalog.get("posthog", { connectionConfig: { subdomain: "us" } })).toMatchObject({
      auth_mode: "API_KEY",
      proxy: { base_url: "https://us.posthog.com" },
    });
  });

  it("resolves an alias to its parent provider", () => {
    expect(catalog.get("google-calendar")).toMatchObject({
      auth_mode: "OAUTH2",
      authorization_url: "https://accounts.google.com/o/oauth2/v2/auth",
      token_url: "https://oauth2.googleapis.com/token",
    });
  });

  it("names the missing template variable", () => {
    expect(() => catalog.get("posthog")).toThrow(/connectionConfig\.subdomain/);
  });

  it("refuses a provider that isn't in the catalog", () => {
    expect(() => catalog.get("not-a-provider")).toThrow(/Unknown provider "not-a-provider"/);
  });

  it("refuses a value that would move a provider URL to another host", () => {
    expect(() => catalog.get("shopify", { connectionConfig: { subdomain: "attacker.example/?" } })).toThrow(
      /doesn't match the pattern/,
    );
    // With no catalog pattern, the host guard still holds.
    const tenantUrl = { token_url: "https://${connectionConfig.tenant}.example.com/token" };
    expect(() =>
      catalog.get("linear", { connectionConfig: { tenant: "attacker.example/?" }, overrides: tenantUrl }),
    ).toThrow(/must be a host name/);
    expect(() => catalog.get("posthog", { connectionConfig: { subdomain: "evil.example/x?" } })).toThrow(
      /must be one of us, eu, us.i, eu.i\./,
    );
    expect(catalog.get("shopify", { connectionConfig: { subdomain: "acme" } }).token_url).toBe(
      "https://acme.myshopify.com/admin/oauth/access_token",
    );
  });

  it("fills a hyphenated key and refuses a non-https base URL", () => {
    const overrides = { token_url: "${connectionConfig.accounts-server}/oauth/v2/token" };
    const at = (server: string) => ({ connectionConfig: { "accounts-server": server }, overrides });
    expect(catalog.get("linear", at("https://accounts.zoho.eu")).token_url).toBe(
      "https://accounts.zoho.eu/oauth/v2/token",
    );
    expect(() => catalog.get("linear", at("http://attacker.example"))).toThrow(/must be an https URL/);
  });

  it("leaves out an API base learned per credential, as it does a learned token URL", () => {
    // Salesforce's instance_url comes back in the token answer; Pipedrive's api_domain too.
    const salesforce = catalog.get("salesforce");
    expect(salesforce.proxy?.base_url).toBeUndefined();
    expect(salesforce.token_url).toBe("https://login.salesforce.com/services/oauth2/token");
    expect(catalog.get("pipedrive").proxy?.base_url).toBeUndefined();
    expect(
      catalog.get("salesforce", { connectionConfig: { instance_url: "https://acme.my.salesforce.com" } })
        .proxy?.base_url,
    ).toBe("https://acme.my.salesforce.com");
  });

  it("sends a non-string catalog parameter as text", () => {
    // twitch's authorization_params has force_verify: false (a boolean in the catalog).
    expect(catalog.get("twitch").authorization_params?.force_verify).toBe("false");
    // No pinned entry open-connect resolves from Nango has a true or numeric parameter (monday's is owned now).
    const params = { force_verify: true, max_age: 0 } as unknown as Record<string, string>;
    expect(
      catalog.get("twitch", { overrides: { authorization_params: params } }).authorization_params,
    ).toEqual({
      force_verify: "true",
      max_age: "0",
    });
  });

  it("returns a fresh copy each time", () => {
    const first = catalog.get("notion");
    first.token_url = "https://changed.example";
    expect(catalog.get("notion").token_url).toBe("https://api.notion.com/v1/oauth/token");
    expect(() => catalog.get("constructor")).toThrow(/Unknown provider/);
  });

  it("reads the pinned Linear and Slack entries' token answers", () => {
    const scopesOf = (provider: string, scope: unknown) =>
      parseTokenResponse(catalog.get(provider), { access_token: "at", scope }, 0)?.scopes;
    // linear.app/developers/oauth-2-0-authentication: commas in the authorize URL, "read write" in the answer, an array for apps before Dec 2023.
    expect(scopesOf("linear", "read write")).toEqual(["read", "write"]);
    expect(scopesOf("linear", ["read", "write"])).toEqual(["read", "write"]);
    expect(scopesOf("slack", "chat:write,channels:read")).toEqual(["chat:write", "channels:read"]);
  });
});
