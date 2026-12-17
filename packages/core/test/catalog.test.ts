import { describe, expect, it } from "vitest";
import { catalog } from "../src/index.js";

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
      token_url: "https://api.notion.com/v1/oauth/token",
      body_format: "json",
    });
    expect(catalog.get("slack")).toMatchObject({
      auth_mode: "OAUTH2",
      authorization_url: "https://slack.com/oauth/v2/authorize",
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
});
