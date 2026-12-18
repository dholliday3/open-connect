import { describe, expect, it } from "vitest";
import type { ProviderSpec } from "../src/catalog.js";
import { catalog } from "../src/catalog.js";
import {
  type MatchCandidate,
  matchCandidates,
  providerHosts,
  type RegistryEntry,
  registryRemotes,
} from "../src/providers/tool-source-match.js";
import { TOOL_SOURCES } from "../src/providers/tool-sources.data.js";
import { OPENAPI_MAX_BYTES } from "../src/remote-tools.js";
import { rankToolSources, type ToolSourceRecord, toolSourcesFor } from "../src/tool-sources.js";

/** A small public suffix list: googleapis.com is a suffix of its own, as in the real one. */
function registrable(host: string): string | null {
  const labels = host.split(".");
  const take = host.endsWith(".googleapis.com") || host === "googleapis.com" ? 3 : 2;
  return labels.length >= take ? labels.slice(-take).join(".") : null;
}

function spec(fields: Partial<ProviderSpec>): ProviderSpec {
  return { display_name: "Test", auth_mode: "OAUTH2", ...fields } as ProviderSpec;
}

function hostsOf(specs: Record<string, Partial<ProviderSpec>>) {
  return new Map(Object.entries(specs).map(([name, s]) => [name, providerHosts(name, spec(s), registrable)]));
}

function entry(name: string, url: string, extra: Partial<RegistryEntry["server"]> = {}): RegistryEntry {
  return { server: { name, version: "1.0.0", remotes: [{ type: "streamable-http", url }], ...extra } };
}

/** Provider name → [candidate label, match kind] for what matched. */
function matched<C extends MatchCandidate>(
  providers: ReturnType<typeof hostsOf>,
  candidates: C[],
  label: (c: C) => string,
) {
  const out: Record<string, [string, string][]> = {};
  for (const [name, list] of matchCandidates(providers, candidates)) {
    out[name] = list.map(({ candidate, match }) => [label(candidate), match]);
  }
  return out;
}

describe("matching registry servers to providers", () => {
  const providers = hostsOf({
    notion: { proxy: { base_url: "https://api.notion.com" } },
    apify: { proxy: { base_url: "https://api.apify.com" } },
  });

  it("matches only servers whose publisher is the provider", () => {
    const { remotes } = registryRemotes(
      [
        entry("com.notion/mcp", "https://mcp.notion.com/mcp"),
        // Someone else's server named after Notion: on their host, and on Notion's.
        entry("io.github.someone/notion-mcp", "https://notion-mcp.example.dev/mcp"),
        entry("io.github.someone/notion", "https://mcp.notion.com/someone"),
        // Notion's namespace, served elsewhere.
        entry("com.notion/edge", "https://notion.edgehost.net/mcp"),
        // A platform that hosts other people's servers: only Apify's own counts.
        entry("io.github.apifymcpfactory-droid/scraper", "https://mcp.apify.com/scraper"),
        entry("io.github.apify/actors-mcp-server", "https://mcp.apify.com/"),
      ],
      registrable,
    );
    expect(matched(providers, remotes, (r) => r.registryName)).toEqual({
      notion: [
        ["com.notion/mcp", "domain"],
        ["com.notion/edge", "publisher"],
      ],
      apify: [["io.github.apify/actors-mcp-server", "domain"]],
    });
  });

  it("skips package-only, templated, inactive and plain-http servers", () => {
    const { remotes, skipped } = registryRemotes(
      [
        { server: { name: "com.notion/local", version: "1.0.0", packages: [{ registryType: "npm" }] } },
        entry("com.notion/stdio", "https://mcp.notion.com/x", {
          remotes: [{ type: "stdio", url: "https://mcp.notion.com/x" }],
        }),
        entry("com.notion/tenant", "https://{tenant}.notion.com/mcp"),
        entry("com.notion/plain", "http://mcp.notion.com/mcp"),
        {
          ...entry("com.notion/old", "https://mcp.notion.com/old"),
          _meta: { "io.modelcontextprotocol.registry/official": { status: "deprecated" } },
        },
      ],
      registrable,
    );
    expect(remotes).toEqual([]);
    expect(skipped).toEqual({ inactive: 1, packageOnly: 2, templated: 1, notHttps: 1 });
  });

  it("counts a sign-in domain only when it is named after the provider", () => {
    const signIn = hostsOf({
      hubspot: {
        display_name: "HubSpot",
        proxy: { base_url: "https://api.hubapi.com" },
        authorization_url: "https://app.hubspot.com/oauth/authorize",
      },
      "lever-sandbox": {
        display_name: "Lever (Sandbox)",
        proxy: { base_url: "https://api.sandbox.lever.co" },
        authorization_url: "https://sandbox-lever.auth0.com/authorize",
      },
    });
    const { remotes } = registryRemotes(
      [
        entry("com.hubspot/mcp", "https://mcp.hubspot.com/"),
        entry("com.auth0/mcp", "https://mcp.auth0.com/mcp"),
      ],
      registrable,
    );
    expect(matched(signIn, remotes, (r) => r.registryName)).toEqual({
      hubspot: [["com.hubspot/mcp", "domain"]],
    });
  });

  it("gives a brand's server to the brand, and to its products as `brand`", () => {
    const atlassian = hostsOf({
      atlassian: { proxy: { base_url: "https://api.atlassian.com" } },
      jira: { proxy: { base_url: "https://api.atlassian.com" } },
      confluence: { proxy: { base_url: "https://api.atlassian.com" } },
    });
    const { remotes } = registryRemotes(
      [
        entry("com.atlassian/atlassian-mcp-server", "https://mcp.atlassian.com/v1/mcp"),
        entry("com.atlassian/jira-mcp", "https://mcp.atlassian.com/jira"),
      ],
      registrable,
    );
    expect(matched(atlassian, remotes, (r) => r.registryName)).toEqual({
      atlassian: [["com.atlassian/atlassian-mcp-server", "domain"]],
      jira: [
        ["com.atlassian/atlassian-mcp-server", "brand"],
        ["com.atlassian/jira-mcp", "domain"],
      ],
      confluence: [["com.atlassian/atlassian-mcp-server", "brand"]],
    });
  });
});

describe("matching OpenAPI specs to providers", () => {
  it("gives a spec on a shared API host only to the product it names", () => {
    const google = hostsOf({
      "google-drive": { proxy: { base_url: "https://www.googleapis.com" } },
      "google-calendar": { proxy: { base_url: "https://www.googleapis.com" } },
      stripe: { proxy: { base_url: "https://api.stripe.com" } },
    });
    const specs = [
      { api: "drive", host: "www.googleapis.com", family: "drive", tokens: ["googleapis", "drive"] },
      { api: "adsense", host: "www.googleapis.com", family: "adsense", tokens: ["googleapis", "adsense"] },
      { api: "stripe", host: "api.stripe.com", family: "stripe", tokens: ["stripe"] },
      // A spec on a host no provider uses, under a domain one owns.
      {
        api: "files",
        host: "files.stripe.com",
        hostDomain: "stripe.com",
        family: "files",
        tokens: ["files"],
      },
    ];
    expect(matched(google, specs, (c) => c.api)).toEqual({
      "google-drive": [["drive", "host"]],
      stripe: [
        ["stripe", "host"],
        ["files", "domain"],
      ],
    });
  });
});

describe("ranking a provider's tool sources", () => {
  const registry = (url: string, match: "domain" | "brand" | "publisher", extra = {}): ToolSourceRecord => ({
    kind: "mcp",
    source: "mcp-registry",
    url,
    transport: "streamable-http",
    match,
    ownDomain: match !== "publisher",
    registryName: "com.example/mcp",
    version: "1",
    ...extra,
  });
  const openapi = (bytes: number): ToolSourceRecord => ({
    kind: "openapi",
    source: "apis-guru",
    specUrl: `https://raw.githubusercontent.com/APIs-guru/openapi-directory/abc/v2/specs/example.com/${bytes}/openapi.json`,
    api: "example.com",
    version: "1",
    host: "api.example.com",
    match: "host",
    bytes,
  });

  it("puts usable own-domain MCP first, then OpenAPI, then brand servers, then ones it can't use", () => {
    const ranked = rankToolSources("example", spec({ mcp_server_url: "https://mcp.example.com/mcp" }), [
      registry("https://mcp.example.com/sse", "domain", { transport: "sse" }),
      openapi(OPENAPI_MAX_BYTES + 1),
      registry("https://mcp.brand.com/mcp", "brand"),
      openapi(1000),
      registry("https://mcp.example.com/mcp", "domain"),
      registry("https://elsewhere.net/mcp", "publisher"),
    ]);
    expect(
      ranked.map((s) => [s.source, s.kind === "mcp" ? s.url : s.bytes, s.problem !== undefined]),
    ).toEqual([
      ["catalog", "https://mcp.example.com/mcp", false],
      ["mcp-registry", "https://mcp.example.com/mcp", false],
      ["mcp-registry", "https://elsewhere.net/mcp", false],
      ["apis-guru", 1000, false],
      ["mcp-registry", "https://mcp.brand.com/mcp", false],
      ["mcp-registry", "https://mcp.example.com/sse", true],
      ["apis-guru", OPENAPI_MAX_BYTES + 1, true],
    ]);
    // Each says what to send in a save; nothing is picked for the admin.
    expect(ranked[0]!.connector).toEqual({ protocol: "mcp", provider: "example" });
    expect(ranked[1]!.connector).toEqual({ protocol: "mcp", url: "https://mcp.example.com/mcp" });
    expect(ranked[3]!.connector).toEqual({
      protocol: "openapi",
      provider: "example",
      specUrl: (ranked[3] as { specUrl: string }).specUrl,
    });
    expect(ranked.every((s) => s.license.length > 0)).toBe(true);
  });

  it("offers no OpenAPI spec for a provider whose sign-in is an MCP server's", () => {
    const ranked = rankToolSources("example-mcp", spec({ auth_mode: "MCP_OAUTH2" }), [openapi(1000)]);
    expect(ranked).toEqual([]);
  });

  it("indexes only https MCP servers and pinned APIs.guru specs, and finds Linear's own server first", () => {
    for (const records of Object.values(TOOL_SOURCES)) {
      for (const record of records) {
        if (record.kind === "mcp") expect(new URL(record.url).protocol).toBe("https:");
        else
          expect(record.specUrl).toMatch(
            /^https:\/\/raw\.githubusercontent\.com\/APIs-guru\/openapi-directory\/[0-9a-f]{40}\//,
          );
      }
    }
    const [best] = toolSourcesFor("linear", catalog.spec("linear"));
    expect(best).toMatchObject({ kind: "mcp", url: "https://mcp.linear.app/mcp", ownDomain: true });
    expect(toolSourcesFor("no-such-provider", catalog.spec("no-such-provider"))).toEqual([]);
  });
});
