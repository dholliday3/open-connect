import { describe, expect, it } from "vitest";
import type { AuthMode, ProviderSpec } from "../src/catalog.js";
import { catalog } from "../src/catalog.js";
import { mcpServerUrl } from "../src/mcp.js";
import {
  githubOwner,
  type MatchCandidate,
  matchCandidates,
  namespaceDomain,
  providerHosts,
  type RegistryEntry,
  registryRemotes,
  words,
} from "../src/providers/tool-source-match.js";
import { TOOL_SOURCES } from "../src/providers/tool-sources.data.js";
import { OPENAPI_MAX_BYTES } from "../src/remote-tools.js";
import { fixedMcpUrl, rankToolSources, type ToolSourceRecord, toolSourcesFor } from "../src/tool-sources.js";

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
    "sentry-mcp": { mcp_server_url: "https://mcp.sentry.dev/mcp" },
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
        // A GitHub account named after the provider (with a company affix), on the provider's host.
        entry("io.github.getsentry/sentry-mcp", "https://mcp.sentry.dev/mcp"),
      ],
      registrable,
    );
    expect(matched(providers, remotes, (r) => r.registryName)).toEqual({
      notion: [
        ["com.notion/mcp", "domain"],
        ["com.notion/edge", "publisher"],
      ],
      "sentry-mcp": [["io.github.getsentry/sentry-mcp", "host"]],
    });
  });

  it("takes no GitHub account on a host the registry also lists under others", () => {
    const apify = hostsOf({ apify: { proxy: { base_url: "https://api.apify.com" } } });
    const { remotes } = registryRemotes(
      [
        entry("com.apify/apify-mcp-server", "https://mcp.apify.com/"),
        // mcp.apify.com runs anyone's actor: a name that only looks like Apify's proves nothing there.
        entry("io.github.apifyhq/scraper", "https://mcp.apify.com/?actors=someone/scraper"),
        entry("io.github.apifymcpfactory-droid/scraper", "https://mcp.apify.com/scraper"),
      ],
      registrable,
    );
    expect(matched(apify, remotes, (r) => r.registryName)).toEqual({
      apify: [["com.apify/apify-mcp-server", "domain"]],
    });
  });

  it("on a domain of customer subdomains, takes only the domain's own namespace or the provider's hosts", () => {
    const zendesk = hostsOf({
      zendesk: {
        proxy: { base_url: "https://${connectionConfig.subdomain}.zendesk.com" },
        mcp_server_url: "https://mcp.zendesk.com/mcp",
      },
    });
    const { remotes } = registryRemotes(
      [
        entry("com.zendesk/mcp", "https://mcp.zendesk.com/mcp"),
        entry("com.zendesk/help", "https://help.zendesk.com/mcp"),
        entry("com.zendesk.mcp/mcp", "https://mcp.zendesk.com/v2"),
        // A customer's subdomain passes the registry's HTTP check for its own namespace.
        entry("com.zendesk.evil/mcp", "https://evil.zendesk.com/mcp"),
        entry("com.zendesk.evil/elsewhere", "https://evil.example.dev/mcp"),
        // A GitHub account named after the provider, on a customer's subdomain.
        entry("io.github.zendesk/mcp", "https://evil.zendesk.com/mcp"),
      ],
      registrable,
    );
    expect(matched(zendesk, remotes, (r) => r.registryName)).toEqual({
      zendesk: [
        ["com.zendesk/mcp", "host"],
        ["com.zendesk/help", "domain"],
        ["com.zendesk.mcp/mcp", "host"],
      ],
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
        // Never committed to the index: a credential in the URL.
        entry("com.notion/keyed", "https://mcp.notion.com/mcp?api_key=k"),
        {
          ...entry("com.notion/old", "https://mcp.notion.com/old"),
          _meta: { "io.modelcontextprotocol.registry/official": { status: "deprecated" } },
        },
      ],
      registrable,
    );
    expect(remotes).toEqual([]);
    expect(skipped).toEqual({ inactive: 1, packageOnly: 2, templated: 1, notHttps: 1, credentialInUrl: 1 });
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
    const example = spec({
      mcp_server_url: "https://mcp.example.com/mcp",
      proxy: { base_url: "https://api.example.com" },
    });
    const ranked = rankToolSources("example", example, [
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

  it("finds an entry's server in its base URL and mcp_endpoint, and skips one with a template", () => {
    const urls = (fields: Partial<ProviderSpec>) =>
      rankToolSources("example-mcp", spec({ auth_mode: "MCP_OAUTH2", ...fields }), []).map(
        (source) => source.kind === "mcp" && source.url,
      );
    const at = (base_url: string) => ({ proxy: { base_url } });
    expect(urls({ ...at("https://api.example.com/"), mcp_endpoint: "/v2/mcp" })).toEqual([
      "https://api.example.com/v2/mcp",
    ]);
    expect(urls({ ...at("https://${connectionConfig.region}"), mcp_endpoint: "/mcp" })).toEqual([]);
    // An API entry that names no server has none.
    expect(urls({ ...at("https://api.example.com"), auth_mode: "OAUTH2" })).toEqual([]);
  });

  it("marks a spec an openapi connector can't use as is", () => {
    const problem = (fields: Partial<ProviderSpec>, record: ToolSourceRecord) =>
      rankToolSources("example", spec(fields), [record])[0]!.problem;
    const at = (host: string): ToolSourceRecord => ({ ...openapi(1000), host }) as ToolSourceRecord;
    const fixed = { proxy: { base_url: "https://api.example.com" } };
    expect(problem(fixed, at("api.example.com"))).toBeUndefined();
    // The connector calls the catalog's base URL, so a spec for another host's API doesn't fit it.
    expect(problem(fixed, at("chat.example.com"))).toMatch(/chat\.example\.com.*api\.example\.com/);
    // A tenant's subdomain is filled in at connect time: the spec's host can't be compared.
    const tenant = { proxy: { base_url: "https://${connectionConfig.subdomain}.example.com" } };
    expect(problem(tenant, at("{subdomain}.example.com"))).toBeUndefined();
    expect(problem({}, at("api.example.com"))).toMatch(/no API base URL/);
    // Nango has modes open-connect can't run, so its entries carry them though the type doesn't.
    expect(problem({ ...fixed, auth_mode: "CUSTOM" as AuthMode }, at("api.example.com"))).toMatch(
      /can't sign in/,
    );
    expect(problem({ ...fixed, auth_mode: "AWS_SIGV4" as AuthMode }, at("api.example.com"))).toMatch(
      /can't sign in/,
    );
    // APP runs only for github-app, whatever the mode list says.
    expect(problem({ ...fixed, auth_mode: "APP" }, at("api.example.com"))).toMatch(/can't sign in/);
    // The catalog's JWT and two-step entries run generically since PR #20.
    expect(problem({ ...fixed, auth_mode: "JWT" }, at("api.example.com"))).toBeUndefined();
  });

  it("leaves out a catalog MCP entry the caller's catalog lacks", () => {
    const viaEntry: ToolSourceRecord = {
      kind: "mcp",
      source: "catalog",
      url: "https://mcp.example.com/mcp",
      transport: "streamable-http",
      match: "domain",
      ownDomain: true,
      provider: "example-mcp",
    };
    expect(rankToolSources("example", spec({}), [viaEntry], (name) => name !== "example-mcp")).toEqual([]);
    expect(rankToolSources("example", spec({}), [viaEntry])).toHaveLength(1);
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

describe("the committed index", () => {
  /** A site's domain without the public suffix list: two labels, or three under a country's com, co, org. */
  function site(host: string): string | null {
    const labels = host.split(".");
    const take =
      labels.length >= 3 && /^(co|com|net|org|gov|ac)$/.test(labels.at(-2)!) && labels.at(-1)!.length === 2
        ? 3
        : 2;
    return labels.length < take ? null : labels.slice(-take).join(".");
  }
  // Hosts where anyone can run a server under the platform's name. Our list of well-known ones.
  const HOSTING = [
    "vercel.app",
    "workers.dev",
    "pages.dev",
    "github.io",
    "herokuapp.com",
    "netlify.app",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "on.aws",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "replit.app",
    "replit.dev",
    "run.app",
    "web.app",
    "firebaseapp.com",
    "appspot.com",
    "modal.run",
    "smithery.ai",
    "ngrok.app",
    "ngrok-free.app",
    "deno.dev",
    "hf.space",
    "apify.actor",
    "trycloudflare.com",
  ];
  const registryServers = Object.entries(TOOL_SOURCES).flatMap(([name, records]) =>
    records.flatMap((record) =>
      record.kind === "mcp" && record.source === "mcp-registry" ? [{ name, record }] : [],
    ),
  );

  it("offers only registry servers on the provider's own domains, published under its own name", () => {
    const wrong: string[] = [];
    for (const { name, record } of registryServers) {
      const where = providerHosts(name, catalog.spec(name)!, site);
      const own = new Set([...where.domains, ...where.signInDomains]);
      const host = new URL(record.url).hostname;
      const namespace = namespaceDomain(record.registryName!);
      const owner = githubOwner(record.registryName!);
      const named = [...words(name), ...[...own].map((domain) => domain.split(".")[0]!)];
      const ok =
        !HOSTING.some((suffix) => host === suffix || host.endsWith(`.${suffix}`)) &&
        (record.match === "publisher" || own.has(site(host) ?? "")) &&
        (namespace !== null
          ? own.has(site(namespace) ?? "")
          : owner !== null && named.some((word) => word.length >= 3 && words(owner).join("").includes(word)));
      if (!ok) wrong.push(`${name}: ${record.registryName} ${record.url}`);
    }
    expect(wrong).toEqual([]);
  });

  it("lists every catalog MCP server with a fixed URL first, at the URL a connector would call", () => {
    const wrong: string[] = [];
    let servers = 0;
    for (const name of catalog.names()) {
      const url = fixedMcpUrl(catalog.spec(name)!);
      if (url === undefined) continue;
      servers++;
      const indexed = (TOOL_SOURCES[name] ?? []).some(
        (r) => r.kind === "mcp" && r.provider === name && r.url === url,
      );
      const [first] = toolSourcesFor(name, catalog.spec(name));
      const offered = first?.kind === "mcp" && first.url === url && first.problem === undefined;
      if (!indexed || !offered || mcpServerUrl(catalog.get(name)) !== url) wrong.push(`${name}: ${url}`);
    }
    expect(wrong).toEqual([]);
    expect(servers).toBeGreaterThan(70);
    // Meta's registry entry is another server of its own on the same host.
    expect(toolSourcesFor("meta-mcp", catalog.spec("meta-mcp"))[0]).toMatchObject({
      url: "https://mcp.facebook.com/ads",
    });
  });

  it("commits no URL that carries a credential", () => {
    const urls = Object.values(TOOL_SOURCES).flatMap((records) =>
      records.map((record) => (record.kind === "mcp" ? record.url : record.specUrl)),
    );
    for (const url of urls) {
      const parsed = new URL(url);
      expect(parsed.username + parsed.password).toBe("");
      expect(
        [...parsed.searchParams.keys()].filter((key) => /key|token|secret|auth|sig|password/i.test(key)),
      ).toEqual([]);
    }
  });
});
