// Writes packages/core/src/providers/tool-sources.data.ts: for each catalog provider, the MCP servers
// and OpenAPI specs an agent could call. Run `pnpm tool-sources` (it builds first). Sources, both CC0:
// the official MCP registry (registry.modelcontextprotocol.io) and APIs.guru's openapi-directory
// (its gh-pages branch, pinned to a commit). Matching rules: packages/core/src/providers/tool-source-match.ts.
//
// TOOL_SOURCES_CACHE=<dir> keeps the downloads there, so a second run reads them instead.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { catalog } from "../packages/core/dist/catalog.js";
import { OWNED_PROVIDERS } from "../packages/core/dist/providers/catalog/index.js";
import {
  apiFamily,
  type MatchCandidate,
  matchCandidates,
  type ProviderHosts,
  providerHosts,
  type RegistrableDomain,
  type RegistryEntry,
  registryRemotes,
  templateHosts,
  words,
} from "../packages/core/dist/providers/tool-source-match.js";
import { rankToolSources } from "../packages/core/dist/tool-sources.js";
import type { ProviderSpec } from "../packages/core/src/catalog.ts";
import type { OpenApiToolSourceRecord, ToolSourceRecord } from "../packages/core/src/tool-sources.ts";

const REGISTRY = "https://registry.modelcontextprotocol.io";
const APIS_GURU_REPO = "https://github.com/APIs-guru/openapi-directory";
const APIS_GURU_RAW = "https://raw.githubusercontent.com/APIs-guru/openapi-directory";
const PSL_REPO = "https://github.com/publicsuffix/list";
const PSL_RAW = "https://raw.githubusercontent.com/publicsuffix/list";
// Our choice: the first bytes of a spec read to find its servers; most specs put them first.
const HEAD_BYTES = 64 * 1024;
const OUT = new URL("../packages/core/src/providers/tool-sources.data.ts", import.meta.url);
const cacheDir = process.env.TOOL_SOURCES_CACHE;
if (cacheDir) mkdirSync(cacheDir, { recursive: true });

async function cached(key: string, load: () => Promise<string>): Promise<string> {
  const file = cacheDir ? join(cacheDir, key.replace(/[^A-Za-z0-9._-]/g, "_")) : undefined;
  if (file && existsSync(file)) return readFileSync(file, "utf8");
  const text = await load();
  if (file) writeFileSync(file, text);
  return text;
}

async function get(url: string, headers: Record<string, string> = {}): Promise<Response> {
  for (let attempt = 1; ; attempt++) {
    const response = await fetch(url, { headers: { "user-agent": "open-connect-tool-sources", ...headers } });
    if (response.ok || attempt === 3 || response.status < 500) return response;
    await response.body?.cancel();
    await new Promise((resolve) => setTimeout(resolve, 2000 * attempt));
  }
}

function headCommit(repo: string, branch: string): string {
  const line = execFileSync("git", ["ls-remote", repo, `refs/heads/${branch}`], { encoding: "utf8" });
  const sha = line.split(/\s/)[0] ?? "";
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`No ${branch} commit for ${repo}.`);
  return sha;
}

// The public suffix list's algorithm (publicsuffix.org/list): the longest matching rule wins, an
// exception rule beats it, and the registrable domain is one label more than the suffix.
function publicSuffixes(text: string): RegistrableDomain {
  const rules = new Set<string>();
  const wildcards = new Set<string>();
  const exceptions = new Set<string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim().split(/\s/)[0] ?? "";
    if (line === "" || line.startsWith("//")) continue;
    if (line.startsWith("!")) exceptions.add(line.slice(1));
    else if (line.startsWith("*.")) wildcards.add(line.slice(2));
    else rules.add(line);
  }
  return (host) => {
    const labels = host.toLowerCase().split(".");
    let suffix = 1;
    for (let i = 0; i < labels.length; i++) {
      const name = labels.slice(i).join(".");
      if (exceptions.has(name)) {
        suffix = labels.length - i - 1;
        break;
      }
      if (rules.has(name) || (i + 1 < labels.length && wildcards.has(labels.slice(i + 1).join(".")))) {
        suffix = Math.max(suffix, labels.length - i);
      }
    }
    return suffix >= labels.length ? null : labels.slice(labels.length - suffix - 1).join(".");
  };
}

type Candidate = MatchCandidate & { record: ToolSourceRecord };

function urlParts(url: string): { host: string; path: string } | undefined {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) return undefined;
    return { host: parsed.hostname.toLowerCase(), path: parsed.pathname };
  } catch {
    return undefined;
  }
}

/** Catalog entries whose own entry is an MCP server at a fixed URL. */
function catalogCandidates(specs: Map<string, ProviderSpec>, registrable: RegistrableDomain): Candidate[] {
  const out: Candidate[] = [];
  for (const [name, spec] of specs) {
    const url = spec.mcp_server_url;
    if (!url || url.includes("${")) continue;
    const parts = urlParts(url);
    if (!parts) continue;
    out.push({
      host: parts.host,
      hostDomain: registrable(parts.host) ?? undefined,
      tokens: [...words(name), ...words(parts.host), ...words(parts.path)],
      record: {
        kind: "mcp",
        source: "catalog",
        url,
        transport: "streamable-http",
        match: "host",
        ownDomain: true,
        provider: name,
      },
    });
  }
  return out;
}

async function registryServers(): Promise<{ entries: RegistryEntry[]; pages: number }> {
  const entries: RegistryEntry[] = [];
  let cursor: string | undefined;
  let pages = 0;
  do {
    const query = new URLSearchParams({ limit: "100", version: "latest" });
    if (cursor) query.set("cursor", cursor);
    const url = `${REGISTRY}/v0.1/servers?${query}`;
    // Sequential, one page at a time: the registry asks aggregators to scrape gently.
    const page = JSON.parse(
      await cached(`registry-${cursor ?? "start"}`, async () => {
        const response = await get(url);
        if (!response.ok) throw new Error(`${url} answered ${response.status}.`);
        return response.text();
      }),
    ) as { servers: RegistryEntry[]; metadata: { nextCursor?: string } };
    entries.push(...page.servers);
    pages++;
    const next = page.servers.length > 0 ? page.metadata.nextCursor : undefined;
    if (next !== undefined && next === cursor) throw new Error(`The registry gave cursor ${next} twice.`);
    cursor = next;
    if (pages % 100 === 0) console.error(`registry: ${entries.length} servers`);
  } while (cursor);
  return { entries, pages };
}

function registryCandidates(entries: RegistryEntry[], registrable: RegistrableDomain) {
  const { remotes, skipped } = registryRemotes(entries, registrable);
  const candidates = remotes.map(
    (remote): Candidate => ({
      ...remote,
      record: {
        kind: "mcp",
        source: "mcp-registry",
        url: remote.url,
        transport: remote.transport,
        match: "host",
        ownDomain: true,
        registryName: remote.registryName,
        version: remote.version,
        ...(remote.headers.length > 0 ? { headers: remote.headers } : {}),
      },
    }),
  );
  return { candidates, skipped };
}

interface GuruVersion {
  swaggerUrl: string;
  info: { "x-origin"?: { url?: string }[] };
}
interface GuruApi {
  preferred: string;
  versions: Record<string, GuruVersion>;
}

/** The end of the JSON value starting at `start` (an array or object), or -1 if the text stops first. */
function valueEnd(text: string, start: number): number {
  let depth = 0;
  let inString = false;
  for (let i = start; i < text.length; i++) {
    const char = text[i];
    if (inString) {
      if (char === "\\") i++;
      else if (char === '"') inString = false;
    } else if (char === '"') inString = true;
    else if (char === "[" || char === "{") depth++;
    else if (char === "]" || char === "}") {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return -1;
}

function topValue(text: string, key: string): unknown {
  const at = new RegExp(`^\\s{0,2}"${key}"\\s*:\\s*`, "m").exec(text);
  if (!at) return undefined;
  const start = at.index + at[0].length;
  if (text[start] === '"') return JSON.parse(/^"(?:[^"\\]|\\.)*"/.exec(text.slice(start))?.[0] ?? '""');
  const end = valueEnd(text, start);
  return end === -1 ? undefined : JSON.parse(text.slice(start, end));
}

/** The API hosts a spec's head names: OpenAPI 3 servers, or Swagger 2 host. */
function specHosts(head: string): string[] {
  const servers = topValue(head, "servers");
  if (Array.isArray(servers)) {
    return servers
      .map((server) => (server && typeof server.url === "string" ? server.url : ""))
      .filter((url) => /^https?:\/\//i.test(url));
  }
  const host = topValue(head, "host");
  return typeof host === "string" ? [`https://${host}${String(topValue(head, "basePath") ?? "")}`] : [];
}

async function apisGuruCandidates(
  sha: string,
  wanted: (domain: string) => boolean,
  registrable: RegistrableDomain,
) {
  const list = JSON.parse(
    await cached(`apisguru-list-${sha}`, async () => {
      const response = await get(`${APIS_GURU_RAW}/${sha}/v2/list.json`);
      if (!response.ok) throw new Error(`APIs.guru list.json answered ${response.status}.`);
      return response.text();
    }),
  ) as Record<string, GuruApi>;
  const out: Candidate[] = [];
  let fetched = 0;
  for (const api of Object.keys(list).sort()) {
    const entry = list[api]!;
    const version = entry.versions[entry.preferred];
    if (!version) continue;
    if (!wanted(api.split(":")[0]!.toLowerCase())) continue;
    const path = version.swaggerUrl.replace(/^https:\/\/api\.apis\.guru\/v2\//, "v2/");
    if (path === version.swaggerUrl) continue;
    const specUrl = `${APIS_GURU_RAW}/${sha}/${path.split("/").map(encodeURIComponent).join("/")}`;
    const head = JSON.parse(
      await cached(`apisguru-${sha}-${path}`, async () => {
        const response = await get(specUrl, { range: `bytes=0-${HEAD_BYTES - 1}` });
        // A spec list.json names but the commit lacks is skipped; any other failure stops the run, so a
        // passing outage never drops specs from the index (or from the cache).
        if (response.status === 404) return JSON.stringify({ bytes: 0, text: "" });
        if (!response.ok) throw new Error(`${specUrl} answered ${response.status}.`);
        const total = /\/(\d+)$/.exec(response.headers.get("content-range") ?? "")?.[1];
        const text = await response.text();
        return JSON.stringify({ bytes: Number(total ?? text.length), text });
      }),
    ) as { bytes: number; text: string };
    fetched++;
    if (fetched % 100 === 0) console.error(`apis.guru: ${fetched} spec heads`);
    if (head.bytes === 0) continue;
    const info = topValue(head.text, "info") as
      | { license?: { name?: string }; termsOfService?: string }
      | undefined;
    const origin = version.info["x-origin"]?.find((o) => typeof o.url === "string")?.url;
    for (const server of specHosts(head.text)) {
      // A templated subdomain (`{tenant}.zendesk.com`) reads like the catalog's `${…}`.
      const template = server.replace(/\{([^}]*)\}/g, "$${$1}");
      const { hosts, domains } = templateHosts(template, registrable);
      const host = hosts[0];
      const parts = host ? urlParts(server) : undefined;
      if (!host && domains.length === 0) continue;
      const record: OpenApiToolSourceRecord = {
        kind: "openapi",
        source: "apis-guru",
        specUrl,
        api,
        version: entry.preferred,
        host: host ?? /^https?:\/\/([^/]+)/i.exec(server)![1]!.toLowerCase(),
        match: "host",
        bytes: head.bytes,
        ...(origin && /^https:\/\//.test(origin) ? { origin } : {}),
        ...(typeof info?.license?.name === "string" ? { license: info.license.name } : {}),
        ...(typeof info?.termsOfService === "string" && /^https?:\/\//.test(info.termsOfService)
          ? { terms: info.termsOfService }
          : {}),
      };
      out.push({
        ...(host ? { host } : {}),
        ...(domains[0] ? { hostDomain: domains[0] } : {}),
        family: apiFamily(api),
        tokens: [...words(api), ...words(host ?? ""), ...words(parts?.path ?? "")],
        record,
      });
    }
  }
  return { candidates: out, apis: Object.keys(list).length, fetched };
}

function sortKey(record: ToolSourceRecord): string {
  return record.kind === "openapi"
    ? `2 ${record.specUrl}`
    : `${record.source === "catalog" ? 0 : 1} ${record.provider ?? record.registryName} ${record.url}`;
}

async function main() {
  const today = new Date().toISOString().slice(0, 10);
  const pslSha = headCommit(PSL_REPO, "main");
  const guruSha = headCommit(APIS_GURU_REPO, "gh-pages");
  const psl = await cached(`psl-${pslSha}`, async () => {
    const response = await get(`${PSL_RAW}/${pslSha}/public_suffix_list.dat`);
    if (!response.ok) throw new Error(`The public suffix list answered ${response.status}.`);
    return response.text();
  });
  const registrable = publicSuffixes(psl);

  // Every name either catalog has, each from the catalog it resolves from (open-connect's own first).
  const specs = new Map<string, ProviderSpec>();
  for (const name of catalog.names()) specs.set(name, catalog.spec(name)!);
  const providers = new Map<string, ProviderHosts>();
  for (const [name, spec] of specs) providers.set(name, providerHosts(name, spec, registrable));
  // Domains (and their parents) worth fetching a spec for.
  const known = new Set<string>();
  for (const where of providers.values()) {
    for (const name of [...where.hosts, ...where.domains]) {
      const labels = name.split(".");
      for (let i = 0; i < labels.length - 1; i++) known.add(labels.slice(i).join("."));
    }
  }

  const registry = await registryServers();
  const mcp = registryCandidates(registry.entries, registrable);
  const guru = await apisGuruCandidates(guruSha, (domain) => known.has(domain), registrable);
  const all = [...catalogCandidates(specs, registrable), ...mcp.candidates, ...guru.candidates];
  const matched = matchCandidates(providers, all);

  const index: Record<string, ToolSourceRecord[]> = {};
  for (const name of [...matched.keys()].sort()) {
    const spec = specs.get(name)!;
    const mcpOnly = spec.auth_mode === "MCP_OAUTH2" || spec.auth_mode === "MCP_OAUTH2_GENERIC";
    const seen = new Map<string, ToolSourceRecord>();
    for (const { candidate, match } of matched.get(name)!) {
      const record = candidate.record;
      if (record.kind === "openapi" && (mcpOnly || match === "publisher")) continue;
      // A catalog MCP entry is the provider's own when it is this provider.
      const out = {
        ...record,
        match,
        ...(record.kind === "mcp" ? { ownDomain: match !== "publisher" } : {}),
      };
      const key = record.kind === "openapi" ? record.specUrl : `${record.provider ?? ""} ${record.url}`;
      const before = seen.get(key);
      if (!before || (before.match !== "host" && match === "host")) seen.set(key, out as ToolSourceRecord);
    }
    // Code-unit order, not the locale's, so every machine writes the same file.
    const records = [...seen.values()].sort((a, b) =>
      sortKey(a) < sortKey(b) ? -1 : sortKey(a) > sortKey(b) ? 1 : 0,
    );
    if (records.length > 0) index[name] = records;
  }

  const snapshot = {
    generatedAt: today,
    mcpRegistry: {
      url: `${REGISTRY}/v0.1/servers?version=latest`,
      servers: registry.entries.length,
      remoteCandidates: mcp.candidates.length,
      skipped: mcp.skipped,
      license: "CC0-1.0 (https://modelcontextprotocol.io/registry/terms-of-service, §10)",
    },
    apisGuru: {
      repo: APIS_GURU_REPO,
      commit: guruSha,
      apis: guru.apis,
      specHeadsRead: guru.fetched,
      license: "CC0-1.0 (the directory); each spec is under its provider's own terms",
    },
    publicSuffixList: { repo: PSL_REPO, commit: pslSha },
  };
  const body = Object.entries(index)
    .map(
      ([name, records]) =>
        `  ${JSON.stringify(name)}: [\n${records.map((r) => `    ${JSON.stringify(r)},`).join("\n")}\n  ],`,
    )
    .join("\n");
  writeFileSync(
    OUT,
    `// Generated by \`pnpm tool-sources\` (scripts/tool-sources.ts) on ${today}. Don't edit by hand.
import type { ToolSourceRecord } from "../tool-sources.js";

export const TOOL_SOURCES_SNAPSHOT = ${JSON.stringify(snapshot, null, 2)} as const;

export const TOOL_SOURCES: Readonly<Record<string, readonly ToolSourceRecord[]>> = {
${body}
};
`,
  );
  execFileSync("pnpm", ["-s", "biome", "format", "--write", OUT.pathname], { stdio: "inherit" });

  // Coverage, as the engine answers: rankToolSources adds a provider's own MCP URL and drops specs for MCP entries.
  const count = (names: string[]) => {
    const tally = { names: names.length, mcp: 0, openapi: 0, either: 0, neither: 0, usable: 0 };
    for (const name of names) {
      const sources = rankToolSources(name, specs.get(name)!, index[name] ?? []);
      if (sources.some((source) => source.kind === "mcp")) tally.mcp++;
      if (sources.some((source) => source.kind === "openapi")) tally.openapi++;
      if (sources.length > 0) tally.either++;
      else tally.neither++;
      if (sources.some((source) => !source.problem)) tally.usable++;
    }
    return tally;
  };
  const owned = Object.keys(OWNED_PROVIDERS).sort();
  console.log(JSON.stringify({ all: count([...specs.keys()]), owned: count(owned) }, null, 2));
  const none = owned.filter(
    (name) => rankToolSources(name, specs.get(name)!, index[name] ?? []).length === 0,
  );
  console.log("Owned with neither:", none.join(", "));
}

await main();
