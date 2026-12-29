import { catalogMcpUrl, type ProviderSpec } from "./catalog.js";
import { type McpAuth, openApiAuthProblem } from "./connectors.js";
import { misplacedKeyProblem } from "./key-placement.js";
import type { MatchKind } from "./providers/tool-source-match.js";
import { TOOL_SOURCES, TOOL_SOURCES_SNAPSHOT } from "./providers/tool-sources.data.js";
import { OPENAPI_MAX_BYTES } from "./remote-tools.js";

/** An MCP server a provider's connector could use, as the index records it. */
export interface McpToolSourceRecord {
  kind: "mcp";
  /** `catalog`: a catalog MCP entry; `mcp-registry`: the official MCP registry. */
  source: "catalog" | "mcp-registry";
  url: string;
  transport: "streamable-http" | "sse";
  match: MatchKind;
  /** The URL's host is the provider's own host or under a domain it owns. */
  ownDomain: boolean;
  /** `catalog` only: the catalog MCP entry whose sign-in a connector reuses. */
  provider?: string;
  /** `mcp-registry` only: the server's registry name and version. */
  registryName?: string;
  version?: string;
  /** Request headers the registry says the server needs (names only). */
  headers?: string[];
}

/** An OpenAPI spec for a provider's API, as the index records it. */
export interface OpenApiToolSourceRecord {
  kind: "openapi";
  source: "apis-guru";
  /** The JSON spec in APIs.guru's directory, pinned to a commit. */
  specUrl: string;
  /** APIs.guru's name for the API (`stripe.com`, `googleapis.com:drive`) and the spec's version. */
  api: string;
  version: string;
  /** The API host the spec's servers name, which matched the provider. */
  host: string;
  match: "host" | "domain";
  /** The spec's size in bytes. */
  bytes: number;
  /** Where APIs.guru took the spec from, often the provider's own repository. */
  origin?: string;
  /** The spec's own license name and terms page, where it states them. */
  license?: string;
  terms?: string;
}

export type ToolSourceRecord = McpToolSourceRecord | OpenApiToolSourceRecord;

/** The connector fields a candidate fills: send them in a save with the rest of the connector. */
export type ToolSourceConnector =
  | { protocol: "mcp"; url: string; mcpAuth?: McpAuth }
  | { protocol: "mcp"; provider: string }
  | { protocol: "openapi"; provider: string; specUrl: string };

/** One candidate tool source for a provider, best first in a list. */
export type ToolSource = ToolSourceRecord & {
  /** What a connector built from it would send: merge into the save; nothing is saved for you. */
  connector: ToolSourceConnector;
  /** Under what terms the record's data is published. */
  license: string;
  /** Why open-connect can't list or call it as is, when it can't. */
  problem?: string;
};

export interface ToolSourceSummary {
  mcp: number;
  openapi: number;
  /** The kind and source of the best candidate, when there is one. */
  best?: { kind: "mcp" | "openapi"; source: ToolSourceRecord["source"] };
}

const LICENSES: Record<ToolSourceRecord["source"], string> = {
  catalog: "open-connect's own catalog (MIT), or Nango's (Elastic License 2.0) for a Nango entry.",
  "mcp-registry":
    "MCP registry metadata, CC0 1.0 (registry terms of service, §10). The server is the publisher's own.",
  "apis-guru":
    "APIs.guru directory, CC0 1.0. The spec is the provider's work: read its license and terms before reusing it.",
};

/** When the index was built and from what. */
export const toolSourcesSnapshot = TOOL_SOURCES_SNAPSHOT;

/** The MCP server a catalog entry names, when it is one fixed URL for everyone (no `${…}` to fill in). */
export function fixedMcpUrl(spec: ProviderSpec): string | undefined {
  const url = catalogMcpUrl(spec);
  return url === undefined || url.includes("${") ? undefined : url;
}

/** The fixed hosts of the provider's API base URL, or null when a template picks the host (a tenant's subdomain). */
function baseHosts(spec: ProviderSpec): string[] | null {
  const base = spec.proxy?.base_url;
  if (typeof base !== "string") return [];
  const hosts: string[] = [];
  for (const alternative of base.split(" || ")) {
    const host = /^https?:\/\/([^/?#]+)/i.exec(alternative.trim())?.[1]?.toLowerCase();
    if (!host || host.includes("${")) return null;
    hosts.push(host.replace(/:\d+$/, ""));
  }
  return hosts;
}

function problemOf(provider: string, spec: ProviderSpec, record: ToolSourceRecord): string | undefined {
  if (record.kind === "openapi") {
    if (record.bytes > OPENAPI_MAX_BYTES) {
      return `The spec is ${record.bytes} bytes, over the ${OPENAPI_MAX_BYTES} open-connect reads.`;
    }
    const auth = openApiAuthProblem(provider, spec.auth_mode) ?? misplacedKeyProblem(spec);
    if (auth) return `An openapi connector can't sign in to this provider: ${auth}`;
    // The connector calls the catalog's base URL, never the spec's servers.
    const hosts = baseHosts(spec);
    if (hosts?.length === 0) {
      return "The provider's catalog entry has no API base URL, so an openapi connector has nowhere to call.";
    }
    if (hosts && !hosts.includes(record.host)) {
      return `The spec describes the API at ${record.host}, but an openapi connector calls the provider's base URL on ${hosts.join(" or ")}.`;
    }
    return undefined;
  }
  if (record.transport === "sse") {
    return "The server speaks the older HTTP+SSE transport; open-connect speaks streamable HTTP only.";
  }
  return undefined;
}

/**
 * Lower is better: usable first; then an MCP server on the provider's own domain (a catalog entry before
 * a registry one), one its publisher owns elsewhere, an OpenAPI spec on its API host, then on its
 * domain, then an MCP server for the provider's whole brand.
 */
function rank(source: ToolSource): number {
  const base =
    source.kind === "mcp"
      ? { host: 1, domain: 1, publisher: 2, brand: 5 }[source.match] - (source.source === "catalog" ? 1 : 0)
      : source.match === "host"
        ? 3
        : 4;
  return (source.problem ? 10 : 0) + base;
}

function toSource(provider: string, spec: ProviderSpec, record: ToolSourceRecord): ToolSource {
  const connector: ToolSourceConnector =
    record.kind === "openapi"
      ? { protocol: "openapi", provider, specUrl: record.specUrl }
      : record.provider !== undefined
        ? { protocol: "mcp", provider: record.provider }
        : {
            protocol: "mcp",
            url: record.url,
            // The registry names the headers, not their format: a bearer key is the usual one.
            ...(record.headers?.length
              ? {
                  mcpAuth: {
                    type: "key",
                    headers: record.headers.map((name) =>
                      name.toLowerCase() === "authorization" ? { name, prefix: "Bearer " } : { name },
                    ),
                  },
                }
              : {}),
          };
  const problem = problemOf(provider, spec, record);
  return { ...record, connector, license: LICENSES[record.source], ...(problem ? { problem } : {}) };
}

/**
 * The tool sources the index knows for a provider, best first: an MCP server on its own domain, then
 * one its publisher proved it owns, then an OpenAPI spec on its API host, then on its domain. A
 * provider whose own entry is an MCP server lists that server first. Nothing here is fetched or saved.
 * `resolves` says which catalog entries the caller's catalog has: a catalog MCP entry it lacks (Nango's,
 * with the fallback off) is left out, as a save naming it would be refused.
 */
export function toolSourcesFor(
  provider: string,
  spec: ProviderSpec | undefined,
  resolves: (name: string) => boolean = () => true,
): ToolSource[] {
  if (!spec) return [];
  return rankToolSources(
    provider,
    spec,
    Object.hasOwn(TOOL_SOURCES, provider) ? TOOL_SOURCES[provider]! : [],
    resolves,
  );
}

/** `toolSourcesFor` over given index records: the provider's own MCP URL added, ranked best first. */
export function rankToolSources(
  provider: string,
  spec: ProviderSpec,
  indexed: readonly ToolSourceRecord[],
  resolves: (name: string) => boolean = () => true,
): ToolSource[] {
  const records = indexed.filter(
    (record) => record.kind !== "mcp" || record.provider === undefined || resolves(record.provider),
  );
  const own = fixedMcpUrl(spec);
  if (own && !records.some((r) => r.kind === "mcp" && r.provider === provider)) {
    records.unshift({
      kind: "mcp",
      source: "catalog",
      url: own,
      transport: "streamable-http",
      match: "host",
      ownDomain: true,
      provider,
    });
  }
  // An MCP entry signs in to its server, not to an API an OpenAPI spec describes.
  const mcpOnly = spec.auth_mode === "MCP_OAUTH2" || spec.auth_mode === "MCP_OAUTH2_GENERIC";
  return records
    .filter((record) => !(mcpOnly && record.kind === "openapi"))
    .map((record) => toSource(provider, spec, record))
    .map((source, index) => ({ source, index }))
    .sort((a, b) => rank(a.source) - rank(b.source) || a.index - b.index)
    .map(({ source }) => source);
}

/** How many candidates of each kind a provider has, and the best one's kind. */
export function toolSourceSummary(sources: readonly ToolSource[]): ToolSourceSummary {
  const best = sources[0];
  return {
    mcp: sources.filter((source) => source.kind === "mcp").length,
    openapi: sources.filter((source) => source.kind === "openapi").length,
    ...(best ? { best: { kind: best.kind, source: best.source } } : {}),
  };
}
