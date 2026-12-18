import type { ProviderSpec } from "../catalog.js";

/**
 * The rules that tie a tool source (an MCP server in the registry, an OpenAPI spec in APIs.guru) to a
 * catalog provider. `pnpm tool-sources` runs them; the engine only reads their output.
 */

/**
 * The registrable domain of a host under the public suffix list (private section included, so each
 * name under herokuapp.com or googleapis.com is its own), or null when the host is a public suffix.
 */
export type RegistrableDomain = (host: string) => string | null;

/** What a provider's catalog entry says about where it lives. */
export interface ProviderHosts {
  /** Fixed hosts of its API and MCP server. */
  hosts: string[];
  /** Registrable domains of its API, MCP and listed hosts. */
  domains: string[];
  /** Registrable domains of its sign-in hosts that are named after it (hubspot.com for HubSpot's API on hubapi.com). */
  signInDomains: string[];
  /** Name words that tell it from others of its brand (`drive` in google-drive); empty for the brand itself. */
  tokens: string[];
  /** Registrable domains its catalog entry puts a template in front of (`${subdomain}.zendesk.com`): their subdomains are its customers'. */
  tenantDomains: string[];
}

/** Where a tool source is served from, and the words that name it. */
export interface MatchCandidate {
  /** Its fixed host, lower case. */
  host?: string;
  /** The registrable domain of its host, also when a subdomain is a template (`{tenant}.zendesk.com`). */
  hostDomain?: string;
  /**
   * Who published it, for a registry entry, whose claim must be the provider's: the registrable domain
   * its namespace proves (`com.notion/…` is notion.com), or the GitHub account of an `io.github.*` name.
   * `namespace` is the domain the registry checked, which can be a subdomain (`mcp.cloudflare.com`).
   */
  publisher?: { domain?: string; namespace?: string; githubOwner?: string };
  /** An OpenAPI spec's API, without version words (`graph` for graph and graph-beta): one API per spec. */
  family?: string;
  /** Lower-case words from its host, name and path. */
  tokens: string[];
}

/**
 * How a source matched: `host`, the provider's own API or MCP host; `domain`, a host under a domain the
 * provider owns; `publisher`, a registry namespace the provider owns, on a host elsewhere; `brand`, an
 * MCP server on the domain of a brand with several products that names none of them, for one of those
 * products (Atlassian's server for Jira and Confluence).
 */
export type MatchKind = "host" | "domain" | "publisher" | "brand";

/** Name words that say nothing about which product a provider is. Our choice, from the catalogs' slugs. */
const GENERIC_TOKENS = new Set([
  "mcp",
  "api",
  "apis",
  "oauth",
  "oauth2",
  "app",
  "apps",
  "basic",
  "key",
  "cc",
  "sandbox",
  "staging",
  "server",
  "client",
  "generic",
  "pat",
  "token",
  "jwt",
  "sso",
  "rest",
  "v1",
  "v2",
  "v3",
  "v4",
  "admin",
  "partner",
  "personal",
  "legacy",
  "sse",
  "http",
  "www",
  "com",
]);

/** Lower-case words of a name, host or path: split on anything but letters and digits. */
export function words(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((word) => word !== "");
}

/**
 * The hosts a catalog URL template names, one per ` || ` alternative: a fixed host, or the registrable
 * domain after a template in the host. A host that is all template (`https://${…}/…`) names nothing.
 */
export function templateHosts(
  template: unknown,
  registrable: RegistrableDomain,
): { hosts: string[]; domains: string[]; templated: string[] } {
  const hosts: string[] = [];
  const domains: string[] = [];
  const templated: string[] = [];
  // Some entries hold an object where a URL usually is (token_url by grant type): no host to read.
  if (typeof template !== "string") return { hosts, domains, templated };
  for (const alternative of template.split(" || ")) {
    const authority = /^https?:\/\/([^/?#]+)/i.exec(alternative.trim())?.[1];
    if (!authority || authority.includes("@")) continue;
    // A port, fixed or a template, isn't part of the host.
    const host = authority
      .replace(/:(\d+|\$\{[^}]*\})$/, "")
      .toLowerCase()
      .replace(/\.$/, "");
    const end = host.lastIndexOf("}");
    if (end === -1) {
      if (!plainHost(host)) continue;
      hosts.push(host);
      const domain = registrable(host);
      if (domain) domains.push(domain);
      continue;
    }
    const suffix = host.slice(end + 1);
    if (!suffix.startsWith(".") || !plainHost(suffix.slice(1))) continue;
    const domain = registrable(suffix.slice(1));
    // `${tenant}.zendesk.com` names zendesk.com; `${tenant}.com` or `api.${domain}` names nothing.
    if (domain && suffix.endsWith(`.${domain}`)) {
      domains.push(domain);
      templated.push(domain);
    }
  }
  return { hosts, domains, templated };
}

/** A DNS name with at least one dot, not an IP address. */
function plainHost(host: string): boolean {
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) && !/^[0-9.]+$/.test(host);
}

/** Whether a sign-in domain is named after the provider: a name word in its first label, or the reverse. */
function namedAfter(domain: string, name: string, displayName: string): boolean {
  const label = domain.split(".")[0] ?? "";
  const display = words(displayName).join("");
  return (
    words(name).some((word) => word.length >= 3 && !GENERIC_TOKENS.has(word) && label.includes(word)) ||
    (label.length >= 3 && display.includes(label))
  );
}

/** Where a provider lives, from its catalog entry. */
export function providerHosts(
  name: string,
  spec: ProviderSpec,
  registrable: RegistrableDomain,
): ProviderHosts {
  const hosts = new Set<string>();
  const domains = new Set<string>();
  const tenant = new Set<string>();
  for (const template of [spec.proxy?.base_url, spec.mcp_server_url]) {
    const found = templateHosts(template, registrable);
    for (const host of found.hosts) hosts.add(host);
    for (const domain of found.domains) domains.add(domain);
    for (const domain of found.templated) tenant.add(domain);
  }
  for (const listed of spec.allowed_hosts ?? []) {
    if (typeof listed !== "string") continue;
    const domain = registrable(listed.toLowerCase());
    if (domain) domains.add(domain);
  }
  // Sign-in hosts count only when named after the provider: some sign in through a shared identity service.
  const signIn = new Set<string>();
  for (const template of [spec.authorization_url, spec.token_url]) {
    const found = templateHosts(template, registrable);
    for (const domain of found.domains) {
      if (!domains.has(domain) && namedAfter(domain, name, String(spec.display_name ?? "")))
        signIn.add(domain);
    }
    for (const domain of found.templated) tenant.add(domain);
  }
  const labels = new Set([...domains, ...signIn].flatMap((domain) => words(domain)));
  const slug = words(name).filter((word) => !GENERIC_TOKENS.has(word));
  // google-drive: the first word is the brand when more words follow it.
  const specific = slug.length > 1 ? slug.slice(1) : slug;
  return {
    hosts: [...hosts].sort(),
    domains: [...domains].sort(),
    signInDomains: [...signIn].sort(),
    tokens: [...new Set(specific.filter((word) => !labels.has(word)))].sort(),
    tenantDomains: [...tenant].sort(),
  };
}

/**
 * The domain an MCP registry name's namespace proves: `com.notion/mcp` is notion.com,
 * `com.googleapis.compute/mcp` compute.googleapis.com. The registry checks a reverse-DNS namespace by
 * DNS or HTTP before it publishes; `io.github.*` names are checked against a GitHub account instead,
 * so they prove no domain.
 */
export function namespaceDomain(serverName: string): string | null {
  const namespace = serverName.split("/")[0] ?? "";
  if (/^io\.github\./i.test(namespace)) return null;
  const labels = namespace.toLowerCase().split(".");
  if (labels.length < 2 || !labels.every((label) => /^[a-z0-9-]+$/.test(label))) return null;
  return labels.reverse().join(".");
}

/** The GitHub account an `io.github.<account>/…` registry name was checked against, else null. */
export function githubOwner(serverName: string): string | null {
  return /^io\.github\.([A-Za-z0-9-]+)\//.exec(serverName)?.[1]?.toLowerCase() ?? null;
}

/** Words a company adds to its GitHub account name (getsentry, notionhq, stripe-samples is not one). */
const ACCOUNT_AFFIXES = ["get", "hq", "inc", "io", "app", "labs", "dev", "team", "official", "ai", "corp"];

/**
 * Whether a GitHub account is the provider's by name: a name word or domain label, alone or with a
 * company affix (getsentry for sentry, zoom for zoom; not apifymcpfactory for apify).
 */
function ownerNamedAfter(owner: string, name: string, where: ProviderHosts): boolean {
  const account = words(owner).join("");
  const names = [
    ...words(name).filter((word) => !GENERIC_TOKENS.has(word)),
    ...[...where.domains, ...where.signInDomains].map((domain) => domain.split(".")[0] ?? ""),
  ].filter((word) => word.length >= 3);
  return names.some(
    (word) =>
      account === word ||
      ACCOUNT_AFFIXES.some((affix) => account === `${affix}${word}` || account === `${word}${affix}`),
  );
}

/** An API's name without version words: `graph-beta` and `graph` are one API. */
export function apiFamily(api: string): string {
  return words(api.split(":").at(-1) ?? api)
    .filter((word) => !/^(v\d+[a-z0-9]*|\d+|beta|alpha|preview)$/.test(word))
    .join("-");
}

/** A registry publisher's claim to be the provider, from its name alone (no host rules). */
function namesProvider(
  publisher: NonNullable<MatchCandidate["publisher"]>,
  name: string,
  where: ProviderHosts,
): boolean {
  const domain = publisher.domain;
  if (domain && (where.domains.includes(domain) || where.signInDomains.includes(domain))) return true;
  return !!publisher.githubOwner && ownerNamedAfter(publisher.githubOwner, name, where);
}

/**
 * Matches each candidate to the providers it belongs to: by its host (`host`) or a host under the
 * provider's domain (`domain`). A registry entry counts only when its publisher is the provider: its
 * namespace is on the provider's domain (`publisher` when its host is elsewhere), or it is an
 * `io.github.*` account named after the provider serving from the provider's own host or domain. So a
 * server called notion-mcp on someone else's host belongs to no provider.
 *
 * A GitHub account's name is only taken to be the provider's, so it counts only where the provider
 * alone serves: never on a host the registry also lists under publishers that aren't the provider
 * (mcp.apify.com runs anyone's actor), nor on a customer's subdomain of a domain the catalog puts a
 * template in front of (`${subdomain}.zendesk.com`). On such a domain a namespace proves the
 * provider only when it is the domain itself or one of the provider's own hosts: anyone with a
 * customer subdomain can pass the registry's HTTP check for it.
 *
 * When providers of different products share a domain (Atlassian's Jira and Confluence, Google's APIs),
 * a candidate goes only to those whose product words it has. Failing that, an MCP server serves the
 * brand: the brand's own entry keeps its match, and each product whose API domain it is on gets it as
 * `brand`. An OpenAPI spec goes to a product on its exact host when that host serves one API, or else
 * to the brand's own entry (no product words).
 */
export function matchCandidates<C extends MatchCandidate>(
  providers: ReadonlyMap<string, ProviderHosts>,
  candidates: readonly C[],
): Map<string, { candidate: C; match: MatchKind }[]> {
  const byHost = new Map<string, string[]>();
  const byDomain = new Map<string, string[]>();
  const tenantDomains = new Set<string>();
  const add = (index: Map<string, string[]>, key: string, name: string) => {
    const list = index.get(key);
    if (list) list.push(name);
    else index.set(key, [name]);
  };
  for (const [name, where] of providers) {
    for (const host of where.hosts) add(byHost, host, name);
    for (const domain of [...where.domains, ...where.signInDomains]) add(byDomain, domain, name);
    for (const domain of where.tenantDomains) tenantDomains.add(domain);
  }
  const families = new Map<string, Set<string>>();
  // Every registry publisher listing a server on each host, once each.
  const publishersOn = new Map<string, Map<string, NonNullable<MatchCandidate["publisher"]>>>();
  for (const candidate of candidates) {
    if (candidate.host && candidate.publisher) {
      const set = publishersOn.get(candidate.host) ?? new Map();
      const { domain, namespace, githubOwner } = candidate.publisher;
      set.set(`${domain ?? ""} ${namespace ?? ""} ${githubOwner ?? ""}`, candidate.publisher);
      publishersOn.set(candidate.host, set);
    }
    if (candidate.family === undefined || !candidate.host) continue;
    const set = families.get(candidate.host) ?? new Set<string>();
    set.add(candidate.family);
    families.set(candidate.host, set);
  }
  const soleOnHost = new Map<string, boolean>();
  /** Whether every publisher the registry lists on this host is the provider. */
  const providerAlone = (host: string, name: string) => {
    const key = `${host} ${name}`;
    let alone = soleOnHost.get(key);
    if (alone === undefined) {
      const where = providers.get(name)!;
      alone = [...(publishersOn.get(host)?.values() ?? [])].every((p) => namesProvider(p, name, where));
      soleOnHost.set(key, alone);
    }
    return alone;
  };
  const out = new Map<string, { candidate: C; match: MatchKind }[]>();
  for (const candidate of candidates) {
    const { publisher } = candidate;
    const claimed = (name: string) => {
      if (!publisher) return true;
      const where = providers.get(name)!;
      const ownHost = !!candidate.host && where.hosts.includes(candidate.host);
      const { domain } = publisher;
      if (domain && (where.domains.includes(domain) || where.signInDomains.includes(domain))) {
        const namespace = publisher.namespace ?? domain;
        if (namespace === domain || !tenantDomains.has(domain) || where.hosts.includes(namespace))
          return true;
      }
      if (!publisher.githubOwner || !candidate.host) return false;
      const onTenant = !ownHost && tenantDomains.has(candidate.hostDomain ?? "");
      return (
        !onTenant &&
        ownerNamedAfter(publisher.githubOwner, name, where) &&
        providerAlone(candidate.host, name)
      );
    };
    const found = new Map<string, MatchKind>();
    const note = (names: string[] | undefined, kind: MatchKind) => {
      for (const name of names ?? []) if (!found.has(name) && claimed(name)) found.set(name, kind);
    };
    if (candidate.host) note(byHost.get(candidate.host), "host");
    if (candidate.hostDomain) note(byDomain.get(candidate.hostDomain), "domain");
    if (publisher?.domain) note(byDomain.get(publisher.domain), "publisher");
    if (found.size === 0) continue;
    let keep = [...found.entries()];
    const brands = new Set(keep.map(([name]) => providers.get(name)!.tokens.join("-")));
    if (brands.size > 1) {
      const have = new Set(candidate.tokens);
      const named = keep.filter(([name]) => providers.get(name)!.tokens.some((token) => have.has(token)));
      if (named.length > 0) keep = named;
      else if (candidate.family === undefined) {
        keep = keep
          .filter(
            ([name, kind]) =>
              kind === "host" ||
              (kind === "domain" && providers.get(name)!.domains.includes(candidate.hostDomain ?? "")),
          )
          .map(([name, kind]) => [
            name,
            kind === "host" || providers.get(name)!.tokens.length === 0 ? kind : "brand",
          ]);
      } else {
        const oneApi = (families.get(candidate.host ?? "")?.size ?? 0) <= 1;
        keep = keep.filter(
          ([name, kind]) => kind === "host" && (oneApi || providers.get(name)!.tokens.length === 0),
        );
      }
    }
    for (const [name, match] of keep) {
      const list = out.get(name) ?? [];
      list.push({ candidate, match });
      out.set(name, list);
    }
  }
  return out;
}

/** Query parameter names that carry a credential. Our list, from common API conventions. */
const CREDENTIAL_PARAM = /^(api[-_]?key|key|token|access[-_]?token|auth|secret|password|sig|signature)$/i;

/** One server as the MCP registry's `GET /v0.1/servers` lists it (the fields read here). */
export interface RegistryEntry {
  server: {
    name: string;
    version: string;
    remotes?: { type: string; url: string; headers?: { name?: unknown; isRequired?: unknown }[] }[];
    packages?: unknown[];
  };
  _meta?: Record<string, { status?: string } | undefined>;
}

/** A registry server's remote, as a match candidate. */
export interface RegistryRemote extends MatchCandidate {
  registryName: string;
  version: string;
  url: string;
  transport: "streamable-http" | "sse";
  /** Request headers the registry marks required (names only). */
  headers: string[];
}

/**
 * The remote endpoints of registry servers that open-connect could connect to: active, streamable HTTP
 * or SSE, https, and a fixed URL. Package-only servers (stdio, run beside the agent from npm or PyPI)
 * have none: open-connect connects to remote servers only. A URL with `{variables}` is skipped too, as
 * a connector needs one URL, and so is one whose query names a credential (`?api_key=`), which the
 * index would otherwise commit.
 */
export function registryRemotes(entries: readonly RegistryEntry[], registrable: RegistrableDomain) {
  const remotes: RegistryRemote[] = [];
  const skipped = { inactive: 0, packageOnly: 0, templated: 0, notHttps: 0, credentialInUrl: 0 };
  for (const entry of entries) {
    const status = entry._meta?.["io.modelcontextprotocol.registry/official"]?.status;
    if (status !== undefined && status !== "active") {
      skipped.inactive++;
      continue;
    }
    const listed = (entry.server.remotes ?? []).filter(
      (r) => r.type === "streamable-http" || r.type === "sse",
    );
    if (listed.length === 0) {
      skipped.packageOnly++;
      continue;
    }
    const namespace = namespaceDomain(entry.server.name);
    const domain = namespace ? registrable(namespace) : null;
    const owner = githubOwner(entry.server.name);
    const publisher = {
      ...(domain ? { domain, namespace: namespace! } : {}),
      ...(owner ? { githubOwner: owner } : {}),
    };
    for (const remote of listed) {
      if (remote.url.includes("{")) {
        skipped.templated++;
        continue;
      }
      let url: URL;
      try {
        url = new URL(remote.url);
      } catch {
        skipped.notHttps++;
        continue;
      }
      if (url.protocol !== "https:" || url.username || url.password) {
        skipped.notHttps++;
        continue;
      }
      if ([...url.searchParams.keys()].some((key) => CREDENTIAL_PARAM.test(key))) {
        skipped.credentialInUrl++;
        continue;
      }
      const host = url.hostname.toLowerCase();
      const hostDomain = registrable(host);
      remotes.push({
        registryName: entry.server.name,
        version: entry.server.version,
        url: remote.url,
        transport: remote.type as RegistryRemote["transport"],
        headers: (remote.headers ?? [])
          .filter((h) => h.isRequired === true && typeof h.name === "string")
          .map((h) => h.name as string),
        host,
        ...(hostDomain ? { hostDomain } : {}),
        publisher,
        tokens: [...words(entry.server.name), ...words(host), ...words(url.pathname)],
      });
    }
  }
  return { remotes, skipped };
}
