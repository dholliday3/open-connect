import { getProvider } from "@nangohq/providers";
import { describe, expect, it } from "vitest";
import type { ProviderSpec } from "../src/catalog.js";
import { OWNED_PROVIDERS } from "../src/providers/catalog/index.js";

/**
 * An owned entry whose name Nango's catalog also has must not break a connection written against
 * Nango's entry (design §10): same auth mode, the same connection_config keys or more, the same
 * API host and path depth, the same MCP server URL and the same proxy header names; and where Nango
 * lists the provider's domains (`allowed_hosts`), ours lists them too, so a host filled from a value
 * is still held to them (self-serve.md, "connectionConfig"). Every
 * intentional difference is listed here with its reason; the same list is in design.md §10.
 */
const ALLOWED: Record<string, string> = {
  "google-service-account auth_mode":
    "Google service accounts sign an RS256 JWT and exchange it for a token; open-connect models that as JWT, Nango as TWO_STEP. Same grant, same credential fields.",
  "trello auth_mode":
    "Trello's OAuth 1.0a isn't supported; the key-and-token Authorization header is Trello's documented REST authorization.",
  "google-analytics base_url":
    "Google sunset the Universal Analytics APIs under www.googleapis.com/analytics on July 1, 2024; the entry points at the GA4 Data API host.",
  "brex-api-key base_url":
    "Brex: \"currently only offers a production API server at https://api.brex.com\"; platform.brexapis.com isn't on Brex's pages.",
  "gong-oauth base_url":
    "Gong: each company has its own base URL, returned as api_base_url_for_customer; there is no shared api.gong.io.",
  "salesloft base_url":
    "Salesloft's developer pages don't name an API host to source; an operator sets one with overrides.",
  "supabase headers":
    'Supabase: "Send publishable and secret keys on the apikey header, not on Authorization: Bearer"; they aren\'t JWTs, so anything that verifies the Bearer header as one fails.',
  "sentry-mcp mcp_server_url":
    "Sentry's protected-resource metadata and docs name https://mcp.sentry.dev/mcp as the server; Nango's URL is the bare host.",
};

type Check = "auth_mode" | "connection_config" | "base_url" | "mcp_server_url" | "headers" | "allowed_hosts";

const MCP_MODES = new Set(["MCP_OAUTH2", "MCP_OAUTH2_GENERIC"]);

/** Each ` || ` alternative of a URL template as host and path depth, with template keys kept. */
function shapes(template: string | undefined): string[] {
  if (!template) return [];
  return template.split(" || ").map((alternative) => {
    const plain = alternative.replace(/\$\{connectionConfig\.([^}]+)\}/g, "{$1}");
    const match = /^(?:https:\/\/)?([^/?]*)([^?]*)/.exec(plain);
    const host = match?.[1] ?? "";
    const path = (match?.[2] ?? "").replace(/\/+$/, "");
    return `${host} depth ${path === "" ? 0 : path.split("/").length - 1}`;
  });
}

function nangoMcpUrl(spec: ProviderSpec): string | undefined {
  const base = spec.proxy?.base_url;
  if (!base) return undefined;
  const endpoint = spec.mcp_endpoint ?? "/";
  return endpoint === "/" ? base : `${base.replace(/\/+$/, "")}${endpoint}`;
}

/** Whether one of our URL's ` || ` alternatives is Nango's URL (trailing slashes aside). */
function sameMcpUrl(ours: string | undefined, theirs: string | undefined): boolean {
  const norm = (url: string) => url.replace(/\/+(\?|$)/, "$1");
  if (ours === undefined || theirs === undefined) return ours === theirs;
  return ours.split(" || ").some((alternative) => norm(alternative) === norm(theirs));
}

/** What breaks when a connection written against Nango's entry resolves to ours. */
function differences(ours: ProviderSpec, nango: ProviderSpec): Partial<Record<Check, string>> {
  const out: Partial<Record<Check, string>> = {};
  if (ours.auth_mode !== nango.auth_mode) out.auth_mode = `${ours.auth_mode} vs ${nango.auth_mode}`;
  const missingKeys = Object.keys(nango.connection_config ?? {}).filter(
    (key) => !Object.hasOwn(ours.connection_config ?? {}, key),
  );
  if (missingKeys.length > 0) out.connection_config = `missing ${missingKeys.join(", ")}`;
  if (MCP_MODES.has(nango.auth_mode) || nango.mcp_endpoint !== undefined) {
    // An MCP connection reaches its server URL, not a proxy base URL.
    const theirs = nangoMcpUrl(nango);
    if (!sameMcpUrl(ours.mcp_server_url ?? nangoMcpUrl(ours), theirs))
      out.mcp_server_url = `${ours.mcp_server_url} vs ${theirs}`;
  } else {
    const ourShapes = shapes(ours.proxy?.base_url);
    const lost = shapes(nango.proxy?.base_url).filter((shape) => !ourShapes.includes(shape));
    if (lost.length > 0) out.base_url = `lost ${lost.join(", ")} (ours: ${ourShapes.join(", ") || "none"})`;
  }
  const ourHeaders = new Set(Object.keys(ours.proxy?.headers ?? {}).map((h) => h.toLowerCase()));
  const mcp = MCP_MODES.has(nango.auth_mode) || nango.mcp_endpoint !== undefined;
  const lostHeaders = Object.keys(nango.proxy?.headers ?? {})
    .map((h) => h.toLowerCase())
    // The MCP client sets its own Accept and Content-Type on the streamable HTTP transport.
    .filter((h) => !(mcp && (h === "accept" || h === "content-type")))
    .filter((h) => !ourHeaders.has(h));
  if (lostHeaders.length > 0) out.headers = `missing ${lostHeaders.join(", ")}`;
  if ((nango.allowed_hosts ?? []).length > 0 && (ours.allowed_hosts ?? []).length === 0) {
    out.allowed_hosts = `missing (Nango's: ${nango.allowed_hosts!.join(", ")})`;
  }
  return out;
}

const shared = Object.entries(OWNED_PROVIDERS).flatMap(([slug, entry]) => {
  const nango = getProvider(slug) as unknown as ProviderSpec | null;
  return nango ? [[slug, entry.spec, nango] as const] : [];
});

describe("open-connect's catalog keeps Nango-written connections working", () => {
  it.each(shared)("%s matches Nango's entry or lists why not", (slug, ours, nango) => {
    const unexplained = Object.entries(differences(ours, nango))
      .filter(([check]) => !Object.hasOwn(ALLOWED, `${slug} ${check}`))
      .map(([check, detail]) => `${check}: ${detail}`);
    expect(unexplained, slug).toEqual([]);
  });

  it("lists only differences that still exist", () => {
    const real = new Set(
      shared.flatMap(([slug, ours, nango]) =>
        Object.keys(differences(ours, nango)).map((c) => `${slug} ${c}`),
      ),
    );
    expect(Object.keys(ALLOWED).filter((key) => !real.has(key))).toEqual([]);
  });
});
