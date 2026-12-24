import {
  type FakeMcpServer,
  type McpQuirks,
  startFakeMcpServer,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach } from "vitest";
import type { ConnectorInput } from "../src/connectors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { OpenConnectOptions, Principal } from "../src/types.js";
import { alice, key } from "./helpers.js";

export const BASE = "https://app.example.com/connect";
export const root: Principal = { type: "user", id: "root" };
export const carol: Principal = { type: "user", id: "carol" };
export const SECRET = "PLANTED-client-secret-0123456789";

const servers: FakeMcpServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

export async function mcpServer(quirks: Partial<McpQuirks> = {}): Promise<FakeMcpServer> {
  const server = await startFakeMcpServer(quirks);
  servers.push(server);
  return server;
}

export interface Setup {
  connect: OpenConnect;
  storage: Storage;
  clock: { now: number };
  errors: Error[];
  keys: { current: string; keys: Record<string, string> };
}

/**
 * root is an admin through a grant in code; alice and bob are in "support", carol in nothing. The
 * static connection "linear" is a loopback MCP server, which only code may use in dev mode.
 */
export function setup(extra: Partial<OpenConnectOptions> & { server?: FakeMcpServer } = {}): Setup {
  const { server, ...rest } = extra;
  const storage = extra.storage ?? memoryStorage();
  const clock = { now: Date.parse("2026-12-18T00:00:00Z") };
  const errors: Error[] = [];
  const keys = { current: "k1", keys: { k1: key() } };
  const connect = openConnect({
    storage,
    encryptionKeys: keys,
    baseUrl: BASE,
    connections: server
      ? { linear: { provider: "linear-mcp", overrides: { mcp_server_url: server.serverUrl } } }
      : {},
    tools: server
      ? { "linear.search": { connection: "linear", token: "user", capability: "linear:read" } }
      : {},
    grants: { "open-connect:admin": ["user:root"], "linear:read": ["group:support"] },
    groups: (principal) => (principal.id === "alice" || principal.id === "bob" ? ["support"] : []),
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
    definitionsRefreshMs: 0,
    // Typed keys are tried against the provider; key-check.test.ts turns that on, with a fake one.
    checkKeys: false,
    ...rest,
  });
  return { connect, storage, clock, errors, keys };
}

export function mcpConnector(server: FakeMcpServer, extra: Partial<ConnectorInput> = {}): ConnectorInput {
  return {
    slug: "notes",
    name: "Notes",
    protocol: "mcp",
    url: server.serverUrl,
    authMode: "user",
    allowedGroups: ["support"],
    ...extra,
  };
}

/**
 * The fake MCP server as if it were at a public address, through an injected fetch: personal
 * connectors never get allowHosts, so they can't reach 127.0.0.1. Nothing connects to the address.
 */
export function publicFront(server: FakeMcpServer, origin = "https://93.184.215.14") {
  const local = new URL(server.url).origin;
  const swap = (text: string, from: string, to: string) =>
    text.replaceAll(from, to).replaceAll(encodeURIComponent(from), encodeURIComponent(to));
  const frontFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(origin)) return fetch(input, init);
    const sent = init?.body;
    const body =
      typeof sent === "string" || sent instanceof URLSearchParams
        ? swap(String(sent), origin, local)
        : sent instanceof ArrayBuffer || sent instanceof Uint8Array
          ? swap(Buffer.from(sent as ArrayBuffer).toString("utf8"), origin, local)
          : sent;
    const response = await fetch(swap(url, origin, local), {
      ...init,
      ...(body !== undefined ? { body } : {}),
    });
    const headers = new Headers();
    for (const [name, value] of response.headers) headers.set(name, swap(value, local, origin));
    headers.delete("content-length");
    headers.delete("content-encoding");
    return new Response(swap(await response.text(), local, origin), { status: response.status, headers });
  };
  return {
    fetch: frontFetch,
    serverUrl: swap(server.serverUrl, local, origin),
    approve: (authorizeUrl: string) => server.approve(swap(authorizeUrl, origin, local)),
  };
}

export async function connectorConnect(
  s: Setup,
  server: Pick<FakeMcpServer, "approve">,
  principal: Principal = alice,
  slug = "notes",
) {
  const link = await s.connect.connectUrl({ connection: slug, principal });
  const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  const callback = new URL(await server.approve(begun.url));
  return s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
}
