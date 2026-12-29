import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  type ConnectorInput,
  memoryStorage,
  type OpenConnect,
  openConnect,
  type Principal,
} from "@dholliday3/open-connect";
import { type FakeMcpServer, startFakeMcpServer } from "@dholliday3/open-connect-fake-provider";
import type { ConnectionAuthResolver, DynamicContext } from "eve/connections";
import type { ApprovalContext, ApprovalStatus } from "eve/tools/approval";
import { afterEach } from "vitest";
import { type ConnectorConnectionsOptions, connectorConnections } from "../extension/lib/runtime.js";

export const root: Principal = { type: "user", id: "root" };
export const APP: Principal = { type: "app", id: "app" };
export const READ = { readOnlyHint: true };

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((close) => close()));
});

export function setup() {
  const errors: Error[] = [];
  const clock = { now: Date.parse("2026-12-29T00:00:00Z") };
  const connect = openConnect({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: Buffer.alloc(32, 7).toString("base64") } },
    baseUrl: "https://agent.example.com/connect",
    allowBearerLinks: true,
    connections: {},
    grants: { "open-connect:admin": ["user:root"] },
    groups: ({ id }) => (id === "ada" || id === "bob" ? ["team"] : []),
    onError: (error) => errors.push(error),
    now: () => new Date(clock.now),
    definitionsRefreshMs: 0,
    allowHosts: ["127.0.0.1"],
    checkKeys: false,
  });
  return { connect, errors, clock };
}

export async function mcp(quirks: Parameters<typeof startFakeMcpServer>[0] = {}): Promise<FakeMcpServer> {
  const server = await startFakeMcpServer({ noAuth: true, ...quirks });
  closers.push(() => server.close());
  return server;
}

export const save = (connect: OpenConnect, extra: Partial<ConnectorInput>) =>
  connect.admin.saveConnector(
    {
      slug: "issues",
      name: "Issues",
      protocol: "mcp",
      authMode: "app",
      allowedGroups: ["team"],
      ...(extra.protocol === "openapi" ? {} : { mcpAuth: { type: "none" } }),
      ...extra,
    },
    root,
  );

const person = (id: string) => ({
  attributes: {},
  authenticator: "test",
  issuer: "test",
  principalId: id,
  principalType: "user",
});

/** A turn as eve gives it to a resolver, with a memo that caches like eve's. */
export function turn(id = "ada", joined: string[] = [], turnId = "t1") {
  const cache = new Map<string, unknown>();
  const auth = person(id);
  return {
    session: {
      id: "s1",
      auth: {
        current: auth,
        initiator: auth,
        ...(joined.length > 0 ? { steeredBy: joined.map(person) } : {}),
      },
    },
    conversation: { space: { id: "c1", type: "shared" } },
    turn: { id: turnId, status: "running", input: [] },
    memo: async (key: unknown, fn: () => unknown) => {
      const k = JSON.stringify(key);
      if (!cache.has(k)) cache.set(k, JSON.parse(JSON.stringify(await fn())));
      return cache.get(k);
    },
  } as unknown as Pick<DynamicContext, "session" | "conversation" | "turn" | "memo">;
}

export interface Offered {
  tools?: { allow?: string[]; block?: string[] };
  operations?: { allow?: string[]; block?: string[] };
  approval: (ctx: ApprovalContext) => ApprovalStatus | Promise<ApprovalStatus>;
  auth?: ConnectionAuthResolver;
  headers?: (ctx: unknown) => Promise<Record<string, string>>;
}

export async function offered(
  connect: OpenConnect,
  options: ConnectorConnectionsOptions = {},
  slug = "issues",
) {
  const set = await connectorConnections(connect, turn(), options);
  return (set as unknown as Record<string, Offered>)[slug]!;
}

/** A server for an OpenAPI spec, which can change; `reads` counts how often it was asked for. */
export async function specServer(spec: object | string) {
  const served = { spec, reads: 0, status: 200, url: "" };
  const server = createServer((_request, response) => {
    served.reads++;
    const text = typeof served.spec === "string" ? served.spec : JSON.stringify(served.spec);
    response.writeHead(served.status, { "content-type": "application/json" }).end(text);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  closers.push(() => new Promise((resolve) => server.close(resolve)));
  served.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/openapi.json`;
  return served;
}

export const openApi = (paths: object) => ({ openapi: "3.1.0", paths });

/** What to save for an OpenAPI connector on this spec. */
export const openApiConnector = (specUrl: string): Partial<ConnectorInput> => ({
  protocol: "openapi",
  provider: "sybill",
  authMode: "user",
  dmOnly: false,
  specUrl,
});
