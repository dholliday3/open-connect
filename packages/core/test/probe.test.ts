import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { MCP_MAX_BYTES } from "../src/mcp.js";
import { connectorConnect, mcpConnector, mcpServer, publicFront, root, setup } from "./connector-helpers.js";
import { alice } from "./helpers.js";

async function failure(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error("expected it to fail");
    },
    (error: unknown) => error,
  );
}

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((close) => close()));
});

/** A bare server on 127.0.0.1 answering with `handle`. */
interface RawAnswer {
  status: number;
  headers?: Record<string, string>;
  body?: string;
}

async function rawServer(handle: (path: string, origin: string) => RawAnswer): Promise<string> {
  let origin = "";
  const server = createServer((request, response) => {
    const answer = handle(new URL(request.url ?? "/", origin).pathname, origin);
    response.writeHead(answer.status, { "content-type": "application/json", ...answer.headers });
    response.end(answer.body ?? "");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  closers.push(
    () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  return origin;
}

describe("admin.probeMcp refusals", () => {
  it("refuses a non-admin while personal connectors are off, and audits it without the URL", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const refused = await failure(s.connect.admin.probeMcp(server.serverUrl, { actor: alice }));
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).code).toBe("not_granted");
    expect(server.calls.unauthenticated).toBe(0);
    const events = await s.storage.listAudit({});
    expect(events).toEqual([
      expect.objectContaining({ action: "connector_probe", decision: "refused", code: "not_granted" }),
    ]);
    expect(JSON.stringify(events)).not.toContain("127.0.0.1");
  });

  it("refuses a non-admin an org probe even with personal connectors on", async () => {
    const s = setup({ allowUserConnectors: true });
    const refused = await failure(
      s.connect.admin.probeMcp("https://mcp.example.com/mcp", { actor: alice, ownerScope: "org" }),
    );
    expect((refused as Refusal).code).toBe("not_granted");
  });

  it("refuses an internal address, and never applies allowHosts to a personal probe", async () => {
    const server = await mcpServer();
    const plain = setup();
    const org = await failure(plain.connect.admin.probeMcp(server.serverUrl, { actor: root }));
    expect(org).toBeInstanceOf(OpenConnectError);
    expect((org as OpenConnectError).code).toBe("bad_request");
    expect((org as Error).message).not.toContain("127.0.0.1");
    const s = setup({ allowHosts: ["127.0.0.1"], allowUserConnectors: true });
    for (const opts of [{ actor: root, ownerScope: "user" as const }, { actor: alice }]) {
      const refused = await failure(s.connect.admin.probeMcp(server.serverUrl, opts));
      expect((refused as Error).message).toMatch(/allowHosts doesn't apply/);
    }
    expect(server.calls.unauthenticated).toBe(0);
  });

  it("refuses what isn't a URL", async () => {
    const s = setup();
    for (const url of ["", "not a url", 42, "x".repeat(9000)]) {
      const refused = await failure(s.connect.admin.probeMcp(url as string, { actor: root }));
      expect((refused as OpenConnectError).code).toBe("bad_request");
    }
  });

  it("follows no redirect to another origin", async () => {
    const elsewhere = await rawServer(() => ({ status: 200, body: "{}" }));
    const origin = await rawServer(
      (path, self): RawAnswer =>
        path === "/mcp"
          ? {
              status: 401,
              headers: { "www-authenticate": `Bearer resource_metadata="${self}/prm"` },
            }
          : path === "/prm"
            ? { status: 302, headers: { location: `${elsewhere}/prm` } }
            : { status: 404 },
    );
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(`${origin}/mcp`, { actor: root });
    expect(result.authRequired).toBe(true);
    expect(result.suggestion.kind).toBe("unsupported");
    expect(result.problem).toMatch(/redirect/);
  });

  it("stops reading a body past the size cap", async () => {
    const huge = JSON.stringify({ resource: "x", pad: "x".repeat(MCP_MAX_BYTES) });
    const origin = await rawServer(
      (path, self): RawAnswer =>
        path === "/mcp"
          ? { status: 401, headers: { "www-authenticate": `Bearer resource_metadata="${self}/prm"` } }
          : { status: 200, body: huge },
    );
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(`${origin}/mcp`, { actor: root });
    expect(result.suggestion.kind).toBe("unsupported");
    expect(result.problem).toMatch(new RegExp(`more than ${MCP_MAX_BYTES} bytes`));
  });

  it("reports a server with no protected-resource metadata as unsupported", async () => {
    const server = await mcpServer({ noResourceMetadata: true });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(result).toMatchObject({ authRequired: true, status: 401, suggestion: { kind: "unsupported" } });
    expect(result.problem).toMatch(/protected-resource metadata/);
  });

  it("reports metadata that fails connect's checks (no PKCE S256)", async () => {
    const server = await mcpServer({ codeChallengeMethods: null });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(result.suggestion.kind).toBe("unsupported");
    expect(result.problem).toMatch(/S256/);
    expect(result.authorizationServers).toEqual([server.url]);
  });
});

describe("admin.probeMcp", () => {
  it("finds dynamic registration and suggests leaving clientId out, storing nothing", async () => {
    const server = await mcpServer();
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root, caller: "admin-ui" });
    expect(result).toMatchObject({
      url: server.serverUrl,
      authRequired: true,
      status: 401,
      resource: server.serverUrl,
      authorizationServers: [server.url],
      issuer: server.url,
      dynamicRegistration: true,
      clientIdMetadataDocuments: false,
      scopesSupported: ["read", "write"],
      suggestion: { kind: "dcr" },
    });
    expect(result.problem).toBeUndefined();
    expect(server.calls.register).toBe(0);
    expect(await s.storage.listRegistrations()).toEqual([]);
    expect(await s.storage.listAudit({})).toEqual([
      expect.objectContaining({
        action: "connector_probe",
        decision: "allowed",
        principal: root,
        caller: "admin-ui",
        // The host only: a URL's path or query could carry something the admin pasted by mistake.
        host: new URL(server.serverUrl).host,
      }),
    ]);
  });

  it("suggests a pre-registered client when there is no dynamic registration, noting CIMD", async () => {
    const server = await mcpServer({
      registration: false,
      clientMetadataDocuments: { "https://app.example.com/client.json": [] },
    });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(result).toMatchObject({
      dynamicRegistration: false,
      clientIdMetadataDocuments: true,
      suggestion: { kind: "pre_registered" },
    });
    expect(result.suggestion.message).toContain(`authorizationServer: ${server.url}`);
    expect(result.suggestion.message).toContain("https://app.example.com/connect/callback");
    expect(result.suggestion.message).toMatch(/clientMetadataUrl/);
  });

  it("follows the WWW-Authenticate resource_metadata hint", async () => {
    const server = await mcpServer({ hintedMetadata: true });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(result.suggestion.kind).toBe("dcr");
  });

  it("connects a server whose metadata only the WWW-Authenticate hint names, as the probe finds it", async () => {
    const server = await mcpServer({ hintedMetadata: true });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const probe = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(probe.suggestion.kind).toBe("dcr");
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    await expect(connectorConnect(s, server)).resolves.toBeDefined();
  });

  it("refuses at connect, and in the probe, a hint to an address the guard refuses", async () => {
    const server = await mcpServer({ metadataHint: "https://10.0.0.1/meta/prm", hintedMetadata: true });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const probe = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(probe).toMatchObject({ authRequired: true, suggestion: { kind: "unsupported" } });
    expect(probe.problem).not.toContain("10.0.0.1");
    await s.connect.admin.saveConnector(mcpConnector(server), root);
    await expect(connectorConnect(s, server)).rejects.toMatchObject({ code: "provider_error" });
  });

  it("says when a server needs no sign-in", async () => {
    const server = await mcpServer({ noAuth: true, noResourceMetadata: true });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(result).toMatchObject({ authRequired: false, status: 200, suggestion: { kind: "no_auth" } });
    expect(result.suggestion.message).toContain('mcpAuth: { type: "none" }');
  });

  it("doesn't call a server that answers initialize openly, then wants sign-in, no_auth", async () => {
    // Published metadata: the server's OAuth is what connect uses, whether or not tools/list is open too.
    for (const openMethods of [
      ["initialize", "notifications/initialized"],
      ["initialize", "notifications/initialized", "tools/list"],
    ]) {
      const server = await mcpServer({ openMethods });
      const s = setup({ allowHosts: ["127.0.0.1"] });
      const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
      expect(result).toMatchObject({ authRequired: true, status: 200, suggestion: { kind: "dcr" } });
      expect(result.suggestion.message.includes("without sign-in")).toBe(openMethods.length === 3);
    }
    // No metadata: a key server.
    const keyed = await mcpServer({
      openMethods: ["initialize", "notifications/initialized"],
      keyHeaders: { "x-api-key": "k" },
    });
    const s = setup({ allowHosts: ["127.0.0.1"] });
    const result = await s.connect.admin.probeMcp(keyed.serverUrl, { actor: root });
    expect(result).toMatchObject({ authRequired: true, status: 200, suggestion: { kind: "key" } });
  });

  it("suggests a pasted key for a server that refuses without a credential and publishes no OAuth", async () => {
    for (const deniedStatus of [401, 403]) {
      const server = await mcpServer({ keyHeaders: { authorization: "Bearer k" }, deniedStatus });
      const s = setup({ allowHosts: ["127.0.0.1"] });
      const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
      expect(result).toMatchObject({
        authRequired: true,
        status: deniedStatus,
        suggestion: { kind: "key" },
      });
      expect(result.problem).toBeUndefined();
    }
  });

  it("says it can't tell when an open server's metadata can't be read", async () => {
    const server = await mcpServer({ noAuth: true });
    const s = setup({
      allowHosts: ["127.0.0.1"],
      fetch: (async (input: string, init?: RequestInit) =>
        input.includes("/.well-known/")
          ? new Response("down", { status: 503 })
          : fetch(input, init)) as typeof fetch,
    });
    const result = await s.connect.admin.probeMcp(server.serverUrl, { actor: root });
    expect(result.suggestion.kind).toBe("unsupported");
    expect(result.problem).toBeDefined();
  });

  it("lets a person probe for a personal connector on a public address", async () => {
    const server = await mcpServer();
    const front = publicFront(server);
    const s = setup({ allowUserConnectors: true, fetch: front.fetch });
    const result = await s.connect.admin.probeMcp(front.serverUrl, { actor: alice });
    expect(result).toMatchObject({ authRequired: true, suggestion: { kind: "dcr" } });
  });
});
