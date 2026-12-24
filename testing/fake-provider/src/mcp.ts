import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { escapeHtml, readBody, send, token } from "./http.ts";

/** What the fake MCP server and its authorization server publish and enforce. */
export interface McpQuirks {
  /** Publish no protected-resource metadata (RFC 9728). */
  noResourceMetadata: boolean;
  /** The resource the metadata names, and the one tokens are bound to. Default `${url}/mcp`. */
  resource?: string;
  /** The authorization server the resource metadata names. Default the server's own URL. */
  authorizationServer?: string;
  /** The issuer the authorization server metadata names. Default the server's own URL. */
  issuer?: string;
  /** code_challenge_methods_supported; null leaves the field out. Default ["S256"]. */
  codeChallengeMethods: string[] | null;
  /** Offer dynamic client registration (RFC 7591). Default true. */
  registration: boolean;
  /** Accept client ID metadata documents: client_id URL → its document's redirect_uris. */
  clientMetadataDocuments?: Record<string, string[]>;
  /** Answer refresh with invalid_grant. */
  rejectRefresh: boolean;
  /** Token lifetime in seconds. Default 3600. */
  expiresIn: number;
  /** response_types_supported. Default ["code"]. */
  responseTypes: string[];
  /** Advertise and send `iss` on authorization responses (RFC 9207). */
  issParameter: boolean;
  /** The MCP endpoint answers without a token. */
  noAuth: boolean;
  /** Without a credential, answer only these JSON-RPC methods (a server that challenges later calls). */
  openMethods: string[];
  /**
   * The server takes API keys, not OAuth tokens: the exact header values it wants, by lower-case name.
   * It then publishes no OAuth metadata and its 401 carries no hint.
   */
  keyHeaders?: Record<string, string>;
  /** Answer every MCP request with a redirect here. */
  redirectTo?: string;
  /** The status for a request without a good credential. Default 401. */
  deniedStatus: number;
  /** Serve the protected-resource metadata only at /meta/prm, named by the 401's WWW-Authenticate hint. */
  hintedMetadata: boolean;
  /** The URL the 401's WWW-Authenticate hint names instead of the server's own metadata URL. */
  metadataHint?: string;
  /** The tools tools/list returns. */
  tools: Record<string, unknown>[];
  /** Tools per tools/list page. Default: all on one page. */
  pageSize?: number;
  /** Every tools/list page names a next cursor. */
  endlessPages: boolean;
  /** Answer JSON-RPC requests as a server-sent event stream instead of JSON. */
  sse: boolean;
  /** Answer tools/list with a JSON-RPC error whose message repeats the Authorization header. */
  toolsError: boolean;
  /** Pad every JSON-RPC answer with this many bytes. */
  padBytes: number;
}

interface Client {
  secret?: string;
  authMethod: string;
  redirectUris: string[];
}

interface Grant {
  clientId: string;
  redirectUri: string;
  challenge: string;
  resource: string;
  scopes: string[];
}

export interface FakeMcpServer {
  /** The authorization server's URL and issuer. */
  url: string;
  /** The MCP endpoint, which takes a bearer token. */
  serverUrl: string;
  quirks: McpQuirks;
  calls: {
    register: number;
    authorization_code: number;
    refresh_token: number;
    initialize: number;
    tools_list: number;
    tools_call: number;
    unauthenticated: number;
  };
  /** The headers of every request to the MCP endpoint, in order. */
  mcpRequests: Record<string, string>[];
  clients: Map<string, Client>;
  /** Drops every registered client, as an authorization server that lost or expired them. */
  forgetClients(): void;
  /** Ends every access token before its time, as a provider that closed the sessions. Refresh tokens stay. */
  endAccessTokens(): void;
  /** Follows an authorize URL like a person clicking Allow, and returns the callback URL. */
  approve(authorizeUrl: string): Promise<string>;
  close(): Promise<void>;
}

/**
 * Starts a fake MCP server on 127.0.0.1 with its own OAuth 2.1 authorization server: resource and
 * server metadata, dynamic registration, client ID metadata documents, PKCE S256 and resource
 * indicators (RFC 8707) enforced on every step.
 */
export async function startFakeMcpServer(quirks: Partial<McpQuirks> = {}): Promise<FakeMcpServer> {
  const q: McpQuirks = {
    noResourceMetadata: false,
    codeChallengeMethods: ["S256"],
    registration: true,
    rejectRefresh: false,
    expiresIn: 3600,
    responseTypes: ["code"],
    issParameter: false,
    noAuth: false,
    openMethods: [],
    deniedStatus: 401,
    hintedMetadata: false,
    tools: [],
    endlessPages: false,
    sse: false,
    toolsError: false,
    padBytes: 0,
    ...quirks,
  };
  const clients = new Map<string, Client>();
  const codes = new Map<string, Grant>();
  const refreshTokens = new Map<string, Grant>();
  const accessTokens = new Map<string, { resource: string; expiresAt: number }>();
  const calls = {
    register: 0,
    authorization_code: 0,
    refresh_token: 0,
    initialize: 0,
    tools_list: 0,
    tools_call: 0,
    unauthenticated: 0,
  };
  const sessions = new Set<string>();
  const mcpRequests: Record<string, string>[] = [];
  let url = "";
  const resource = () => q.resource ?? `${url}/mcp`;

  // Echoes what the client sent, to prove open-connect never passes error bodies on.
  const error = (response: ServerResponse, status: number, code: string, echo = "") =>
    send(response, status, { error: code, error_description: `rejected ${echo}`.trim() });

  function client(id: string): Client | undefined {
    const known = clients.get(id);
    if (known) return known;
    const redirectUris = q.clientMetadataDocuments?.[id];
    return redirectUris ? { authMethod: "none", redirectUris } : undefined;
  }

  /** Authenticates the client at the token endpoint by the method it registered. */
  function authenticate(request: IncomingMessage, params: URLSearchParams): string | null {
    const header = request.headers.authorization ?? "";
    let id = params.get("client_id") ?? "";
    let secret = params.get("client_secret") ?? undefined;
    if (header.startsWith("Basic ")) {
      const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
      id = decoded.slice(0, decoded.indexOf(":"));
      secret = decoded.slice(decoded.indexOf(":") + 1);
    }
    const found = client(id);
    if (!found) return null;
    if (found.authMethod === "client_secret_basic" && (!header || secret !== found.secret)) return null;
    if (found.authMethod === "client_secret_post" && (header || secret !== found.secret)) return null;
    if (found.authMethod === "none" && secret !== undefined) return null;
    return id;
  }

  function issue(grant: Grant): Record<string, unknown> {
    const access = token("mcp_at");
    const refresh = token("mcp_rt");
    accessTokens.set(access, { resource: grant.resource, expiresAt: Date.now() + q.expiresIn * 1000 });
    refreshTokens.set(refresh, grant);
    return {
      access_token: access,
      token_type: "Bearer",
      expires_in: q.expiresIn,
      refresh_token: refresh,
      scope: grant.scopes.join(" "),
    };
  }

  async function handleToken(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const params = new URLSearchParams(await readBody(request));
    const sent = params.get("client_secret") ?? request.headers.authorization ?? "";
    const clientId = authenticate(request, params);
    if (!clientId) return error(response, 401, "invalid_client", sent);
    if (params.get("resource") !== resource()) return error(response, 400, "invalid_target");
    if (params.get("grant_type") === "authorization_code") {
      calls.authorization_code++;
      const code = params.get("code") ?? "";
      const grant = codes.get(code);
      codes.delete(code);
      if (!grant || grant.clientId !== clientId || grant.redirectUri !== params.get("redirect_uri")) {
        return error(response, 400, "invalid_grant");
      }
      const challenge = createHash("sha256")
        .update(params.get("code_verifier") ?? "")
        .digest("base64url");
      if (challenge !== grant.challenge) return error(response, 400, "invalid_grant");
      return send(response, 200, issue(grant));
    }
    if (params.get("grant_type") === "refresh_token") {
      calls.refresh_token++;
      const old = params.get("refresh_token") ?? "";
      const grant = refreshTokens.get(old);
      if (q.rejectRefresh || !grant || grant.clientId !== clientId)
        return error(response, 400, "invalid_grant");
      refreshTokens.delete(old);
      return send(response, 200, issue(grant));
    }
    return error(response, 400, "unsupported_grant_type");
  }

  async function handleRegister(request: IncomingMessage, response: ServerResponse): Promise<void> {
    calls.register++;
    const body = JSON.parse(await readBody(request)) as Record<string, unknown>;
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || !redirectUris.every((uri) => typeof uri === "string")) {
      return error(response, 400, "invalid_redirect_uri");
    }
    const authMethod =
      typeof body.token_endpoint_auth_method === "string"
        ? body.token_endpoint_auth_method
        : "client_secret_basic";
    const id = token("client");
    const secret = authMethod === "none" ? undefined : token("client_secret");
    clients.set(id, { authMethod, redirectUris, ...(secret ? { secret } : {}) });
    return send(response, 201, {
      ...body,
      client_id: id,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      token_endpoint_auth_method: authMethod,
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
    });
  }

  /** Checks an authorization request; returns why it is refused, or null. */
  function refuseAuthorize(p: URLSearchParams): string | null {
    const found = client(p.get("client_id") ?? "");
    if (!found) return "unknown client";
    if (!found.redirectUris.includes(p.get("redirect_uri") ?? "")) return "redirect_uri not registered";
    if (p.get("response_type") !== "code") return "response_type must be code";
    if (p.get("code_challenge_method") !== "S256" || !p.get("code_challenge")) return "PKCE S256 required";
    if (p.get("resource") !== resource()) return "resource doesn't name this server";
    return null;
  }

  function rpcAnswer(
    response: ServerResponse,
    message: Record<string, unknown>,
    headers: Record<string, string> = {},
  ) {
    const padded = q.padBytes > 0 ? { ...message, pad: "x".repeat(q.padBytes) } : message;
    if (q.sse) {
      return send(
        response,
        200,
        `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", method: "notifications/message", params: {} })}\n\nevent: message\ndata: ${JSON.stringify(padded)}\n\n`,
        "text/event-stream",
        headers,
      );
    }
    return send(response, 200, padded, "application/json", headers);
  }

  /** Whether the request carries what the server wants: its keys, or a live OAuth token. */
  function authorized(request: IncomingMessage): boolean {
    if (q.noAuth) return true;
    if (q.keyHeaders) {
      return Object.entries(q.keyHeaders).every(([name, value]) => request.headers[name] === value);
    }
    const held = accessTokens.get((request.headers.authorization ?? "").replace(/^Bearer /, ""));
    return !!held && held.expiresAt >= Date.now() && held.resource === resource();
  }

  async function handleRpc(
    request: IncomingMessage,
    response: ServerResponse,
    challenge: () => void,
  ): Promise<void> {
    const allowed = authorized(request);
    if (!allowed && q.openMethods.length === 0) return challenge();
    if (request.method === "GET") return send(response, 200, { ok: true });
    if (request.method === "DELETE") {
      sessions.delete(String(request.headers["mcp-session-id"]));
      return send(response, 200, "", "text/plain");
    }
    const message = JSON.parse(await readBody(request)) as Record<string, unknown>;
    if (!allowed && !q.openMethods.includes(String(message.method))) return challenge();
    if (message.method === "initialize") {
      calls.initialize++;
      const session = token("session");
      sessions.add(session);
      return rpcAnswer(
        response,
        {
          jsonrpc: "2.0",
          id: message.id,
          result: {
            protocolVersion: (message.params as { protocolVersion?: string })?.protocolVersion,
            capabilities: { tools: {} },
            serverInfo: { name: "fake-mcp", version: "1" },
          },
        },
        { "mcp-session-id": session },
      );
    }
    if (
      !sessions.has(String(request.headers["mcp-session-id"])) ||
      !request.headers["mcp-protocol-version"]
    ) {
      return send(response, 400, { error: "no session" });
    }
    if (message.method === "notifications/initialized") return send(response, 202, "", "text/plain");
    if (message.method === "tools/list") {
      calls.tools_list++;
      if (q.toolsError) {
        return rpcAnswer(response, {
          jsonrpc: "2.0",
          id: message.id,
          error: { code: -32603, message: `failed for ${request.headers.authorization ?? ""}` },
        });
      }
      const start = Number((message.params as { cursor?: string } | undefined)?.cursor ?? 0);
      const size = q.pageSize ?? Math.max(q.tools.length, 1);
      const page = q.tools.slice(start, start + size);
      const more = q.endlessPages || start + size < q.tools.length;
      return rpcAnswer(response, {
        jsonrpc: "2.0",
        id: message.id,
        result: { tools: page, ...(more ? { nextCursor: String(start + size) } : {}) },
      });
    }
    if (message.method === "tools/call") {
      calls.tools_call++;
      const { name, arguments: args } = message.params as { name?: string; arguments?: unknown };
      return rpcAnswer(response, {
        jsonrpc: "2.0",
        id: message.id,
        result: { content: [{ type: "text", text: `${name} ran with ${JSON.stringify(args ?? {})}` }] },
      });
    }
    return rpcAnswer(response, {
      jsonrpc: "2.0",
      id: message.id,
      error: { code: -32601, message: "no method" },
    });
  }

  const server = createServer((request, response) => {
    const path = new URL(request.url ?? "/", "http://localhost").pathname;
    void (async () => {
      const metadataPath = q.hintedMetadata ? "/meta/prm" : "/.well-known/oauth-protected-resource";
      if (request.method === "GET" && path === metadataPath) {
        if (q.noResourceMetadata || q.keyHeaders) return send(response, 404, { error: "not_found" });
        return send(response, 200, {
          resource: resource(),
          authorization_servers: [q.authorizationServer ?? url],
          scopes_supported: ["read", "write"],
          bearer_methods_supported: ["header"],
        });
      }
      if (request.method === "GET" && path === "/.well-known/oauth-authorization-server") {
        return send(response, 200, {
          issuer: q.issuer ?? url,
          authorization_endpoint: `${url}/authorize`,
          token_endpoint: `${url}/token`,
          ...(q.registration ? { registration_endpoint: `${url}/register` } : {}),
          response_types_supported: q.responseTypes,
          ...(q.issParameter ? { authorization_response_iss_parameter_supported: true } : {}),
          grant_types_supported: ["authorization_code", "refresh_token"],
          token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
          ...(q.codeChallengeMethods ? { code_challenge_methods_supported: q.codeChallengeMethods } : {}),
          ...(q.clientMetadataDocuments ? { client_id_metadata_document_supported: true } : {}),
        });
      }
      if (request.method === "POST" && path === "/register" && q.registration) {
        return handleRegister(request, response);
      }
      if (request.method === "GET" && path === "/authorize") {
        const p = new URL(request.url ?? "/", url).searchParams;
        const refused = refuseAuthorize(p);
        if (refused) return send(response, 400, refused, "text/plain");
        const hidden = [...p.entries()]
          .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
          .join("");
        return send(
          response,
          200,
          `<!doctype html><title>Fake MCP</title><form method="post" action="/authorize">${hidden}<button>Allow</button></form>`,
          "text/html",
        );
      }
      if (request.method === "POST" && path === "/authorize") {
        const p = new URLSearchParams(await readBody(request));
        const refused = refuseAuthorize(p);
        if (refused) return send(response, 400, refused, "text/plain");
        const code = token("mcp_code");
        codes.set(code, {
          clientId: p.get("client_id") ?? "",
          redirectUri: p.get("redirect_uri") ?? "",
          challenge: p.get("code_challenge") ?? "",
          resource: p.get("resource") ?? "",
          scopes: (p.get("scope") ?? "").split(" ").filter(Boolean),
        });
        const redirect = new URL(p.get("redirect_uri") ?? "");
        redirect.searchParams.set("code", code);
        if (p.get("state")) redirect.searchParams.set("state", p.get("state")!);
        if (q.issParameter) redirect.searchParams.set("iss", q.issuer ?? url);
        response.writeHead(302, { location: redirect.toString() });
        return response.end();
      }
      if (request.method === "POST" && path === "/token") return handleToken(request, response);
      if (path === "/mcp") {
        mcpRequests.push(
          Object.fromEntries(Object.entries(request.headers).map(([name, value]) => [name, String(value)])),
        );
        if (q.redirectTo) {
          response.writeHead(307, { location: q.redirectTo });
          return response.end();
        }
        return handleRpc(request, response, () => {
          calls.unauthenticated++;
          // Echoes the key, to prove open-connect never passes the body on.
          const sent = Object.keys(q.keyHeaders ?? {}).map((name) => request.headers[name]);
          send(
            response,
            q.deniedStatus,
            { error: "invalid_token", sent },
            "application/json",
            q.keyHeaders
              ? {}
              : {
                  "www-authenticate": `Bearer resource_metadata="${q.metadataHint ?? `${url}${metadataPath}`}"`,
                },
          );
        });
      }
      return send(response, 404, { error: "not_found" });
    })().catch(() => send(response, 500, { error: "server_error" }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  return {
    url,
    serverUrl: `${url}/mcp`,
    quirks: q,
    calls,
    mcpRequests,
    clients,
    forgetClients: () => clients.clear(),
    endAccessTokens: () => accessTokens.clear(),
    async approve(authorizeUrl) {
      const page = await fetch(authorizeUrl);
      if (!page.ok) throw new Error(`authorize page answered ${page.status}: ${await page.text()}`);
      const answer = await fetch(`${url}/authorize`, {
        method: "POST",
        body: new URL(authorizeUrl).searchParams,
        redirect: "manual",
      });
      const location = answer.headers.get("location");
      if (!location) throw new Error(`the authorization server didn't redirect: ${await answer.text()}`);
      return location;
    },
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
