import { createHash, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

/** The catalog quirks the fake provider can act out. */
export interface Quirks {
  /** How the provider joins scopes in `scope`. Default " ". */
  scopeSeparator: string;
  /** How the token endpoint reads its body. Default "form". */
  tokenBody: "form" | "json";
  /** How the client authenticates at the token endpoint. Default "body". */
  clientAuth: "body" | "basic";
  /** Puts the token under this key instead of at the top level, like Slack's `authed_user`. */
  alternatePath?: string;
  /** Require PKCE (S256). Default true; false means the provider ignores it. */
  pkce: boolean;
  /** Token lifetime in seconds. Default 3600. */
  expiresIn: number;
  /** Answer refresh with invalid_grant. Can be switched at runtime. */
  rejectRefresh: boolean;
  /** Answer refresh with a 503. */
  failRefresh: boolean;
  /** Echo this text in every error body, to test that open-connect never passes bodies on. */
  errorBodyEcho?: string;
  /** The client secret the provider expects. Default CLIENT_SECRET. */
  clientSecret: string;
  /** Give a new refresh token on each refresh. Default true. */
  rotateRefreshTokens: boolean;
  /** Grant only these of the requested scopes, as when a user unticks some on the consent screen. */
  grantOnly?: string[];
  /** Leave `scope` out of token responses, as many providers do. */
  omitScope?: boolean;
  /** Wait this long before answering the token endpoint, so concurrent callers overlap. */
  tokenDelayMs?: number;
}

export const CLIENT_ID = "fake-client-id";
export const CLIENT_SECRET = "fake-client-secret";

interface Grant {
  scopes: string[];
  redirectUri: string;
  challenge?: string;
  used: boolean;
}

interface TokenRecord {
  scopes: string[];
  expiresAt: number;
}

export interface FakeProvider {
  url: string;
  quirks: Quirks;
  /** Calls the token endpoint got, by grant type. */
  calls: { authorization_code: number; refresh_token: number; client_credentials: number; revoke: number };
  /** Access tokens and refresh tokens the provider has issued and not revoked. */
  accessTokens: Map<string, TokenRecord>;
  refreshTokens: Map<string, string[]>;
  /** Follows an authorize URL like a person clicking Allow, and returns the callback URL. */
  approve(authorizeUrl: string, options?: { deny?: boolean }): Promise<string>;
  close(): Promise<void>;
}

function token(prefix: string): string {
  return `${prefix}_${randomBytes(24).toString("base64url")}`;
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

function send(response: ServerResponse, status: number, body: unknown, type = "application/json"): void {
  response.writeHead(status, { "content-type": type });
  response.end(typeof body === "string" ? body : JSON.stringify(body));
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** Starts a local OAuth2 provider on a free port. */
/**
 * Starts the fake provider on 127.0.0.1. `port` 0 (the default) picks a free one; the end-to-end
 * run passes a fixed port so example apps in other processes can find it.
 */
export async function startFakeProvider(
  quirks: Partial<Quirks> = {},
  options: { port?: number } = {},
): Promise<FakeProvider> {
  const q: Quirks = {
    scopeSeparator: " ",
    tokenBody: "form",
    clientAuth: "body",
    pkce: true,
    expiresIn: 3600,
    rejectRefresh: false,
    failRefresh: false,
    rotateRefreshTokens: true,
    clientSecret: CLIENT_SECRET,
    ...quirks,
  };
  const codes = new Map<string, Grant>();
  const accessTokens = new Map<string, TokenRecord>();
  const refreshTokens = new Map<string, string[]>();
  const calls = { authorization_code: 0, refresh_token: 0, client_credentials: 0, revoke: 0 };

  const error = (response: ServerResponse, status: number, code: string) =>
    send(response, status, {
      error: code,
      ...(q.errorBodyEcho ? { error_description: q.errorBodyEcho } : {}),
    });

  function issue(scopes: string[], withRefresh: boolean): Record<string, unknown> {
    const access = token("at");
    accessTokens.set(access, { scopes, expiresAt: Date.now() + q.expiresIn * 1000 });
    const body: Record<string, unknown> = {
      access_token: access,
      token_type: "bearer",
      expires_in: q.expiresIn,
      ...(q.omitScope ? {} : { scope: scopes.join(q.scopeSeparator) }),
    };
    if (withRefresh) {
      const refresh = token("rt");
      refreshTokens.set(refresh, scopes);
      body.refresh_token = refresh;
    }
    if (!q.alternatePath) return body;
    return { ok: true, team: { id: "T1" }, [q.alternatePath]: body };
  }

  function clientOk(request: IncomingMessage, params: Record<string, string>): boolean {
    if (q.clientAuth === "basic") {
      // RFC 6749 §2.3.1: Basic credentials are form-encoded before base64.
      const header = request.headers.authorization ?? "";
      if (!header.startsWith("Basic ") || params.client_secret !== undefined) return false;
      const [id = "", secret = ""] = Buffer.from(header.slice(6), "base64").toString("utf8").split(":");
      const decode = (value: string) => new URLSearchParams(`v=${value}`).get("v");
      return decode(id) === CLIENT_ID && decode(secret) === q.clientSecret;
    }
    return params.client_id === CLIENT_ID && params.client_secret === q.clientSecret;
  }

  async function handleToken(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const raw = await readBody(request);
    const type = request.headers["content-type"] ?? "";
    let params: Record<string, string>;
    if (q.tokenBody === "json") {
      if (!type.includes("application/json")) return error(response, 400, "invalid_request");
      params = JSON.parse(raw) as Record<string, string>;
    } else {
      if (!type.includes("application/x-www-form-urlencoded")) return error(response, 400, "invalid_request");
      params = Object.fromEntries(new URLSearchParams(raw));
    }
    if (!clientOk(request, params)) return error(response, 401, "invalid_client");
    if (params.grant_type === "authorization_code") {
      calls.authorization_code++;
      const grant = codes.get(params.code ?? "");
      if (!grant || grant.used) return error(response, 400, "invalid_grant");
      grant.used = true;
      if (grant.redirectUri !== params.redirect_uri) return error(response, 400, "invalid_grant");
      if (q.pkce) {
        const verifier = params.code_verifier ?? "";
        const challenge = createHash("sha256").update(verifier).digest("base64url");
        if (!grant.challenge || challenge !== grant.challenge) return error(response, 400, "invalid_grant");
      }
      return send(response, 200, issue(grant.scopes, true));
    }
    if (params.grant_type === "refresh_token") {
      calls.refresh_token++;
      if (q.failRefresh) return error(response, 503, "temporarily_unavailable");
      const scopes = refreshTokens.get(params.refresh_token ?? "");
      if (q.rejectRefresh || !scopes) return error(response, 400, "invalid_grant");
      if (q.rotateRefreshTokens) refreshTokens.delete(params.refresh_token ?? "");
      const body = issue(scopes, q.rotateRefreshTokens);
      return send(response, 200, body);
    }
    if (params.grant_type === "client_credentials") {
      calls.client_credentials++;
      return send(response, 200, issue((params.scope ?? "").split(q.scopeSeparator).filter(Boolean), false));
    }
    return error(response, 400, "unsupported_grant_type");
  }

  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    void (async () => {
      if (request.method === "GET" && url.pathname === "/authorize") {
        const p = url.searchParams;
        if (p.get("client_id") !== CLIENT_ID || p.get("response_type") !== "code") {
          return send(response, 400, "bad client or response_type", "text/plain");
        }
        if (q.pkce && p.get("code_challenge_method") !== "S256") {
          return send(response, 400, "PKCE required", "text/plain");
        }
        const hidden = [...p.entries()]
          .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
          .join("");
        const scopes = (p.get("scope") ?? "").split(q.scopeSeparator).filter(Boolean);
        return send(
          response,
          200,
          `<!doctype html><title>Fake provider</title><h1>Allow access?</h1><p>Scopes: ${escapeHtml(scopes.join(", ") || "none")}</p>` +
            `<form method="post" action="/authorize">${hidden}<button name="decision" value="allow">Allow</button><button name="decision" value="deny">Deny</button></form>`,
          "text/html",
        );
      }
      if (request.method === "POST" && url.pathname === "/authorize") {
        const p = new URLSearchParams(await readBody(request));
        const redirect = new URL(p.get("redirect_uri") ?? "");
        if (p.get("state")) redirect.searchParams.set("state", p.get("state")!);
        if (p.get("decision") !== "allow") {
          redirect.searchParams.set("error", "access_denied");
        } else {
          const code = token("code");
          const challenge = p.get("code_challenge");
          codes.set(code, {
            scopes: (p.get("scope") ?? "")
              .split(q.scopeSeparator)
              .filter((scope) => scope !== "" && (!q.grantOnly || q.grantOnly.includes(scope))),
            redirectUri: p.get("redirect_uri") ?? "",
            used: false,
            ...(challenge ? { challenge } : {}),
          });
          redirect.searchParams.set("code", code);
        }
        response.writeHead(302, { location: redirect.toString() });
        return response.end();
      }
      if (request.method === "POST" && url.pathname === "/token") {
        if (q.tokenDelayMs) await new Promise((resolve) => setTimeout(resolve, q.tokenDelayMs));
        return handleToken(request, response);
      }
      if (request.method === "POST" && url.pathname === "/revoke") {
        calls.revoke++;
        const params = Object.fromEntries(new URLSearchParams(await readBody(request)));
        if (!clientOk(request, params)) return error(response, 401, "invalid_client");
        refreshTokens.delete(params.token ?? "");
        accessTokens.delete(params.token ?? "");
        return send(response, 200, {});
      }
      if (request.method === "GET" && url.pathname === "/api/me") {
        const header = request.headers.authorization ?? "";
        const record = accessTokens.get(header.replace(/^Bearer /, ""));
        if (!record || record.expiresAt < Date.now()) return error(response, 401, "invalid_token");
        return send(response, 200, { id: "fake-user", scopes: record.scopes });
      }
      return send(response, 404, { error: "not_found" });
    })().catch(() => send(response, 500, { error: "server_error" }));
  });
  await new Promise<void>((resolve) => server.listen(options.port ?? 0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}`;

  return {
    url,
    quirks: q,
    calls,
    accessTokens,
    refreshTokens,
    async approve(authorizeUrl, options = {}) {
      const page = await fetch(authorizeUrl);
      if (!page.ok) throw new Error(`authorize page answered ${page.status}: ${await page.text()}`);
      const form = new URLSearchParams(new URL(authorizeUrl).searchParams);
      form.set("decision", options.deny ? "deny" : "allow");
      const answer = await fetch(`${url}/authorize`, { method: "POST", body: form, redirect: "manual" });
      const location = answer.headers.get("location");
      if (!location) throw new Error("the provider didn't redirect");
      return location;
    },
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
