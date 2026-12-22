import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { escapeHtml, readBody, send, token } from "./http.ts";
import { verifyRs256 } from "./jwt.ts";

export { snowflakeJwtProblem, verifyRs256 } from "./jwt.ts";
export { type FakeMcpServer, type McpQuirks, startFakeMcpServer } from "./mcp.ts";
export { type FakeRare, publicKeyOf, type RareQuirks, startFakeRare } from "./rare.ts";

/** The catalog quirks the fake provider can act out. */
export interface Quirks {
  /** How the provider joins scopes in the authorize URL's `scope`, and in token answers unless responseScopeSeparator is set. Default " ". */
  scopeSeparator: string;
  /** How token answers join `scope`, when it differs from the authorize URL's, like Linear (commas in, spaces out). */
  responseScopeSeparator?: string;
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
  /** Runs when a token request arrives, before the answer, to act while a call is in flight. */
  onTokenRequest?: () => Promise<void>;
  /** Extra top-level fields in token responses, like Slack's `incoming_webhook`. */
  extraTokenFields?: Record<string, unknown>;
  /**
   * Act like Google's OAuth server: a refresh token only on an account's first authorization unless
   * prompt=consent, and include_granted_scopes=true adds the account's earlier grants to the new token.
   */
  google?: boolean;
  /**
   * Google mode: what each account's ID token says. With the email scope it carries `email` (default
   * `<account>@example.com`) and `email_verified` (default true); `hd` whenever set.
   */
  googleAccounts?: Record<string, { email?: string; emailVerified?: unknown; hd?: string }>;
  /** Add these scopes to every code exchange's grant, as a provider that grants more than asked. */
  extraGrantedScopes?: string[];
  /** Act like HubSpot: token responses carry this `hub_id` and a `scopes` array instead of `scope`. */
  hubId?: number;
  /** With hubId: leave `hub_id` out of token responses, so only token introspection returns it. */
  hubIdOnlyByIntrospection?: boolean;
}

export const CLIENT_ID = "fake-client-id";
export const CLIENT_SECRET = "fake-client-secret";

/** The `sub` the fake's Google mode gives each account (from approve's `account`, default "default"). */
export function googleSubFor(account: string): string {
  return `sub-${account}`;
}

/** An ID token as Google's token endpoint returns it; unsigned, since open-connect needn't check the signature there. */
function googleIdToken(account: string, scopes: string[], quirks: Partial<Quirks>): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const iat = Math.floor(Date.now() / 1000);
  const said = quirks.googleAccounts?.[account] ?? {};
  const claims = {
    iss: "https://accounts.google.com",
    aud: CLIENT_ID,
    sub: googleSubFor(account),
    iat,
    exp: iat + 3600,
    ...(scopes.includes("email")
      ? {
          email: said.email ?? `${account}@example.com`,
          email_verified: "emailVerified" in said ? said.emailVerified : true,
        }
      : {}),
    ...(said.hd !== undefined ? { hd: said.hd } : {}),
  };
  return `${part({ alg: "RS256", typ: "JWT" })}.${part(claims)}.c2ln`;
}

interface Grant {
  scopes: string[];
  redirectUri: string;
  challenge?: string;
  used: boolean;
  account: string;
  prompt?: string;
}

interface ServiceAccount {
  publicKey: KeyObject;
  audience: string;
  /** Workspace user → the scopes a Workspace admin authorized for domain-wide delegation. */
  delegated: Record<string, string[]>;
}

interface TokenRecord {
  scopes: string[];
  expiresAt: number;
}

export interface FakeProvider {
  url: string;
  quirks: Quirks;
  /** Calls the token endpoint got, by grant type. */
  calls: {
    authorization_code: number;
    refresh_token: number;
    client_credentials: number;
    revoke: number;
    jwt_bearer: number;
    introspect: number;
  };
  /** Google service accounts the JWT bearer grant accepts, by email. */
  addServiceAccount(
    email: string,
    publicKeyPem: string,
    options: { audience: string; delegated?: Record<string, string[]> },
  ): void;
  /** The subject (`sub`) and scopes of each service-account token issued, by access token. */
  serviceTokens: Map<string, { sub?: string; scopes: string[]; lifetime: number }>;
  /** API keys (or `user:password` pairs) that `GET /api/echo` accepts. */
  apiKeys: Set<string>;
  /** Access tokens and refresh tokens the provider has issued and not revoked. */
  accessTokens: Map<string, TokenRecord>;
  refreshTokens: Map<string, string[]>;
  /** Follows an authorize URL like a person clicking Allow, and returns the callback URL. */
  approve(authorizeUrl: string, options?: { deny?: boolean; account?: string }): Promise<string>;
  close(): Promise<void>;
}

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
  const calls = {
    authorization_code: 0,
    refresh_token: 0,
    client_credentials: 0,
    revoke: 0,
    jwt_bearer: 0,
    introspect: 0,
  };
  const accounts = new Map<string, { scopes: Set<string>; refreshIssued: boolean }>();
  const serviceAccounts = new Map<string, ServiceAccount>();
  const serviceTokens = new Map<string, { sub?: string; scopes: string[]; lifetime: number }>();
  const apiKeys = new Set<string>();

  const error = (response: ServerResponse, status: number, code: string) =>
    send(response, status, {
      error: code,
      ...(q.errorBodyEcho ? { error_description: q.errorBodyEcho } : {}),
    });

  /** Google mode: the account each refresh token belongs to, whose combined grant a refresh returns. */
  const refreshAccounts = new Map<string, string>();

  function issue(scopes: string[], withRefresh: boolean, account?: string): Record<string, unknown> {
    const access = token("at");
    accessTokens.set(access, { scopes, expiresAt: Date.now() + q.expiresIn * 1000 });
    const body: Record<string, unknown> = {
      access_token: access,
      token_type: "bearer",
      expires_in: q.expiresIn,
      ...(q.omitScope || q.hubId !== undefined
        ? {}
        : { scope: scopes.join(q.responseScopeSeparator ?? q.scopeSeparator) }),
      ...(q.hubId !== undefined
        ? { scopes, ...(q.hubIdOnlyByIntrospection ? {} : { hub_id: q.hubId }) }
        : {}),
      ...q.extraTokenFields,
    };
    if (withRefresh) {
      const refresh = token("rt");
      refreshTokens.set(refresh, scopes);
      if (account !== undefined) refreshAccounts.set(refresh, account);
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
    if (params.grant_type === "urn:ietf:params:oauth:grant-type:jwt-bearer")
      return jwtBearer(response, params);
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
      if (q.extraGrantedScopes) grant.scopes = [...new Set([...grant.scopes, ...q.extraGrantedScopes])];
      if (!q.google) return send(response, 200, issue(grant.scopes, true));
      const account = accounts.get(grant.account) ?? { scopes: new Set<string>(), refreshIssued: false };
      const withRefresh = !account.refreshIssued || grant.prompt === "consent";
      account.refreshIssued = true;
      for (const scope of grant.scopes) account.scopes.add(scope);
      accounts.set(grant.account, account);
      const body = issue(grant.scopes, withRefresh, grant.account);
      if (grant.scopes.includes("openid")) body.id_token = googleIdToken(grant.account, grant.scopes, q);
      return send(response, 200, body);
    }
    if (params.grant_type === "refresh_token") {
      calls.refresh_token++;
      if (q.failRefresh) return error(response, 503, "temporarily_unavailable");
      const scopes = refreshTokens.get(params.refresh_token ?? "");
      if (q.rejectRefresh || !scopes) return error(response, 400, "invalid_grant");
      if (q.rotateRefreshTokens) refreshTokens.delete(params.refresh_token ?? "");
      const account = refreshAccounts.get(params.refresh_token ?? "");
      const combined = account !== undefined ? [...(accounts.get(account)?.scopes ?? scopes)] : scopes;
      const body = issue(combined, q.rotateRefreshTokens, account);
      return send(response, 200, body);
    }
    if (params.grant_type === "client_credentials") {
      calls.client_credentials++;
      const asked = (params.scope ?? "").split(q.scopeSeparator).filter(Boolean);
      const scopes = asked.filter((scope) => !q.grantOnly || q.grantOnly.includes(scope));
      return send(response, 200, issue(scopes, false));
    }
    return error(response, 400, "unsupported_grant_type");
  }

  /** Google's service-account grant: an RS256 assertion from a known service account (RFC 7523). */
  function jwtBearer(response: ServerResponse, params: Record<string, string>) {
    calls.jwt_bearer++;
    const assertion = params.assertion ?? "";
    let iss: unknown;
    try {
      const body = assertion.split(".")[1] ?? "";
      iss = (JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Record<string, unknown>).iss;
    } catch {
      return error(response, 400, "invalid_grant");
    }
    const account = typeof iss === "string" ? serviceAccounts.get(iss) : undefined;
    const verified = account ? verifyRs256(assertion, account.publicKey) : null;
    if (!account || !verified) return error(response, 400, "invalid_grant");
    const { aud, iat, exp, scope, sub } = verified.payload;
    const nowSeconds = Math.floor(Date.now() / 1000);
    // developers.google.com/identity/protocols/oauth2/service-account: exp at most 1 hour after iat.
    if (aud !== account.audience || typeof iat !== "number" || typeof exp !== "number") {
      return error(response, 400, "invalid_grant");
    }
    if (exp - iat > 3600 || exp <= iat) return error(response, 400, "invalid_grant");
    if (q.google && exp <= nowSeconds) return error(response, 400, "invalid_grant");
    const scopes = typeof scope === "string" ? scope.split(" ").filter(Boolean) : [];
    if (scopes.length === 0) return error(response, 400, "invalid_scope");
    if (sub !== undefined) {
      const allowed = typeof sub === "string" ? account.delegated[sub] : undefined;
      if (!allowed || !scopes.every((s) => allowed.includes(s))) {
        return error(response, 401, "unauthorized_client");
      }
    }
    const access = token("ya29");
    accessTokens.set(access, { scopes, expiresAt: Date.now() + q.expiresIn * 1000 });
    serviceTokens.set(access, {
      ...(typeof sub === "string" ? { sub } : {}),
      scopes,
      lifetime: exp - iat,
    });
    return send(response, 200, {
      access_token: access,
      token_type: "Bearer",
      expires_in: q.expiresIn,
      scope: scopes.join(" "),
    });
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
          const account = p.get("account") ?? "default";
          const prompt = p.get("prompt");
          const requested = (p.get("scope") ?? "")
            .split(q.scopeSeparator)
            .filter((scope) => scope !== "" && (!q.grantOnly || q.grantOnly.includes(scope)));
          const earlier =
            q.google && p.get("include_granted_scopes") === "true"
              ? [...(accounts.get(account)?.scopes ?? [])]
              : [];
          codes.set(code, {
            scopes: [...new Set([...earlier, ...requested])],
            redirectUri: p.get("redirect_uri") ?? "",
            used: false,
            account,
            ...(prompt ? { prompt } : {}),
            ...(challenge ? { challenge } : {}),
          });
          redirect.searchParams.set("code", code);
        }
        response.writeHead(302, { location: redirect.toString() });
        return response.end();
      }
      if (request.method === "POST" && url.pathname === "/token") {
        await q.onTokenRequest?.();
        if (q.tokenDelayMs) await new Promise((resolve) => setTimeout(resolve, q.tokenDelayMs));
        return handleToken(request, response);
      }
      if (request.method === "POST" && url.pathname === "/token/introspect") {
        calls.introspect++;
        const params = Object.fromEntries(new URLSearchParams(await readBody(request)));
        if (!clientOk(request, params)) return error(response, 401, "invalid_client");
        const record = accessTokens.get(params.token ?? "");
        if (!record) return send(response, 200, { active: false });
        return send(response, 200, {
          active: true,
          token_use: "access_token",
          scopes: record.scopes,
          ...(q.hubId !== undefined ? { hub_id: q.hubId } : {}),
        });
      }
      if (request.method === "GET" && url.pathname.startsWith("/api/echo")) {
        // An API that takes a key: as a Bearer token, an x-api-key header, or Basic user:password.
        const auth = request.headers.authorization ?? "";
        const header = request.headers["x-api-key"];
        const presented = auth.startsWith("Bearer ")
          ? auth.slice(7)
          : auth.startsWith("Basic ")
            ? Buffer.from(auth.slice(6), "base64").toString("utf8")
            : typeof header === "string"
              ? header
              : "";
        if (!apiKeys.has(presented)) return error(response, 401, "invalid_token");
        return send(response, 200, {
          ok: true,
          via: auth.startsWith("Bearer ") ? "bearer" : auth.startsWith("Basic ") ? "basic" : "x-api-key",
        });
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
    serviceTokens,
    apiKeys,
    addServiceAccount(email, publicKeyPem, options) {
      serviceAccounts.set(email, {
        publicKey: createPublicKey(publicKeyPem),
        audience: options.audience,
        delegated: options.delegated ?? {},
      });
    },
    async approve(authorizeUrl, options = {}) {
      const page = await fetch(authorizeUrl);
      if (!page.ok) throw new Error(`authorize page answered ${page.status}: ${await page.text()}`);
      const form = new URLSearchParams(new URL(authorizeUrl).searchParams);
      form.set("decision", options.deny ? "deny" : "allow");
      if (options.account) form.set("account", options.account);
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

export * from "./github.ts";
export * from "./slack.ts";
