import { createHash, createHmac, createPublicKey, type KeyObject, verify } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { readBody, send, token } from "./http.ts";

/**
 * A fake for the catalog's rarer auth modes: a two-step login (with a follow-up step and a cookie), a
 * JWT-bearer token endpoint, an OAuth 1.0a provider, and one API that checks bearer tokens, HMAC
 * JWTs, WSSE headers and OAuth 1.0a signatures (HMAC-SHA1, and HMAC-SHA256 with a realm for TBA).
 */
export interface RareQuirks {
  /** The login the two-step endpoints take. */
  user: string;
  password: string;
  /** Seconds the two-step token lives. */
  expiresIn: number;
  /** HS256 secret (hex) the API takes JWTs signed with. */
  jwtSecretHex: string;
  /** WSSE username and password the API takes. */
  wsseUser: string;
  wssePassword: string;
  /** The OAuth 1.0a consumer pair, and the TBA token pair and realm. */
  consumerKey: string;
  consumerSecret: string;
  tbaTokenId: string;
  tbaTokenSecret: string;
  tbaRealm: string;
  /** Bill's organization and developer key. */
  billOrganization: string;
  billDevKey: string;
  /** Text put in every error body, so tests can check open-connect never passes bodies on. */
  errorBodyEcho: string;
}

export interface FakeRare {
  url: string;
  quirks: RareQuirks;
  /** Every request's method and path, in order. */
  calls: string[];
  /** Answer logins with this status (and the echo text) instead of a token. */
  loginStatus: number | undefined;
  /** Answer logins with 200 and no token. */
  loginWithoutToken: boolean;
  /** The error code put in a refused login's body (with loginStatus). */
  loginErrorCode: string | undefined;
  /** Leave oauth_callback_confirmed out of the request-token answer. */
  unconfirmedCallback: boolean;
  /** Public key the JWT-bearer endpoint checks assertions with (ES256). */
  assertionKey: KeyObject | undefined;
  /** Bearer tokens the API takes. */
  bearers: Set<string>;
  /** Simulates the person approving an OAuth 1.0a request token; returns the callback URL. */
  approveOAuth1(authorizeUrl: string): string;
  close(): Promise<void>;
}

const DEFAULTS: RareQuirks = {
  user: "ada",
  password: "correct horse",
  expiresIn: 3600,
  jwtSecretHex: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
  wsseUser: "wsse-user",
  wssePassword: "wsse-pass",
  consumerKey: "consumer-key",
  consumerSecret: "consumer-secret",
  tbaTokenId: "tba-token-id",
  tbaTokenSecret: "tba-token-secret",
  tbaRealm: "1234567_SB1",
  billOrganization: "org-1",
  billDevKey: "dev-key",
  errorBodyEcho: "FAKE-RARE-ERROR-BODY",
};

function encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/** Reads an `OAuth k="v", ...` header into its parameters. */
function oauthParams(header: string | undefined): Record<string, string> | undefined {
  if (!header?.startsWith("OAuth ")) return undefined;
  const out: Record<string, string> = {};
  for (const match of header.slice(6).matchAll(/([A-Za-z0-9_]+)="([^"]*)"/g)) {
    out[match[1]!] = decodeURIComponent(match[2]!);
  }
  return out;
}

/** Checks an OAuth 1.0a signature the way a provider does (RFC 5849 §3.4). */
function oauthValid(
  method: string,
  url: URL,
  params: Record<string, string>,
  form: Record<string, string>,
  consumerSecret: string,
  tokenSecret: string,
): boolean {
  const { oauth_signature: signature, realm: _realm, ...signed } = params;
  const hash =
    signed.oauth_signature_method === "HMAC-SHA1"
      ? "sha1"
      : signed.oauth_signature_method === "HMAC-SHA256"
        ? "sha256"
        : undefined;
  if (!hash || !signature) return false;
  const pairs = [...Object.entries(signed), ...url.searchParams.entries(), ...Object.entries(form)]
    .map(([k, v]) => `${encode(k)}=${encode(v)}`)
    .sort();
  const base = `${method}&${encode(`${url.protocol}//${url.host}${url.pathname}`)}&${encode(pairs.join("&"))}`;
  const expected = createHmac(hash, `${encode(consumerSecret)}&${encode(tokenSecret)}`)
    .update(base)
    .digest("base64");
  return expected === signature;
}

function verifyHs256(jwt: string, secret: Buffer): boolean {
  const [head = "", body = "", sig = ""] = jwt.split(".");
  const header = JSON.parse(Buffer.from(head, "base64url").toString()) as { alg?: string };
  if (header.alg !== "HS256") return false;
  const expected = createHmac("sha256", secret).update(`${head}.${body}`).digest("base64url");
  const payload = JSON.parse(Buffer.from(body, "base64url").toString()) as { exp?: number };
  return expected === sig && typeof payload.exp === "number" && payload.exp * 1000 > Date.now() - 60_000;
}

function verifyEs256(jwt: string, key: KeyObject): Record<string, unknown> | null {
  const [head = "", body = "", sig = ""] = jwt.split(".");
  try {
    const header = JSON.parse(Buffer.from(head, "base64url").toString()) as { alg?: string };
    if (header.alg !== "ES256") return null;
    const ok = verify(
      "sha256",
      Buffer.from(`${head}.${body}`),
      { key, dsaEncoding: "ieee-p1363" },
      Buffer.from(sig, "base64url"),
    );
    return ok ? (JSON.parse(Buffer.from(body, "base64url").toString()) as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function wsseValid(header: string | undefined, user: string, password: string): boolean {
  const match =
    /^UsernameToken Username="([^"]*)", PasswordDigest="([^"]*)", Nonce="([^"]*)", Created="([^"]*)"$/.exec(
      header ?? "",
    );
  if (!match || match[1] !== user) return false;
  const digest = Buffer.from(
    createHash("sha1")
      .update(match[3]! + match[4]! + password)
      .digest("hex"),
  ).toString("base64");
  return digest === match[2];
}

export async function startFakeRare(overrides: Partial<RareQuirks> = {}): Promise<FakeRare> {
  const quirks = { ...DEFAULTS, ...overrides };
  const requestTokens = new Map<string, { secret: string; callback: string; verifier?: string }>();
  const accessTokens = new Map<string, string>();
  const state: Omit<FakeRare, "url" | "close" | "approveOAuth1"> = {
    quirks,
    calls: [],
    loginStatus: undefined,
    loginWithoutToken: false,
    loginErrorCode: undefined,
    unconfirmedCallback: false,
    assertionKey: undefined,
    bearers: new Set(),
  };
  let base = "";

  const error = (response: ServerResponse, status: number, code = "invalid_request") =>
    send(response, status, { error: code, detail: quirks.errorBodyEcho });

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const url = new URL(request.url ?? "/", base);
    const method = request.method ?? "GET";
    state.calls.push(`${method} ${url.pathname}`);
    // A test's routing fetch names the public URL the client signed (OAuth 1.0a signs the URL).
    const forwarded = request.headers["x-forwarded-url"];
    const signedUrl = typeof forwarded === "string" ? new URL(forwarded) : url;
    const raw = method === "GET" ? "" : await readBody(request);
    const form = (request.headers["content-type"] ?? "").includes("x-www-form-urlencoded")
      ? Object.fromEntries(new URLSearchParams(raw))
      : {};
    const json =
      (request.headers["content-type"] ?? "").includes("json") && raw
        ? (JSON.parse(raw) as Record<string, unknown>)
        : {};

    // Two-step: a JSON login answering { data: { token, expiresIn } } and a session cookie.
    if (method === "POST" && url.pathname === "/login") {
      if (state.loginStatus !== undefined) return error(response, state.loginStatus, state.loginErrorCode);
      if ((json.user ?? json.username) !== quirks.user || json.password !== quirks.password)
        return error(response, 401);
      if (state.loginWithoutToken) return send(response, 200, { data: {} });
      const issued = token("two-step");
      state.bearers.add(issued);
      // The token twice: under data (with its lifetime) and as `jwt`, AgencyZoom's answer.
      return send(
        response,
        200,
        { data: { token: issued, expiresIn: quirks.expiresIn }, jwt: issued },
        "application/json",
        {
          "set-cookie": `session=${issued}; Path=/; HttpOnly`,
        },
      );
    }
    // Tableau's PAT sign-in: the PAT's own lifetime comes back as DAYS:HH:MM, not the session's.
    if (method === "POST" && url.pathname === "/tableau/signin") {
      const credentials = (json.credentials ?? {}) as Record<string, unknown>;
      if (
        credentials.personalAccessTokenName !== quirks.user ||
        credentials.personalAccessTokenSecret !== quirks.password
      )
        return error(response, 401);
      const issued = token("tableau");
      state.bearers.add(issued);
      return send(response, 200, {
        credentials: { token: issued, estimatedTimeToExpiration: "30:00:00", site: { id: "site-1" } },
      });
    }
    // Bill's v3 login: JSON in, a sessionId out.
    if (method === "POST" && url.pathname === "/bill/login") {
      if (state.loginStatus !== undefined) return error(response, state.loginStatus);
      const ok =
        json.username === quirks.user &&
        json.password === quirks.password &&
        json.organizationId === quirks.billOrganization &&
        json.devKey === quirks.billDevKey;
      if (!ok) return error(response, 401);
      const issued = token("bill-session");
      state.bearers.add(issued);
      return send(response, 200, { sessionId: issued, organizationId: quirks.billOrganization });
    }
    // Two-step with a follow-up: the first answer names where the token request goes.
    if (method === "GET" && url.pathname === "/discover") {
      return send(response, 200, { token_endpoint: `${base}/login-form` });
    }
    if (method === "POST" && url.pathname === "/login-form") {
      if (form.username !== quirks.user || form.password !== quirks.password) return error(response, 401);
      const issued = token("stepped");
      state.bearers.add(issued);
      return send(response, 200, { access_token: issued, expires_in: quirks.expiresIn });
    }
    // JWT bearer (RFC 7523): an ES256 assertion for a token.
    if (method === "POST" && url.pathname === "/jwt-token") {
      // As a grant (RFC 7523 §2.1) or as client authentication (§2.2).
      const asGrant = form.grant_type === "urn:ietf:params:oauth:grant-type:jwt-bearer";
      const asClient =
        form.grant_type === "client_credentials" &&
        form.client_assertion_type === "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
      const assertion = asGrant ? form.assertion : asClient ? form.client_assertion : undefined;
      const claims = state.assertionKey && assertion ? verifyEs256(assertion, state.assertionKey) : null;
      if (!claims) return error(response, 400);
      const issued = token("jwt-bearer");
      state.bearers.add(issued);
      return send(response, 200, { access_token: issued, expires_in: quirks.expiresIn, iss: claims.iss });
    }
    // OAuth 1.0a (RFC 5849 §2).
    if (method === "POST" && url.pathname === "/oauth1/request_token") {
      const params = oauthParams(request.headers.authorization);
      if (!params || params.oauth_consumer_key !== quirks.consumerKey || !params.oauth_callback)
        return error(response, 401);
      if (!oauthValid(method, signedUrl, params, form, quirks.consumerSecret, ""))
        return error(response, 401);
      const issued = token("rt");
      const secret = token("rts");
      requestTokens.set(issued, { secret, callback: params.oauth_callback });
      return send(
        response,
        200,
        new URLSearchParams({
          oauth_token: issued,
          oauth_token_secret: secret,
          ...(state.unconfirmedCallback ? {} : { oauth_callback_confirmed: "true" }),
        }).toString(),
        "application/x-www-form-urlencoded",
      );
    }
    if (method === "POST" && url.pathname === "/oauth1/access_token") {
      const params = oauthParams(request.headers.authorization);
      const pending = params?.oauth_token ? requestTokens.get(params.oauth_token) : undefined;
      if (!params || !pending?.verifier || params.oauth_verifier !== pending.verifier)
        return error(response, 401);
      if (!oauthValid(method, signedUrl, params, form, quirks.consumerSecret, pending.secret))
        return error(response, 401);
      requestTokens.delete(params.oauth_token!);
      const issued = token("at");
      const secret = token("ats");
      accessTokens.set(issued, secret);
      return send(
        response,
        200,
        new URLSearchParams({
          oauth_token: issued,
          oauth_token_secret: secret,
          screen_name: "ada",
        }).toString(),
        "application/x-www-form-urlencoded",
      );
    }
    // The API: says which way the caller signed in, or 401.
    if (url.pathname.startsWith("/api/")) {
      const auth = request.headers.authorization;
      const params = oauthParams(auth);
      if (params) {
        if (params.oauth_consumer_key !== quirks.consumerKey) return error(response, 401);
        const tba = params.oauth_token === quirks.tbaTokenId;
        const secret = tba ? quirks.tbaTokenSecret : accessTokens.get(params.oauth_token ?? "");
        if (secret === undefined || (tba && params.realm !== quirks.tbaRealm)) return error(response, 401);
        if (!oauthValid(method, signedUrl, params, form, quirks.consumerSecret, secret))
          return error(response, 401);
        return send(response, 200, { via: tba ? "tba" : "oauth1" });
      }
      if (request.headers.sessionid !== undefined) {
        const ok =
          state.bearers.has(String(request.headers.sessionid)) &&
          request.headers.devkey === quirks.billDevKey;
        return ok ? send(response, 200, { via: "bill" }) : error(response, 401);
      }
      if (request.headers["x-tableau-auth"] !== undefined) {
        const ok = state.bearers.has(String(request.headers["x-tableau-auth"]));
        return ok ? send(response, 200, { via: "tableau" }) : error(response, 401);
      }
      if (request.headers["x-wsse"] !== undefined) {
        const ok = wsseValid(String(request.headers["x-wsse"]), quirks.wsseUser, quirks.wssePassword);
        return ok ? send(response, 200, { via: "wsse" }) : error(response, 401);
      }
      // Ghost's Admin API takes its JWT as `Ghost <jwt>`.
      const bearer = /^(?:Bearer|Ghost) (.+)$/.exec(auth ?? "")?.[1];
      if (bearer?.split(".").length === 3) {
        return verifyHs256(bearer, Buffer.from(quirks.jwtSecretHex, "hex"))
          ? send(response, 200, { via: "jwt" })
          : error(response, 401);
      }
      const cookie = request.headers.cookie?.match(/session=([^;]+)/)?.[1];
      if ((bearer && state.bearers.has(bearer)) || (cookie && state.bearers.has(cookie))) {
        return send(response, 200, { via: bearer && state.bearers.has(bearer) ? "bearer" : "cookie" });
      }
      return error(response, 401);
    }
    return send(response, 404, { error: "not_found" });
  }

  const server = createServer((request, response) => {
    handle(request, response).catch(() => {
      if (!response.headersSent) send(response, 500, { error: "server_error" });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const fake = state as FakeRare;
  fake.url = base;
  fake.approveOAuth1 = (authorizeUrl: string) => {
    const requestToken = new URL(authorizeUrl).searchParams.get("oauth_token") ?? "";
    const pending = requestTokens.get(requestToken);
    if (!pending) throw new Error("unknown request token");
    pending.verifier = token("verifier");
    const callback = new URL(pending.callback);
    callback.searchParams.set("oauth_token", requestToken);
    callback.searchParams.set("oauth_verifier", pending.verifier);
    return callback.toString();
  };
  fake.close = () =>
    new Promise<void>((resolve, reject) => {
      server.closeAllConnections();
      server.close((closeError) => (closeError ? reject(closeError) : resolve()));
    });
  return fake;
}

export function publicKeyOf(pem: string): KeyObject {
  return createPublicKey(pem);
}
