import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

// Shapes follow Slack's reference pages (docs.slack.dev/reference/methods/oauth.v2.access,
// apps.manifest.export, apps.manifest.update and tooling.tokens.rotate) as read on 2026-12-17. Slack answers HTTP 200 with
// `ok: false` and an `error` code when a call fails.

export const SLACK_CLIENT_ID = "fake-slack-client";
export const SLACK_CLIENT_SECRET = "fake-slack-secret";
export const SLACK_APP_ID = "A0FAKEAPP";
export const SLACK_TEAM_ID = "T0FAKETEAM";

// docs.slack.dev/authentication/using-token-rotation: rotating tokens have "expires_in": 43200 (12 hours).
// docs.slack.dev/app-manifests/configuring-apps-with-app-manifests: config tokens "expire 12 hours after" issue.
export const SLACK_TOKEN_LIFETIME_S = 43_200;

// docs.slack.dev/reference/app-manifest: each scopes array takes "a maximum of 255 scopes".
const MAX_SCOPES = 255;

export interface FakeSlackOptions {
  /** Issue expiring tokens with refresh tokens, as when token rotation is on. Default false. */
  tokenRotation?: boolean;
  /** Clock in milliseconds, shared with the engine under test. */
  now?: () => number;
  /** Echo this in every error answer, to test that open-connect never passes answers on. */
  errorEcho?: string;
  /** The app's live manifest before any update, as set up by hand at api.slack.com/apps. */
  manifest?: Record<string, unknown>;
  /** The workspace every install comes from. Default SLACK_TEAM_ID; switchable at runtime. */
  teamId?: string;
}

interface CodeGrant {
  scope: string[];
  userScope: string[];
  redirectUri: string;
  userId: string;
}

export interface FakeSlack {
  url: string;
  /** The API base the catalog's `proxy.base_url` points at. */
  apiBase: string;
  /** The app's live manifest: what apps.manifest.export returns and apps.manifest.update replaces. */
  manifest: Record<string, unknown>;
  /** The workspace the next install comes from. */
  teamId: string;
  /** The enterprise (org) the next install comes from, or null. */
  enterpriseId: string | null;
  /** The current app configuration token and its refresh token, made "by hand". */
  config: { token: string; refreshToken: string; exp: number };
  /** Access tokens Slack would accept: token → { kind, scopes, userId }. */
  tokens: Map<string, { kind: "bot" | "user"; scopes: string[]; userId?: string }>;
  calls: { access: number; refresh: number; manifestExport: number; manifestUpdate: number; rotate: number };
  /** Makes the config token lapse early, as Slack's clock would. */
  expireConfigToken(): void;
  /** Revokes the config refresh token, as when someone deletes it at api.slack.com/apps. */
  revokeConfigRefreshToken(): void;
  /** Follows an authorize URL like a person clicking Allow as `userId`, and returns the callback URL. */
  approve(authorizeUrl: string, userId?: string): string;
  close(): Promise<void>;
}

function id(prefix: string): string {
  return `${prefix}-${randomBytes(18).toString("base64url")}`;
}

async function readForm(request: IncomingMessage): Promise<Record<string, string>> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString("utf8")));
}

function send(response: ServerResponse, body: unknown): undefined {
  response.writeHead(200, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function split(value: string | null | undefined): string[] {
  return (value ?? "").split(",").filter((scope) => scope !== "");
}

/** Starts a fake Slack: OAuth v2 install, token rotation, apps.manifest.update and tooling.tokens.rotate. */
export async function startFakeSlack(options: FakeSlackOptions = {}): Promise<FakeSlack> {
  const now = options.now ?? Date.now;
  const codes = new Map<string, CodeGrant>();
  const tokens: FakeSlack["tokens"] = new Map();
  const refreshTokens = new Map<string, { kind: "bot" | "user"; scopes: string[]; userId?: string }>();
  const calls = { access: 0, refresh: 0, manifestExport: 0, manifestUpdate: 0, rotate: 0 };
  const seconds = () => Math.floor(now() / 1000);
  const state: Pick<FakeSlack, "manifest" | "config" | "teamId" | "enterpriseId"> = {
    manifest: structuredClone(options.manifest ?? { display_information: { name: "Fake App" } }),
    teamId: options.teamId ?? SLACK_TEAM_ID,
    enterpriseId: null,
    config: { token: id("xoxe.xoxp-1"), refreshToken: id("xoxe-1"), exp: seconds() + SLACK_TOKEN_LIFETIME_S },
  };
  let refreshRevoked = false;
  const fail = (response: ServerResponse, error: string) =>
    send(response, { ok: false, error, ...(options.errorEcho ? { detail: options.errorEcho } : {}) });

  function clientOk(request: IncomingMessage, form: Record<string, string>): boolean {
    const header = request.headers.authorization ?? "";
    if (header.startsWith("Basic ")) {
      const [user, pass] = Buffer.from(header.slice(6), "base64").toString("utf8").split(":");
      return user === SLACK_CLIENT_ID && pass === SLACK_CLIENT_SECRET;
    }
    return form.client_id === SLACK_CLIENT_ID && form.client_secret === SLACK_CLIENT_SECRET;
  }

  function issue(kind: "bot" | "user", scopes: string[], userId?: string): Record<string, unknown> {
    const token = id(kind === "bot" ? "xoxb" : "xoxp");
    tokens.set(token, { kind, scopes, ...(userId ? { userId } : {}) });
    const body: Record<string, unknown> = { access_token: token, token_type: kind, scope: scopes.join(",") };
    if (options.tokenRotation) {
      const refresh = id("xoxe-1");
      refreshTokens.set(refresh, { kind, scopes, ...(userId ? { userId } : {}) });
      body.expires_in = SLACK_TOKEN_LIFETIME_S;
      body.refresh_token = refresh;
    }
    return body;
  }

  function access(
    request: IncomingMessage,
    response: ServerResponse,
    form: Record<string, string>,
  ): undefined {
    if (!clientOk(request, form)) return fail(response, "invalid_client_id");
    if (form.grant_type === "refresh_token") {
      calls.refresh++;
      const grant = refreshTokens.get(form.refresh_token ?? "");
      if (!grant) return fail(response, "invalid_refresh_token");
      // "The previous token stops working as soon as it is redeemed." (using-token-rotation)
      refreshTokens.delete(form.refresh_token ?? "");
      return send(response, { ok: true, ...issue(grant.kind, grant.scopes, grant.userId) });
    }
    calls.access++;
    const grant = codes.get(form.code ?? "");
    if (!grant) return fail(response, "invalid_code");
    codes.delete(form.code ?? "");
    if (form.redirect_uri !== grant.redirectUri) return fail(response, "bad_redirect_uri");
    const body: Record<string, unknown> = {
      ok: true,
      app_id: SLACK_APP_ID,
      team: { name: "Fake Team", id: state.teamId },
      enterprise: state.enterpriseId ? { name: "Fake Org", id: state.enterpriseId } : null,
      is_enterprise_install: false,
    };
    if (grant.scope.length > 0) {
      Object.assign(body, issue("bot", grant.scope), { bot_user_id: "U0FAKEBOT" });
      if (grant.scope.includes("incoming-webhook")) {
        body.incoming_webhook = {
          channel: "#general",
          channel_id: "C0FAKE",
          configuration_url: "https://fake.slack.test/services/B0FAKE",
          url: `https://hooks.slack.test/services/${state.teamId}/B0FAKE/${id("hooksecret")}`,
        };
      }
    }
    body.authed_user = {
      id: grant.userId,
      ...(grant.userScope.length > 0 ? issue("user", grant.userScope, grant.userId) : {}),
    };
    send(response, body);
  }

  function configCheck(response: ServerResponse, form: Record<string, string>): boolean {
    const error =
      form.token !== state.config.token
        ? "invalid_auth"
        : seconds() >= state.config.exp
          ? "token_expired"
          : form.app_id !== SLACK_APP_ID
            ? "app_not_found"
            : undefined;
    if (error) fail(response, error);
    return error === undefined;
  }

  function manifestExport(response: ServerResponse, form: Record<string, string>): undefined {
    calls.manifestExport++;
    if (!configCheck(response, form)) return;
    send(response, { ok: true, manifest: state.manifest });
  }

  function manifestUpdate(response: ServerResponse, form: Record<string, string>): undefined {
    calls.manifestUpdate++;
    if (!configCheck(response, form)) return;
    let manifest: Record<string, unknown>;
    try {
      manifest = JSON.parse(form.manifest ?? "") as Record<string, unknown>;
    } catch {
      return fail(response, "invalid_manifest");
    }
    const display = manifest.display_information as { name?: unknown } | undefined;
    const scopes = (manifest.oauth_config as { scopes?: { bot?: unknown; user?: unknown } } | undefined)
      ?.scopes;
    const lists = [scopes?.bot ?? [], scopes?.user ?? []];
    if (
      typeof display?.name !== "string" ||
      !lists.every(
        (list) =>
          Array.isArray(list) && list.length <= MAX_SCOPES && list.every((s) => typeof s === "string"),
      )
    ) {
      return fail(response, "invalid_manifest");
    }
    const before = JSON.stringify(
      (state.manifest.oauth_config as { scopes?: unknown } | undefined)?.scopes ?? {},
    );
    state.manifest = manifest;
    send(response, {
      ok: true,
      app_id: SLACK_APP_ID,
      permissions_updated: before !== JSON.stringify(scopes),
    });
  }

  function rotate(response: ServerResponse, form: Record<string, string>): undefined {
    calls.rotate++;
    if (refreshRevoked || form.refresh_token !== state.config.refreshToken) {
      return fail(response, "invalid_refresh_token");
    }
    const iat = seconds();
    state.config = {
      token: id("xoxe.xoxp-1"),
      refreshToken: id("xoxe-1"),
      exp: iat + SLACK_TOKEN_LIFETIME_S,
    };
    send(response, {
      ok: true,
      token: state.config.token,
      refresh_token: state.config.refreshToken,
      team_id: SLACK_TEAM_ID,
      user_id: "U0FAKEADMIN",
      iat,
      exp: state.config.exp,
    });
  }

  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    void (async () => {
      if (request.method !== "POST") return fail(response, "unknown_method");
      const form = await readForm(request);
      if (url.pathname === "/api/oauth.v2.access") return access(request, response, form);
      if (url.pathname === "/api/apps.manifest.export") return manifestExport(response, form);
      if (url.pathname === "/api/apps.manifest.update") return manifestUpdate(response, form);
      if (url.pathname === "/api/tooling.tokens.rotate") return rotate(response, form);
      return fail(response, "unknown_method");
    })().catch(() => fail(response, "internal_error"));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}`;

  const fake: FakeSlack = {
    url,
    apiBase: `${url}/api`,
    get manifest() {
      return state.manifest;
    },
    get config() {
      return state.config;
    },
    get teamId() {
      return state.teamId;
    },
    set teamId(value) {
      state.teamId = value;
    },
    get enterpriseId() {
      return state.enterpriseId;
    },
    set enterpriseId(value) {
      state.enterpriseId = value;
    },
    tokens,
    calls,
    expireConfigToken() {
      state.config = { ...state.config, exp: seconds() };
    },
    revokeConfigRefreshToken() {
      refreshRevoked = true;
    },
    approve(authorizeUrl, userId = "U0FAKEUSER") {
      const target = new URL(authorizeUrl);
      const p = target.searchParams;
      if (`${target.origin}${target.pathname}` !== `${url}/oauth/v2/authorize`)
        throw new Error("not this fake's authorize URL");
      if (p.get("client_id") !== SLACK_CLIENT_ID) throw new Error("wrong client_id");
      const redirect = new URL(p.get("redirect_uri") ?? "");
      const code = id("code");
      codes.set(code, {
        scope: split(p.get("scope")),
        userScope: split(p.get("user_scope")),
        redirectUri: p.get("redirect_uri") ?? "",
        userId,
      });
      redirect.searchParams.set("code", code);
      if (p.get("state")) redirect.searchParams.set("state", p.get("state")!);
      return redirect.toString();
    },
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
  return fake;
}
