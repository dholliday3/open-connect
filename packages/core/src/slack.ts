import type { ResolvedProvider } from "./catalog.js";
import { randomToken } from "./crypto.js";
import type { Engine } from "./engine.js";
import { OpenConnectError, Refusal } from "./errors.js";
import { ProviderCallError, postTokenEndpoint } from "./provider-http.js";
import { isSlack, slackToolScopes } from "./slack-scopes.js";
import type { CredentialRow } from "./storage.js";
import { APP_PRINCIPAL } from "./types.js";

// docs.slack.dev/reference/app-manifest: oauth_config.scopes.bot and .user each take "a maximum of 255 scopes".
const MAX_MANIFEST_SCOPES = 255;

// Slack answers apps.manifest.update with these when the configuration token has lapsed (docs.slack.dev/reference/methods/apps.manifest.update).
const EXPIRED_TOKEN_ERRORS = new Set(["token_expired", "invalid_auth"]);

// tooling.tokens.rotate answers invalid_refresh_token for a refresh token it won't take (docs.slack.dev/reference/methods/tooling.tokens.rotate).
const DEAD_REFRESH_ERRORS = new Set(["invalid_refresh_token", "token_revoked"]);

/**
 * Where a Slack connection's app configuration token is kept: a credential of the app principal
 * under a name no configured connection can have (names can't contain "#"), so no tool can reach it.
 */
export function slackConfigConnection(connection: string): string {
  return `${connection}#slack-config`;
}

/** True for internal credential rows that listing APIs never show. */
export function isInternalConnection(connection: string): boolean {
  return connection.includes("#");
}

export interface SlackManifestScopes {
  bot: string[];
  user: string[];
}

export interface SlackSyncResult {
  appId: string;
  /** Slack's `permissions_updated`: true when the scopes changed and the app must be reinstalled to get them. */
  permissionsUpdated: boolean;
  scopes: SlackManifestScopes;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

/** Slack's app manifest built from the enabled tools, and its sync and install helpers (design §5). */
export function createSlack(engine: Engine) {
  const { storage } = engine;

  function slackConnection(connection: string): { provider: ResolvedProvider; apiBase: string } {
    const def = engine.definition(connection);
    const provider = engine.providerFor(connection);
    if (!isSlack(provider)) {
      throw new OpenConnectError(
        "config_error",
        `Connection "${connection}" uses provider "${def.provider}", not slack.`,
      );
    }
    const apiBase = provider.proxy?.base_url;
    if (!apiBase)
      throw new OpenConnectError("config_error", `Provider "${provider.name}" has no API base URL.`);
    return { provider, apiBase: apiBase.replace(/\/+$/, "") };
  }

  /**
   * The app configuration token and manifest belong to the Slack app a connection in code names
   * (slackAppId). A self-serve connector names no app, and its admin must not get to store or use one.
   */
  function codeSlackConnection(connection: string): { provider: ResolvedProvider; apiBase: string } {
    if (!engine.isStatic(connection)) {
      throw new OpenConnectError(
        "config_error",
        `"${connection}" isn't a connection in code. Slack app configuration tokens and manifest sync are only for Slack connections in code, which name their app (slackAppId).`,
      );
    }
    return slackConnection(connection);
  }

  function scopes(connection: string): SlackManifestScopes {
    const { provider } = slackConnection(connection);
    const def = engine.definition(connection);
    const bot = [
      ...new Set([
        ...(provider.default_scopes ?? []),
        ...(def.scopes ?? []),
        ...slackToolScopes(engine.options.tools, connection, "bot"),
      ]),
    ].sort();
    const user = slackToolScopes(engine.options.tools, connection, "user");
    for (const [kind, list] of [
      ["bot", bot],
      ["user", user],
    ] as const) {
      if (list.length > MAX_MANIFEST_SCOPES) {
        throw new OpenConnectError(
          "config_error",
          `Connection "${connection}" enables ${list.length} ${kind} scopes; a Slack manifest takes at most ${MAX_MANIFEST_SCOPES}.`,
        );
      }
    }
    return { bot, user };
  }

  /** A copy of `base` with only `oauth_config.scopes` replaced and the callback added to `oauth_config.redirect_urls`. */
  function withOAuth(base: Record<string, unknown>, wanted: SlackManifestScopes): Record<string, unknown> {
    const result = structuredClone(base);
    const oauth = isRecord(result.oauth_config) ? result.oauth_config : {};
    const redirects = Array.isArray(oauth.redirect_urls)
      ? oauth.redirect_urls.filter((url): url is string => typeof url === "string")
      : [];
    result.oauth_config = {
      ...oauth,
      redirect_urls: [...new Set([...redirects, engine.callbackUrl])],
      scopes: wanted,
    };
    return result;
  }

  /**
   * The manifest to create the app from: the connection's `slackManifest`, with `oauth_config.scopes`
   * replaced by the enabled tools' scopes (bot tools → bot, user tools → user) and the callback added
   * to the redirect URLs.
   */
  function manifest(connection: string): Record<string, unknown> {
    const def = engine.definition(connection);
    const base = (def.slackManifest ?? {}) as Record<string, unknown>;
    const display = base.display_information;
    if (!isRecord(display) || typeof display.name !== "string" || display.name === "") {
      throw new OpenConnectError(
        "config_error",
        `Connection "${connection}" needs slackManifest.display_information.name: Slack requires an app name in the manifest.`,
      );
    }
    return withOAuth(base, scopes(connection));
  }

  /** Stores the app configuration token and its refresh token, made once by hand at api.slack.com/apps. */
  async function saveConfigToken(
    connection: string,
    input: { token: string; refreshToken: string; expiresAt?: number },
  ): Promise<void> {
    codeSlackConnection(connection);
    if (typeof input?.token !== "string" || input.token === "") {
      throw new OpenConnectError("bad_request", "The app configuration token is required.");
    }
    if (typeof input.refreshToken !== "string" || input.refreshToken === "") {
      throw new OpenConnectError("bad_request", "The app configuration token's refresh token is required.");
    }
    if (input.expiresAt !== undefined && !Number.isFinite(input.expiresAt)) {
      throw new OpenConnectError("bad_request", "expiresAt must be milliseconds since the Unix epoch.");
    }
    const key = slackConfigConnection(connection);
    await storage.withCredentialLock(key, APP_PRINCIPAL, async () => {
      const previous = await storage.getCredential(key, APP_PRINCIPAL);
      const at = engine.now();
      await storage.saveCredential({
        id: previous?.id ?? randomToken(16),
        connection: key,
        principal: APP_PRINCIPAL,
        provider: "slack",
        status: "active",
        scopes: [],
        metadata: {},
        secret: engine.sealSecret(key, APP_PRINCIPAL, {
          accessToken: input.token,
          refreshToken: input.refreshToken,
        }),
        expiresAt: input.expiresAt ?? null,
        createdAt: at,
        updatedAt: at,
        refreshedAt: null,
      });
    });
    await engine.audit({
      action: "slack_config_token",
      decision: "allowed",
      connection,
      principal: APP_PRINCIPAL,
    });
  }

  /** Same rule as access tokens (design §4): refresh once half the token's lifetime has passed. */
  function stale(row: CredentialRow): boolean {
    if (row.expiresAt === null) return false;
    const issuedAt = row.refreshedAt ?? row.createdAt;
    return row.expiresAt - engine.now() <= Math.max(0, (row.expiresAt - issuedAt) / 2);
  }

  function lapsed(connection: string, why: string): Refusal {
    return new Refusal(
      "reconsent_required",
      `${why} Make a new app configuration token at api.slack.com/apps and save it with slack.saveConfigToken("${connection}", …).`,
    );
  }

  async function loadConfig(connection: string): Promise<CredentialRow> {
    const row = await storage.getCredential(slackConfigConnection(connection), APP_PRINCIPAL);
    if (!row) {
      throw new Refusal(
        "not_connected",
        `No Slack app configuration token is saved for "${connection}". Make one at api.slack.com/apps and save it with slack.saveConfigToken("${connection}", …).`,
      );
    }
    if (row.status === "revoked")
      throw lapsed(connection, "Slack refused the saved app configuration token.");
    return row;
  }

  /** Rotates the configuration token with tooling.tokens.rotate, under the credential's lock. */
  async function rotate(
    connection: string,
    provider: ResolvedProvider,
    apiBase: string,
    seen: CredentialRow,
    force: boolean,
  ): Promise<CredentialRow> {
    const key = slackConfigConnection(connection);
    return storage.withCredentialLock(key, APP_PRINCIPAL, async () => {
      const row = await loadConfig(connection);
      // Another caller rotated while we waited: use its token.
      const changed = row.secret.ciphertext !== seen.secret.ciphertext;
      if (changed || (!force && !stale(row))) return row;
      const refreshToken = engine.openSecret(row).refreshToken;
      if (!refreshToken) throw lapsed(connection, "The saved app configuration token has no refresh token.");
      let body: Record<string, unknown>;
      try {
        body = await postTokenEndpoint(
          engine.fetch,
          provider,
          `${apiBase}/tooling.tokens.rotate`,
          { refresh_token: refreshToken },
          {},
          {},
        );
      } catch (error) {
        if (!(error instanceof ProviderCallError)) throw error;
        const dead =
          error.errorCode !== undefined && DEAD_REFRESH_ERRORS.has(error.errorCode) && error.status < 500;
        if (dead) await storage.saveCredential({ ...row, status: "revoked", updatedAt: engine.now() });
        await engine.audit({
          action: "slack_config_rotate",
          decision: "refused",
          connection,
          principal: APP_PRINCIPAL,
          code: dead ? "reconsent_required" : "provider_error",
        });
        if (dead) throw lapsed(connection, "Slack refused to rotate the app configuration token.");
        throw new Refusal(
          "provider_error",
          `Slack failed to rotate the app configuration token. ${error.message}`,
          {
            providerStatus: error.status,
            ...(error.errorCode ? { providerError: error.errorCode } : {}),
          },
        );
      }
      const token = body.token;
      const nextRefresh = body.refresh_token;
      if (
        typeof token !== "string" ||
        token === "" ||
        typeof nextRefresh !== "string" ||
        nextRefresh === ""
      ) {
        throw new Refusal("provider_error", "Slack answered tooling.tokens.rotate without a token.");
      }
      const at = engine.now();
      // iat and exp are Unix seconds in Slack's answer.
      const issuedAt = typeof body.iat === "number" ? body.iat * 1000 : at;
      const saved: CredentialRow = {
        ...row,
        secret: engine.sealSecret(key, APP_PRINCIPAL, { accessToken: token, refreshToken: nextRefresh }),
        expiresAt: typeof body.exp === "number" ? body.exp * 1000 : null,
        updatedAt: at,
        refreshedAt: issuedAt,
      };
      await storage.saveCredential(saved);
      await engine.audit({
        action: "slack_config_rotate",
        decision: "allowed",
        connection,
        principal: APP_PRINCIPAL,
      });
      return saved;
    });
  }

  /** Calls a Slack app-configuration method with the configuration token. */
  function configCall(
    provider: ResolvedProvider,
    apiBase: string,
    method: "apps.manifest.export" | "apps.manifest.update",
    row: CredentialRow,
    params: Record<string, string>,
  ): Promise<Record<string, unknown>> {
    return postTokenEndpoint(
      engine.fetch,
      provider,
      `${apiBase}/${method}`,
      { token: engine.openSecret(row).accessToken ?? "", ...params },
      {},
      {},
    );
  }

  /**
   * Reads the app's live manifest with apps.manifest.export, sets only `oauth_config.scopes` and the
   * callback redirect URL, and pushes it with apps.manifest.update. Slack: update "entirely replaces any
   * previous configuration", so the rest (events, slash commands, settings made by hand) must be sent
   * back unchanged (docs.slack.dev/reference/methods/apps.manifest.update). Rotates the configuration
   * token first when it is past half its life, and once more if Slack says it has expired. Removing a
   * tool removes its scope here.
   */
  async function syncManifest(connection: string): Promise<SlackSyncResult> {
    const { provider, apiBase } = codeSlackConnection(connection);
    const appId = engine.definition(connection).slackAppId;
    if (!appId) {
      throw new OpenConnectError(
        "config_error",
        `Connection "${connection}" needs slackAppId to sync its manifest.`,
      );
    }
    const wanted = scopes(connection);
    const audit = (decision: "allowed" | "refused", code?: string) =>
      engine.audit({
        action: "slack_manifest_sync",
        decision,
        connection,
        principal: APP_PRINCIPAL,
        ...(code ? { code } : {}),
      });
    try {
      let row = await loadConfig(connection);
      if (stale(row)) row = await rotate(connection, provider, apiBase, row, false);
      let rotated = false;
      const call = async (
        method: "apps.manifest.export" | "apps.manifest.update",
        params: Record<string, string>,
      ) => {
        try {
          return await configCall(provider, apiBase, method, row, params);
        } catch (error) {
          const expired =
            error instanceof ProviderCallError && EXPIRED_TOKEN_ERRORS.has(error.errorCode ?? "");
          if (rotated || !expired) throw error;
          rotated = true;
          row = await rotate(connection, provider, apiBase, row, true);
          return configCall(provider, apiBase, method, row, params);
        }
      };
      const exported = await call("apps.manifest.export", { app_id: appId });
      if (!isRecord(exported.manifest)) {
        throw new Refusal("provider_error", "Slack answered apps.manifest.export without a manifest.");
      }
      const body = withOAuth(exported.manifest, wanted);
      const answer = await call("apps.manifest.update", { app_id: appId, manifest: JSON.stringify(body) });
      await audit("allowed");
      return { appId, permissionsUpdated: answer.permissions_updated === true, scopes: wanted };
    } catch (error) {
      if (error instanceof ProviderCallError) {
        await audit("refused", "provider_error");
        throw new Refusal("provider_error", `Slack refused the manifest update. ${error.message}`, {
          providerStatus: error.status,
          ...(error.errorCode ? { providerError: error.errorCode } : {}),
        });
      }
      if (error instanceof Refusal) await audit("refused", error.code).catch(() => undefined);
      throw error;
    }
  }

  return { manifest, scopes, syncManifest, saveConfigToken };
}

export type Slack = ReturnType<typeof createSlack>;
