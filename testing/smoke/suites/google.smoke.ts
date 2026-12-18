import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { expectEveryToolGetsAToken, expectRefreshed } from "../src/checks.js";
import {
  ensureCredential,
  forceRefresh,
  providerEnv,
  type Refreshed,
  readJson,
  SETUP_TIMEOUT_MS,
  SMOKE_USER,
  type Smoke,
  scopeNames,
  seedCredential,
  startSmoke,
  storedRefreshToken,
  TEST_TIMEOUT_MS,
  toolsPerScope,
} from "../src/harness.js";

// Non-sensitive scopes (developers.google.com/identity/protocols/oauth2/scopes), so a Testing-mode app needs no review.
const EMAIL = "https://www.googleapis.com/auth/userinfo.email";
const PROFILE = "https://www.googleapis.com/auth/userinfo.profile";
const env = providerEnv("GOOGLE", ["openid", EMAIL, PROFILE]);
const narrow = (process.env.SMOKE_GOOGLE_NARROW_SCOPES ?? `openid ${EMAIL}`).split(/\s+/).filter(Boolean);

// developers.google.com/identity/openid-connect/reference: the UserInfo endpoint.
const USERINFO = "https://openidconnect.googleapis.com/v1/userinfo";
// docs.cloud.google.com/docs/authentication/token-types: "introspect an access token" with tokeninfo.
const TOKENINFO = "https://oauth2.googleapis.com/tokeninfo";

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((item) => b.includes(item));

describe.skipIf(!env)("Google (live)", () => {
  const { clientId, clientSecret, refreshToken, scopes } = env ?? {
    clientId: "",
    clientSecret: "",
    refreshToken: undefined,
    scopes: [],
  };
  const emailTool = `google:${EMAIL}`;
  let smoke: Smoke;
  let refreshed: Refreshed;
  let carried: string[] = [];

  async function tokenScopes(accessToken: string): Promise<{ scopes: string[]; azp: unknown }> {
    // Google documents tokeninfo for access tokens only as GET with the token in the query; it is redacted from every message.
    const info = await readJson(
      smoke,
      "Google tokeninfo",
      `${TOKENINFO}?access_token=${encodeURIComponent(accessToken)}`,
    );
    return { scopes: scopeNames(info.scope), azp: info.azp };
  }

  beforeAll(async () => {
    smoke = await startSmoke({
      connections: {
        google: { provider: "google", clientId, clientSecret },
        // Same client and grant; the catalog override adds `scope` to the refresh request only.
        "google-narrow": {
          provider: "google",
          clientId,
          clientSecret,
          overrides: { refresh_params: { scope: narrow.join(" ") } },
        },
      },
      tools: { ...toolsPerScope("google", scopes), ...toolsPerScope("google-narrow", narrow) },
    });
    const source = await ensureCredential(smoke, {
      connection: "google",
      principal: SMOKE_USER,
      refreshToken,
      scopes,
    });
    smoke.redactor.say(`[google] credential from: ${source}`);
  }, SETUP_TIMEOUT_MS);

  afterAll(async () => {
    await smoke?.close();
  });

  it(
    "refreshes through token(), keeps the refresh token and records the scopes Google reports",
    async () => {
      refreshed = await forceRefresh(smoke, { connection: "google", principal: SMOKE_USER, tool: emailTool });
      // Google's refresh answer carries no refresh_token (web-server guide, "Refreshing an access token").
      expectRefreshed(smoke, "google", refreshed, { rotates: false, expires: true, scopes });
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "gives every tool a token from the recorded scopes",
    async () => {
      await expectEveryToolGetsAToken(smoke, "google", SMOKE_USER);
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "calls the UserInfo endpoint with the refreshed token",
    async () => {
      const info = await readJson(smoke, "Google userinfo", USERINFO, { headers: refreshed.result.headers });
      expect(typeof info.sub).toBe("string");
      smoke.redactor.say(
        `[google] userinfo: sub present, email ${typeof info.email === "string" ? "present" : "absent"}`,
      );
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "shows which scopes the access token for one tool actually carries (tokeninfo)",
    async () => {
      const info = await tokenScopes(refreshed.result.token);
      expect(info.azp).toBe(clientId);
      expect(info.scopes).toContain(EMAIL);
      carried = info.scopes;
      const exact = sameSet(info.scopes, [EMAIL]);
      smoke.redactor.say(`[google] tool ${emailTool} declares: ${JSON.stringify([EMAIL])}`);
      smoke.redactor.say(`[google] its access token carries: ${JSON.stringify(info.scopes)}`);
      smoke.redactor.say(
        `[google] token limited to the tool's scope: ${exact}; same as recorded scopes: ${sameSet(info.scopes, refreshed.scopesAfter)}${refreshed.answerHadScopes ? "" : " (answer had no scope; kept stored scopes)"}`,
      );
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "observes whether Google narrows the access token when the refresh asks for fewer scopes",
    async () => {
      const grant = await storedRefreshToken(smoke, "google", SMOKE_USER);
      expect(Boolean(grant)).toBe(true);
      await seedCredential(smoke, {
        connection: "google-narrow",
        principal: SMOKE_USER,
        refreshToken: grant ?? "",
        scopes: narrow,
      });
      smoke.redactor.say(`[google] refresh asked for scope: ${JSON.stringify(narrow)}`);
      let narrowed: Refreshed;
      try {
        narrowed = await forceRefresh(smoke, {
          connection: "google-narrow",
          principal: SMOKE_USER,
          tool: `google-narrow:${narrow[narrow.length - 1]}`,
        });
      } catch (error) {
        // An observation, not a failure: record what Google said and stop.
        smoke.redactor.say(
          `[google] narrower refresh refused: ${error instanceof Error ? error.message : "unknown"}`,
        );
        return;
      }
      const info = await tokenScopes(narrowed.result.token);
      smoke.redactor.say(
        narrowed.answerHadScopes
          ? `[google] refresh answer's scope (recorded): ${JSON.stringify(narrowed.scopesAfter)}`
          : `[google] answer had no scope; kept stored scopes ${JSON.stringify(narrowed.scopesAfter)}`,
      );
      smoke.redactor.say(`[google] narrowed access token carries: ${JSON.stringify(info.scopes)}`);
      smoke.redactor.say(`[google] Google honoured the narrower scope: ${sameSet(info.scopes, narrow)}`);
      // The narrower refresh must not shrink the grant the main connection refreshes from.
      const again = await forceRefresh(smoke, {
        connection: "google",
        principal: SMOKE_USER,
        tool: emailTool,
      });
      const full = await tokenScopes(again.result.token);
      smoke.redactor.say(`[google] full grant after the narrower refresh: ${JSON.stringify(full.scopes)}`);
      expect(full.scopes).toEqual(expect.arrayContaining(carried));
    },
    TEST_TIMEOUT_MS,
  );
});
