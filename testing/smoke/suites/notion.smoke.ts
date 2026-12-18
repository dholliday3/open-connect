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
  startSmoke,
  TEST_TIMEOUT_MS,
  toolsPerScope,
} from "../src/harness.js";

// Notion has no OAuth scopes: what an integration may do is set in its capabilities.
const env = providerEnv("NOTION", []);
// developers.notion.com/reference/refresh-a-token lists Notion-Version as required on the token
// endpoint; the catalog sends none there. Set this to try a version on token calls.
const tokenVersion = process.env.SMOKE_NOTION_TOKEN_VERSION;

describe.skipIf(!env)("Notion (live)", () => {
  const { clientId, clientSecret, refreshToken } = env ?? {
    clientId: "",
    clientSecret: "",
    refreshToken: undefined,
  };
  let smoke: Smoke;
  let refreshed: Refreshed;

  beforeAll(async () => {
    smoke = await startSmoke({
      connections: {
        notion: {
          provider: "notion",
          clientId,
          clientSecret,
          ...(tokenVersion ? { overrides: { token_headers: { "notion-version": tokenVersion } } } : {}),
        },
      },
      tools: toolsPerScope("notion", []),
    });
    const source = await ensureCredential(smoke, {
      connection: "notion",
      principal: SMOKE_USER,
      refreshToken,
      scopes: [],
    });
    smoke.redactor.say(
      `[notion] credential from: ${source}; token endpoint Notion-Version: ${tokenVersion ?? "none"}`,
    );
  }, SETUP_TIMEOUT_MS);

  afterAll(async () => {
    await smoke?.close();
  });

  it(
    "refreshes through token() and saves the rotated refresh token",
    async () => {
      refreshed = await forceRefresh(smoke, {
        connection: "notion",
        principal: SMOKE_USER,
        tool: "notion:any",
      });
      // Notion: "Refreshing an access token will generate a new access token and a new refresh token."
      // Its docs don't say whether access tokens expire, so expiry is only reported.
      expectRefreshed(smoke, "notion", refreshed, { rotates: true, expires: "unknown", scopes: [] });
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "gives the tool a token again",
    async () => {
      await expectEveryToolGetsAToken(smoke, "notion", SMOKE_USER);
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "reads the integration's bot user with the refreshed token",
    async () => {
      // token() adds the catalog's notion-version header for API calls.
      const me = await readJson(smoke, "Notion users/me", "https://api.notion.com/v1/users/me", {
        headers: refreshed.result.headers,
      });
      expect(me.object).toBe("user");
      smoke.redactor.say(`[notion] users/me answered a ${String(me.type)} user`);
    },
    TEST_TIMEOUT_MS,
  );
});
