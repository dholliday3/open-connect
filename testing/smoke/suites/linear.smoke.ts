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

// linear.app/developers/oauth-2-0-authentication: `read` is the default scope, always present.
const env = providerEnv("LINEAR", ["read"]);

describe.skipIf(!env)("Linear (live)", () => {
  const { clientId, clientSecret, refreshToken, scopes } = env ?? {
    clientId: "",
    clientSecret: "",
    refreshToken: undefined,
    scopes: [],
  };
  let smoke: Smoke;
  let refreshed: Refreshed;

  beforeAll(async () => {
    smoke = await startSmoke({
      connections: { linear: { provider: "linear", clientId, clientSecret } },
      tools: toolsPerScope("linear", scopes),
    });
    const source = await ensureCredential(smoke, {
      connection: "linear",
      principal: SMOKE_USER,
      refreshToken,
      scopes,
    });
    smoke.redactor.say(`[linear] credential from: ${source}`);
  }, SETUP_TIMEOUT_MS);

  afterAll(async () => {
    await smoke?.close();
  });

  it(
    "refreshes through token(), saves the rotated refresh token and records each granted scope",
    async () => {
      refreshed = await forceRefresh(smoke, {
        connection: "linear",
        principal: SMOKE_USER,
        tool: `linear:${scopes[0]}`,
      });
      // Linear: "a new access token and refresh token" on each refresh; access tokens last 24 hours.
      expectRefreshed(smoke, "linear", refreshed, { rotates: true, expires: true, scopes });
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "gives every tool a token from the recorded scopes",
    async () => {
      await expectEveryToolGetsAToken(smoke, "linear", SMOKE_USER);
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "reads the viewer over GraphQL with the refreshed token",
    async () => {
      const answer = await readJson(smoke, "Linear GraphQL viewer", "https://api.linear.app/graphql", {
        method: "POST",
        headers: { ...refreshed.result.headers, "content-type": "application/json" },
        body: JSON.stringify({ query: "{ viewer { id } }" }),
      });
      // Only the count is printed: a GraphQL error's text could quote the request.
      const errors = Array.isArray(answer.errors)
        ? answer.errors.length
        : answer.errors === undefined
          ? 0
          : 1;
      if (errors > 0) smoke.redactor.say(`[linear] viewer query answered ${errors} GraphQL error(s)`);
      expect(answer.errors === undefined).toBe(true);
      const viewer = (answer.data as { viewer?: { id?: unknown } } | undefined)?.viewer;
      expect(typeof viewer?.id).toBe("string");
      smoke.redactor.say("[linear] viewer query answered");
    },
    TEST_TIMEOUT_MS,
  );
});
