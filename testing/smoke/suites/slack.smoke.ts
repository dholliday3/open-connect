import { APP_PRINCIPAL } from "@dholliday3/open-connect-core";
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

// auth.test needs no scope; users:read is a scope both bot and user tokens can hold.
const env = providerEnv("SLACK", ["users:read"]);
const kind = process.env.SMOKE_SLACK_TOKEN_KIND === "user" ? "user" : "bot";
const teamId = process.env.SMOKE_SLACK_TEAM_ID || undefined;

describe.skipIf(!env)(`Slack ${kind} token (live)`, () => {
  const { clientId, clientSecret, refreshToken, scopes } = env ?? {
    clientId: "",
    clientSecret: "",
    refreshToken: undefined,
    scopes: [],
  };
  const principal = kind === "bot" ? APP_PRINCIPAL : SMOKE_USER;
  let smoke: Smoke;
  let refreshed: Refreshed;

  beforeAll(async () => {
    smoke = await startSmoke({
      connections: {
        slack: { provider: "slack", clientId, clientSecret, ...(teamId ? { slackTeamId: teamId } : {}) },
      },
      tools: toolsPerScope("slack", scopes, kind),
    });
    const source = await ensureCredential(smoke, { connection: "slack", principal, refreshToken, scopes });
    smoke.redactor.say(`[slack] ${kind} credential from: ${source}`);
  }, SETUP_TIMEOUT_MS);

  afterAll(async () => {
    await smoke?.close();
  });

  it(
    "refreshes a rotating token through token() and saves the new refresh token",
    async () => {
      refreshed = await forceRefresh(smoke, {
        connection: "slack",
        principal,
        tool: `slack:${scopes[0] ?? "any"}`,
      });
      // docs.slack.dev/authentication/using-token-rotation: refresh tokens "are designed to be used once";
      // access tokens "always expire in 43,200 seconds".
      expectRefreshed(smoke, "slack", refreshed, { rotates: true, expires: true, scopes });
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "gives every tool a token from the recorded scopes",
    async () => {
      await expectEveryToolGetsAToken(smoke, "slack", principal);
    },
    TEST_TIMEOUT_MS,
  );

  it(
    `calls auth.test and gets a ${kind} identity back`,
    async () => {
      const answer = await readJson(smoke, "Slack auth.test", "https://slack.com/api/auth.test", {
        method: "POST",
        headers: refreshed.result.headers,
      });
      const error =
        typeof answer.error === "string" && /^[a-z_]{1,64}$/.test(answer.error) ? answer.error : "unknown";
      if (answer.ok !== true) throw new Error(`Slack auth.test answered ok: false (${error}).`);
      // A bot token's auth.test names the bot; a user token's doesn't.
      expect(typeof answer.bot_id === "string").toBe(kind === "bot");
      if (teamId) expect(answer.team_id).toBe(teamId);
      smoke.redactor.say(`[slack] auth.test ok for a ${kind} token`);
    },
    TEST_TIMEOUT_MS,
  );
});
