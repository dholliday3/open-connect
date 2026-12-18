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
  startSmoke,
  TEST_TIMEOUT_MS,
  toolsPerScope,
} from "../src/harness.js";

// HubSpot's examples always list `oauth`; the person can add the scopes their app has.
const env = providerEnv("HUBSPOT", ["oauth"]);

describe.skipIf(!env)("HubSpot (live)", () => {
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
      connections: { hubspot: { provider: "hubspot", clientId, clientSecret } },
      tools: toolsPerScope("hubspot", scopes),
    });
    const source = await ensureCredential(smoke, {
      connection: "hubspot",
      principal: SMOKE_USER,
      refreshToken,
      scopes,
    });
    smoke.redactor.say(`[hubspot] credential from: ${source}`);
  }, SETUP_TIMEOUT_MS);

  afterAll(async () => {
    await smoke?.close();
  });

  it(
    "refreshes through the catalog's token URL and records the scopes array",
    async () => {
      refreshed = await forceRefresh(smoke, {
        connection: "hubspot",
        principal: SMOKE_USER,
        tool: `hubspot:${scopes[0]}`,
      });
      // HubSpot's 2026-09 reference doesn't say whether refresh tokens rotate, so that is only reported.
      expectRefreshed(smoke, "hubspot", refreshed, { rotates: "unknown", expires: true, scopes });
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "gives every tool a token from the recorded scopes",
    async () => {
      await expectEveryToolGetsAToken(smoke, "hubspot", SMOKE_USER);
    },
    TEST_TIMEOUT_MS,
  );

  it(
    "introspects the refreshed token: active, a hub id, and the scopes",
    async () => {
      const tokenUrl = smoke.connect.engine.providerFor("hubspot").token_url ?? "";
      // The same introspection URL open-connect uses for the hub id (packages/core/src/providers/hubspot.ts).
      const info = await readJson(
        smoke,
        "HubSpot token introspection",
        `${tokenUrl.replace(/\/+$/, "")}/introspect`,
        {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
          body: new URLSearchParams({
            token: refreshed.result.token,
            token_type_hint: "access_token",
            client_id: clientId,
            client_secret: clientSecret,
          }).toString(),
        },
      );
      expect(info.active).toBe(true);
      expect(Number.isSafeInteger(info.hub_id) && (info.hub_id as number) > 0).toBe(true);
      const granted = scopeNames(info.scopes);
      expect(granted).toEqual(expect.arrayContaining(scopes));
      const portalId = refreshed.result.metadata?.portalId;
      // A seeded credential has no portalId (only a connect sets it); a connected one must match.
      if (portalId !== undefined) expect(portalId).toBe(info.hub_id);
      smoke.redactor.say(
        `[hubspot] introspection scopes: ${JSON.stringify(granted)}; portalId ${portalId === undefined ? "not stored" : "matches hub_id"}`,
      );
    },
    TEST_TIMEOUT_MS,
  );
});
