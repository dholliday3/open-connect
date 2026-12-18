import { CLIENT_ID, type FakeProvider, startFakeProvider } from "@open-connect/fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { expectEveryToolGetsAToken } from "../src/checks.js";
import {
  forceRefresh,
  SMOKE_USER,
  type Smoke,
  seedCredential,
  startSmoke,
  toolsPerScope,
} from "../src/harness.js";

const SEEDED = "rt-seeded-for-the-smoke-harness";

let fake: FakeProvider | undefined;
let smoke: Smoke | undefined;
afterEach(async () => {
  await smoke?.close();
  await fake?.close();
  smoke = undefined;
  fake = undefined;
});

/** The smoke harness against the fake provider, so the seeding and refresh path can't rot unnoticed between live runs. */
async function setUp(): Promise<{ fake: FakeProvider; smoke: Smoke }> {
  fake = await startFakeProvider({ scopeSeparator: "," });
  fake.refreshTokens.set(SEEDED, ["read", "write"]);
  smoke = await startSmoke({
    connections: {
      linear: {
        provider: "linear",
        clientId: CLIENT_ID,
        clientSecret: fake.quirks.clientSecret,
        overrides: { token_url: `${fake.url}/token` },
      },
    },
    tools: toolsPerScope("linear", ["read", "write"]),
    // Never touch credentials a live run keeps.
    persist: false,
  });
  await seedCredential(smoke, {
    connection: "linear",
    principal: SMOKE_USER,
    refreshToken: SEEDED,
    scopes: ["read", "write"],
  });
  return { fake, smoke };
}

describe("smoke harness", () => {
  it("seeds a refresh-token-only credential that token() refreshes, and records the rotation", async () => {
    const { fake, smoke } = await setUp();
    const refreshed = await forceRefresh(smoke, {
      connection: "linear",
      principal: SMOKE_USER,
      tool: "linear:read",
    });
    expect(fake.calls.refresh_token).toBe(1);
    expect(refreshed.refreshAudited).toBe(true);
    expect(refreshed.accessTokenChanged).toBe(true);
    expect(refreshed.refreshTokenRotated).toBe(true);
    expect(refreshed.scopesAfter).toEqual(["read", "write"]);
    expect(smoke.redactor.leaks(`seeded ${SEEDED}`)).toBe(true);
    expect(smoke.redactor.leaks(refreshed.result.headers.authorization ?? "")).toBe(true);
    await expectEveryToolGetsAToken(smoke, "linear", SMOKE_USER);
    expect(fake.calls.refresh_token).toBe(1);
  });

  it("reports a refused refresh by code, with no secret in the message", async () => {
    const { fake, smoke } = await setUp();
    fake.quirks.rejectRefresh = true;
    fake.quirks.errorBodyEcho = `echoed ${SEEDED}`;
    const error = await forceRefresh(smoke, {
      connection: "linear",
      principal: SMOKE_USER,
      tool: "linear:read",
    }).then(
      () => undefined,
      (thrown: unknown) => thrown as Error,
    );
    expect(error?.message).toMatch(/^token\(\) for linear:read: reconsent_required: /);
    expect(smoke.redactor.leaks(error?.message ?? "")).toBe(false);
    expect(error?.message).not.toContain("echoed");
  });
});
