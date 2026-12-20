import type { Principal } from "@dholliday3/open-connect-core";
import { expect } from "vitest";
import { type Refreshed, type Smoke, token } from "./harness.js";

/**
 * What every refresh must show. Only booleans, numbers and scope names reach expect(), so a failed
 * assertion can never print a token.
 */
export function expectRefreshed(
  smoke: Smoke,
  label: string,
  refreshed: Refreshed,
  options: { rotates: boolean | "unknown"; expires: boolean | "unknown"; scopes: string[] },
): void {
  const expiry =
    refreshed.expiresAt === null
      ? "none reported"
      : `in ${Math.round((refreshed.expiresAt - Date.now()) / 1000)} s`;
  smoke.redactor.say(
    `[${label}] refreshed: access token changed ${refreshed.accessTokenChanged}, refresh token kept ${refreshed.hasRefreshToken}, rotated ${refreshed.refreshTokenRotated}, expiry ${expiry}`,
  );
  smoke.redactor.say(`[${label}] scopes recorded before: ${JSON.stringify(refreshed.scopesBefore)}`);
  smoke.redactor.say(
    refreshed.answerHadScopes
      ? `[${label}] scopes recorded after:  ${JSON.stringify(refreshed.scopesAfter)}`
      : `[${label}] answer had no scope; kept stored scopes ${JSON.stringify(refreshed.scopesAfter)}`,
  );
  expect(refreshed.refreshAudited).toBe(true);
  expect(refreshed.accessTokenChanged).toBe(true);
  expect(refreshed.hasRefreshToken).toBe(true);
  if (options.rotates !== "unknown") expect(refreshed.refreshTokenRotated).toBe(options.rotates);
  if (options.expires === true) expect(refreshed.expiresAt ?? 0).toBeGreaterThan(Date.now());
  if (options.expires === false) expect(refreshed.expiresAt).toBeNull();
  // With no scope in the answer the recorded scopes are the stored ones, so comparing them proves nothing.
  if (refreshed.answerHadScopes)
    expect(refreshed.scopesAfter).toEqual(expect.arrayContaining(options.scopes));
}

/** token() for every tool on the connection, without a refresh: the scope check reads the recorded scopes. */
export async function expectEveryToolGetsAToken(
  smoke: Smoke,
  connection: string,
  principal: Principal,
): Promise<void> {
  const tools = Object.entries(smoke.connect.engine.options.tools ?? {}).filter(
    ([, tool]) => tool.connection === connection,
  );
  expect(tools.length).toBeGreaterThan(0);
  for (const [tool] of tools) await token(smoke, { connection, principal, tool });
}
