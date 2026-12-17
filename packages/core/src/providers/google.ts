import { getProvider } from "@nangohq/providers";
import type { ResolvedProvider } from "../catalog.js";

const GOOGLE_AUTHORIZE = "https://accounts.google.com/";

/** A catalog provider that signs people in through Google's OAuth server (google, google-drive, google-calendar…). */
export function isGoogleOAuth(provider: ResolvedProvider): boolean {
  if (provider.auth_mode !== "OAUTH2") return false;
  const raw = getProvider(provider.name) as { authorization_url?: unknown } | null;
  return typeof raw?.authorization_url === "string" && raw.authorization_url.startsWith(GOOGLE_AUTHORIZE);
}

/**
 * Google's authorize parameters for incremental consent. Per Google's "Using OAuth 2.0 for Web Server
 * Applications" (developers.google.com/identity/protocols/oauth2/web-server):
 * - include_granted_scopes=true: "the new access token will also cover any scopes to which the user
 *   previously granted the application access";
 * - access_type=offline returns a refresh token, but "only ... on the first authorization";
 * - so prompt=consent goes in only when we hold no refresh token for this principal and need one.
 */
export function googleAuthorizationParams(
  params: Record<string, string> | undefined,
  holdsRefreshToken: boolean,
): Record<string, string> {
  const out: Record<string, string> = { ...params, access_type: "offline", include_granted_scopes: "true" };
  if (holdsRefreshToken) delete out.prompt;
  else out.prompt = "consent";
  return out;
}

/**
 * On an incremental consent Google may answer without a refresh token. The same page: a refresh token
 * "for the combined authorization" gives access tokens covering the whole combined grant. So the old
 * refresh token is refreshed at once; if that token covers the scopes just asked for, it is the same
 * Google account and both are kept. If not, the person picked another account, and the old refresh
 * token is dropped so one credential never mixes two accounts.
 */
export function coversScopes(granted: string[] | undefined, wanted: string[]): boolean {
  if (!granted) return false;
  const have = new Set(granted);
  return wanted.every((scope) => have.has(scope));
}

/** developers.google.com/identity/protocols/oauth2/service-account: `exp` "has a maximum of 1 hour after the issued time". */
export const GOOGLE_ASSERTION_MAX_S = 3600;
