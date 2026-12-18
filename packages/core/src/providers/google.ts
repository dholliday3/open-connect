import { getProvider } from "@nangohq/providers";
import type { ResolvedProvider } from "../catalog.js";

const GOOGLE_AUTHORIZE = "https://accounts.google.com/";

/**
 * Google's token endpoint, from its OpenID discovery document (accounts.google.com/.well-known/
 * openid-configuration). An ID token is trusted unsigned only when it comes straight from here.
 */
export const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";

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
 * - so prompt=consent goes in only when we hold no refresh token for this principal and need one;
 * - login_hint lets an app that "knows which user is trying to authenticate" name it (email or `sub`).
 */
export function googleAuthorizationParams(
  params: Record<string, string> | undefined,
  connectedAccount: string | undefined,
  exactScopes = false,
): Record<string, string> {
  const out: Record<string, string> = { ...params, access_type: "offline", include_granted_scopes: "true" };
  // exactScopes: ask for this connection's scopes only; the callback and refresh check what came back.
  if (exactScopes) delete out.include_granted_scopes;
  if (connectedAccount === undefined) {
    out.prompt = "consent";
  } else {
    delete out.prompt;
    out.login_hint = connectedAccount;
  }
  return out;
}

/** OpenID Connect's scope: Google then returns an ID token whose `sub` names the account. */
export const GOOGLE_OPENID_SCOPE = "openid";

/** The credential metadata key for the Google account id (`sub`). Not secret, and never returned by token(). */
export const GOOGLE_ACCOUNT_KEY = "googleSub";

// developers.google.com/identity/openid-connect/openid-connect: an ID token's iss is one of these.
const GOOGLE_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);

/**
 * OpenID's email scope: per developers.google.com/identity/openid-connect/openid-connect, "If the
 * email scope value is present, the ID token includes email and email_verified claims".
 */
export const GOOGLE_EMAIL_SCOPE = "email";

/**
 * The identity scopes exactScopes lets through on top of a connection's own: OpenID's, and the
 * userinfo URLs Google's scope list gives for email and profile.
 */
export const IDENTITY_SCOPES: ReadonlySet<string> = new Set([
  "openid",
  "email",
  "profile",
  "https://www.googleapis.com/auth/userinfo.email",
  "https://www.googleapis.com/auth/userinfo.profile",
]);

/** What a Google ID token says about the account. */
export interface GoogleClaims {
  sub: string;
  email?: string;
  /** Only a JSON boolean counts. */
  emailVerified?: boolean;
  hd?: string;
}

/**
 * The claims of the ID token a code exchange returned. The token came straight from Google's token
 * endpoint over TLS, so per OpenID Connect Core 1.0 §3.1.3.7 (step 6) the signature check may be
 * skipped; iss, aud and exp are still checked (steps 2, 3 and 9).
 */
export function googleClaims(
  body: Record<string, unknown>,
  clientId: string | undefined,
  nowMs: number,
): GoogleClaims | undefined {
  const idToken = body.id_token;
  if (typeof idToken !== "string" || clientId === undefined) return undefined;
  let claims: Record<string, unknown>;
  try {
    const part = idToken.split(".")[1] ?? "";
    const parsed: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    if (typeof parsed !== "object" || parsed === null) return undefined;
    claims = parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
  const { iss, aud, exp, sub, email, email_verified: verified, hd } = claims;
  if (typeof iss !== "string" || !GOOGLE_ISSUERS.has(iss)) return undefined;
  if (!(aud === clientId || (Array.isArray(aud) && aud.includes(clientId)))) return undefined;
  if (typeof exp !== "number" || exp * 1000 <= nowMs) return undefined;
  if (typeof sub !== "string" || sub === "") return undefined;
  return {
    sub,
    ...(typeof email === "string" && email !== "" ? { email } : {}),
    ...(typeof verified === "boolean" ? { emailVerified: verified } : {}),
    ...(typeof hd === "string" && hd !== "" ? { hd } : {}),
  };
}

/** The Google account (`sub`) a code exchange signed in, from the response's ID token. */
export function googleAccount(
  body: Record<string, unknown>,
  clientId: string | undefined,
  nowMs: number,
): string | undefined {
  return googleClaims(body, clientId, nowMs)?.sub;
}

/** developers.google.com/identity/protocols/oauth2/service-account: `exp` "has a maximum of 1 hour after the issued time". */
export const GOOGLE_ASSERTION_MAX_S = 3600;
