import { isRefusal } from "./errors.js";
import { BlockedUrl } from "./net.js";

/**
 * Our choice (design.md §4): after a refresh fails for a passing reason, callers use the token in
 * hand for a minute before the provider is asked again, so an outage costs one wait a minute, not one a call.
 */
export const REFRESH_RETRY_MS = 60_000;

// Error codes that say to try later: RFC 6749 §4.1.2.1 (server_error,
// temporarily_unavailable) and RFC 8628 §3.5 (slow_down).
export const TRANSIENT_ERRORS = new Set(["server_error", "temporarily_unavailable", "slow_down"]);

/** A provider failure that may pass by itself: no answer, a 429, a 5xx, or an error code that says so. */
export function isPassing(error: unknown): boolean {
  if (error instanceof BlockedUrl) return error.unresolved;
  if (!isRefusal(error) || error.code !== "provider_error") return false;
  const { providerStatus: status, providerError } = error;
  return (
    status === 0 ||
    status === 429 ||
    // A 2xx that is neither a token nor an error with a code: a maintenance page, say.
    (status !== undefined && status >= 200 && status < 300 && providerError === undefined) ||
    (status !== undefined && status >= 500) ||
    (providerError !== undefined && TRANSIENT_ERRORS.has(providerError))
  );
}

/** A token kept in memory. `retryAt`: when to ask the provider again after a passing failure. */
export interface Held {
  expiresAt: number;
  issuedAt: number;
  retryAt?: number;
}

/** Whether a held token is handed out without asking for another: half its life is left, or asking just failed. */
export function holds(held: Held, now: number): boolean {
  return (
    held.expiresAt - now > (held.expiresAt - held.issuedAt) / 2 ||
    (held.expiresAt > now && now < (held.retryAt ?? 0))
  );
}

/** The held token in place of one that couldn't be made for a passing reason; any other failure is thrown. */
export function holdOver<T extends Held>(error: unknown, held: T | undefined, now: number): T {
  if (!held || held.expiresAt <= now || !isPassing(error)) throw error;
  held.retryAt = now + REFRESH_RETRY_MS;
  return held;
}
