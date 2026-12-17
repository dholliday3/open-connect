import { readPath } from "../provider-http.js";

/**
 * HubSpot's hub id (the `portalId`). The token response carries `hub_id` (developers.hubspot.com
 * changelog, 18 Aug 2025, and the 2026-03 "Manage OAuth tokens" example); otherwise the token
 * introspection endpoint, `POST {token_url}/introspect`, returns it.
 */
export function hubIdFrom(body: Record<string, unknown>): number | undefined {
  const value = readPath(body, "hub_id");
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

export function introspectUrl(tokenUrl: string): string {
  return `${tokenUrl.replace(/\/+$/, "")}/introspect`;
}
