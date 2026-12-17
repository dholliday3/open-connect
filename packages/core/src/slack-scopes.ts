import type { ResolvedProvider } from "./catalog.js";
import { type ParsedTokens, parseTokenResponse, readMetadata } from "./provider-http.js";
import type { Principal, ToolDefinition } from "./types.js";

export function isSlack(provider: ResolvedProvider): boolean {
  return provider.name === "slack";
}

/** Sorted, deduped scopes of the enabled tools on a connection: bot (and app) tools, or user tools. */
export function slackToolScopes(
  tools: Record<string, ToolDefinition> | undefined,
  connection: string,
  kind: "bot" | "user",
): string[] {
  const scopes = new Set<string>();
  for (const tool of Object.values(tools ?? {})) {
    if (tool.connection !== connection) continue;
    if ((tool.token === "user") !== (kind === "user")) continue;
    for (const scope of tool.scopes ?? []) scopes.add(scope);
  }
  return [...scopes].sort();
}

/** Slack's v2 authorize URL takes bot scopes as `scope` and user scopes as `user_scope`. */
export function slackScopeParam(provider: ResolvedProvider, principal: Principal): string {
  return isSlack(provider) && principal.type !== "app" ? "user_scope" : "scope";
}

/**
 * Reads oauth.v2.access for one principal: the bot token (top level) for an app install, the
 * installing person's token (`authed_user`) otherwise. The other token in the answer is dropped.
 */
export function parseSlackInstall(
  provider: ResolvedProvider,
  body: Record<string, unknown>,
  principal: Principal,
  now: number,
): ParsedTokens | null {
  const source = principal.type === "app" ? body : body.authed_user;
  if (!source || typeof source !== "object") return null;
  const plain: ResolvedProvider = { ...provider, token_response_metadata: [] };
  delete plain.alternate_access_token_response_path;
  const tokens = parseTokenResponse(plain, source as Record<string, unknown>, now);
  if (!tokens) return null;
  const { metadata, secretMetadata } = readMetadata(provider, body);
  const userId = (source as Record<string, unknown>).id;
  if (principal.type !== "app" && typeof userId === "string") metadata["authed_user.id"] = userId;
  return { ...tokens, metadata, secretMetadata };
}
