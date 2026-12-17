import type { ResolvedProvider } from "./catalog.js";
import { OpenConnectError, Refusal } from "./errors.js";
import { type ParsedTokens, parseTokenResponse, readMetadata } from "./provider-http.js";
import type { CredentialRow } from "./storage.js";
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
  const enterprise = body.enterprise as { id?: unknown } | null | undefined;
  if (typeof enterprise?.id === "string" && enterprise.id !== "") metadata["enterprise.id"] = enterprise.id;
  return { ...tokens, metadata, secretMetadata };
}

function idOf(metadata: Record<string, unknown> | undefined, key: string): string | undefined {
  const value = metadata?.[key];
  return typeof value === "string" && value !== "" ? value : undefined;
}

/**
 * Refuses a Slack install from a workspace other than the connection's: `slackTeamId` if set,
 * otherwise the stored bot install's team (and enterprise). With neither, only the app's own
 * install is taken, and it sets the workspace.
 */
export function checkSlackWorkspace(input: {
  connection: string;
  principal: Principal;
  slackTeamId: unknown;
  install: Record<string, unknown> | undefined;
  bot: CredentialRow | null;
}): void {
  const { connection, principal, slackTeamId } = input;
  if (slackTeamId !== undefined && (typeof slackTeamId !== "string" || slackTeamId === "")) {
    throw new OpenConnectError(
      "config_error",
      `Connection "${connection}" has a slackTeamId that isn't a team id.`,
    );
  }
  const team = idOf(input.install, "team.id");
  if (!team) {
    throw new Refusal("provider_error", "Slack's answer named no workspace, so the install wasn't stored.");
  }
  const botTeam = idOf(input.bot?.metadata, "team.id");
  const pin = slackTeamId
    ? { team: slackTeamId as string, enterprise: undefined }
    : botTeam
      ? { team: botTeam, enterprise: idOf(input.bot?.metadata, "enterprise.id") }
      : undefined;
  if (!pin) {
    if (principal.type === "app") return;
    throw new Refusal(
      "not_connected",
      `Connection "${connection}" has no Slack workspace yet. An admin must install the app first (connect it for the app principal), or set slackTeamId on the connection.`,
    );
  }
  const enterprise = idOf(input.install, "enterprise.id");
  if (team !== pin.team || (pin.enterprise !== undefined && enterprise !== pin.enterprise)) {
    throw new Refusal(
      "not_granted",
      principal.type === "app"
        ? `This install is from Slack workspace ${team}, but connection "${connection}" is on ${pin.team}. To move it, set slackTeamId to the new workspace and install again.`
        : `This consent is from Slack workspace ${team}, but connection "${connection}" is on ${pin.team}. Connect with your account in that workspace.`,
    );
  }
}
