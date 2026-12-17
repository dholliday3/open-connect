import type { Engine } from "./engine.js";
import { OpenConnectError, Refusal } from "./errors.js";
import type { CredentialRow } from "./storage.js";
import {
  APP_PRINCIPAL,
  type Principal,
  principalKey,
  type TokenRequest,
  type TokenResult,
  type ToolDefinition,
} from "./types.js";

function validPrincipal(principal: Principal | undefined): principal is Principal {
  return (
    !!principal &&
    (principal.type === "user" || principal.type === "agent" || principal.type === "app") &&
    typeof principal.id === "string" &&
    principal.id !== ""
  );
}

/** The grant check, the scope check, token() and listTools() (design §3). */
export function createChecks(engine: Engine) {
  const { options } = engine;
  const tools = options.tools ?? {};
  const grants = options.grants ?? {};

  for (const [name, tool] of Object.entries(tools)) {
    if (!Object.hasOwn(options.connections, tool.connection)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" uses connection "${tool.connection}", which isn't defined.`,
      );
    }
  }

  function toolNamed(name: string): ToolDefinition | undefined {
    return Object.hasOwn(tools, name) ? tools[name] : undefined;
  }

  async function holders(principal: Principal): Promise<Set<string>> {
    let groups: string[];
    try {
      groups = options.groups ? await options.groups(principal) : [];
    } catch {
      throw new Refusal("unavailable", "open-connect couldn't look up this principal's groups. Try again.");
    }
    return new Set([principalKey(principal), ...groups.map((group) => `group:${group}`)]);
  }

  function granted(tool: ToolDefinition, keys: Set<string>): boolean {
    const allowed = Object.hasOwn(grants, tool.capability) ? (grants[tool.capability] ?? []) : [];
    return allowed.some((entry) => keys.has(entry));
  }

  function owner(tool: ToolDefinition, principal: Principal): Principal {
    return tool.token === "user" ? principal : APP_PRINCIPAL;
  }

  function missingScopes(tool: ToolDefinition, row: CredentialRow): string[] {
    const have = new Set(row.scopes);
    return (tool.scopes ?? []).filter((scope) => !have.has(scope));
  }

  async function grantCheck(request: TokenRequest): Promise<ToolDefinition> {
    if (!validPrincipal(request.principal)) {
      throw new Refusal(
        "not_granted",
        "The request has no valid principal (a type of user, agent or app, and an id).",
      );
    }
    const tool = toolNamed(request.tool);
    if (!tool) throw new Refusal("not_granted", `No tool named "${request.tool}" is enabled.`);
    if (tool.connection !== request.connection) {
      throw new Refusal(
        "not_granted",
        `Tool "${request.tool}" uses connection "${tool.connection}", not "${request.connection}".`,
      );
    }
    if (!granted(tool, await holders(request.principal))) {
      throw new Refusal(
        "not_granted",
        `This ${request.principal.type} doesn't hold "${tool.capability}", which "${request.tool}" needs. Ask an admin to grant it.`,
      );
    }
    return tool;
  }

  /** Returns a token for exactly this tool, or throws a Refusal. Every decision is audited. */
  async function token(request: TokenRequest): Promise<TokenResult> {
    const event = {
      action: "token",
      connection: request.connection,
      tool: request.tool,
      ...(validPrincipal(request.principal) ? { principal: request.principal } : {}),
      ...(request.caller ? { caller: request.caller } : {}),
    };
    try {
      const tool = await grantCheck(request);
      const result = await engine.access(request.connection, owner(tool, request.principal), async (row) => {
        const missing = missingScopes(tool, row);
        if (missing.length > 0) {
          throw new Refusal(
            "missing_scope",
            `The connection lacks ${missing.join(", ")}, which "${request.tool}" needs. Connect it again to grant them.`,
            {
              missingScopes: missing,
              connectUrl: await engine.connectUrl({
                connection: request.connection,
                principal: row.principal,
              }),
            },
          );
        }
      });
      await engine.audit({ ...event, decision: "allowed" });
      return {
        token: result.token,
        headers: result.headers,
        ...(result.expiresAt !== undefined ? { expiresAt: result.expiresAt } : {}),
      };
    } catch (error) {
      const failure =
        error instanceof Refusal || error instanceof OpenConnectError
          ? error
          : new Refusal("unavailable", "open-connect couldn't reach its storage or the provider. Try again.");
      await engine.audit({ ...event, decision: "refused", code: failure.code }).catch(() => undefined);
      throw failure;
    }
  }

  /** The tools this principal would get a token for now: granted, connected, with every scope. */
  async function listTools(principal: Principal): Promise<string[]> {
    try {
      return await usableTools(principal);
    } catch (error) {
      if (error instanceof Refusal || error instanceof OpenConnectError) throw error;
      throw new Refusal("unavailable", "open-connect couldn't reach its storage. Try again.");
    }
  }

  async function usableTools(principal: Principal): Promise<string[]> {
    if (!validPrincipal(principal)) return [];
    const keys = await holders(principal);
    const names: string[] = [];
    for (const [name, tool] of Object.entries(tools).sort(([a], [b]) => a.localeCompare(b))) {
      if (!granted(tool, keys)) continue;
      const provider = engine.providerFor(tool.connection);
      const credentialOwner = provider.auth_mode === "OAUTH2_CC" ? APP_PRINCIPAL : owner(tool, principal);
      const row = await engine.storage.getCredential(tool.connection, credentialOwner);
      if (provider.auth_mode === "OAUTH2_CC" && !row) {
        names.push(name);
        continue;
      }
      if (row?.status === "active" && missingScopes(tool, row).length === 0) names.push(name);
    }
    return names;
  }

  return { token, listTools };
}
