import type { AccessResult, Engine } from "./engine.js";
import { OpenConnectError, Refusal } from "./errors.js";
import { createGitHub, isGitHubApp, permissionsOf } from "./github.js";
import type { CredentialRow } from "./storage.js";
import {
  APP_PRINCIPAL,
  type Principal,
  principalKey,
  type TokenRequest,
  type TokenResult,
  type ToolDefinition,
} from "./types.js";

const TOKEN_OWNERS = new Set<unknown>(["user", "bot", "app"]);

function validPrincipal(principal: Principal | undefined): principal is Principal {
  return (
    !!principal &&
    (principal.type === "user" || principal.type === "agent" || principal.type === "app") &&
    typeof principal.id === "string" &&
    principal.id !== ""
  );
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

/** The grant check, the scope check, token() and listTools() (design §3). */
export function createChecks(engine: Engine, github = createGitHub(engine)) {
  const { options } = engine;
  const tools = options.tools ?? {};
  const grants = options.grants ?? {};

  // Configs can come from JSON (the service), so check the shape TypeScript can't.
  for (const [name, tool] of Object.entries(tools)) {
    if (typeof tool?.connection !== "string" || !Object.hasOwn(options.connections, tool.connection)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" uses connection "${String(tool?.connection)}", which isn't defined.`,
      );
    }
    if (!TOKEN_OWNERS.has(tool.token)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" has token "${String(tool.token)}"; use "user", "bot" or "app".`,
      );
    }
    if (typeof tool.capability !== "string" || tool.capability === "") {
      throw new OpenConnectError("config_error", `Tool "${name}" needs a capability.`);
    }
    if (tool.scopes !== undefined && !isStringList(tool.scopes)) {
      throw new OpenConnectError("config_error", `Tool "${name}" has scopes that aren't a list of strings.`);
    }
    const mode = appMode(tool.connection);
    if (mode === "other") {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" is on an APP connection that isn't provider "github-app", the only app provider open-connect supports.`,
      );
    }
    if (mode === "github") {
      // A GitHub App tool without permissions would get a token with all of the installation's.
      const permissions = permissionsOf(tool.permissions);
      if (!permissions || Object.keys(permissions).length === 0) {
        throw new OpenConnectError(
          "config_error",
          `Tool "${name}" is on a GitHub App connection, so it must declare permissions, such as { issues: "read" }.`,
        );
      }
      if (tool.token === "user") {
        throw new OpenConnectError(
          "config_error",
          `Tool "${name}" is on a GitHub App connection with token "user"; installation tokens act as the app, not a person, so use token "app" or "bot".`,
        );
      }
      if (tool.allRepositories !== undefined && typeof tool.allRepositories !== "boolean") {
        throw new OpenConnectError(
          "config_error",
          `Tool "${name}" has an allRepositories that isn't true or false.`,
        );
      }
    } else if (tool.permissions !== undefined || tool.allRepositories !== undefined) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}" declares permissions or allRepositories, which only GitHub App connections use; declare scopes instead.`,
      );
    }
    const provider = options.connections[tool.connection]?.provider;
    if (provider === "snowflake-jwt" && (tool.token === "user" || (tool.scopes ?? []).length > 0)) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}": a Snowflake key-pair connection holds one key for the app, so its tools use token "app" or "bot" and declare no scopes.`,
      );
    }
    if (provider === "google-service-account" && (tool.scopes ?? []).length === 0) {
      throw new OpenConnectError(
        "config_error",
        `Tool "${name}": a Google service-account token is minted for the tool's scopes, so the tool must declare them.`,
      );
    }
  }
  for (const [capability, holders] of Object.entries(grants)) {
    if (!isStringList(holders)) {
      throw new OpenConnectError("config_error", `Grant "${capability}" isn't a list of strings.`);
    }
  }

  /** "github" for a github-app connection, "other" for any other APP one. A connection the catalog can't load fails later, at use. */
  function appMode(connection: string): "github" | "other" | "none" {
    let provider: ReturnType<Engine["providerFor"]>;
    try {
      provider = engine.providerFor(connection);
    } catch {
      return "none";
    }
    if (isGitHubApp(provider)) return "github";
    return provider.auth_mode === "APP" || provider.name === "github-app" ? "other" : "none";
  }

  function toolNamed(name: string): ToolDefinition | undefined {
    return Object.hasOwn(tools, name) ? tools[name] : undefined;
  }

  async function holders(principal: Principal): Promise<Set<string>> {
    let groups: unknown;
    try {
      groups = options.groups ? await options.groups(principal) : [];
    } catch (error) {
      if (error instanceof Error) report(error);
      throw new Refusal("unavailable", "open-connect couldn't look up this principal's groups. Try again.");
    }
    if (!isStringList(groups)) {
      throw new Refusal("unavailable", "The group lookup didn't return a list of group names.");
    }
    return new Set([principalKey(principal), ...groups.map((group) => `group:${group}`)]);
  }

  function granted(tool: ToolDefinition, keys: Set<string>): boolean {
    const allowed = Object.hasOwn(grants, tool.capability) ? (grants[tool.capability] ?? []) : [];
    return allowed.some((entry) => keys.has(entry));
  }

  /** Whose credential a tool uses. Anything but these three was refused at startup. */
  function owner(tool: ToolDefinition, principal: Principal): Principal {
    switch (tool.token) {
      case "user":
        return principal;
      case "bot":
      case "app":
        return APP_PRINCIPAL;
      default:
        throw new OpenConnectError("config_error", `A tool has token "${String(tool.token)}".`);
    }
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
    if (typeof request.tool !== "string" || typeof request.connection !== "string") {
      throw new Refusal("not_granted", "The request needs a tool and a connection, both as strings.");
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

  function report(error: Error): void {
    try {
      options.onError?.(error);
    } catch {
      // A failing error hook must not change the refusal.
    }
  }

  /** Everything token() and listTools() throw is a Refusal; other errors also go to onError. */
  function asRefusal(error: unknown): Refusal {
    if (error instanceof Refusal) return error;
    if (error instanceof Error) report(error);
    if (error instanceof OpenConnectError) {
      return new Refusal(
        "unavailable",
        "open-connect couldn't use this connection's configuration or stored credential. An operator should check it.",
      );
    }
    return new Refusal("unavailable", "open-connect couldn't reach its storage or the provider. Try again.");
  }

  function resultOf(result: Omit<AccessResult, "row">): TokenResult {
    return {
      token: result.token,
      headers: result.headers,
      ...(result.expiresAt !== undefined ? { expiresAt: result.expiresAt } : {}),
      ...(result.baseUrl !== undefined ? { baseUrl: result.baseUrl } : {}),
      metadata: result.metadata,
    };
  }

  /** Returns a token for exactly this tool, or throws a Refusal. Every decision is audited. */
  async function token(request: TokenRequest): Promise<TokenResult> {
    const event = {
      action: "token",
      connection: String(request?.connection),
      tool: String(request?.tool),
      ...(validPrincipal(request?.principal) ? { principal: request.principal } : {}),
      ...(typeof request?.caller === "string" ? { caller: request.caller } : {}),
    };
    try {
      const tool = await grantCheck(request);
      const links = request.refusalLinks !== false;
      if (appMode(request.connection) === "github") {
        const result = await github.installationToken(request, tool, owner(tool, request.principal));
        await engine.audit({ ...event, decision: "allowed" });
        return result;
      }
      if (engine.isSigned(request.connection)) {
        const signed = await engine.signedAccess(
          request.connection,
          owner(tool, request.principal),
          tool.token,
          tool.scopes ?? [],
        );
        await engine.audit({ ...event, decision: "allowed" });
        return resultOf(signed);
      }
      const access = async (row: CredentialRow) => {
        const missing = missingScopes(tool, row);
        if (missing.length === 0) return;
        const shared = row.principal.type === "app";
        throw new Refusal(
          "missing_scope",
          `The connection lacks ${missing.join(", ")}, which "${request.tool}" needs. ${
            shared
              ? "Ask an admin to connect the shared connection again."
              : "Connect it again to grant them."
          }`,
          {
            missingScopes: missing,
            // No link for the shared credential: see refusalLink in engine.ts.
            ...(shared || !links
              ? {}
              : {
                  connectUrl: await engine.connectUrl({
                    connection: request.connection,
                    principal: row.principal,
                  }),
                }),
          },
        );
      };
      const result = await engine.access(request.connection, owner(tool, request.principal), access, {
        links,
      });
      await engine.audit({ ...event, decision: "allowed" });
      return resultOf(result);
    } catch (error) {
      const refusal = asRefusal(error);
      await engine.audit({ ...event, decision: "refused", code: refusal.code }).catch(() => undefined);
      throw refusal;
    }
  }

  /**
   * An expired credential with no refresh token can't produce a token. A refresh token the provider
   * has revoked can't be seen without calling it, so such a tool stays listed until token() finds out.
   */
  function deadEnd(row: CredentialRow): boolean {
    if (row.expiresAt === null || row.expiresAt > engine.now()) return false;
    return !engine.openSecret(row).refreshToken;
  }

  /**
   * The tools this principal would get a token for now: granted, connected, with every scope.
   * It calls no provider, so a tool whose refresh token was revoked at the provider stays listed
   * until token() learns that and refuses with reconsent_required.
   */
  async function listTools(principal: Principal): Promise<string[]> {
    try {
      return await usableTools(principal);
    } catch (error) {
      throw asRefusal(error);
    }
  }

  async function usableTools(principal: Principal): Promise<string[]> {
    if (!validPrincipal(principal)) return [];
    const keys = await holders(principal);
    const names: string[] = [];
    for (const [name, tool] of Object.entries(tools).sort(([a], [b]) => a.localeCompare(b))) {
      if (!granted(tool, keys)) continue;
      // Signed providers have nothing stored: usable when the principal maps to whoever the token acts as.
      if (engine.isSigned(tool.connection)) {
        let usable = false;
        try {
          usable = await engine.signedUsable(tool.connection, owner(tool, principal), tool.token);
        } catch (error) {
          // An impersonate function that throws leaves this tool out; the error goes to onError only.
          if (error instanceof Error) report(error);
        }
        if (usable) names.push(name);
        continue;
      }
      const provider = engine.providerFor(tool.connection);
      if (isGitHubApp(provider)) {
        const row = await engine.storage.getCredential(tool.connection, owner(tool, principal));
        if (row?.status === "active" && github.missingPermissions(tool, row).length === 0) names.push(name);
        continue;
      }
      const credentialOwner = provider.auth_mode === "OAUTH2_CC" ? APP_PRINCIPAL : owner(tool, principal);
      const row = await engine.storage.getCredential(tool.connection, credentialOwner);
      // Client credentials mint a token on demand, with the consent scopes that cover every tool.
      if (provider.auth_mode === "OAUTH2_CC" && !row) {
        names.push(name);
        continue;
      }
      if (row?.status === "active" && missingScopes(tool, row).length === 0 && !deadEnd(row))
        names.push(name);
    }
    return names;
  }

  return { token, listTools };
}
