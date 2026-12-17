import {
  APP_PRINCIPAL,
  FLOW_TTL_MS,
  type GroupResolver,
  isRefusal,
  type OpenConnect,
  OpenConnectError,
  type Principal,
  principalKey,
} from "@open-connect/core";
import {
  type ConnectionAuthDefinition,
  ConnectionAuthorizationFailedError,
  ConnectionAuthorizationRequiredError,
  type ConnectionAuthResolver,
  type ConnectionPrincipal,
  type InteractiveAuthorizationDefinition,
  type TokenResult,
} from "eve/connections";

/** Maps eve's principal to the open-connect principal that holds grants and credentials. `null` refuses. */
export type PrincipalMapper = (
  principal: ConnectionPrincipal,
) => Principal | null | Promise<Principal | null>;

export interface OpenConnectAuthOptions {
  /** The open-connect connection, for example `"linear"`. */
  connection: string;
  /** The open-connect tool whose capability and scopes every call on this eve connection needs. */
  tool: string;
  /** Defaults to {@link evePrincipal}. */
  principal?: PrincipalMapper;
}

/** The default mapping: an eve user keeps its id (`slack:T1:U1` from eve's Slack channel); eve's app is `app:app`. */
export function evePrincipal(principal: ConnectionPrincipal): Principal | null {
  if (principal.type === "app") return APP_PRINCIPAL;
  return principal.id ? { type: "user", id: principal.id } : null;
}

type SessionContext = Parameters<ConnectionAuthResolver>[0];

/** Who called the agent this turn, for a tool on the shared credential. Anyone but a person is eve's app. */
function caller(ctx: SessionContext): ConnectionPrincipal {
  const current = ctx.session.auth.current;
  if (current?.principalType !== "user") return { type: "app" };
  const issuer = current.issuer ?? current.authenticator;
  return {
    type: "user",
    id: current.principalId,
    ...(issuer ? { issuer } : {}),
    attributes: current.attributes,
  };
}

const RETRYABLE = new Set(["provider_error", "unavailable"]);
const SIGN_IN = new Set(["not_connected", "reconsent_required", "missing_scope"]);
const ERROR_CODE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * eve connection auth backed by open-connect. Every call runs `connect.token()`, so the grant check,
 * the scope check, refresh and the audit event happen on each tool call.
 *
 * - A tool on the caller's own token (`token: "user"`) is an interactive eve connection: when the
 *   person isn't connected, or must connect again, eve pauses the turn and privately sends them an
 *   open-connect link that returns to eve's callback.
 * - A tool on the shared token (`bot`, `app`) is an app-scoped eve connection. The grant check still
 *   applies to the person who called the agent; a turn with no person is checked as `app:app`.
 */
export function openConnectAuth(
  connect: OpenConnect,
  options: OpenConnectAuthOptions,
): ConnectionAuthDefinition {
  const { connection, tool: toolName } = options;
  const map = options.principal ?? evePrincipal;
  const tools = connect.engine.options.tools ?? {};
  const tool = Object.hasOwn(tools, toolName) ? tools[toolName] : undefined;
  if (!tool) throw new OpenConnectError("config_error", `There is no tool named "${toolName}".`);
  if (tool.connection !== connection) {
    throw new OpenConnectError(
      "config_error",
      `Tool "${toolName}" uses connection "${tool.connection}", not "${connection}".`,
    );
  }
  const displayName = connect.engine.providerFor(connection).display_name;

  function report(error: Error): void {
    try {
      connect.engine.options.onError?.(error);
    } catch {
      // A failing error hook must not change the refusal.
    }
  }

  function failed(reason: string, message: string, retryable = false): ConnectionAuthorizationFailedError {
    return new ConnectionAuthorizationFailedError(connection, { message, reason, retryable });
  }

  async function principalFor(principal: ConnectionPrincipal): Promise<Principal> {
    let mapped: Principal | null;
    try {
      mapped = await map(principal);
    } catch (error) {
      if (error instanceof Error) report(error);
      throw failed("unavailable", `Couldn't work out who is asking for ${displayName}. Try again.`, true);
    }
    if (!mapped) {
      throw failed("principal_required", `${displayName} needs a caller this agent can identify.`);
    }
    return mapped;
  }

  /**
   * Refusals become eve errors. Messages are open-connect's own, which never carry a secret.
   * `user`: a refusal the person can fix by connecting asks eve for a sign-in. `complete`: just after
   * a sign-in, every refusal is final, so eve doesn't ask again in a loop.
   */
  function eveError(error: unknown, mode: "user" | "app" | "complete"): Error {
    if (!isRefusal(error)) {
      return failed("unavailable", `Couldn't get a ${displayName} token. Try again.`, mode !== "complete");
    }
    if (mode === "user" && SIGN_IN.has(error.code)) {
      return new ConnectionAuthorizationRequiredError(connection, { message: error.message });
    }
    return failed(error.code, error.message, mode !== "complete" && RETRYABLE.has(error.code));
  }

  async function token(principal: Principal, mode: "user" | "app" | "complete"): Promise<TokenResult> {
    try {
      const result = await connect.token({ connection, principal, tool: toolName });
      return result.expiresAt === undefined
        ? { token: result.token }
        : { token: result.token, expiresAt: result.expiresAt };
    } catch (error) {
      throw eveError(error, mode);
    }
  }

  if (tool.token !== "user") {
    return (ctx) => {
      if (ctx.session.auth.steeredBy?.length) {
        const refusal = failed(
          "turn_steered",
          `Another person joined this turn, so ${displayName} can't be used until the caller sends a message.`,
        );
        return { principalType: "app", displayName, getToken: () => Promise.reject(refusal) };
      }
      const who = caller(ctx);
      return {
        principalType: "app",
        displayName,
        getToken: async () => token(await principalFor(who), "app"),
      };
    };
  }

  const interactive: InteractiveAuthorizationDefinition = {
    principalType: "user",
    displayName,
    getToken: async ({ principal }) => token(await principalFor(principal), "user"),
    async startAuthorization({ principal, callbackUrl }) {
      const who = await principalFor(principal);
      let url: string;
      try {
        url = await connect.connectUrl({ connection, principal: who, returnTo: callbackUrl });
      } catch (error) {
        if (error instanceof OpenConnectError && error.code === "bad_request") {
          throw failed("config_error", `open-connect refused eve's callback URL: ${error.message}`);
        }
        throw failed("unavailable", `Couldn't start connecting ${displayName}. Try again.`, true);
      }
      return {
        challenge: {
          url,
          expiresAt: new Date(connect.engine.now() + FLOW_TTL_MS).toISOString(),
          displayName,
        },
      };
    },
    async completeAuthorization({ principal, callback }) {
      const code = callback.params.connect_error;
      if (code !== undefined) {
        const reason = ERROR_CODE.test(code) ? code : "provider_error";
        throw failed(reason, `${displayName} wasn't connected (${reason}). Ask again for a new link.`);
      }
      return token(await principalFor(principal), "complete");
    },
  };
  return interactive;
}

/**
 * Builds open-connect's `groups` option from an app's access groups (group name → member ids), such
 * as Dwight's `config/access.ts`. A member is a principal key (`user:U123`, `agent:dwight`) or a bare
 * user id. It is read on every token request, so removing someone takes effect on their next call.
 */
export function groupsFromAccess(
  access: Readonly<Record<string, readonly string[]>> | (() => Readonly<Record<string, readonly string[]>>),
): GroupResolver {
  return (principal) => {
    const groups = typeof access === "function" ? access() : access;
    const key = principalKey(principal);
    return Object.entries(groups)
      .filter(([, members]) =>
        members.some((member) => member === key || (principal.type === "user" && member === principal.id)),
      )
      .map(([group]) => group);
  };
}
