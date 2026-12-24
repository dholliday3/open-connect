import {
  APP_PRINCIPAL,
  type ApprovalMode,
  type AvailableConnector,
  FLOW_TTL_MS,
  type GroupResolver,
  isRefusal,
  OPENAPI_TOOL_NAME_MAX,
  type OpenConnect,
  OpenConnectError,
  openApiToolName,
  type Principal,
  parsePrincipal,
  principalKey,
  type SendAs,
  type ToolFilter,
} from "@dholliday3/open-connect";
import {
  type AuthorizationDefinition,
  type ConnectionAuthDefinition,
  ConnectionAuthorizationFailedError,
  ConnectionAuthorizationRequiredError,
  type ConnectionAuthResolver,
  type ConnectionPrincipal,
  type DynamicConnectionDefinition,
  type DynamicConnectionSet,
  type DynamicContext,
  defineMcpClientConnection,
  defineOpenAPIConnection,
  type HeadersDefinition,
  type InteractiveAuthorizationDefinition,
  isConnectionAuthorizationFailedError,
  type TokenResult,
  type ToolFilterDefinition,
} from "eve/connections";
import { type ApprovalContext, type ApprovalPolicy, always, never, once } from "eve/tools/approval";

/**
 * A caller eve authenticated that isn't a person: a Slack bot (`slack:<team>:bot:<id>`), a service
 * with a JWT, local development. `principalType` is eve's own, for example `"service"`.
 */
export interface EveServiceCaller {
  readonly type: "service";
  readonly principalType: string;
  readonly id: string;
  readonly authenticator: string;
  readonly issuer?: string;
  readonly attributes: Readonly<Record<string, string | readonly string[]>>;
}

type SessionContext = Parameters<ConnectionAuthResolver>[0];
type SessionAuthContext = NonNullable<SessionContext["session"]["auth"]["current"]>;

/** The login eve authenticated for the turn. A directory of people finds the person by all of it, not by the id alone. */
export type EveLogin = Pick<
  SessionAuthContext,
  "authenticator" | "issuer" | "principalId" | "principalType" | "attributes"
>;

/**
 * Who is asking: eve's user, eve's app (a turn with no caller, or eve's own app identity), or another
 * caller. `login` is there for a user and any other caller, not for the app.
 */
export type EveCaller = (ConnectionPrincipal | EveServiceCaller) & { readonly login?: EveLogin };

/** Maps eve's caller to the open-connect principal that holds grants and credentials. `null` refuses. */
export type PrincipalMapper = (caller: EveCaller) => Principal | null | Promise<Principal | null>;

export interface OpenConnectAuthOptions {
  /** The open-connect connection, for example `"linear"`. */
  connection: string;
  /** The open-connect tool whose capability and scopes every call on this eve connection needs. */
  tool: string;
  /** Defaults to {@link evePrincipal}. */
  principal?: PrincipalMapper;
}

/**
 * The default mapping: an eve user keeps its id (`slack:T1:U1` from eve's Slack channel); eve's app
 * is `app:app`. Any other caller is refused: map it yourself with the `principal` option.
 */
export function evePrincipal(caller: EveCaller): Principal | null {
  if (caller.type === "app") return APP_PRINCIPAL;
  if (caller.type === "user" && caller.id) return { type: "user", id: caller.id };
  return null;
}

/** eve's own app identity, `appAuth`, that schedules run as; the fields `isScheduleAuth` in eve/schedules checks. */
function isEveApp(auth: SessionAuthContext): boolean {
  return auth.authenticator === "app" && auth.principalId === "eve:app" && auth.principalType === "runtime";
}

/** Who called the agent this turn. Only a turn with no caller, or eve's own app identity, is eve's app. */
function caller(ctx: { session: { auth: SessionContext["session"]["auth"] } }): EveCaller {
  const current = ctx.session.auth.current;
  if (!current || isEveApp(current)) return { type: "app" };
  const issuer = current.issuer ?? current.authenticator;
  if (current.principalType === "user") {
    return {
      type: "user",
      id: current.principalId,
      ...(issuer ? { issuer } : {}),
      attributes: current.attributes,
      login: current,
    };
  }
  return {
    type: "service",
    principalType: current.principalType,
    id: current.principalId,
    authenticator: current.authenticator,
    ...(current.issuer ? { issuer: current.issuer } : {}),
    attributes: current.attributes,
    login: current,
  };
}

/** The person eve asks a token for, with the turn's login when it is theirs. */
function withLogin(principal: ConnectionPrincipal, current: SessionAuthContext | null): EveCaller {
  const theirs =
    principal.type === "user" &&
    current?.principalId === principal.id &&
    (current.issuer ?? current.authenticator) === principal.issuer;
  return theirs ? { ...principal, login: current } : principal;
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
 *   applies to whoever called the agent; only a turn with no caller (a schedule) is checked as
 *   `app:app`. Any other caller that isn't a person needs the `principal` option.
 */
export function openConnectAuth(
  connect: ConnectSource,
  options: OpenConnectAuthOptions,
): ConnectionAuthDefinition {
  if (typeof connect !== "function") return authForTool(connect, options);
  // A getter: nothing is built until a turn needs a token, so `eve build` needs no secrets.
  return async (ctx): Promise<AuthorizationDefinition> => {
    let auth: ConnectionAuthDefinition;
    try {
      auth = authForTool(await connect(), options);
    } catch (error) {
      return unavailableAuth(options.connection, error);
    }
    return typeof auth === "function" ? await auth(ctx) : (auth as AuthorizationDefinition);
  };
}

/**
 * open-connect itself, or a function that returns it (built on first use, for example from env vars that are
 * unset while `eve build` runs).
 */
export type ConnectSource = OpenConnect | (() => OpenConnect | Promise<OpenConnect>);

async function resolve(connect: ConnectSource): Promise<OpenConnect> {
  return typeof connect === "function" ? connect() : connect;
}

function unavailableError(connection: string, error: unknown): ConnectionAuthorizationFailedError {
  const config = error instanceof OpenConnectError && error.code === "config_error";
  return new ConnectionAuthorizationFailedError(connection, {
    message: config ? error.message : `open-connect isn't available for ${connection}. Try again.`,
    reason: config ? "config_error" : "unavailable",
    retryable: !config,
  });
}

/** eve auth that refuses every token because open-connect couldn't be built: a config_error says why. */
function unavailableAuth(connection: string, error: unknown): AuthorizationDefinition {
  const refusal = unavailableError(connection, error);
  return { principalType: "app", displayName: connection, getToken: () => Promise.reject(refusal) };
}

function authForTool(connect: OpenConnect, options: OpenConnectAuthOptions): ConnectionAuthDefinition {
  return toolBridge(connect, options).auth;
}

function toolBridge(connect: OpenConnect, options: OpenConnectAuthOptions): Bridge {
  const { connection, tool: toolName } = options;
  const tools = connect.engine.options.tools ?? {};
  const tool = Object.hasOwn(tools, toolName) ? tools[toolName] : undefined;
  if (!tool) throw new OpenConnectError("config_error", `There is no tool named "${toolName}".`);
  if (tool.connection !== connection) {
    throw new OpenConnectError(
      "config_error",
      `Tool "${toolName}" uses connection "${tool.connection}", not "${connection}".`,
    );
  }
  return bridge(connect, {
    connection,
    toolName,
    shared: tool.token !== "user",
    displayName: connect.engine.providerFor(connection).display_name,
    map: options.principal ?? evePrincipal,
    toolFilterEnforced: false,
  });
}

export interface OpenConnectCredentialsOptions extends OpenConnectAuthOptions {
  /** How the server reads the credential, as `sendAsOf` from open-connect says for the connection's catalog entry. */
  sendAs: SendAs;
  /** The tool uses each person's own credential (`token: "user"`), not the shared one. */
  perPerson: boolean;
}

/** What to spread into `defineMcpClientConnection` or `defineOpenAPIConnection`. */
export interface EveCredentials {
  auth?: ConnectionAuthDefinition;
  headers?: HeadersDefinition;
}

/**
 * {@link openConnectAuth} for a server that may not read a bearer token: eve sends `auth` as
 * `Authorization: Bearer <token>` only, so a key in another header goes in `headers`, and a server with
 * no sign-in gets no `auth` at all. Either way every request runs `connect.token()` first, so the grant
 * check and the audit event stay.
 *
 * A person's own key in `X-Api-Key` keeps eve's sign-in. One in `Authorization` with another scheme
 * can't: eve refuses that header beside `auth`, so the person must connect before they ask.
 */
export function openConnectCredentials(
  connect: ConnectSource,
  options: OpenConnectCredentialsOptions,
): EveCredentials {
  const { sendAs, perPerson } = options;
  if (sendAs === "bearer") return { auth: openConnectAuth(connect, options) };
  const built = async (): Promise<Bridge> => {
    let ready: OpenConnect;
    try {
      ready = await resolve(connect);
    } catch (error) {
      throw unavailableError(options.connection, error);
    }
    return toolBridge(ready, options);
  };
  return credentialsOf(sendAs, perPerson, options.connection, built);
}

function credentialsOf(
  sendAs: Exclude<SendAs, "bearer">,
  perPerson: boolean,
  connection: string,
  built: () => Bridge | Promise<Bridge>,
): EveCredentials {
  const headers: HeadersDefinition = async (ctx) => (await built()).headers(ctx, sendAs);
  if (sendAs !== "headers" || !perPerson) return { headers };
  const signIn = async (ctx: SessionContext) => {
    const { auth } = await built();
    return (typeof auth === "function" ? await auth(ctx) : auth) as InteractiveAuthorizationDefinition;
  };
  return {
    headers,
    auth: async (ctx) => {
      const interactive = await signIn(ctx);
      return {
        ...interactive,
        // eve would send any token as a bearer token. With none it asks `headers`, which says when to sign in.
        getToken: () => Promise.reject(new ConnectionAuthorizationRequiredError(connection)),
        completeAuthorization: async (opts) => {
          await interactive.completeAuthorization(opts);
          return { token: "", expiresAt: 1 };
        },
      };
    },
  };
}

/** How many principals' last tokens a bridge remembers, to name one the provider turned down. */
const MAX_REMEMBERED = 1000;
/** How long eve is refused a turned-down token before replacing it is tried again: as open-connect's own retry wait. */
const REPLACE_RETRY_MS = 60_000;

type Mode = "user" | "app" | "complete" | "direct";

interface AuthSpec {
  connection: string;
  toolName: string;
  /** The tool uses the shared (`bot`/`app`) credential, not the caller's own. */
  shared: boolean;
  displayName: string;
  map: PrincipalMapper;
  /** Only where eve was given the connector's tool filter: see TokenRequest.toolFilterEnforced. */
  toolFilterEnforced: boolean;
}

/** One open-connect tool as eve sees it: its connection auth, and its credential as request headers. */
interface Bridge {
  auth: ConnectionAuthDefinition;
  headers(ctx: SessionContext, sendAs: Exclude<SendAs, "bearer">): Promise<Record<string, string>>;
}

function bridge(connect: OpenConnect, spec: AuthSpec): Bridge {
  const { connection, toolName, displayName, map } = spec;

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

  /** `person`: the principal is the person who connects their own account, so it must be a user. */
  async function principalFor(who: EveCaller, person: boolean): Promise<Principal> {
    let mapped: Principal | null;
    try {
      mapped = await map(who);
    } catch (error) {
      if (error instanceof Error) report(error);
      throw failed("unavailable", `Couldn't work out who is asking for ${displayName}. Try again.`, true);
    }
    const valid = mapped && typeof mapped.id === "string" && parsePrincipal(`${mapped.type}:${mapped.id}`);
    if (!mapped || !valid || (person && mapped.type !== "user")) {
      throw failed("principal_required", `${displayName} needs a caller this agent can identify.`);
    }
    return mapped;
  }

  /**
   * Refusals become eve errors. Messages are open-connect's own, which never carry a secret.
   * `user`: a refusal the person can fix by connecting asks eve for a sign-in. `complete`: just after
   * a sign-in, every refusal is final, so eve doesn't ask again in a loop. `direct`: a person's own
   * credential eve can't start a sign-in for.
   */
  function eveError(error: unknown, mode: Mode): Error {
    if (!isRefusal(error)) {
      return failed("unavailable", `Couldn't get a ${displayName} token. Try again.`, mode !== "complete");
    }
    if (mode === "user" && SIGN_IN.has(error.code)) {
      return new ConnectionAuthorizationRequiredError(connection, { message: error.message });
    }
    if (mode === "direct" && SIGN_IN.has(error.code)) {
      return failed(
        error.code,
        `${displayName} isn't connected for this person, and eve can't start its sign-in. They can connect it on this app's connections page, then ask again.`,
      );
    }
    return failed(error.code, error.message, mode !== "complete" && RETRYABLE.has(error.code));
  }

  async function issue(principal: Principal, mode: Mode, rejectedToken?: string) {
    try {
      return await connect.token({
        connection,
        principal,
        tool: toolName,
        ...(spec.toolFilterEnforced ? { toolFilterEnforced: true } : {}),
        ...(rejectedToken !== undefined ? { rejectedToken } : {}),
      });
    } catch (error) {
      throw eveError(error, mode);
    }
  }

  /** A token the provider turned down; `failed`, once replacing it failed for a reason that may pass. */
  interface TurnedDown {
    token: string;
    failed?: { error: unknown; until: number };
  }
  // The last token given to eve for each principal, and those the provider has since turned down.
  const given = new Map<string, string>();
  const rejected = new Map<string, TurnedDown>();
  function remember<T>(entries: Map<string, T>, key: string, value: T): void {
    entries.delete(key);
    entries.set(key, value);
    // Our choice: enough for everyone in a busy process, and few enough not to grow without end.
    if (entries.size > MAX_REMEMBERED) entries.delete(entries.keys().next().value!);
  }

  async function token(principal: Principal, mode: Mode, rejectedToken?: string): Promise<TokenResult> {
    const result = await issue(principal, mode, rejectedToken);
    remember(given, principalKey(principal), result.token);
    return result.expiresAt === undefined
      ? { token: result.token }
      : { token: result.token, expiresAt: result.expiresAt };
  }

  /**
   * On a 401 eve calls `evict`, asks for a token again and retries the call once. eve doesn't say which
   * token it was, so the last one given to it is meant. The next `getToken` names that token to
   * open-connect, which makes another where it can (a refresh token, a login, client credentials), and
   * otherwise ignores a token it has replaced already or one made in the last minute.
   */
  async function evict(who: EveCaller, person: boolean): Promise<void> {
    // eve wants no error from here; getToken gives the same one.
    const principal = await principalFor(who, person).catch(() => undefined);
    const last = principal && given.get(principalKey(principal));
    if (principal && last !== undefined) remember(rejected, principalKey(principal), { token: last });
  }

  async function retoken(principal: Principal, mode: Mode): Promise<TokenResult> {
    const key = principalKey(principal);
    let named = rejected.get(key);
    if (named?.failed) {
      // Not asked again on every call meanwhile. After that the token gets another chance: the 401 may have passed.
      if (connect.engine.now() < named.failed.until) throw named.failed.error;
      rejected.delete(key);
      named = undefined;
    }
    try {
      const result = await token(principal, mode, named?.token);
      // Named until then, so calls that ask meanwhile get the new one too. A later evict may have named another.
      if (rejected.get(key) === named) rejected.delete(key);
      return result;
    } catch (error) {
      if (named && rejected.get(key) === named) {
        if (isConnectionAuthorizationFailedError(error) && error.retryable) {
          named.failed = { error, until: connect.engine.now() + REPLACE_RETRY_MS };
        } else rejected.delete(key);
      }
      throw error;
    }
  }

  /** eve added steering in 1.4.0; before that no one else can steer a turn. */
  function steered(ctx: SessionContext): boolean {
    return !!(ctx.session.auth as { steeredBy?: readonly unknown[] }).steeredBy?.length;
  }
  const steeredRefusal = () =>
    failed(
      "turn_steered",
      `Another person joined this turn, so ${displayName} can't be used until the caller sends a message.`,
    );

  async function headers(ctx: SessionContext, sendAs: Exclude<SendAs, "bearer">) {
    const person = !spec.shared && sendAs !== "none";
    // Whoever's credential it is: eve's own check covers only what goes through its auth.
    if (steered(ctx)) throw steeredRefusal();
    const mode = !person ? "app" : sendAs === "headers" ? "user" : "direct";
    return (await issue(await principalFor(caller(ctx), person), mode)).headers;
  }

  if (spec.shared) {
    const auth: ConnectionAuthResolver = (ctx) => {
      if (steered(ctx)) {
        const refusal = steeredRefusal();
        return { principalType: "app", displayName, getToken: () => Promise.reject(refusal) };
      }
      const who = caller(ctx);
      return {
        principalType: "app",
        displayName,
        getToken: async () => retoken(await principalFor(who, false), "app"),
        evict: () => evict(who, false),
      };
    };
    return { auth, headers };
  }

  const interactive = (current: SessionAuthContext | null): InteractiveAuthorizationDefinition => ({
    principalType: "user",
    displayName,
    getToken: async ({ principal }) =>
      retoken(await principalFor(withLogin(principal, current), true), "user"),
    evict: ({ principal }) => evict(withLogin(principal, current), true),
    async startAuthorization({ principal, callbackUrl }) {
      const who = await principalFor(withLogin(principal, current), true);
      if (!connect.engine.hasConnectFlow(connection)) {
        throw failed(
          "config_error",
          `${displayName} has no connect link: its credential comes from the config or an admin, not from a person.`,
        );
      }
      let url: string;
      try {
        url = await connect.connectUrl({ connection, principal: who, returnTo: callbackUrl });
      } catch (error) {
        if (error instanceof OpenConnectError && error.code === "bad_request") {
          throw failed(
            "config_error",
            `open-connect refused eve's callback URL: ${error.message} Off Vercel, set WORKFLOW_LOCAL_BASE_URL to the agent's public URL.`,
          );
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
      const who = await principalFor(withLogin(principal, current), true);
      rejected.delete(principalKey(who));
      return token(who, "complete");
    },
  });
  // Only a mapping of the host's own can read the login, which eve gives a resolver.
  const auth: ConnectionAuthDefinition =
    map === evePrincipal ? interactive(null) : (ctx) => interactive(ctx.session.auth.current);
  return { auth, headers };
}

/**
 * Builds open-connect's `groups` option from an app's access groups (group name → member ids), such
 * as an agent's `config/access.ts`. A member that parses as a principal key (`user:U123`,
 * `agent:triage-bot`, `app:app`) names that principal only; any other member is a bare user id. It is
 * read on every token request, so removing someone takes effect on their next call.
 */
export function groupsFromAccess(
  access: Readonly<Record<string, readonly string[]>> | (() => Readonly<Record<string, readonly string[]>>),
): GroupResolver {
  const names = (member: string, principal: Principal): boolean => {
    const key = parsePrincipal(member);
    if (key) return key.type === principal.type && key.id === principal.id;
    return principal.type === "user" && member === principal.id;
  };
  return (principal) => {
    const groups = typeof access === "function" ? access() : access;
    return Object.entries(groups)
      .filter(([, members]) => members.some((member) => names(member, principal)))
      .map(([group]) => group);
  };
}

// ---------------------------------------------------------------------------
// Self-serve connectors as eve dynamic connections.
// ---------------------------------------------------------------------------

/**
 * The runtime name eve gives a connection's tool: `<connection>__<tool>` (eve 1.9.0,
 * `connectionToolName`). The approval policy reads the remote tool's name back from it.
 */
const TOOL_SEPARATOR = "__";

/** eve's name for a mount: the mount file's name, which can't hold `__`. */
const MOUNT_NAME = /^[a-z][a-z0-9-]*$/;

/**
 * What the tool's name may be on its own connection. Up to 1.25 eve names a dynamic connection from an
 * extension `<mount>__<name>`, so its tools are `<mount>__<name>__<tool>`; from 1.26 it leaves the mount
 * out. A mount can have a connection's own name, so both readings count.
 */
function ownNames(toolName: string, mounted: boolean): string[] {
  const at = mounted ? toolName.indexOf(TOOL_SEPARATOR) : -1;
  if (at <= 0 || !MOUNT_NAME.test(toolName.slice(0, at))) return [toolName];
  return [toolName, toolName.slice(at + TOOL_SEPARATOR.length)];
}

/** eve's own policy for one open-connect approval mode. */
function policyOf(mode: ApprovalMode): ApprovalPolicy {
  switch (mode) {
    case "never":
      return never();
    case "once":
      return once();
    default:
      // "always", and anything a newer core might add: ask every time.
      return always();
  }
}

const STRICTNESS: Record<ApprovalMode, number> = { never: 0, once: 1, always: 2 };

/** The stricter of the modes; a mode this version doesn't know counts as `always`. */
function strictest(...modes: ApprovalMode[]): ApprovalMode {
  let out: ApprovalMode = "never";
  for (const mode of modes) {
    const rank = Object.hasOwn(STRICTNESS, mode) ? STRICTNESS[mode] : STRICTNESS.always;
    if (rank > STRICTNESS[out]) out = rank === STRICTNESS.always ? "always" : mode;
  }
  return out;
}

/** eve's `_2`, `_3`… on an OpenAPI tool name an earlier operation took. */
const DUPLICATE_SUFFIX = /_([2-9]|[1-9][0-9]+)$/;

/**
 * The approval mode for one remote tool, as eve names it. An MCP tool keeps its server's name, so
 * `perTool` is read as written. eve renames OpenAPI operations ({@link openApiToolName}), and adds
 * `_2`, `_3`… to a name an earlier operation took, without telling the policy which operationId it
 * renamed, so for OpenAPI (and a connector that doesn't say its protocol):
 * - a name eve keeps gets its own mode;
 * - a renamed name gets the stricter of its mode and the default, because another operation's own
 *   ID could be that name;
 * - a name that could be a renamed one with eve's `_N` added gets the strictest of the default and
 *   every mode it could stand for;
 * - any other name gets the default.
 */
function approvalModes(
  approval: AvailableConnector["approval"],
  protocol: AvailableConnector["protocol"] | undefined,
): (remote: string) => ApprovalMode {
  const perTool = approval.perTool ?? {};
  if (protocol === "mcp") {
    return (remote) => (Object.hasOwn(perTool, remote) ? perTool[remote]! : approval.default);
  }
  const byName = new Map<string, ApprovalMode>();
  // Modes whose operation eve names by method and path: any name could be theirs.
  const unnamed: ApprovalMode[] = [];
  for (const [operationId, mode] of Object.entries(perTool)) {
    const name = openApiToolName(operationId);
    if (name === "") {
      unnamed.push(mode);
      continue;
    }
    const own = name === operationId ? mode : strictest(mode, approval.default);
    const before = byName.get(name);
    byName.set(name, before === undefined ? own : strictest(before, own));
  }
  return (remote) => {
    const exact = byName.get(remote);
    if (exact !== undefined) return strictest(exact, ...unnamed);
    const candidates = [approval.default, ...unnamed];
    const suffix = DUPLICATE_SUFFIX.exec(remote)?.[0];
    if (suffix !== undefined) {
      const stem = remote.slice(0, -suffix.length);
      for (const [name, mode] of byName) {
        if (name.slice(0, OPENAPI_TOOL_NAME_MAX - suffix.length) === stem) candidates.push(mode);
      }
    }
    return strictest(...candidates);
  };
}

/**
 * The connector's approval policy as an eve approval policy, for an eve connection named
 * `connectionName` (the connector's slug unless you name it otherwise). A tool with its own mode in
 * `approval.perTool` gets that mode; any other gets `approval.default`. For an OpenAPI connector, eve
 * renames operations, and a name eve changed can only make approval stricter than the default (see
 * docs/eve.md). A tool name that doesn't start with `<connectionName>__` (so isn't this
 * connection's) asks every time. `mounted`: the connection comes from an extension's dynamic
 * connections, so eve up to 1.25 puts the mount's name in front (`<mount>__<connectionName>__<tool>`).
 * A name that can be read with and without a mount gets the stricter mode.
 */
export function approvalFor(
  connector: Pick<AvailableConnector, "slug" | "approval"> & {
    protocol?: AvailableConnector["protocol"];
  },
  connectionName: string = connector.slug,
  options: { mounted?: boolean } = {},
): ApprovalPolicy {
  const prefix = `${connectionName}${TOOL_SEPARATOR}`;
  const modeOf = approvalModes(connector.approval, connector.protocol);
  const policies = new Map<ApprovalMode, ApprovalPolicy>();
  const strict = always();
  return (ctx: ApprovalContext) => {
    const own = ownNames(ctx.toolName, options.mounted === true).filter((name) => name.startsWith(prefix));
    if (own.length === 0) return strict(ctx);
    const mode = strictest(...own.map((name) => modeOf(name.slice(prefix.length))));
    let policy = policies.get(mode);
    if (!policy) {
      policy = policyOf(mode);
      policies.set(mode, policy);
    }
    return policy(ctx);
  };
}

/**
 * Whether the connector may be offered in a conversation of this kind: a `dmOnly` connector only in
 * a direct conversation (eve's `ctx.conversation.space.type === "direct"`). An unknown kind counts as
 * shared, so a `dmOnly` connector is left out wherever eve doesn't say it is a DM.
 */
export function allowedIn(
  connector: Pick<AvailableConnector, "dmOnly">,
  spaceType: string | undefined,
): boolean {
  return !connector.dmOnly || spaceType === "direct";
}

/**
 * The connector's tool filter as eve's (`tools` for MCP, `operations` for OpenAPI), which takes an
 * allow list or a block list, not both: an allow list loses the names its block list also names.
 * Undefined when the connector has no filter.
 */
export function toolFilterFor(connector: { toolFilter?: ToolFilter }): ToolFilterDefinition | undefined {
  const filter = connector.toolFilter;
  if (filter?.allow !== undefined) {
    const blocked = new Set(filter.block ?? []);
    return { allow: filter.allow.filter((name) => !blocked.has(name)) };
  }
  if (filter?.block !== undefined) return { block: [...filter.block] };
  return undefined;
}

export interface ConnectorConnectionOptions {
  /** Defaults to {@link evePrincipal}. Must map the same caller the same way as the listing did. */
  principal?: PrincipalMapper;
  /** The eve connection's name. Defaults to the connector's slug. */
  connectionName?: string;
  /** What the model reads about the connection. Defaults to the connector's description, else its name. */
  description?: string;
  /** Offered from an eve extension, so eve prefixes the name with the mount's. See {@link approvalFor}. */
  mounted?: boolean;
}

/**
 * One connector as an eve dynamic connection (made with eve's own `defineMcpClientConnection` or
 * `defineOpenAPIConnection`): its URL or spec, open-connect auth on the connector's tool, its
 * approval policy and its tool filter. `instanceKey` is the connector's id, which changes whenever
 * the connector is re-created or points somewhere else. Returns null for a connector this can't
 * offer: an MCP connector with no URL, or an OpenAPI connector with no spec URL or no `baseUrl`
 * (eve's `baseUrl` is set to it, so the token never goes to a server the spec names instead).
 *
 * Every tool call still runs `connect.token()` (grant, scopes, refresh, audit). eve can't say which
 * remote tool a token is for, so the token request tells open-connect that eve enforces the tool
 * filter, which this definition gives eve; a filter change reaches eve when the host next resolves
 * its dynamic connections (each turn with {@link connectorConnections}).
 */
export function connectorConnection(
  connect: OpenConnect,
  connector: AvailableConnector,
  options: ConnectorConnectionOptions = {},
): DynamicConnectionDefinition | null {
  const connectionName = options.connectionName ?? connector.slug;
  const filter = toolFilterFor(connector);
  const made = bridge(connect, {
    connection: connector.slug,
    toolName: connector.slug,
    shared: connector.authMode !== "user",
    displayName: connector.name,
    map: options.principal ?? evePrincipal,
    toolFilterEnforced: true,
  });
  // For an OpenAPI connector eve moves the bearer token to where the spec's security scheme wants it.
  const told = connector.sendAs ?? "bearer";
  const sendAs = connector.protocol === "mcp" || told === "none" ? told : "bearer";
  const credentials =
    sendAs === "bearer"
      ? { auth: made.auth }
      : credentialsOf(sendAs, connector.authMode === "user", connector.slug, () => made);
  const common = {
    description: options.description ?? connector.description ?? connector.name,
    instanceKey: `open-connect:${connector.slug}:${connector.id}`,
    approval: approvalFor(connector, connectionName, { mounted: options.mounted === true }),
    ...credentials,
  };
  if (connector.protocol === "mcp") {
    if (!connector.url) return null;
    return defineMcpClientConnection({ ...common, url: connector.url, ...(filter ? { tools: filter } : {}) });
  }
  // Without the provider's base URL eve would send the token wherever the spec's servers say.
  if (!connector.specUrl || !connector.baseUrl) return null;
  return defineOpenAPIConnection({
    ...common,
    spec: connector.specUrl,
    baseUrl: connector.baseUrl,
    ...(filter ? { operations: filter } : {}),
  });
}

export interface ConnectorConnectionsOptions {
  /** Defaults to {@link evePrincipal}. A caller it maps to null gets no connectors. */
  principal?: PrincipalMapper;
  /**
   * Offer connectors a person created for themselves (`ownerScope: "user"`). Off by default: eve
   * calls a connector's MCP server, OpenAPI spec and API itself, not through open-connect's guarded
   * fetch, so a personal connector would let a person point the agent's own network requests at any
   * address. Turn it on only where the agent's host can't reach anything private.
   */
  includePersonal?: boolean;
  /** Keep only these connectors, after the built-in checks. */
  filter?: (connector: AvailableConnector) => boolean;
  /**
   * The eve connection name for each connector. Defaults to the slug. eve lets a dynamic
   * connection replace a static one with the same name, so a host with static connections should
   * give connectors their own space, for example `(c) => \`oc-${c.slug}\``. A name eve can't take
   * (see {@link EVE_CONNECTION_NAME}) or one already used this turn is left out and reported to
   * `onError`.
   */
  connectionName?: (connector: AvailableConnector) => string;
  /** Offered from an eve extension, so eve prefixes each name with the mount's. See {@link approvalFor}. */
  mounted?: boolean;
  /** Names already taken by other connections in the same set: a connector with one is left out. */
  reserved?: readonly string[];
}

/** eve's rule for a connection name: lowercase letters, digits and dashes, starting with a letter, up to 64. */
export const EVE_CONNECTION_NAME = /^[a-z][a-z0-9-]{0,63}$/;

/**
 * For a host's `defineDynamic` (from `eve/connections`): the connectors the current caller may use,
 * as eve dynamic connections keyed by slug (or `connectionName`). Leaves out a `dmOnly` connector outside a direct
 * conversation, a shared (`app`) connector whose credential isn't connected, and personal
 * connectors unless `includePersonal`. The list is read once per turn through `ctx.memo`.
 *
 * ```ts
 * export default defineDynamic((ctx) => connectorConnections(connect, ctx));
 * ```
 */
export async function connectorConnections(
  source: ConnectSource,
  ctx: Pick<DynamicContext, "session" | "conversation" | "turn" | "memo">,
  options: ConnectorConnectionsOptions = {},
): Promise<DynamicConnectionSet | null> {
  let connect: OpenConnect;
  try {
    connect = await resolve(source);
  } catch {
    // open-connect couldn't be built: no connectors this turn. The routes and tokens say why.
    return null;
  }
  const map = options.principal ?? evePrincipal;
  let principal: Principal | null;
  try {
    principal = await map(caller(ctx));
  } catch (error) {
    reportTo(connect, error);
    return null;
  }
  if (
    !principal ||
    typeof principal.id !== "string" ||
    !parsePrincipal(`${principal.type}:${principal.id}`)
  ) {
    return null;
  }
  const who = principal;
  let connectors: AvailableConnector[];
  try {
    connectors = await ctx.memo(["open-connect:connectors", principalKey(who), ctx.turn?.id ?? null], () =>
      connect.listAvailableConnectors(who),
    );
  } catch (error) {
    // Fail closed: no connectors this turn, rather than a turn that fails.
    reportTo(connect, error);
    return null;
  }
  const space = ctx.conversation?.space?.type;
  const set: Record<string, DynamicConnectionDefinition> = {};
  for (const connector of connectors) {
    if (connector.ownerScope === "user" && options.includePersonal !== true) continue;
    if (!allowedIn(connector, space)) continue;
    if (connector.authMode === "app" && connector.status !== "connected") continue;
    if (options.filter && !options.filter(connector)) continue;
    let name: string;
    try {
      name = options.connectionName ? options.connectionName(connector) : connector.slug;
    } catch (error) {
      reportTo(connect, error);
      continue;
    }
    if (
      typeof name !== "string" ||
      !EVE_CONNECTION_NAME.test(name) ||
      Object.hasOwn(set, name) ||
      options.reserved?.includes(name)
    ) {
      reportTo(
        connect,
        new Error(
          `open-connect: connector "${connector.slug}" left out: its eve connection name is not one eve accepts or is already used`,
        ),
      );
      continue;
    }
    const definition = connectorConnection(connect, connector, {
      principal: map,
      connectionName: name,
      mounted: options.mounted === true,
    });
    if (definition) set[name] = definition;
  }
  return set;
}

function reportTo(connect: OpenConnect, error: unknown): void {
  if (!(error instanceof Error)) return;
  try {
    connect.engine.options.onError?.(error);
  } catch {
    // A failing error hook must not change the answer.
  }
}

// ---------------------------------------------------------------------------
// Where eve sends the browser back, and where the connect routes live.
// ---------------------------------------------------------------------------

/** The path the extension serves the connect routes on: eve's own `/eve/v1/connections` and `/eve/v1/callback` sit beside it. */
export const CONNECT_ROUTE = "/eve/v1/open-connect";

type Env = Readonly<Record<string, string | undefined>>;

const https = (host: string | undefined) => (host?.trim() ? `https://${host.trim()}` : undefined);

/**
 * The origins eve builds its sign-in callback on, read from the env vars eve 1.16.0 reads
 * (`resolveWorkflowCallbackBaseUrl`): Vercel production's domain, `WORKFLOW_LOCAL_BASE_URL`, and the
 * deployment's own URL (`VERCEL_URL`). open-connect sends the browser back there, so each must be an
 * allowed return origin. Off Vercel with no `WORKFLOW_LOCAL_BASE_URL`, eve uses `localhost`, which no
 * public sign-in can reach.
 */
export function eveCallbackOrigins(env: Env = process.env): string[] {
  const production = env.VERCEL_ENV === "production" ? https(env.VERCEL_PROJECT_PRODUCTION_URL) : undefined;
  const local = env.WORKFLOW_LOCAL_BASE_URL?.trim() || undefined;
  return [production, local, https(env.VERCEL_URL)].filter((url): url is string => url !== undefined);
}

/**
 * The agent's public URL when the config doesn't give one: the first of {@link eveCallbackOrigins}, so on
 * Vercel production it is the project's production domain.
 */
export function evePublicUrl(env: Env = process.env): string | undefined {
  return eveCallbackOrigins(env)[0];
}

/** The connect routes' public path, with eve's `EVE_PUBLIC_ROUTE_PREFIX` in front when it is set. */
export function connectRoutePath(env: Env = process.env): string {
  const raw = env.EVE_PUBLIC_ROUTE_PREFIX?.trim();
  const prefix = raw ? (raw.startsWith("/") ? raw : `/${raw}`).replace(/\/+$/, "") : "";
  return `${prefix}${CONNECT_ROUTE}`;
}
