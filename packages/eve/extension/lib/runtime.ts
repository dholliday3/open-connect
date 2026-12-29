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
  openApiToolNames,
  type Principal,
  parsePrincipal,
  principalKey,
  type RemoteToolInfo,
  type SendAs,
  type SettledApproval,
  settingNames,
  settleApproval,
  strictestApproval,
  type ToolSettings,
  type ToolVerdict,
  toolPolicy,
  toolRules,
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
import {
  type Approval,
  type ApprovalContext,
  type ApprovalPolicy,
  type ApprovalStatus,
  always,
  never,
  once,
} from "eve/tools/approval";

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
  /**
   * A tool on the shared token: go on using it in a turn other people joined, when each of them may use it
   * too. Off by default, so such a turn is refused with `turn_steered`. A person's own token always is.
   */
  allowJoinedTurns?: boolean;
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

/** Who called the agent this turn. */
function caller(ctx: { session: { auth: SessionContext["session"]["auth"] } }): EveCaller {
  return callerOf(ctx.session.auth.current);
}

/** Only a turn with no caller, or eve's own app identity, is eve's app. */
function callerOf(current: SessionAuthContext | null): EveCaller {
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
    allowJoinedTurns: options.allowJoinedTurns === true,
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
  allowJoinedTurns: boolean;
}

/** One open-connect tool as eve sees it: its connection auth, and its credential as request headers. */
interface Bridge {
  auth: ConnectionAuthDefinition;
  headers(ctx: SessionContext, sendAs: Exclude<SendAs, "bearer">): Promise<Record<string, string>>;
}

function bridge(connect: OpenConnect, spec: AuthSpec): Bridge {
  const { connection, toolName, displayName, map } = spec;

  function failed(reason: string, message: string, retryable = false): ConnectionAuthorizationFailedError {
    return new ConnectionAuthorizationFailedError(connection, { message, reason, retryable });
  }

  /** `person`: the principal is the person who connects their own account, so it must be a user. */
  async function principalFor(who: EveCaller, person: boolean): Promise<Principal> {
    let mapped: Principal | null;
    try {
      mapped = await map(who);
    } catch (error) {
      reportTo(connect, error);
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

  interface Ask {
    principal: Principal;
    mode: Mode;
    /** The others who joined the turn. */
    joined?: Principal[];
    rejectedToken?: string | undefined;
  }

  async function issue({ principal, mode, joined = [], rejectedToken }: Ask) {
    try {
      return await connect.token({
        connection,
        principal,
        tool: toolName,
        ...(spec.toolFilterEnforced ? { toolFilterEnforced: true } : {}),
        ...(joined.length > 0 ? { alsoFor: joined } : {}),
        ...(rejectedToken !== undefined ? { rejectedToken } : {}),
      });
    } catch (error) {
      if (isRefusal(error) && error.alsoFor) throw steeredRefusal();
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

  async function token(ask: Ask): Promise<TokenResult> {
    const result = await issue(ask);
    remember(given, principalKey(ask.principal), result.token);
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

  async function retoken(ask: Ask): Promise<TokenResult> {
    const key = principalKey(ask.principal);
    let named = rejected.get(key);
    if (named?.failed) {
      // Not asked again on every call meanwhile. After that the token gets another chance: the 401 may have passed.
      if (connect.engine.now() < named.failed.until) throw named.failed.error;
      rejected.delete(key);
      named = undefined;
    }
    try {
      const result = await token({ ...ask, rejectedToken: named?.token });
      // Named until then, so calls that ask meanwhile get the new one too. A later evict may have named another.
      if (rejected.get(key) === named) rejected.delete(key);
      return result;
    } catch (error) {
      // In a turn others joined, what failed may be about them, and says nothing of the caller or the token.
      if (named && !ask.joined?.length && rejected.get(key) === named) {
        if (isConnectionAuthorizationFailedError(error) && error.retryable) {
          named.failed = { error, until: connect.engine.now() + REPLACE_RETRY_MS };
        } else rejected.delete(key);
      }
      throw error;
    }
  }

  const steeredRefusal = () =>
    failed(
      "turn_steered",
      `Another person joined this turn, so ${displayName} can't be used until the caller sends a message.`,
    );

  /** The others who joined the turn, or a refusal when it can't go on for them. eve has steering from 1.4.0. */
  async function joinedBy(ctx: SessionContext): Promise<Principal[]> {
    const { steeredBy = [] } = ctx.session.auth as { steeredBy?: readonly SessionAuthContext[] };
    if (steeredBy.length === 0) return [];
    if (!spec.shared || !spec.allowJoinedTurns) throw steeredRefusal();
    try {
      return await Promise.all(steeredBy.map((auth) => principalFor(callerOf(auth), false)));
    } catch (error) {
      const unknown = isConnectionAuthorizationFailedError(error) && error.reason === "principal_required";
      throw unknown ? steeredRefusal() : error;
    }
  }

  async function headers(ctx: SessionContext, sendAs: Exclude<SendAs, "bearer">) {
    const person = !spec.shared && sendAs !== "none";
    // Whoever's credential it is: eve's own check covers only what goes through its auth.
    const joined = await joinedBy(ctx);
    const mode = !person ? "app" : sendAs === "headers" ? "user" : "direct";
    return (await issue({ principal: await principalFor(caller(ctx), person), mode, joined })).headers;
  }

  if (spec.shared) {
    const auth: ConnectionAuthResolver = (ctx) => {
      const who = caller(ctx);
      return {
        principalType: "app",
        displayName,
        getToken: async () => {
          const joined = await joinedBy(ctx);
          return retoken({ principal: await principalFor(who, false), mode: "app", joined });
        },
        evict: () => evict(who, false),
      };
    };
    return { auth, headers };
  }

  const interactive = (current: SessionAuthContext | null): InteractiveAuthorizationDefinition => ({
    principalType: "user",
    displayName,
    getToken: async ({ principal }) =>
      retoken({ principal: await principalFor(withLogin(principal, current), true), mode: "user" }),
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
      return token({ principal: who, mode: "complete" });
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
function policyOf(mode: SettledApproval): ApprovalPolicy {
  switch (mode) {
    case "never":
      return never();
    case "once":
      return once();
    case "always":
      return always();
  }
}

/** eve's `_2`, `_3`… on an OpenAPI tool name an earlier operation took. */
const DUPLICATE_SUFFIX = /_([2-9]|[1-9][0-9]+)$/;

/**
 * The approval mode for an OpenAPI tool where only eve's name for it is known. eve renames operations
 * ({@link openApiToolName}), and adds `_2`, `_3`… to a name an earlier operation took, without telling the
 * policy which operationId it renamed, so:
 * - a name eve keeps gets its own mode;
 * - a renamed name gets the stricter of its mode and the default, because another operation's own
 *   ID could be that name;
 * - a name that could be a renamed one with eve's `_N` added gets the strictest of the default and
 *   every mode it could stand for;
 * - any other name gets the default.
 */
function approvalModes(approval: AvailableConnector["approval"]): (name: string) => ApprovalMode {
  const perTool = approval.perTool ?? {};
  const byName = new Map<string, ApprovalMode>();
  // Modes whose operation eve names by method and path: any name could be theirs.
  const unnamed: ApprovalMode[] = [];
  for (const [operationId, mode] of Object.entries(perTool)) {
    const name = openApiToolName(operationId);
    if (name === "") {
      unnamed.push(mode);
      continue;
    }
    const own = name === operationId ? mode : strictestApproval(mode, approval.default);
    const before = byName.get(name);
    byName.set(name, before === undefined ? own : strictestApproval(before, own));
  }
  return (remote) => {
    const exact = byName.get(remote);
    if (exact !== undefined) return strictestApproval(exact, ...unnamed);
    const candidates = [approval.default, ...unnamed];
    const suffix = DUPLICATE_SUFFIX.exec(remote)?.[0];
    if (suffix !== undefined) {
      const stem = remote.slice(0, -suffix.length);
      for (const [name, mode] of byName) {
        if (name.slice(0, OPENAPI_TOOL_NAME_MAX - suffix.length) === stem) candidates.push(mode);
      }
    }
    return strictestApproval(...candidates);
  };
}

/**
 * How long the operations read from a spec answer approvals. Our choice: long enough for a turn's calls, and
 * short enough that a changed spec counts soon.
 */
const OPERATIONS_TTL_MS = 60_000;

interface ReadOperations {
  id: string;
  until: number;
  /** Why it couldn't be read, once that has been reported. */
  problem?: string;
  operations: Promise<RemoteToolInfo[]>;
}
const readOperations = new WeakMap<OpenConnect, Map<string, ReadOperations>>();

/** An OpenAPI connector's operations; none when its spec can't be read (it's YAML, say). */
function operationsOf(connect: OpenConnect, { slug, id }: AvailableConnector): Promise<RemoteToolInfo[]> {
  const known = readOperations.get(connect) ?? new Map<string, ReadOperations>();
  readOperations.set(connect, known);
  const now = connect.engine.now();
  const last = known.get(slug);
  if (last && last.id === id && now < last.until) return last.operations;
  const read: ReadOperations = {
    id,
    until: now + OPERATIONS_TTL_MS,
    operations: connect.engine.remoteOperations(slug, id).then(
      ({ tools }) => tools,
      (error: unknown) => {
        read.problem = String(error);
        // A YAML spec fails every time it's read: said once, not every minute.
        if (read.problem !== last?.problem) reportTo(connect, error);
        return [];
      },
    ),
  };
  known.set(slug, read);
  return read.operations;
}

/** The operations eve may have given this name: its own, or the same with a `_N` eve added to a second one. */
function operationsNamed(operations: RemoteToolInfo[], name: string): RemoteToolInfo[] {
  const called = (matches: (own: string) => boolean) =>
    operations.filter((operation) => openApiToolNames(operation).some(matches));
  const own = called((other) => other === name);
  const suffix = DUPLICATE_SUFFIX.exec(name)?.[0];
  if (suffix === undefined) return own;
  const stem = name.slice(0, -suffix.length);
  const same = called((other) => other.slice(0, OPENAPI_TOOL_NAME_MAX - suffix.length) === stem);
  return own.length > 0 && same.length < 2 ? own : [...own, ...same];
}

/**
 * The connector's approval policy as an eve approval policy, for an eve connection named
 * `connectionName` (the connector's slug unless you name it otherwise). It gives each tool what
 * `toolPolicy` in core says of it, and refuses one the connector blocks. A tool name that doesn't start with
 * `<connectionName>__` (so isn't this connection's) asks every time. `mounted`: the connection comes from an
 * extension's dynamic connections, so eve up to 1.25 puts the mount's name in front
 * (`<mount>__<connectionName>__<tool>`). A name that can be read with and without a mount gets the stricter mode.
 *
 * eve renames OpenAPI operations and tells the policy neither the operationId nor the method, so
 * `operations` gives the spec's, and the answer is the strictest for every operation the name can stand for.
 * Without them, or for a name they don't hold, the name decides (see {@link approvalModes} and docs/eve.md).
 */
export function approvalFor(
  connector: Pick<AvailableConnector, "slug" | "approval"> & Partial<ToolSettings>,
  connectionName: string = connector.slug,
  options: { mounted?: boolean; operations?: () => Promise<RemoteToolInfo[]> } = {},
): ApprovalPolicy {
  const prefix = `${connectionName}${TOOL_SEPARATOR}`;
  const { protocol = "openapi", toolFilter, reviewedTools, newTools } = connector;
  const settings = { ...connector, protocol };
  const { approval } = toolRules(settings);
  const perTool = approval.perTool ?? {};
  const policyOfTool = toolPolicy(settings);
  const modeOfName = approvalModes(approval);
  const reviewing = reviewedTools !== undefined && newTools !== "allow";
  const usesSpec = reviewing || [approval.default, ...Object.values(perTool)].includes("writes");
  const nameMatters = usesSpec || toolFilter?.block !== undefined || Object.keys(perTool).length > 0;

  type Verdict = Pick<ToolVerdict, "approval" | "blocked">;
  const byName = (name: string): Verdict => ({
    approval: settleApproval(modeOfName(name), false),
    blocked: false,
  });
  /** What the settings say of an OpenAPI tool, by the operations its name can stand for. */
  const byOperation = (all: RemoteToolInfo[], name: string): Verdict[] => {
    const found = operationsNamed(all, name);
    // eve has read another spec than open-connect: the tool is as good as new.
    if (found.length === 0) {
      return [reviewing && all.length > 0 ? { approval: "always", blocked: false } : byName(name)];
    }
    return found.map((operation) => {
      const readOnly = operation.readOnly === true;
      const { approval, blocked } = policyOfTool({ ...operation, readOnly });
      const modes = [approval];
      // A setting can name eve's own `_2` too.
      if (Object.hasOwn(perTool, name)) modes.push(settleApproval(perTool[name]!, readOnly));
      // Connectors from before these settings keep asking wherever they did.
      if (!usesSpec) modes.push(byName(name).approval);
      return { approval: strictestApproval(...modes), blocked };
    });
  };

  const policies = new Map<SettledApproval, ApprovalPolicy>();
  const answer = (verdicts: Verdict[], ctx: ApprovalContext) => {
    if (verdicts.every(({ blocked }) => blocked)) {
      const reason = `This agent isn't allowed to use this tool of ${connector.slug}. An admin can allow it.`;
      return { type: "denied", reason } as const;
    }
    const mode = strictestApproval(
      ...verdicts.map(({ approval, blocked }) => (blocked ? "always" : approval)),
    );
    const policy = policies.get(mode) ?? policyOf(mode);
    policies.set(mode, policy);
    return policy(ctx);
  };
  return (ctx: ApprovalContext) => {
    const names = ownNames(ctx.toolName, options.mounted === true)
      .filter((name) => name.startsWith(prefix))
      .map((name) => name.slice(prefix.length));
    if (names.length === 0) return answer([{ approval: "always", blocked: false }], ctx);
    // eve has the filter too, but as an allow list alone where there is one, and then not the names it blocks.
    if (names.some((name) => toolFilter?.block?.includes(name))) {
      return answer([{ approval: "always", blocked: true }], ctx);
    }
    if (protocol === "mcp") {
      const readOnly = ctx.toolAnnotations?.readOnlyHint === true;
      return answer(
        names.map((name) => policyOfTool({ name, readOnly })),
        ctx,
      );
    }
    if (!options.operations || !nameMatters) return answer(names.map(byName), ctx);
    return options.operations().then((all) =>
      answer(
        names.flatMap((name) => byOperation(all, name)),
        ctx,
      ),
    );
  };
}

/**
 * The host's own rule for a connector's tools, on top of the connector's settings. `base` is the policy
 * open-connect would have used: return it, or an eve policy that calls it (`(ctx) => base(ctx)`) and may
 * answer something else first, such as `{ type: "denied", reason }`. What the rule answers is final, so it
 * can also skip an approval, but not run a tool the connector blocks; `undefined`, from the rule or its
 * policy, means `base`.
 */
export type ConnectorApproval = (connector: AvailableConnector, base: ApprovalPolicy) => Approval | undefined;

/**
 * What a function of the host's answered. They must answer at once, so a promise is a mistake, whose own
 * failure mustn't go unhandled.
 */
function answered<T>(what: string, value: T): T {
  if (typeof (value as { then?: unknown } | null | undefined)?.then === "function") {
    Promise.resolve(value).catch(() => undefined);
    throw new TypeError(`${what} must answer at once, not with a promise.`);
  }
  return value;
}

const APPROVAL_ANSWERS = ["not-applicable", "approved", "denied", "user-approval"];

/** The policy's answer, unless eve can't take it: eve would refuse the call with a message of its own. */
function approvalAnswer(status: unknown): ApprovalStatus {
  if (status === undefined || typeof status === "boolean") return status;
  const { type, reason } = (typeof status === "object" ? status : { type: status }) as {
    type?: unknown;
    reason?: unknown;
  };
  const explained = type === "approved" || type === "denied";
  if (
    APPROVAL_ANSWERS.includes(type as string) &&
    (reason === undefined || (explained && typeof reason === "string"))
  ) {
    return status as ApprovalStatus;
  }
  throw new TypeError("connectors.approval's policy must answer with an eve approval status.");
}

const APPROVAL_PARTS = ["request", "prompt", "response"];

/** The host's rule around `base`, refusing the call whenever the rule fails or answers something eve can't take. */
function withHostRule(
  connector: AvailableConnector,
  base: ApprovalPolicy,
  rule: ConnectorApproval,
  onError: (error: unknown) => void,
): Approval {
  const denied = (error: unknown): ApprovalStatus => {
    onError(error);
    return {
      type: "denied",
      reason: `This agent's own rule for ${connector.name} failed, so the call wasn't made.`,
    };
  };
  const guard =
    (policy: ApprovalPolicy): ApprovalPolicy =>
    async (ctx) => {
      try {
        const settled = await base(ctx);
        // Only for a tool the connector blocks.
        if (typeof settled === "object" && settled.type === "denied") return settled;
        return approvalAnswer(await policy(ctx)) ?? settled;
      } catch (error) {
        return denied(error);
      }
    };
  try {
    const own = answered("connectors.approval", rule(connector, base));
    if (own === undefined) return base;
    if (typeof own === "function") return guard(own);
    // eve fails every turn, whichever connector it needs, on a definition it can't take.
    const parts = Object.entries(own ?? {}).filter(([, part]) => part !== undefined);
    if (
      typeof own?.request !== "function" ||
      !parts.every(([key, part]) => APPROVAL_PARTS.includes(key) && typeof part === "function")
    ) {
      throw new TypeError(
        "connectors.approval must return an eve approval policy, { request, prompt?, response? } or undefined.",
      );
    }
    return { ...Object.fromEntries(parts), request: guard(own.request) };
  } catch (error) {
    return () => denied(error);
  }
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
 * allow list or a block list, not both: an allow list loses the names its block list also names, and for
 * OpenAPI those of any operation eve would give the same name as a blocked one.
 * Undefined when the connector has no filter.
 */
export function toolFilterFor(connector: Partial<ToolSettings>): ToolFilterDefinition | undefined {
  const { protocol = "openapi", approval = { default: "always" } } = connector;
  const { allow, block } = toolRules({ ...connector, protocol, approval }).toolFilter ?? {};
  if (allow !== undefined) {
    const names = (name: string) => settingNames(protocol, { name });
    const blocked = new Set(block?.flatMap(names));
    return { allow: allow.filter((name) => !names(name).some((other) => blocked.has(other))) };
  }
  return block && { block: [...block] };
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
  /** The host's own rule for this connector's tools. */
  approval?: ConnectorApproval;
  /** As in {@link OpenConnectAuthOptions}, for a shared (`app`) connector. */
  allowJoinedTurns?: boolean;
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
    allowJoinedTurns: options.allowJoinedTurns === true,
  });
  const base = approvalFor(connector, connectionName, {
    mounted: options.mounted === true,
    operations: () => operationsOf(connect, connector),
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
    approval: options.approval
      ? withHostRule(connector, base, options.approval, (error) => reportTo(connect, error))
      : base,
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
   * (see {@link EVE_CONNECTION_NAME}) or one already used this turn is left out and reported.
   */
  connectionName?: (connector: AvailableConnector) => string;
  /** Offered from an eve extension, so eve prefixes each name with the mount's. See {@link approvalFor}. */
  mounted?: boolean;
  /** Names already taken by other connections in the same set: a connector with one is left out. */
  reserved?: readonly string[];
  /** Your own rule for connectors' tools, such as one that reads the call's input or its caller. */
  approval?: ConnectorApproval;
  /**
   * Go on using a shared (`app`) connector in a turn other people joined, when each of them may use it
   * too. `true` for every one, or a function to choose. Off by default: such a turn is refused.
   */
  allowJoinedTurns?: boolean | ((connector: AvailableConnector) => boolean);
  /**
   * Offer a shared (`app`) connector whose credential isn't connected, or must be connected again, so that
   * the agent can say what's wrong with it. Default true; false leaves it out.
   */
  offerDisconnected?: boolean;
  /**
   * Called for each connector that something is wrong with, at most once a turn. Not for a connector left
   * out on purpose (`dmOnly`, a grant, `filter`, a personal one). One open-connect can't load counts in every
   * turn, whoever asks. Default: open-connect's `onError`, or `console.error` when open-connect itself failed.
   */
  onUnavailable?: (problem: UnavailableConnector) => void | Promise<void>;
}

/** A connector the agent can't use because something is wrong. */
export interface UnavailableConnector {
  /** Left out when no connector could be offered at all. */
  connector?: { slug: string; name: string };
  /**
   * `unavailable`: the database, or the caller's principal, couldn't be read. `config_error`: the mount or
   * the connector is set up wrong. The others: a shared connector an admin must connect, or connect again.
   */
  reason: "unavailable" | "config_error" | "not_connected" | "reconsent_required";
  /** What's wrong and what to do. Never a secret. */
  message: string;
  /** What was thrown, if anything. */
  error?: Error;
  /** The agent has the connector anyway, and a call to it fails with this problem (`offerDisconnected`). */
  offered: boolean;
}

/** eve's rule for a connection name: lowercase letters, digits and dashes, starting with a letter, up to 64. */
export const EVE_CONNECTION_NAME = /^[a-z][a-z0-9-]{0,63}$/;

/**
 * For a host's `defineDynamic` (from `eve/connections`): the connectors the current caller may use,
 * as eve dynamic connections keyed by slug (or `connectionName`). Leaves out a `dmOnly` connector outside a direct
 * conversation, and personal connectors unless `includePersonal`. What is left out, or can't work, because
 * something is wrong goes to `onUnavailable`. The list is read once per turn through `ctx.memo`.
 *
 * ```ts
 * export default defineDynamic((ctx) => connectorConnections(connect, ctx));
 * ```
 */
export async function connectorConnections(
  source: ConnectSource,
  ctx: TurnContext,
  options: ConnectorConnectionsOptions = {},
): Promise<DynamicConnectionSet | null> {
  let connect: OpenConnect;
  try {
    connect = await resolve(source);
  } catch (error) {
    const { reason, message } = unavailableError("connectors", error);
    const tell = reporter(ctx, options, (failure) =>
      console.error(`open-connect: ${failure instanceof Error ? failure.message : String(failure)}`),
    );
    await tell(
      { reason: reason === "config_error" ? reason : "unavailable", message, offered: false },
      error,
    );
    return null;
  }
  const tell = reporter(ctx, options, (failure) => reportTo(connect, failure));
  const map = options.principal ?? evePrincipal;
  let who: Principal | null;
  try {
    who = await map(caller(ctx));
  } catch (error) {
    const message = "The mapping from eve's caller to a principal failed.";
    await tell({ reason: "unavailable", message, offered: false }, error);
    return null;
  }
  if (who === null) return null;
  if (typeof who?.id !== "string" || !parsePrincipal(`${who.type}:${who.id}`)) {
    const message =
      "The mapping from eve's caller to a principal must return { type, id }, or null to refuse.";
    await tell({ reason: "config_error", message, offered: false });
    return null;
  }
  const principal = who;

  let read: { connectors: AvailableConnector[]; ignored: IgnoredConnector[] };
  try {
    // One memo for both: after an approval eve compares what this turn's memos held with what they hold in
    // the process that goes on, which hasn't loaded any connector itself.
    read = await ctx.memo(
      ["open-connect:connectors", principalKey(principal), ctx.turn?.id ?? null],
      async () => {
        const connectors = await connect.listAvailableConnectors(principal);
        return { connectors, ignored: ignoredFor(connect, principal) };
      },
    );
  } catch (error) {
    // Fail closed: no connectors this turn, rather than a turn that fails.
    await tell({ reason: "unavailable", message: "The connectors couldn't be read.", offered: false }, error);
    return null;
  }
  for (const { slug, name, personal, problem } of read.ignored) {
    if (personal && options.includePersonal !== true) continue;
    await tell({ connector: { slug, name }, reason: "config_error", message: problem, offered: false });
  }

  const set: Record<string, DynamicConnectionDefinition> = {};
  const space = ctx.conversation?.space?.type;
  // One that works comes first, so that one that doesn't never takes its name.
  const works = (connector: AvailableConnector) => disconnected(connector) === undefined;
  for (const connector of [
    ...read.connectors.filter(works),
    ...read.connectors.filter((connector) => !works(connector)),
  ]) {
    if (connector.ownerScope === "user" && options.includePersonal !== true) continue;
    if (!allowedIn(connector, space)) continue;
    const { slug } = connector;
    const about = { slug, name: connector.name };
    const problem = disconnected(connector);
    try {
      if (options.filter && !answered("connectors.filter", options.filter(connector))) continue;
      if (problem && options.offerDisconnected === false) {
        await tell({ connector: about, ...problem, offered: false });
        continue;
      }
      const taken = (name: string) => Object.hasOwn(set, name) || options.reserved?.includes(name) === true;
      const { name, definition } = connectionFor(connect, connector, options, taken);
      set[name] = definition;
      if (problem) await tell({ connector: about, ...problem, offered: true });
    } catch (error) {
      const own = error instanceof OpenConnectError;
      const why = own ? error.message : "one of the mount's own functions failed on it.";
      const message = `Connector "${slug}" is left out: ${why}`;
      await tell(
        { connector: about, reason: "config_error", message, offered: false },
        own ? undefined : error,
      );
    }
  }
  return set;
}

interface IgnoredConnector {
  slug: string;
  name: string;
  personal: boolean;
  problem: string;
}

/** The connectors open-connect couldn't load: every shared one, and this person's own. */
function ignoredFor(connect: OpenConnect, principal: Principal): IgnoredConnector[] {
  const ignored: IgnoredConnector[] = [];
  for (const { def, problem } of connect.engine.connectors().values()) {
    const personal = def.ownerScope === "user";
    if (problem === undefined) continue;
    if (personal && !(def.owner && principalKey(def.owner) === principalKey(principal))) continue;
    ignored.push({ slug: def.slug, name: def.name, personal, problem });
  }
  return ignored;
}

/** What's wrong with a shared connector whose credential isn't there or no longer works. */
function disconnected({ authMode, status, slug }: AvailableConnector) {
  if (authMode !== "app" || status === "connected") return undefined;
  const message =
    status === "not_connected"
      ? `Nobody has connected the shared credential of connector "${slug}". An admin must connect it.`
      : `The shared credential of connector "${slug}" no longer works. An admin must connect it again.`;
  return { reason: status, message };
}

/** The connector's eve connection and its name, or an error that says why there can't be one. */
function connectionFor(
  connect: OpenConnect,
  connector: AvailableConnector,
  options: ConnectorConnectionsOptions,
  taken: (name: string) => boolean,
): { name: string; definition: DynamicConnectionDefinition } {
  const { connectionName, allowJoinedTurns: joined, principal, approval, mounted } = options;
  const name = connectionName
    ? answered("connectors.connectionName", connectionName(connector))
    : connector.slug;
  if (typeof name !== "string" || !EVE_CONNECTION_NAME.test(name) || taken(name)) {
    throw new OpenConnectError(
      "config_error",
      `its eve connection name ("${String(name)}") isn't one eve takes, or is already used.`,
    );
  }
  const definition = connectorConnection(connect, connector, {
    connectionName: name,
    mounted: mounted === true,
    allowJoinedTurns:
      typeof joined === "function"
        ? answered("connectors.allowJoinedTurns", joined(connector)) === true
        : joined === true,
    ...(principal ? { principal } : {}),
    ...(approval ? { approval } : {}),
  });
  if (!definition) {
    const missing = connector.protocol === "mcp" ? "server URL" : "API base URL";
    throw new OpenConnectError("config_error", `its provider gives no ${missing}.`);
  }
  return { name, definition };
}

type TurnContext = Pick<DynamicContext, "session" | "conversation" | "turn" | "memo">;

/** Tells the host of a problem once a turn: eve asks for the connections before every model call. */
function reporter(
  ctx: TurnContext,
  options: Pick<ConnectorConnectionsOptions, "onUnavailable">,
  onError: (error: unknown) => void,
) {
  const hear = options.onUnavailable ?? ((problem) => onError(unavailableAsError(problem)));
  return async (problem: Omit<UnavailableConnector, "error">, thrown?: unknown): Promise<void> => {
    const told = { ...problem, ...(thrown instanceof Error ? { error: thrown } : {}) };
    const { connector, reason, message } = problem;
    const key = ["open-connect:unavailable", connector?.slug ?? null, reason, message, ctx.turn?.id ?? null];
    await ctx
      .memo(key, () => {
        // Not waited for: a slow alert mustn't hold up the turn.
        void (async () => hear(told))().catch(onError);
        return true;
      })
      .catch(() => undefined);
  };
}

/** A problem for an error hook, which may print the message alone. */
export function unavailableAsError({ message, error }: UnavailableConnector): Error {
  if (!error) return new Error(message);
  return new Error(error.message === message ? message : `${message} (${error.message})`, { cause: error });
}

function reportTo(connect: OpenConnect, error: unknown): void {
  callHook(connect.engine.options.onError, error);
}

/** Calls an error hook with whatever was thrown. A hook that fails must not change the answer. */
export function callHook(hook: ((error: Error) => unknown) | undefined, error: unknown): void {
  void (async () => hook?.(error instanceof Error ? error : new Error(String(error))))().catch(
    () => undefined,
  );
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
