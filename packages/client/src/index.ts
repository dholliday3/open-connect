import {
  type ConnectionInfo,
  type ConnectSessionInput,
  OpenConnectError,
  type Principal,
  principalKey,
  Refusal,
  type RefusalCode,
  type RefusalDetails,
  type TokenRequest,
  type TokenResult,
} from "@open-connect/core";

export interface ClientOptions {
  /** The service's URL, for example `https://connect.internal.example.com`. */
  url: string;
  /** This caller's service token. */
  token: string;
  /** Replaces global fetch. */
  fetch?: typeof fetch;
  /**
   * Gives up on a call after this many milliseconds, as an `unavailable` refusal. There is no
   * default: a token() call can wait for another caller's refresh of the same credential and then
   * for the provider, up to its own 30-second timeout, so pick a bound that fits your callers.
   */
  timeoutMs?: number;
}

/** Per call: an AbortSignal that cancels it, as an `unavailable` refusal. */
export interface CallOptions {
  signal?: AbortSignal;
}

/** A connection as the service lists it: no secret, and no provider metadata. */
export type ServiceConnectionInfo = Omit<ConnectionInfo, "metadata">;

const REFUSAL_CODES: ReadonlySet<string> = new Set<RefusalCode>([
  "not_granted",
  "missing_scope",
  "not_connected",
  "reconsent_required",
  "provider_error",
  "unavailable",
]);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Rebuilds the service's refusal JSON as the library's Refusal; anything else it can't trust is `unavailable`. */
function refusalFrom(body: unknown): Refusal | undefined {
  if (!isObject(body) || typeof body.code !== "string" || !REFUSAL_CODES.has(body.code)) return undefined;
  const details: RefusalDetails = {};
  if (typeof body.connectUrl === "string") details.connectUrl = body.connectUrl;
  if (Array.isArray(body.missingScopes) && body.missingScopes.every((s) => typeof s === "string")) {
    details.missingScopes = body.missingScopes as string[];
  }
  if (typeof body.providerStatus === "number") details.providerStatus = body.providerStatus;
  if (typeof body.providerError === "string") details.providerError = body.providerError;
  const message = typeof body.message === "string" ? body.message : "The open-connect service refused.";
  return new Refusal(body.code as RefusalCode, message, details);
}

/**
 * The library's `token()`, `listTools()`, `connectUrl()` and `connections`, over the open-connect
 * service's HTTP API. Every failure is a `Refusal` (or an `OpenConnectError` for a bad request), and
 * anything it can't read, including a network failure, is `unavailable`: it never retries.
 */
export function createClient(options: ClientOptions) {
  const base = options.url.replace(/\/+$/, "");
  const origin = new URL(base).origin;
  const fetchImpl = options.fetch ?? fetch;
  const { timeoutMs } = options;
  if (timeoutMs !== undefined && !(Number.isFinite(timeoutMs) && timeoutMs > 0)) {
    throw new OpenConnectError("config_error", "timeoutMs must be a number of milliseconds above 0.");
  }

  const unavailable = (why: string) =>
    new Refusal(
      "unavailable",
      `${why} Try again; if it keeps failing, an operator should check the service.`,
    );

  function signalFor(call: CallOptions): AbortSignal | undefined {
    const signals = [
      ...(call.signal ? [call.signal] : []),
      ...(timeoutMs !== undefined ? [AbortSignal.timeout(timeoutMs)] : []),
    ];
    return signals.length > 1 ? AbortSignal.any(signals) : signals[0];
  }

  /** Why a call that threw gave up: a timeout, the caller's cancel, or the network (a redirect included). */
  function gaveUp(signal: AbortSignal | undefined, fallback: string): Refusal {
    if (signal?.aborted) {
      const reason = signal.reason as { name?: unknown } | undefined;
      return reason?.name === "TimeoutError"
        ? unavailable(
            timeoutMs !== undefined
              ? `The open-connect service at ${origin} didn't answer within ${timeoutMs} ms.`
              : `The open-connect service at ${origin} didn't answer in time.`,
          )
        : unavailable("The call to the open-connect service was cancelled.");
    }
    return unavailable(fallback);
  }

  async function call(
    method: string,
    path: string,
    body: unknown,
    callOptions: CallOptions,
  ): Promise<unknown> {
    const signal = signalFor(callOptions);
    let response: Response;
    try {
      response = await fetchImpl(`${base}${path}`, {
        method,
        // The service never redirects; following one would send the service token elsewhere.
        redirect: "error",
        headers: {
          authorization: `Bearer ${options.token}`,
          accept: "application/json",
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        ...(signal ? { signal } : {}),
      });
    } catch {
      throw gaveUp(signal, `Couldn't reach the open-connect service at ${origin}.`);
    }
    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw gaveUp(signal, `The open-connect service at ${origin} answered ${response.status} without JSON.`);
    }
    if (response.ok) return parsed;
    const refusal = refusalFrom(parsed);
    if (refusal) throw refusal;
    if (response.status === 400 && isObject(parsed) && typeof parsed.message === "string") {
      throw new OpenConnectError("bad_request", parsed.message);
    }
    if (response.status === 401) {
      throw unavailable(`The open-connect service at ${origin} didn't accept this client's service token.`);
    }
    throw unavailable(`The open-connect service at ${origin} answered ${response.status}.`);
  }

  function shapeError(what: string): Refusal {
    return unavailable(`The open-connect service at ${origin} sent ${what} this client can't read.`);
  }

  return {
    /** Returns a token for one tool call, or throws a Refusal. */
    async token(
      request: Omit<TokenRequest, "caller" | "refusalLinks">,
      callOptions: CallOptions = {},
    ): Promise<TokenResult> {
      const body = await call(
        "POST",
        "/v1/token",
        {
          connection: request.connection,
          principal: request.principal,
          tool: request.tool,
          ...(request.repositories !== undefined ? { repositories: request.repositories } : {}),
          ...(request.permissions !== undefined ? { permissions: request.permissions } : {}),
        },
        callOptions,
      );
      if (!isObject(body) || typeof body.token !== "string" || !isObject(body.headers)) {
        throw shapeError("a token");
      }
      return {
        token: body.token,
        headers: body.headers as Record<string, string>,
        ...(typeof body.expiresAt === "number" ? { expiresAt: body.expiresAt } : {}),
        ...(typeof body.baseUrl === "string" ? { baseUrl: body.baseUrl } : {}),
        ...(isObject(body.metadata) ? { metadata: body.metadata } : {}),
      };
    },

    /** The tools this principal would get a token for now, among this caller's connections. */
    async listTools(principal: Principal, callOptions: CallOptions = {}): Promise<string[]> {
      const body = await call("POST", "/v1/tools/list", { principal }, callOptions);
      if (!isObject(body) || !Array.isArray(body.tools) || !body.tools.every((t) => typeof t === "string")) {
        throw shapeError("a tool list");
      }
      return body.tools as string[];
    },

    /** A single-use link that starts connecting this principal. Send it to that person privately. */
    async connectUrl(input: ConnectSessionInput, callOptions: CallOptions = {}): Promise<string> {
      const body = await call("POST", "/v1/connect-url", input, callOptions);
      if (!isObject(body) || typeof body.url !== "string") throw shapeError("a link");
      return body.url;
    },

    connections: {
      async list(
        filter: { principal?: Principal; connection?: string } = {},
        callOptions: CallOptions = {},
      ): Promise<ServiceConnectionInfo[]> {
        const query = new URLSearchParams();
        if (filter.principal) query.set("principal", principalKey(filter.principal));
        if (filter.connection !== undefined) query.set("connection", filter.connection);
        const body = await call(
          "GET",
          `/v1/connections${query.size ? `?${query}` : ""}`,
          undefined,
          callOptions,
        );
        if (!isObject(body) || !Array.isArray(body.connections)) throw shapeError("a connection list");
        return body.connections as ServiceConnectionInfo[];
      },
      /** Revokes at the provider where it can, then deletes the stored credential. */
      async revoke(
        connection: string,
        principal: Principal,
        callOptions: CallOptions = {},
      ): Promise<{ deleted: boolean; revokedAtProvider: boolean }> {
        const query = new URLSearchParams({ principal: principalKey(principal) });
        const body = await call(
          "DELETE",
          `/v1/connections/${encodeURIComponent(connection)}?${query}`,
          undefined,
          callOptions,
        );
        if (
          !isObject(body) ||
          typeof body.deleted !== "boolean" ||
          typeof body.revokedAtProvider !== "boolean"
        ) {
          throw shapeError("a revoke result");
        }
        return { deleted: body.deleted, revokedAtProvider: body.revokedAtProvider };
      },
    },
  };
}

export type OpenConnectClient = ReturnType<typeof createClient>;
