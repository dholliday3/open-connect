import {
  type AvailableConnector,
  type ConnectionInfo,
  type ConnectorInfo,
  type ConnectorInput,
  type ConnectorPolicy,
  type ConnectSessionInput,
  type McpProbe,
  OpenConnectError,
  type PolicyTool,
  type Principal,
  type ProviderInfo,
  type ProviderToolSources,
  principalKey,
  Refusal,
  type RefusalCode,
  type RefusalDetails,
  type RemoteToolList,
  type TokenRequest,
  type TokenResult,
} from "@dholliday3/open-connect-core";

/**
 * Our choice: 2 minutes. A token() call can wait for another caller's refresh of the same credential
 * (one 30-second provider call, or the Postgres storage's 60-second default lease if its holder died)
 * and then make one provider call of its own (30 seconds). A refresh of several calls can take longer.
 */
export const DEFAULT_TIMEOUT_MS = 120_000;

export interface ClientOptions {
  /** The service's URL, for example `https://connect.internal.example.com`. */
  url: string;
  /** This caller's service token. */
  token: string;
  /** Replaces global fetch. */
  fetch?: typeof fetch;
  /**
   * Gives up on a call after this many milliseconds, as an `unavailable` refusal. Default
   * DEFAULT_TIMEOUT_MS (2 minutes); 0 means no timeout.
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

/** The admin read found no connector of that name; get() turns it into null. */
class NotFound extends Error {}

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
  const asked = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!(Number.isFinite(asked) && asked >= 0)) {
    throw new OpenConnectError(
      "config_error",
      "timeoutMs must be a number of milliseconds, or 0 for no timeout.",
    );
  }
  const timeoutMs = asked === 0 ? undefined : asked;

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
    if (response.status === 409 && isObject(parsed) && parsed.error === "conflict") {
      throw new OpenConnectError(
        "conflict",
        typeof parsed.message === "string"
          ? parsed.message
          : "The connectors changed since this edit was loaded.",
      );
    }
    // Only the connector and provider reads' own codes: any other 404 (a wrong URL, an older server) is no answer.
    if (
      response.status === 404 &&
      isObject(parsed) &&
      (parsed.error === "connector_not_found" || parsed.error === "provider_not_found")
    ) {
      throw new NotFound();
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
      request: Omit<TokenRequest, "caller" | "refusalLinks" | "toolFilterEnforced" | "alsoFor">,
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
          ...(request.remoteTool !== undefined ? { remoteTool: request.remoteTool } : {}),
          ...(request.request !== undefined ? { request: request.request } : {}),
          ...(request.rejectedToken !== undefined ? { rejectedToken: request.rejectedToken } : {}),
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

    /**
     * The provider catalog and the tool sources known for each provider (docs/self-serve.md, "Tool
     * sources"). Needs `manageConnectors` on this caller and an actor holding open-connect:admin.
     */
    providers: {
      async list(
        actor: Principal,
        callOptions: CallOptions = {},
      ): Promise<{ snapshot: ProviderToolSources["snapshot"]; providers: ProviderInfo[] }> {
        const query = new URLSearchParams({ actor: principalKey(actor) });
        const body = await call("GET", `/v1/providers?${query}`, undefined, callOptions);
        if (!isObject(body) || !isObject(body.snapshot) || !Array.isArray(body.providers)) {
          throw shapeError("a provider list");
        }
        return body as unknown as { snapshot: ProviderToolSources["snapshot"]; providers: ProviderInfo[] };
      },
      /** A provider's candidate tool sources, best first; null for a provider the catalog lacks. */
      async toolSources(
        name: string,
        actor: Principal,
        callOptions: CallOptions = {},
      ): Promise<ProviderToolSources | null> {
        const query = new URLSearchParams({ actor: principalKey(actor) });
        try {
          const body = await call(
            "GET",
            `/v1/providers/${encodeURIComponent(name)}/tool-sources?${query}`,
            undefined,
            callOptions,
          );
          if (!isObject(body) || typeof body.provider !== "string" || !Array.isArray(body.toolSources)) {
            throw shapeError("a provider's tool sources");
          }
          return body as unknown as ProviderToolSources;
        } catch (error) {
          if (error instanceof NotFound) return null;
          throw error;
        }
      },
    },

    /**
     * Self-serve connectors (docs/self-serve.md). The admin calls need `manageConnectors` on this
     * caller and name the person acting, who must hold open-connect:admin (or own the personal
     * connector). `available` and `policy` need `connectors`.
     */
    connectors: {
      async list(
        actor: Principal,
        callOptions: CallOptions = {},
      ): Promise<{ revision: number; connectors: ConnectorInfo[] }> {
        const query = new URLSearchParams({ actor: principalKey(actor) });
        const body = await call("GET", `/v1/connectors?${query}`, undefined, callOptions);
        if (!isObject(body) || typeof body.revision !== "number" || !Array.isArray(body.connectors)) {
          throw shapeError("a connector list");
        }
        return { revision: body.revision, connectors: body.connectors as ConnectorInfo[] };
      },
      /** The connector, or null when there is none of that name. */
      async get(
        slug: string,
        actor: Principal,
        callOptions: CallOptions = {},
      ): Promise<ConnectorInfo | null> {
        const query = new URLSearchParams({ actor: principalKey(actor) });
        try {
          const body = await call(
            "GET",
            `/v1/connectors/${encodeURIComponent(slug)}?${query}`,
            undefined,
            callOptions,
          );
          if (!isObject(body) || !isObject(body.connector)) throw shapeError("a connector");
          return body.connector as unknown as ConnectorInfo;
        } catch (error) {
          if (error instanceof NotFound) return null;
          throw error;
        }
      },
      /** Creates or replaces a connector. A clientSecret or privateKey left out keeps the stored one. */
      async save(
        connector: ConnectorInput,
        actor: Principal,
        saveOptions: { expectedRevision?: number } & CallOptions = {},
      ): Promise<{ revision: number; connector: ConnectorInfo }> {
        const { expectedRevision, ...callOptions } = saveOptions;
        const body = await call(
          "PUT",
          `/v1/connectors/${encodeURIComponent(connector.slug)}`,
          { actor, connector, ...(expectedRevision !== undefined ? { expectedRevision } : {}) },
          callOptions,
        );
        if (!isObject(body) || typeof body.revision !== "number" || !isObject(body.connector)) {
          throw shapeError("a saved connector");
        }
        return { revision: body.revision, connector: body.connector as unknown as ConnectorInfo };
      },
      /** Deletes the connector and every credential stored for it. */
      async delete(
        slug: string,
        actor: Principal,
        callOptions: CallOptions = {},
      ): Promise<{ deleted: boolean; credentialsDeleted: number }> {
        const query = new URLSearchParams({ actor: principalKey(actor) });
        const body = await call(
          "DELETE",
          `/v1/connectors/${encodeURIComponent(slug)}?${query}`,
          undefined,
          callOptions,
        );
        if (
          !isObject(body) ||
          typeof body.deleted !== "boolean" ||
          typeof body.credentialsDeleted !== "number"
        ) {
          throw shapeError("a delete result");
        }
        return { deleted: body.deleted, credentialsDeleted: body.credentialsDeleted };
      },
      /** The connectors this principal may use, each with where the principal stands with it. */
      async available(principal: Principal, callOptions: CallOptions = {}): Promise<AvailableConnector[]> {
        const body = await call("POST", "/v1/connectors/available", { principal }, callOptions);
        if (!isObject(body) || !Array.isArray(body.connectors)) throw shapeError("a connector list");
        return body.connectors as AvailableConnector[];
      },
      /**
       * What an MCP server's sign-in needs, for an admin filling in a connector: whether it asks for
       * auth, its authorization server, whether it takes dynamic client registration, and a
       * suggested connector shape. Stores nothing. Refused (not_granted) unless the actor is an
       * admin, or allowUserConnectors is on and the probe is for a personal connector.
       */
      async probe(
        url: string,
        actor: Principal,
        probeOptions: { ownerScope?: "org" | "user" } & CallOptions = {},
      ): Promise<McpProbe> {
        const { ownerScope, ...callOptions } = probeOptions;
        const body = await call(
          "POST",
          "/v1/connectors/probe",
          { url, actor, ...(ownerScope !== undefined ? { ownerScope } : {}) },
          callOptions,
        );
        if (
          !isObject(body) ||
          typeof body.authRequired !== "boolean" ||
          !Array.isArray(body.authorizationServers) ||
          !isObject(body.suggestion)
        ) {
          throw shapeError("a probe result");
        }
        return body as unknown as McpProbe;
      },
      /**
       * The tools the connector's server offers (MCP tools/list, or an OpenAPI spec's operations),
       * each marked usable and allowed by the tool filter. The token stays in the service. Refused
       * (not_granted) unless the principal may use the connector, the same as for none of that name.
       */
      async tools(
        slug: string,
        principal: Principal,
        callOptions: CallOptions = {},
      ): Promise<RemoteToolList> {
        const body = await call(
          "POST",
          `/v1/connectors/${encodeURIComponent(slug)}/tools`,
          { principal },
          callOptions,
        );
        if (
          !isObject(body) ||
          typeof body.slug !== "string" ||
          !Array.isArray(body.tools) ||
          !Array.isArray(body.missing) ||
          typeof body.truncated !== "boolean"
        ) {
          throw shapeError("a remote tool list");
        }
        return body as unknown as RemoteToolList;
      },
      /**
       * What to enforce for one remote tool: approval, DM-only and whether it may be offered. Say
       * `readOnly: true` of a tool marked so; any other counts as one that may write. Refused (not_granted) unless
       * the principal may use the connector, the same as for none of that name.
       */
      async policy(
        slug: string,
        principal: Principal,
        tool?: Pick<PolicyTool, "name" | "readOnly">,
        callOptions: CallOptions = {},
      ): Promise<ConnectorPolicy> {
        if (tool !== undefined && typeof tool?.name !== "string") {
          throw new OpenConnectError("bad_request", "The tool must be { name, readOnly? }.");
        }
        const query = new URLSearchParams({
          principal: principalKey(principal),
          ...(tool !== undefined ? { remoteTool: tool.name, readOnly: String(tool.readOnly === true) } : {}),
        });
        const body = await call(
          "GET",
          `/v1/connectors/${encodeURIComponent(slug)}/policy?${query}`,
          undefined,
          callOptions,
        );
        if (
          !isObject(body) ||
          typeof body.approval !== "string" ||
          typeof body.dmOnly !== "boolean" ||
          typeof body.allowed !== "boolean"
        ) {
          throw shapeError("a connector policy");
        }
        const { approval, dmOnly, allowed } = body;
        // A service of another version can have a mode this one doesn't know.
        return {
          approval: approval === "never" || approval === "once" ? approval : "always",
          dmOnly,
          allowed,
        };
      },
    },
  };
}

export type OpenConnectClient = ReturnType<typeof createClient>;
