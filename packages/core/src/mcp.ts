import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  exchangeAuthorization,
  extractResourceMetadataUrl,
  refreshAuthorization,
  registerClient,
  startAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js";
import type {
  AuthorizationServerMetadata,
  OAuthClientInformationFull,
  OAuthProtectedResourceMetadata,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { checkResourceAllowed } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { type AuthMode, catalog, type ResolvedProvider } from "./catalog.js";
import { type Keyring, registrationAad } from "./crypto.js";
import { isRefusal, OpenConnectError, Refusal } from "./errors.js";
import {
  BlockedUrl,
  checkedFetch,
  DEV_ALLOWANCE,
  GuardedFetchError,
  type HostAllowance,
  hostOf,
  isLoopbackHost,
  NO_ALLOWANCE,
  pinnedFetch,
  unsafeUrl,
} from "./net.js";
import { ProviderCallError } from "./provider-http.js";
import { listMcpTools, MCP_TOOLS_MAX_BYTES } from "./remote-tools.js";
import type { Storage } from "./storage.js";
import type { ConnectionDefinition } from "./types.js";

export const MCP_MODES: ReadonlySet<AuthMode> = new Set(["MCP_OAUTH2", "MCP_OAUTH2_GENERIC"]);

/** Where an MCP credential came from. Not secret; kept in the credential's metadata so refresh finds it. */
export interface McpBinding {
  serverUrl: string;
  /** The RFC 8707 resource indicator the token is bound to. */
  resource: string;
  issuer: string;
  clientId: string;
  /** How the client authenticates at the token endpoint. */
  authMethod: string;
  /**
   * The client was registered ahead of time (the connection names it). Its secret is never copied
   * into a flow or a credential: each exchange and refresh reads the connection's current one.
   */
  preRegistered?: boolean;
}

/** The OAuth client open-connect uses with one authorization server. */
export interface McpClient {
  clientId: string;
  clientSecret?: string;
  authMethod: string;
  /** A dynamic registration (one that open-connect stored), not a client ID metadata document. */
  registered: boolean;
  /** Registered ahead of time: the connection names the client id (and secret, if it has one). */
  preRegistered?: boolean;
}

export interface McpServer {
  serverUrl: string;
  resource: string;
  issuer: string;
  metadata: AuthorizationServerMetadata;
  /** The scopes the protected-resource metadata lists, asked for when no tool names any. */
  scopesSupported?: string[];
  /** The server sends `iss` on its authorization responses (RFC 9207). */
  issParameter: boolean;
}

/** How an admin should shape a connector for an MCP server, from what probeMcp found. */
export type McpSuggestionKind = "dcr" | "pre_registered" | "key" | "no_auth" | "unsupported";

/** What probeMcp learned about an MCP server's sign-in. Nothing in it is secret, and nothing is stored. */
export interface McpProbe {
  url: string;
  /** The server turned down a request without a credential, or publishes protected-resource metadata. */
  authRequired: boolean;
  /** The HTTP status of the unauthenticated initialize request (0 when it failed before an answer). */
  status: number;
  /** The protected resource (RFC 9728) the metadata names. */
  resource?: string;
  /** Every authorization server the metadata lists; connect uses the first. */
  authorizationServers: string[];
  /** The first authorization server's issuer, once its metadata (RFC 8414 or OpenID) passed open-connect's checks. */
  issuer?: string;
  /** The authorization server offers dynamic client registration (a registration_endpoint, RFC 7591). */
  dynamicRegistration: boolean;
  /** The authorization server takes client ID metadata documents (client_id_metadata_document_supported). */
  clientIdMetadataDocuments: boolean;
  /** scopes_supported from the protected-resource metadata, else the authorization server's. */
  scopesSupported?: string[];
  suggestion: { kind: McpSuggestionKind; message: string };
  /** Why discovery stopped, when it did: the refusal connect would give. Never a URL or a secret. */
  problem?: string;
}

const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

/**
 * The MCP server's URL from the catalog: `mcp_server_url`, or else `proxy.base_url` joined with
 * `mcp_endpoint`, the way the catalog's MCP entries describe it.
 */
export function mcpServerUrl(provider: ResolvedProvider): string {
  if (provider.mcp_server_url) return provider.mcp_server_url;
  const base = provider.proxy?.base_url;
  if (!base) {
    throw new OpenConnectError(
      "config_error",
      `Provider "${provider.name}" names no MCP server URL. Set overrides.mcp_server_url on the connection.`,
    );
  }
  const endpoint = provider.mcp_endpoint ?? "/";
  return endpoint === "/" ? base : `${base.replace(/\/+$/, "")}${endpoint}`;
}

/** Reads an MCP credential's binding back from its metadata. */
export function mcpBinding(metadata: Record<string, unknown>): McpBinding | undefined {
  const value = metadata.mcp;
  if (!value || typeof value !== "object") return undefined;
  const b = value as Record<string, unknown>;
  const fields = ["serverUrl", "resource", "issuer", "clientId", "authMethod"] as const;
  return fields.every((field) => typeof b[field] === "string") ? (b as unknown as McpBinding) : undefined;
}

export function sameUrl(a: string, b: string): boolean {
  try {
    return new URL(a).href.replace(/\/$/, "") === new URL(b).href.replace(/\/$/, "");
  } catch {
    return false;
  }
}

/** Whether an MCP credential was made for the server URL the connection names now. */
export function mcpServerMatches(binding: McpBinding, provider: ResolvedProvider): boolean {
  return sameUrl(binding.serverUrl, mcpServerUrl(provider));
}

/**
 * The largest MCP auth response open-connect reads, after decompression. Our choice, not a published limit:
 * protected-resource and authorization-server metadata, registrations and token responses are JSON of a few
 * KB, so 1 MiB leaves ample room while a compressed bomb can't fill memory.
 */
export const MCP_MAX_BYTES = 1024 * 1024;

/** Discovery, registration and the token calls for MCP connections, through the MCP SDK's client auth. */
export function createMcp(deps: {
  /** An injected fetch; without one, calls are pinned to the checked address. */
  fetch: typeof fetch | undefined;
  keyring: Keyring;
  storage: Storage;
  now: () => number;
  callbackUrl: string;
  /**
   * Dev mode for a loopback MCP server URL: its authorization server may be local and use http. Set it
   * only when every MCP server URL comes from code-defined config. A URL supplied at runtime (an admin's
   * settings, a database row) must never get dev mode, since a stored loopback URL would turn the guard off.
   */
  loopbackDevMode: boolean;
  /** Hosts the operator lets through outside dev mode (the engine's allowHosts). */
  allowance?: HostAllowance;
}) {
  const { keyring, storage, callbackUrl } = deps;
  const allowance = deps.allowance ?? NO_ALLOWANCE;

  // Without an injected fetch, calls go through the pinned fetch, so the address checked is the address
  // connected to. An injected fetch (tests, custom transports) gets the same rules with a lookup before each hop.
  const strictFetch = deps.fetch
    ? checkedFetch(deps.fetch, allowance, true, MCP_MAX_BYTES)
    : pinnedFetch(allowance, MCP_MAX_BYTES);
  const devFetch = deps.fetch
    ? checkedFetch(deps.fetch, DEV_ALLOWANCE, false, MCP_MAX_BYTES)
    : pinnedFetch(DEV_ALLOWANCE, MCP_MAX_BYTES);
  // The same rules with a larger body cap, for tools/list.
  const strictToolsFetch = deps.fetch
    ? checkedFetch(deps.fetch, allowance, true, MCP_TOOLS_MAX_BYTES)
    : pinnedFetch(allowance, MCP_TOOLS_MAX_BYTES);
  const devToolsFetch = deps.fetch
    ? checkedFetch(deps.fetch, DEV_ALLOWANCE, false, MCP_TOOLS_MAX_BYTES)
    : pinnedFetch(DEV_ALLOWANCE, MCP_TOOLS_MAX_BYTES);

  /** Dev mode: allowed by the caller, and the configured MCP server is on loopback. */
  function devMode(provider: ResolvedProvider): boolean {
    if (!deps.loopbackDevMode) return false;
    try {
      return isLoopbackHost(hostOf(new URL(mcpServerUrl(provider))));
    } catch {
      return false;
    }
  }

  function allowanceFor(provider: ResolvedProvider): HostAllowance {
    return devMode(provider) ? DEV_ALLOWANCE : allowance;
  }

  /** An OAuth error sent with a 2xx, made the 400 it should have been: the SDK reads an error from a failure only. */
  async function asOAuthError(response: Response): Promise<Response> {
    if (!/\bjson\b/i.test(response.headers.get("content-type") ?? "")) return response;
    const text = await response.text();
    const { status, headers } = response;
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return new Response(text || null, { status, headers });
    }
    const { error, access_token } = (body ?? {}) as Record<string, unknown>;
    const failed = typeof error === "string" && error !== "" && !access_token;
    return new Response(text, { status: failed ? 400 : status, headers });
  }

  /**
   * Runs SDK calls through the guarded fetch: the provider timeout, the host rules on every URL the SDK
   * fetches, and only same-origin redirects, since a request can carry a code, a verifier, a refresh token
   * or a client secret. A failure keeps only the HTTP status and the OAuth error code.
   */
  async function call<T>(provider: ResolvedProvider, fn: (fetchFn: typeof fetch) => Promise<T>): Promise<T> {
    const guardedFetch = devMode(provider) ? devFetch : strictFetch;
    let status = 0;
    const fetchFn: typeof fetch = async (input, init) => {
      status = 0;
      try {
        // The SDK asks for manual redirects so it can follow them; the guarded fetch follows them instead.
        const response = await guardedFetch(input, { ...init, redirect: "follow" });
        status = response.status;
        return response.ok && init?.method === "POST" ? await asOAuthError(response) : response;
      } catch (error) {
        // Not a TypeError: the SDK takes one for a CORS refusal and goes on as if nothing were published.
        if (!(error instanceof BlockedUrl)) throw new ProviderCallError(0, undefined);
        throw new BlockedUrl(
          error.reason,
          error.reason.startsWith("redirected")
            ? `${provider.display_name} ${error.reason}.`
            : `${provider.display_name} sent open-connect to an address it won't call: one that ${error.reason}.`,
        );
      }
    };
    try {
      return await fn(fetchFn);
    } catch (error) {
      if (isRefusal(error) || error instanceof ProviderCallError) throw error;
      const code = (error as { errorCode?: unknown } | null)?.errorCode;
      throw new ProviderCallError(
        // An answer cut off before its end, or by the timeout, is no answer.
        error instanceof GuardedFetchError || (error as Error | null)?.name === "TimeoutError" ? 0 : status,
        typeof code === "string" && ERROR_CODE.test(code) ? code : undefined,
      );
    }
  }

  function refuse(provider: ResolvedProvider, what: string, cause?: unknown): Refusal {
    if (isRefusal(cause)) return cause;
    const status = cause instanceof ProviderCallError ? cause : undefined;
    return new Refusal("provider_error", `${provider.display_name} ${what}`, {
      ...(status ? { providerStatus: status.status } : {}),
      ...(status?.errorCode ? { providerError: status.errorCode } : {}),
    });
  }

  /** Refuses a URL that fails the host rules; the message names the check, never the URL. */
  function requireSecure(provider: ResolvedProvider, url: string, what: string): void {
    const why = unsafeUrl(url, allowanceFor(provider));
    if (why) {
      throw refuse(
        provider,
        `gave ${what} that ${why}. open-connect only signs in over https, and never to an internal address.`,
      );
    }
  }

  /** Authorization server metadata (RFC 8414), checked for the issuer, PKCE S256 and https endpoints. */
  async function serverMetadata(
    provider: ResolvedProvider,
    issuer: string,
  ): Promise<AuthorizationServerMetadata> {
    requireSecure(provider, issuer, "an authorization server URL");
    let metadata: AuthorizationServerMetadata | undefined;
    try {
      metadata = await call(provider, (fetchFn) => discoverAuthorizationServerMetadata(issuer, { fetchFn }));
    } catch (error) {
      throw refuse(provider, "didn't answer with authorization server metadata. Try again.", error);
    }
    if (!metadata) {
      throw refuse(provider, "publishes no authorization server metadata, so open-connect can't sign in.");
    }
    if (!sameUrl(metadata.issuer, issuer)) {
      throw refuse(
        provider,
        "published authorization server metadata whose issuer isn't the URL it was found at. They must match (RFC 8414).",
      );
    }
    if (!metadata.response_types_supported.includes("code")) {
      throw refuse(
        provider,
        "doesn't list the authorization code response type, so open-connect can't sign in there.",
      );
    }
    // MCP requires PKCE with S256; a server that doesn't list it may not check the verifier at all.
    if (!metadata.code_challenge_methods_supported?.includes("S256")) {
      throw refuse(
        provider,
        `doesn't list PKCE with S256, which MCP requires, so open-connect won't sign in there.`,
      );
    }
    requireSecure(provider, metadata.authorization_endpoint, "an authorization endpoint");
    requireSecure(provider, metadata.token_endpoint, "a token endpoint");
    if (metadata.registration_endpoint)
      requireSecure(provider, metadata.registration_endpoint, "a registration endpoint");
    return metadata;
  }

  /** Protected-resource metadata (RFC 9728): from the WWW-Authenticate hint when there is one, else the well-known URLs. */
  async function resourceMetadata(
    provider: ResolvedProvider,
    serverUrl: string,
    hint?: URL,
  ): Promise<OAuthProtectedResourceMetadata> {
    // RFC 9728 §5 lets the hint name any origin; it must pass the same host rules as every other URL.
    if (hint) requireSecure(provider, hint.href, "a protected-resource metadata URL");
    let resource: OAuthProtectedResourceMetadata;
    try {
      resource = await call(provider, (fetchFn) =>
        discoverOAuthProtectedResourceMetadata(
          serverUrl,
          hint ? { resourceMetadataUrl: hint } : undefined,
          fetchFn,
        ),
      );
    } catch (error) {
      throw refuse(
        provider,
        "didn't publish OAuth protected-resource metadata (RFC 9728) for the MCP server URL, so open-connect can't find where to sign in. Check the MCP server URL.",
        error,
      );
    }
    let allowed = false;
    try {
      allowed = checkResourceAllowed({ requestedResource: serverUrl, configuredResource: resource.resource });
    } catch {
      // An unparsable resource is refused below.
    }
    if (!allowed) {
      throw refuse(provider, "names a protected resource that doesn't cover the MCP server URL.");
    }
    return resource;
  }

  /**
   * An unauthenticated MCP initialize POST: its status, and on a 401 the WWW-Authenticate
   * `resource_metadata` hint (RFC 9728 §5.1), which the MCP auth spec says clients should use. Probe and
   * connect both start here. Through the guarded fetch; throws a Refusal when the server can't be reached.
   */
  async function initialize(
    provider: ResolvedProvider,
    url: string,
  ): Promise<{ status: number; hint?: URL }> {
    let status = 0;
    let hint: URL | undefined;
    await call(provider, async (fetchFn) => {
      const response = await fetchFn(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: LATEST_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: "open-connect", version: "probe" },
          },
        }),
      });
      status = response.status;
      if (response.status === 401) hint = extractResourceMetadataUrl(response);
      await response.body?.cancel().catch(() => undefined);
    }).catch((error: unknown) => {
      throw refuse(provider, "didn't answer an MCP initialize request.", error);
    });
    return { status, ...(hint ? { hint } : {}) };
  }

  /** Protected-resource metadata (RFC 9728) for the MCP server, then its authorization server's metadata. */
  async function discover(provider: ResolvedProvider): Promise<McpServer> {
    const serverUrl = mcpServerUrl(provider);
    requireSecure(provider, serverUrl, "an MCP server URL");
    // A server that can't be reached gives no hint; the well-known URLs then say why discovery fails.
    const { hint } = await initialize(provider, serverUrl).catch(() => ({ hint: undefined }));
    const resource = await resourceMetadata(provider, serverUrl, hint);
    const authorizationServer = resource.authorization_servers?.[0];
    if (!authorizationServer) throw refuse(provider, "names no authorization server for the MCP server URL.");
    const metadata = await serverMetadata(provider, authorizationServer);
    return {
      serverUrl,
      resource: resource.resource,
      issuer: metadata.issuer,
      metadata,
      ...(resource.scopes_supported ? { scopesSupported: resource.scopes_supported } : {}),
      issParameter:
        (metadata as Record<string, unknown>).authorization_response_iss_parameter_supported === true,
    };
  }

  /**
   * What an MCP server needs to sign in, for an admin deciding how to set up a connector: an
   * unauthenticated initialize, its WWW-Authenticate hint, the protected-resource metadata, then the
   * first authorization server's metadata, each through the guarded fetch and checked the way connect
   * checks them. A server that answers initialize openly may still ask for sign-in later, so one is
   * called `no_auth` only when it publishes no sign-in metadata and lists its tools to anyone.
   * Nothing is registered or stored.
   */
  async function probe(url: string): Promise<McpProbe> {
    const provider = catalog.get("mcp-generic", {
      overrides: { display_name: "The MCP server", mcp_server_url: url, proxy: { base_url: url } },
    });
    requireSecure(provider, url, "an MCP server URL");
    const result: McpProbe = {
      url,
      authRequired: false,
      status: 0,
      authorizationServers: [],
      dynamicRegistration: false,
      clientIdMetadataDocuments: false,
      suggestion: { kind: "unsupported", message: "" },
    };
    let hint: URL | undefined;
    try {
      ({ status: result.status, hint } = await initialize(provider, url));
    } catch (error) {
      result.problem = refuse(provider, "didn't answer an MCP initialize request.", error).message;
      result.suggestion = {
        kind: "unsupported",
        message:
          "open-connect couldn't reach the server. Check the URL and that it serves MCP over streamable HTTP.",
      };
      return result;
    }
    const open = result.status >= 200 && result.status < 300;
    // What the server does with a tools/list that carries no credential.
    let listing: "listed" | "refused" | "failed" | undefined;
    if (open) {
      listing = await listTools(provider, {}).then(
        () => "listed" as const,
        (error: unknown) => {
          const status = isRefusal(error) ? error.providerStatus : undefined;
          return status === 401 || status === 403 ? "refused" : "failed";
        },
      );
    }
    const turnedDown = result.status === 401 || result.status === 403 || listing === "refused";
    result.authRequired = turnedDown;
    const anonymous = 'mcpAuth: { type: "none" }';
    let published = false;
    try {
      const resource = await resourceMetadata(provider, url, hint);
      published = true;
      result.authRequired = true;
      result.resource = resource.resource;
      result.authorizationServers = [...(resource.authorization_servers ?? [])];
      if (resource.scopes_supported) result.scopesSupported = [...resource.scopes_supported];
      const first = result.authorizationServers[0];
      if (!first) throw refuse(provider, "names no authorization server for the MCP server URL.");
      const metadata = await serverMetadata(provider, first);
      result.issuer = metadata.issuer;
      result.dynamicRegistration = typeof metadata.registration_endpoint === "string";
      result.clientIdMetadataDocuments = metadata.client_id_metadata_document_supported === true;
      if (!result.scopesSupported && metadata.scopes_supported) {
        result.scopesSupported = [...metadata.scopes_supported];
      }
    } catch (error) {
      if (!isRefusal(error)) throw error;
      const status = error.providerStatus ?? 0;
      // An answer, but no metadata in it (a 404, a web page), and no hint that there should be some.
      if (!published && !hint && status >= 200 && status < 500) {
        if (listing === "listed") {
          result.suggestion = {
            kind: "no_auth",
            message: `The server lists its tools without sign-in and publishes no OAuth metadata: save it with ${anonymous}. A tool may still ask for a key when it runs.`,
          };
          return result;
        }
        if (turnedDown) {
          result.suggestion = {
            kind: "key",
            message:
              'The server wants a credential and publishes no OAuth metadata. If it takes an API key, save it with mcpAuth: { type: "key" }, which sends "Authorization: Bearer <key>"; name other headers in mcpAuth.headers, as the server\'s own docs do.',
          };
          return result;
        }
      }
      result.problem = error.message;
      result.suggestion = {
        kind: "unsupported",
        message: open
          ? `The server answers without sign-in, but open-connect couldn't tell whether its tools need one (see problem). Try again, or save it with ${anonymous} if its own docs say it needs none.`
          : result.authRequired
            ? "The server needs sign-in, but its OAuth metadata doesn't pass the checks connect makes (see problem), so a connector for it would fail to connect."
            : `The server answered ${result.status} and publishes no OAuth metadata open-connect can use (see problem).`,
      };
      return result;
    }
    result.suggestion = result.dynamicRegistration
      ? {
          kind: "dcr",
          message:
            "Use dynamic client registration: leave clientId, clientSecret and authorizationServer out, and open-connect registers itself on first connect.",
        }
      : {
          kind: "pre_registered",
          message: `The server offers no dynamic client registration. Register an OAuth client with it ahead of time (redirect URL: ${callbackUrl}) and set clientId, clientSecret if it has one, and authorizationServer: ${result.issuer}.${result.clientIdMetadataDocuments ? " It also takes client ID metadata documents, which only a connection in code can use (clientMetadataUrl)." : ""}`,
        };
    if (listing === "listed") {
      result.suggestion.message += ` The server also lists its tools without sign-in; ${anonymous} is enough if the tools you need run that way.`;
    }
    return result;
  }

  function chooseAuthMethod(metadata: AuthorizationServerMetadata): string {
    const supported = metadata.token_endpoint_auth_methods_supported;
    // RFC 8414 §2: when the server lists none, client_secret_basic is the default.
    if (!supported || supported.includes("client_secret_basic")) return "client_secret_basic";
    if (supported.includes("client_secret_post")) return "client_secret_post";
    return "none";
  }

  function fromRegistration(info: OAuthClientInformationFull): McpClient {
    return {
      clientId: info.client_id,
      authMethod: info.token_endpoint_auth_method ?? (info.client_secret ? "client_secret_basic" : "none"),
      registered: true,
      ...(info.client_secret ? { clientSecret: info.client_secret } : {}),
    };
  }

  /** A stored registration is reused while it still names our callback and its secret hasn't expired (RFC 7591 §3.2.1). */
  function usable(info: OAuthClientInformationFull, clientId: string): boolean {
    const expiresAt = info.client_secret_expires_at;
    return (
      info.client_id === clientId &&
      info.redirect_uris.includes(callbackUrl) &&
      !(expiresAt !== undefined && expiresAt > 0 && expiresAt * 1000 <= deps.now())
    );
  }

  /**
   * The client for (connection, issuer): a client ID metadata document when the connection names one
   * and the server takes it, else the stored registration, else a new dynamic registration.
   */
  async function client(
    connection: string,
    def: ConnectionDefinition,
    provider: ResolvedProvider,
    server: McpServer,
  ): Promise<McpClient> {
    // A client registered ahead of time: the connection names it, so nothing is registered. Its
    // secret stays in the connection: exchange and refresh are handed the current one.
    if (def.clientId !== undefined) {
      if (def.authorizationServer !== undefined && !sameUrl(def.authorizationServer, server.issuer)) {
        throw refuse(
          provider,
          "names an authorization server other than the one this connection's client is registered with, so open-connect won't sign in there. Check the MCP server URL, or authorizationServer.",
        );
      }
      return {
        clientId: def.clientId,
        authMethod: def.clientSecret ? chooseAuthMethod(server.metadata) : "none",
        registered: false,
        preRegistered: true,
      };
    }
    if (provider.client_registration === "static") {
      throw new OpenConnectError(
        "config_error",
        `Provider "${provider.name}" needs an OAuth client registered ahead of time: set clientId (and clientSecret, if it has one) on the connection.`,
      );
    }
    if (def.clientMetadataUrl && server.metadata.client_id_metadata_document_supported === true) {
      return { clientId: def.clientMetadataUrl, authMethod: "none", registered: false };
    }
    const aad = registrationAad(connection, server.issuer);
    const row = await storage.getRegistration(connection, server.issuer);
    if (row?.secret) {
      let info: OAuthClientInformationFull | undefined;
      try {
        info = JSON.parse(keyring.open(row.secret, aad)) as OAuthClientInformationFull;
        if (typeof info?.client_id !== "string" || !Array.isArray(info.redirect_uris)) info = undefined;
      } catch {
        info = undefined;
      }
      if (!info) {
        await storage.deleteRegistration(connection, server.issuer, row.clientId);
        throw refuse(
          provider,
          "client registration stored by open-connect couldn't be read, so it was removed. Connect again to register anew.",
        );
      }
      if (usable(info, row.clientId)) return fromRegistration(info);
    }
    const endpoint = server.metadata.registration_endpoint;
    if (!endpoint) {
      throw refuse(
        provider,
        `offers no dynamic client registration${def.clientMetadataUrl ? " and doesn't take client ID metadata documents" : ". Set clientMetadataUrl on the connection if it takes client ID metadata documents"}.`,
      );
    }
    let info: OAuthClientInformationFull;
    try {
      // No scope: a registration limited to the first connect's scopes could block later connects that need more.
      info = await call(provider, (fetchFn) =>
        registerClient(server.issuer, {
          metadata: server.metadata,
          clientMetadata: {
            client_name: "open-connect",
            redirect_uris: [callbackUrl],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: chooseAuthMethod(server.metadata),
          },
          fetchFn,
        }),
      );
    } catch (error) {
      throw refuse(provider, "refused to register open-connect as an OAuth client. Try again.", error);
    }
    await storage.saveRegistration({
      connection,
      issuer: server.issuer,
      clientId: info.client_id,
      secret: keyring.seal(JSON.stringify(info), aad),
      createdAt: deps.now(),
    });
    return fromRegistration(info);
  }

  /**
   * The auth method for a token call. A client registered ahead of time uses the secret its
   * connection holds now: none when it was removed, one the server takes when it was added.
   */
  function authMethodFor(
    binding: McpBinding,
    metadata: AuthorizationServerMetadata,
    clientSecret: string | undefined,
  ): string {
    if (binding.preRegistered !== true) return binding.authMethod;
    if (!clientSecret) return "none";
    return binding.authMethod === "none" ? chooseAuthMethod(metadata) : binding.authMethod;
  }

  function clientInformation(clientId: string, authMethod: string, clientSecret?: string) {
    const info: OAuthClientInformationFull = {
      client_id: clientId,
      redirect_uris: [callbackUrl],
      token_endpoint_auth_method: authMethod,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
    };
    return info;
  }

  /** The authorize URL, with PKCE S256 and the resource indicator. */
  async function authorize(
    provider: ResolvedProvider,
    server: McpServer,
    mcpClient: McpClient,
    scopes: string[],
    state: string,
  ): Promise<{ url: string; verifier: string }> {
    try {
      const { authorizationUrl, codeVerifier } = await startAuthorization(server.issuer, {
        metadata: server.metadata,
        clientInformation: clientInformation(
          mcpClient.clientId,
          mcpClient.authMethod,
          mcpClient.clientSecret,
        ),
        redirectUrl: callbackUrl,
        state,
        resource: server.resource,
        ...(scopes.length > 0 ? { scope: scopes.join(" ") } : {}),
      });
      return { url: authorizationUrl.toString(), verifier: codeVerifier };
    } catch {
      throw refuse(provider, "couldn't be asked for authorization with what its metadata lists.");
    }
  }

  /** Exchanges a code. Throws ProviderCallError when the server refuses. */
  async function exchange(
    provider: ResolvedProvider,
    binding: McpBinding,
    clientSecret: string | undefined,
    code: string,
    verifier: string,
  ): Promise<OAuthTokens> {
    const metadata = await serverMetadata(provider, binding.issuer);
    return call(provider, (fetchFn) =>
      exchangeAuthorization(binding.issuer, {
        metadata,
        clientInformation: clientInformation(
          binding.clientId,
          authMethodFor(binding, metadata, clientSecret),
          clientSecret,
        ),
        authorizationCode: code,
        codeVerifier: verifier,
        redirectUri: callbackUrl,
        resource: binding.resource,
        fetchFn,
      }),
    );
  }

  /** Refreshes a token. Throws ProviderCallError when the server refuses. */
  async function refresh(
    provider: ResolvedProvider,
    binding: McpBinding,
    clientSecret: string | undefined,
    refreshToken: string,
  ): Promise<OAuthTokens> {
    const metadata = await serverMetadata(provider, binding.issuer);
    return call(provider, (fetchFn) =>
      refreshAuthorization(binding.issuer, {
        metadata,
        clientInformation: clientInformation(
          binding.clientId,
          authMethodFor(binding, metadata, clientSecret),
          clientSecret,
        ),
        refreshToken,
        resource: binding.resource,
        fetchFn,
      }),
    );
  }

  /** The MCP server's tools, asked with the credential's headers (which go to the server URL only). */
  async function listTools(
    provider: ResolvedProvider,
    headers: Record<string, string>,
    maxPages?: number,
    signal?: AbortSignal,
  ) {
    const serverUrl = mcpServerUrl(provider);
    requireSecure(provider, serverUrl, "an MCP server URL");
    const guarded = devMode(provider) ? devToolsFetch : strictToolsFetch;
    const fetchFn: typeof fetch = signal ? (input, init) => guarded(input, { ...init, signal }) : guarded;
    return listMcpTools(fetchFn, serverUrl, headers, maxPages);
  }

  return { discover, probe, client, authorize, exchange, refresh, listTools };
}
