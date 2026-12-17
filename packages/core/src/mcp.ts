import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  exchangeAuthorization,
  refreshAuthorization,
  registerClient,
  startAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js";
import type {
  AuthorizationServerMetadata,
  OAuthClientInformationFull,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { checkResourceAllowed } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import type { AuthMode, ResolvedProvider } from "./catalog.js";
import { type Keyring, registrationAad } from "./crypto.js";
import { OpenConnectError, Refusal } from "./errors.js";
import { PROVIDER_TIMEOUT_MS, ProviderCallError } from "./provider-http.js";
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
}

/** The OAuth client open-connect uses with one authorization server. */
export interface McpClient {
  clientId: string;
  clientSecret?: string;
  authMethod: string;
  /** A dynamic registration (one that open-connect stored), not a client ID metadata document. */
  registered: boolean;
}

export interface McpServer {
  serverUrl: string;
  resource: string;
  issuer: string;
  metadata: AuthorizationServerMetadata;
  /** The scopes the protected-resource metadata lists, asked for when no tool names any. */
  scopesSupported?: string[];
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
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

function sameUrl(a: string, b: string): boolean {
  try {
    return new URL(a).href.replace(/\/$/, "") === new URL(b).href.replace(/\/$/, "");
  } catch {
    return false;
  }
}

function secure(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || (parsed.protocol === "http:" && LOOPBACK.has(parsed.hostname));
  } catch {
    return false;
  }
}

/** Discovery, registration and the token calls for MCP connections, through the MCP SDK's client auth. */
export function createMcp(deps: {
  fetch: typeof fetch;
  keyring: Keyring;
  storage: Storage;
  now: () => number;
  callbackUrl: string;
}) {
  const { keyring, storage, callbackUrl } = deps;

  /** Runs SDK calls with the provider timeout; a failure keeps only the HTTP status and the OAuth error code. */
  async function call<T>(fn: (fetchFn: typeof fetch) => Promise<T>): Promise<T> {
    let status = 0;
    const fetchFn: typeof fetch = async (url, init) => {
      const response = await deps.fetch(url, { ...init, signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS) });
      status = response.status;
      return response;
    };
    try {
      return await fn(fetchFn);
    } catch (error) {
      const code = (error as { errorCode?: unknown } | null)?.errorCode;
      throw new ProviderCallError(
        status,
        typeof code === "string" && ERROR_CODE.test(code) ? code : undefined,
      );
    }
  }

  function refuse(provider: ResolvedProvider, what: string, cause?: unknown): Refusal {
    const status = cause instanceof ProviderCallError ? cause : undefined;
    return new Refusal("provider_error", `${provider.display_name} ${what}`, {
      ...(status ? { providerStatus: status.status } : {}),
      ...(status?.errorCode ? { providerError: status.errorCode } : {}),
    });
  }

  function requireSecure(provider: ResolvedProvider, url: string, what: string): void {
    if (!secure(url)) {
      throw refuse(
        provider,
        `gave ${what} ${url}, which isn't https. open-connect only signs in over https.`,
      );
    }
  }

  /** Authorization server metadata (RFC 8414), checked for the issuer, PKCE S256 and https endpoints. */
  async function serverMetadata(
    provider: ResolvedProvider,
    issuer: string,
  ): Promise<AuthorizationServerMetadata> {
    requireSecure(provider, issuer, "the authorization server");
    let metadata: AuthorizationServerMetadata | undefined;
    try {
      metadata = await call((fetchFn) => discoverAuthorizationServerMetadata(issuer, { fetchFn }));
    } catch (error) {
      throw refuse(
        provider,
        `didn't answer with authorization server metadata at ${issuer}. Try again.`,
        error,
      );
    }
    if (!metadata) {
      throw refuse(
        provider,
        `publishes no authorization server metadata at ${issuer}, so open-connect can't sign in.`,
      );
    }
    if (!sameUrl(metadata.issuer, issuer)) {
      throw refuse(
        provider,
        `published metadata for issuer ${metadata.issuer} at ${issuer}. They must match (RFC 8414).`,
      );
    }
    // MCP requires PKCE with S256; a server that doesn't list it may not check the verifier at all.
    if (!metadata.code_challenge_methods_supported?.includes("S256")) {
      throw refuse(
        provider,
        `doesn't list PKCE with S256, which MCP requires, so open-connect won't sign in there.`,
      );
    }
    requireSecure(provider, metadata.authorization_endpoint, "the authorization endpoint");
    requireSecure(provider, metadata.token_endpoint, "the token endpoint");
    if (metadata.registration_endpoint)
      requireSecure(provider, metadata.registration_endpoint, "the registration endpoint");
    return metadata;
  }

  /** Protected-resource metadata (RFC 9728) for the MCP server, then its authorization server's metadata. */
  async function discover(provider: ResolvedProvider): Promise<McpServer> {
    const serverUrl = mcpServerUrl(provider);
    requireSecure(provider, serverUrl, "the MCP server URL");
    let resource: { resource: string; authorization_servers?: string[]; scopes_supported?: string[] };
    try {
      resource = await call((fetchFn) =>
        discoverOAuthProtectedResourceMetadata(serverUrl, undefined, fetchFn),
      );
    } catch (error) {
      throw refuse(
        provider,
        `didn't publish OAuth protected-resource metadata (RFC 9728) for ${serverUrl}, so open-connect can't find where to sign in. Check the MCP server URL.`,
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
      throw refuse(provider, `names the resource ${resource.resource}, which doesn't cover ${serverUrl}.`);
    }
    const authorizationServer = resource.authorization_servers?.[0];
    if (!authorizationServer) throw refuse(provider, `names no authorization server for ${serverUrl}.`);
    const metadata = await serverMetadata(provider, authorizationServer);
    return {
      serverUrl,
      resource: resource.resource,
      issuer: metadata.issuer,
      metadata,
      ...(resource.scopes_supported ? { scopesSupported: resource.scopes_supported } : {}),
    };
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
    scope: string | undefined,
  ): Promise<McpClient> {
    if (provider.client_registration === "static") {
      throw new OpenConnectError(
        "config_error",
        `Provider "${provider.name}" needs an OAuth client registered ahead of time, which open-connect doesn't support for MCP connections yet.`,
      );
    }
    if (def.clientMetadataUrl && server.metadata.client_id_metadata_document_supported === true) {
      return { clientId: def.clientMetadataUrl, authMethod: "none", registered: false };
    }
    const aad = registrationAad(connection, server.issuer);
    const row = await storage.getRegistration(connection, server.issuer);
    if (row?.secret) {
      const info = JSON.parse(keyring.open(row.secret, aad)) as OAuthClientInformationFull;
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
      info = await call((fetchFn) =>
        registerClient(server.issuer, {
          metadata: server.metadata,
          clientMetadata: {
            client_name: "open-connect",
            redirect_uris: [callbackUrl],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: chooseAuthMethod(server.metadata),
          },
          ...(scope ? { scope } : {}),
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
    server: McpServer,
    mcpClient: McpClient,
    scopes: string[],
    state: string,
  ): Promise<{ url: string; verifier: string }> {
    const { authorizationUrl, codeVerifier } = await startAuthorization(server.issuer, {
      metadata: server.metadata,
      clientInformation: clientInformation(mcpClient.clientId, mcpClient.authMethod, mcpClient.clientSecret),
      redirectUrl: callbackUrl,
      state,
      resource: server.resource,
      ...(scopes.length > 0 ? { scope: scopes.join(" ") } : {}),
    });
    return { url: authorizationUrl.toString(), verifier: codeVerifier };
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
    return call((fetchFn) =>
      exchangeAuthorization(binding.issuer, {
        metadata,
        clientInformation: clientInformation(binding.clientId, binding.authMethod, clientSecret),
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
    return call((fetchFn) =>
      refreshAuthorization(binding.issuer, {
        metadata,
        clientInformation: clientInformation(binding.clientId, binding.authMethod, clientSecret),
        refreshToken,
        resource: binding.resource,
        fetchFn,
      }),
    );
  }

  return { discover, client, authorize, exchange, refresh };
}
