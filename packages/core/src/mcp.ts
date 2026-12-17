import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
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
import { isRefusal, OpenConnectError, Refusal } from "./errors.js";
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
  /** The server sends `iss` on its authorization responses (RFC 9207). */
  issParameter: boolean;
}

// Loopback: RFC 1122 §3.2.1.3 (127/8) and RFC 4291 §2.5.3 (::1).
const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");
// Hosts never called outside dev mode: loopback, unspecified (RFC 1122, RFC 4291 §2.5.2), private (RFC 1918,
// RFC 4193 fc00::/7), link-local (RFC 3927 169.254/16, RFC 4291 fe80::/10) and CGNAT (RFC 6598 100.64/10).
// IPv4 rules also match IPv4-mapped IPv6 addresses.
const INTERNAL = new BlockList();
for (const [net, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  // IANA special-purpose (RFC 6890): IETF protocol assignments 192.0.0/24, benchmarking 198.18/15 (RFC 2544),
  // multicast 224/4 (RFC 5771) and reserved 240/4 (RFC 1112), which includes broadcast 255.255.255.255.
  ["192.0.0.0", 24],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const)
  INTERNAL.addSubnet(net, bits, "ipv4");
// IPv6: unspecified and IPv4-compatible ::/96 (RFC 4291 §2.5.5.1), loopback, IPv4-translated ::ffff:0:0:0/96
// (RFC 2765), NAT64 64:ff9b::/96 (RFC 6052), 6to4 2002::/16 (RFC 3056), unique local fc00::/7 (RFC 4193),
// link-local fe80::/10 and site-local fec0::/10 (RFC 3879), multicast ff00::/8 (RFC 4291 §2.7). The embedded
// forms can reach an IPv4 host the IPv4 rules would refuse, so they're refused outright.
INTERNAL.addSubnet("::", 96, "ipv6");
INTERNAL.addAddress("::1", "ipv6");
INTERNAL.addSubnet("::ffff:0:0:0", 96, "ipv6");
INTERNAL.addSubnet("64:ff9b::", 96, "ipv6");
INTERNAL.addSubnet("2002::", 16, "ipv6");
INTERNAL.addSubnet("fc00::", 7, "ipv6");
INTERNAL.addSubnet("fe80::", 10, "ipv6");
INTERNAL.addSubnet("fec0::", 10, "ipv6");
INTERNAL.addSubnet("ff00::", 8, "ipv6");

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

/** Whether an MCP credential was made for the server URL the connection names now. */
export function mcpServerMatches(binding: McpBinding, provider: ResolvedProvider): boolean {
  return sameUrl(binding.serverUrl, mcpServerUrl(provider));
}

function hostOf(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
}

function inList(list: BlockList, host: string): boolean {
  const version = isIP(host);
  return version !== 0 && list.check(host, version === 4 ? "ipv4" : "ipv6");
}

function localName(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost");
}

/** Dev mode: the configured MCP server is on loopback, so its authorization server may be local too. */
function devMode(serverUrl: string): boolean {
  try {
    const host = hostOf(new URL(serverUrl));
    return localName(host) || inList(LOOPBACK, host);
  } catch {
    return false;
  }
}

/** Why open-connect won't use this URL, or undefined when it may. */
function unsafeUrl(url: string, dev: boolean): string | undefined {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return "isn't a valid URL";
  }
  const host = hostOf(parsed);
  const internal = localName(host) || inList(INTERNAL, host);
  if (dev)
    return parsed.protocol === "https:" || (parsed.protocol === "http:" && internal)
      ? undefined
      : "isn't https";
  if (parsed.protocol !== "https:") return "isn't https";
  if (internal) return "is a loopback, private or link-local address";
  return undefined;
}

/** Outside dev mode, a host must resolve only to public addresses. Doesn't stop DNS rebinding between this lookup and the connect. */
async function unsafeAddress(url: string): Promise<string | undefined> {
  const host = hostOf(new URL(url));
  if (isIP(host)) return undefined;
  let addresses: { address: string }[];
  try {
    addresses = await lookup(host, { all: true, verbatim: true });
  } catch {
    return "didn't resolve";
  }
  if (addresses.length === 0) return "didn't resolve";
  return addresses.some(({ address }) => inList(INTERNAL, address))
    ? "resolves to a loopback, private or link-local address"
    : undefined;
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

  /**
   * Runs SDK calls with the provider timeout, checking every URL the SDK fetches (redirects included)
   * against the host rules, following only same-origin redirects. A failure keeps only the HTTP status and the OAuth error code.
   */
  async function call<T>(provider: ResolvedProvider, fn: (fetchFn: typeof fetch) => Promise<T>): Promise<T> {
    const dev = devMode(mcpServerUrl(provider));
    let status = 0;
    const check = async (url: string) => {
      const why = unsafeUrl(url, dev) ?? (dev ? undefined : await unsafeAddress(url));
      if (why) {
        throw new Refusal(
          "provider_error",
          `${provider.display_name} sent open-connect to an address it won't call: one that ${why}.`,
        );
      }
    };
    // Redirects are followed by hand so each hop passes the host rules. Only same-origin hops are followed,
    // since a request can carry a code, a verifier, a refresh token or a client secret.
    const fetchFn: typeof fetch = async (input, init) => {
      const signal = AbortSignal.timeout(PROVIDER_TIMEOUT_MS);
      let request = new Request(input, init);
      for (let hops = 0; ; hops++) {
        await check(request.url);
        const response = await deps.fetch(request.clone(), { redirect: "manual", signal });
        const location = response.headers.get("location");
        if (response.status < 300 || response.status > 399 || location === null) {
          status = response.status;
          return response;
        }
        // The Fetch standard's redirect limit (WHATWG Fetch, HTTP-redirect fetch: "If request's redirect
        // count is 20, then return a network error").
        if (hops >= 20)
          throw new Refusal("provider_error", `${provider.display_name} redirected too many times.`);
        let next: URL;
        try {
          next = new URL(location, request.url);
        } catch {
          throw new Refusal(
            "provider_error",
            `${provider.display_name} sent a redirect that isn't a valid URL.`,
          );
        }
        if (next.origin !== new URL(request.url).origin) {
          throw new Refusal(
            "provider_error",
            `${provider.display_name} redirected a request to another origin, which open-connect doesn't follow.`,
          );
        }
        await response.body?.cancel();
        // Method rules from the Fetch standard: 303, and 301/302 after a POST, become a GET without a body.
        const toGet =
          (response.status === 303 && request.method !== "GET" && request.method !== "HEAD") ||
          ((response.status === 301 || response.status === 302) && request.method === "POST");
        request = toGet
          ? new Request(next, { method: "GET", headers: request.headers })
          : new Request(next, request);
      }
    };
    try {
      return await fn(fetchFn);
    } catch (error) {
      if (isRefusal(error)) throw error;
      const code = (error as { errorCode?: unknown } | null)?.errorCode;
      throw new ProviderCallError(
        status,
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
    const why = unsafeUrl(url, devMode(mcpServerUrl(provider)));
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

  /** Protected-resource metadata (RFC 9728) for the MCP server, then its authorization server's metadata. */
  async function discover(provider: ResolvedProvider): Promise<McpServer> {
    const serverUrl = mcpServerUrl(provider);
    requireSecure(provider, serverUrl, "an MCP server URL");
    let resource: { resource: string; authorization_servers?: string[]; scopes_supported?: string[] };
    try {
      resource = await call(provider, (fetchFn) =>
        discoverOAuthProtectedResourceMetadata(serverUrl, undefined, fetchFn),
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
    return call(provider, (fetchFn) =>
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
