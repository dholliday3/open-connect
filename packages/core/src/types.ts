import type { AuditOptions } from "./audit.js";
import type { CatalogOptions, ProviderOverrides } from "./catalog.js";
import type { Storage } from "./storage.js";

export type PrincipalType = "user" | "agent" | "app";

/** Who a credential belongs to, or who is asking for a token. */
export interface Principal {
  type: PrincipalType;
  id: string;
}

/** The app as a whole: holder of shared credentials such as a bot token. */
export const APP_PRINCIPAL: Principal = Object.freeze({ type: "app", id: "app" });

export type TokenOwner = "user" | "bot" | "app";

/** A named action your code performs with a connection. */
export interface ToolDefinition {
  connection: string;
  /**
   * Provider scopes the tool needs. On Google user OAuth the token still carries every scope the
   * person consented to for this connection's tools, not just these (design §5).
   */
  scopes?: string[];
  /** Whose token the tool uses: the caller's own (`user`), or the app's shared one (`bot`, `app`). */
  token: TokenOwner;
  /** The capability a principal must hold. */
  capability: string;
  /** GitHub App only: installation permissions the tool needs, for example `{ issues: "write" }`. */
  permissions?: Record<string, "read" | "write" | "admin">;
  /**
   * GitHub App only: a token request may name no repositories and get every repository the
   * installation reaches. Without it, each request must name its `repositories`.
   */
  allRepositories?: boolean;
}

/** Capability name → principals (`user:alice`, `agent:triage-bot`, `app:app`) or groups (`group:engineering`). */
export type Grants = Record<string, string[]>;

export interface ConnectionDefinition {
  provider: string;
  // These four are usually read from env vars, so undefined is allowed under exactOptionalPropertyTypes too.
  clientId?: string | undefined;
  clientSecret?: string | undefined;
  /**
   * MCP with a client registered ahead of time: the authorization server (its issuer URL) the client
   * is registered with. With it, a connect is refused, and the secret never sent, when the MCP
   * server's metadata names another. Self-serve connectors with a secret must set it.
   */
  authorizationServer?: string;
  /** Scopes always asked for at consent, on top of the enabled tools' scopes. */
  scopes?: string[];
  /** Values for the catalog's `${connectionConfig.*}` templates. */
  connectionConfig?: Record<string, string>;
  /** Replacements for catalog fields, for this connection only. */
  overrides?: ProviderOverrides;
  /** GitHub App: the numeric app id, the `iss` of the app JWT. */
  appId?: string | undefined;
  /**
   * The private key (PEM) this connection signs JWTs with: a GitHub App, a Google service account
   * (`google-service-account`) or a Snowflake key pair (`snowflake-jwt`). Load it from your secret
   * store or an env var; open-connect keeps it in memory and never stores or prints it.
   */
  privateKey?: string | undefined;
  /**
   * Google service account with domain-wide delegation: the Google Workspace email to act as for a
   * user or agent principal (the JWT's `sub`). Return null when there is none; the token is refused.
   */
  impersonate?: (principal: Principal) => string | null | undefined | Promise<string | null | undefined>;
  /** Slack: the app id whose manifest `slack.syncManifest` updates. */
  slackAppId?: string;
  /**
   * Slack: the workspace (team id) every install must come from. Without it, installs are pinned to
   * the workspace of the stored bot install, and a person can't consent until the bot is installed.
   */
  slackTeamId?: string;
  /**
   * Slack: the app manifest to create the app from (`display_information.name` at least), returned
   * by `slack.manifest` with `oauth_config.scopes` set from the enabled tools and the connect callback
   * added to the redirect URLs. `slack.syncManifest` starts from the app's live manifest instead.
   */
  slackManifest?: Record<string, unknown>;
  /**
   * MCP: the https URL where this app serves its OAuth client ID metadata document. Used as the
   * client id when the server takes such documents; otherwise open-connect registers a client itself.
   */
  clientMetadataUrl?: string;
  /**
   * Who may connect: checked at the OAuth callback, before the credential is stored, against the
   * connected account's OpenID claims. Google OAuth providers only (their ID token); any other
   * provider is refused at startup. See docs/self-serve.md, "Identity check".
   */
  identity?: IdentityRule;
  /**
   * Store only tokens whose granted scopes are ones this connection asks for (plus the OpenID
   * identity scopes): checked at the callback and at every refresh. On Google it also stops asking
   * for include_granted_scopes. OAuth and MCP providers only. See docs/self-serve.md, "Exact scopes".
   */
  exactScopes?: boolean;
}

export type KeyMaterial = string | Uint8Array;

export interface EncryptionKeys {
  /** The key id new ciphertext is written with. */
  current: string;
  /** Key id → 32-byte key, as raw bytes or base64. */
  keys: Record<string, KeyMaterial>;
}

export type GroupResolver = (principal: Principal) => Promise<string[]> | string[];

/** A rule on which account a person may connect. Every rule set must hold. */
export interface IdentityRule {
  /** The account's email, verified by the provider, is at one of these domains (exact match, lower case). */
  emailDomains?: string[];
  /**
   * Google Workspace: the ID token's `hd` claim is one of these. Google: "use the hd claim" rather than
   * the email's domain to tell an organization's accounts apart.
   */
  hostedDomains?: string[];
  /** The account's email, verified by the provider, equals `emailOf(principal)`, ignoring case. */
  matchEmail?: boolean;
}

/** What the provider said about the connected account. Never a token. */
export interface ConnectIdentity {
  /** The account's stable id (`sub`). */
  subject: string;
  email?: string;
  /** The provider's `email_verified`, only when it is a JSON boolean. */
  emailVerified?: boolean;
  /** Google's `hd`: the Workspace domain, absent for consumer accounts. */
  hostedDomain?: string;
}

/** What `verifyConnect` sees at an OAuth callback, after the built-in checks passed. Never a token. */
export interface VerifyConnectContext {
  connection: string;
  principal: Principal;
  /** The catalog provider name. */
  provider: string;
  /** The scopes the provider says it granted (or, when it doesn't say, the ones asked for). */
  scopes: string[];
  /** The account's OpenID claims, where open-connect reads them (Google). */
  identity?: ConnectIdentity;
}

export interface OpenConnectOptions {
  storage: Storage;
  /**
   * Where providers are looked up. open-connect's own catalog always comes first; with
   * `nangoFallback: false` a provider only Nango's catalog has is refused with a config_error.
   */
  catalog?: CatalogOptions;
  encryptionKeys: EncryptionKeys;
  /** Public URL the connect routes are mounted at, for example `https://app.example.com/connect`. */
  baseUrl: string;
  connections: Record<string, ConnectionDefinition>;
  tools?: Record<string, ToolDefinition>;
  grants?: Grants;
  groups?: GroupResolver;
  /**
   * Tells the connect routes who is signed in, from the request (your session cookie, for example).
   * With it, a connect link only works for the principal it was made for, the callback checks the
   * same person finishes, and the routes that list and disconnect connections are on. The connect
   * routes need either this or `allowBearerLinks`.
   */
  authenticate?: (request: Request) => Promise<Principal | null> | Principal | null;
  /**
   * Serve the connect routes without `authenticate`. A connect link is then a bearer link: whoever
   * opens it within its lifetime connects their own account to the principal it names, so only
   * send links privately (a DM, not a shared channel). Off unless you set it.
   */
  allowBearerLinks?: boolean;
  /** Origins a `returnTo` may point at. Defaults to the origin of `baseUrl`. */
  allowedReturnOrigins?: string[];
  /**
   * Replaces global fetch for calls to providers. MCP calls go through the guarded fetch's checks first and
   * then call it with the URL as a string and an init, never a Request.
   */
  fetch?: typeof fetch;
  /** Clock, for tests. */
  now?: () => Date;
  /**
   * Called with configuration and storage errors that `token()` turned into an `unavailable`
   * refusal, so operators can see why, and with each self-serve connector the engine ignores.
   * These errors never carry a secret.
   */
  onError?: (error: Error) => void;
  /**
   * Hosts that org connectors (and MCP connections in code) may reach although they are internal or
   * plain http: exact host names, IP addresses, or CIDR ranges inside the internal ranges, as
   * `createGuardedFetch` takes them. Empty by default. For tests and self-hosted internal servers.
   * Personal connectors never get it.
   */
  allowHosts?: string[];
  /**
   * Try a typed API key or login against the provider before it is stored, with the check request its
   * catalog entry declares, or an MCP server's own tools/list. One the provider turns down isn't stored.
   * Default true; false stores whatever is typed (an agent with no route to the provider, say).
   */
  checkKeys?: boolean;
  /**
   * How long audit events are kept, for example `{ retentionDays: 90 }`. Unset, every event is kept.
   * `audit.prune()` does the deleting: the eve extension runs it once a day, and `open-connect prune-audit`
   * runs it by hand or from a cron.
   */
  audit?: AuditOptions;
  /** Let a user add a connector only they can use (`ownerScope: "user"`). Off by default. */
  allowUserConnectors?: boolean;
  /**
   * The most personal connectors one owner may have. Default 20, our choice: room for the services
   * one person uses, while a person can't fill the table that every process loads.
   */
  maxUserConnectorsPerOwner?: number;
  /**
   * How long the engine trusts its copy of the self-serve connectors before it reads the revision
   * counter again (one small query), in milliseconds. 0 reads it on every call. Default 5000, our
   * choice: an admin's change reaches other processes within about five seconds.
   */
  definitionsRefreshMs?: number;
  /**
   * The email the host app knows for a principal (a Slack user's profile email, say), for identity
   * rules with `matchEmail`. Return null when there is none: the connect is then refused.
   */
  emailOf?: (principal: Principal) => Promise<string | null> | string | null;
  /**
   * Your own check at every OAuth callback, after the built-in ones and before the credential is
   * stored. Return true to allow; anything else refuses (fail closed), and `{ refuse }` is shown to
   * the person. A throw refuses too.
   */
  verifyConnect?: (
    context: VerifyConnectContext,
  ) => Promise<true | { refuse: string }> | true | { refuse: string };
}

export interface TokenRequest {
  connection: string;
  principal: Principal;
  tool: string;
  /** GitHub App: the repositories this token may reach, by name (`repo` or `owner/repo`). At most 500. */
  repositories?: string[];
  /** GitHub App: narrow further than the tool's declared permissions. Must be within them. */
  permissions?: Record<string, "read" | "write" | "admin">;
  /** Who asked, recorded in the audit event (for example a service token name). */
  caller?: string;
  /** Put a connect link in not_connected, reconsent_required and missing_scope refusals. Default true. */
  refusalLinks?: boolean;
  /**
   * Self-serve connectors: the remote tool (an MCP tool name or an OpenAPI operation) the token is for.
   * Required when the connector has a tool filter, and refused `not_granted` when the filter blocks it.
   */
  remoteTool?: string;
  /**
   * Self-serve connectors, library only (the service never forwards it): the caller has already
   * kept the model to the connector's tool filter and can't name the remote tool on each request,
   * as with eve, whose token callback is told no tool name. A request with this and no `remoteTool`
   * isn't refused for naming none; a `remoteTool` that is named is still checked against the filter.
   * Only the eve bridge's connector auth sets it, after giving eve the filter.
   */
  toolFilterEnforced?: boolean;
  /**
   * Shared tokens, library only (the service never forwards it): the other people whose messages led to
   * this call. Each must hold the tool's capability, as `principal` must, or the request is `not_granted`.
   * The audit event names `principal` alone. A tool on a person's own token refuses it.
   */
  alsoFor?: Principal[];
  /**
   * The API call this token is for, when the connection signs each request (OAUTH1, NetSuite TBA, or
   * catalog headers that read the request's endpoint). The answer's headers are good for exactly this
   * request; `url` must be on the provider's API base URL. Ignored by every other connection.
   */
  request?: { method: string; url: string; form?: Record<string, string> };
  /**
   * The token the provider just turned down (HTTP 401) on a call. When it is still the one open-connect
   * holds for this credential, and open-connect can make a new one (a refresh token, a credentialed
   * login, client credentials, a GitHub App installation token), it makes one before answering.
   * Otherwise it is ignored: a token handed out since, or one only a new connect can replace.
   */
  rejectedToken?: string;
}

export interface TokenResult {
  token: string;
  /** Milliseconds since the Unix epoch. */
  expiresAt?: number;
  /** Ready-to-send auth headers. */
  headers: Record<string, string>;
  /** The provider's API base URL, with this connection's host filled in (self-hosted PostHog, Metabase…). */
  baseUrl?: string;
  /** Non-secret metadata from an explicit allowlist, such as HubSpot's `portalId`. Other stored metadata is never returned. */
  metadata?: Record<string, unknown>;
}

export function principalKey(principal: Principal): string {
  return `${principal.type}:${principal.id}`;
}

export function validPrincipal(principal: Principal | undefined): principal is Principal {
  return (
    !!principal &&
    (principal.type === "user" || principal.type === "agent" || principal.type === "app") &&
    typeof principal.id === "string" &&
    principal.id !== ""
  );
}

export function parsePrincipal(key: string): Principal | null {
  const index = key.indexOf(":");
  if (index < 0) return null;
  const type = key.slice(0, index);
  const id = key.slice(index + 1);
  if ((type !== "user" && type !== "agent" && type !== "app") || id === "") return null;
  return { type, id };
}
