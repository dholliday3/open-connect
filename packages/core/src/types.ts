import type { ProviderOverrides } from "./catalog.js";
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

/** Capability name → principals (`user:alice`, `agent:dwight`, `app:app`) or groups (`group:engineering`). */
export type Grants = Record<string, string[]>;

export interface ConnectionDefinition {
  provider: string;
  clientId?: string;
  clientSecret?: string;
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
  appId?: string;
  /**
   * The private key (PEM) this connection signs JWTs with: a GitHub App, a Google service account
   * (`google-service-account`) or a Snowflake key pair (`snowflake-jwt`). Load it from your secret
   * store or an env var; open-connect keeps it in memory and never stores or prints it.
   */
  privateKey?: string;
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
   * Google: narrow each token to the tool's scopes with a refresh-token grant.
   * Not read yet (design §5, Google). Today a Google user token carries every scope the person has
   * consented to across this connection's tools, not only the calling tool's.
   */
  narrowTokens?: boolean;
  /**
   * MCP: the https URL where this app serves its OAuth client ID metadata document. Used as the
   * client id when the server takes such documents; otherwise open-connect registers a client itself.
   */
  clientMetadataUrl?: string;
}

export type KeyMaterial = string | Uint8Array;

export interface EncryptionKeys {
  /** The key id new ciphertext is written with. */
  current: string;
  /** Key id → 32-byte key, as raw bytes or base64. */
  keys: Record<string, KeyMaterial>;
}

export type GroupResolver = (principal: Principal) => Promise<string[]> | string[];

export interface OpenConnectOptions {
  storage: Storage;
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

export function parsePrincipal(key: string): Principal | null {
  const index = key.indexOf(":");
  if (index < 0) return null;
  const type = key.slice(0, index);
  const id = key.slice(index + 1);
  if ((type !== "user" && type !== "agent" && type !== "app") || id === "") return null;
  return { type, id };
}
