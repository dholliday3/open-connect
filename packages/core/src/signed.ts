import type { KeyObject } from "node:crypto";
import type { ResolvedProvider } from "./catalog.js";
import { OpenConnectError, Refusal } from "./errors.js";
import { loadRsaKey, publicKeyFingerprint, signRs256 } from "./jwt.js";
import { type Held, holdOver, holds } from "./outage.js";
import { ProviderCallError, parseTokenResponse, postTokenEndpoint } from "./provider-http.js";
import { GOOGLE_ASSERTION_MAX_S } from "./providers/google.js";
import { SNOWFLAKE_JWT_MAX_S, snowflakeAccount, snowflakeUser } from "./providers/snowflake.js";
import { fillRecord } from "./template.js";
import {
  APP_PRINCIPAL,
  type ConnectionDefinition,
  type Principal,
  principalKey,
  type TokenOwner,
} from "./types.js";

/** Providers whose tokens open-connect signs itself from a private key in config: nothing to connect. */
export const SIGNED_PROVIDERS: ReadonlySet<string> = new Set(["google-service-account", "snowflake-jwt"]);

export function isSignedProvider(name: string): boolean {
  return SIGNED_PROVIDERS.has(name);
}

// A pragmatic check: one @, no spaces, a dot in the domain. Google rejects anything else it can't map.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface Minted extends Held {
  accessToken: string;
}

interface Prepared {
  key: KeyObject;
  /** Google: the service account's email. Snowflake: `ACCOUNT.USER`. */
  identity: string;
  fingerprint?: string;
}

/** The lifetime the catalog names, never past the provider's documented maximum. */
function lifetimeSeconds(provider: ResolvedProvider, max: number): number {
  const fromCatalog = provider.token?.expires_in_ms;
  return typeof fromCatalog === "number" && fromCatalog > 0 ? Math.min(fromCatalog / 1000, max) : max;
}

export interface SignedDeps {
  /** The fetch for a provider call on this connection (a connector's is guarded). */
  fetch: (connection: string) => typeof fetch;
  now: () => number;
  definition: (connection: string) => ConnectionDefinition;
  providerFor: (connection: string) => ResolvedProvider;
}

/**
 * Google service accounts (RFC 7523 JWT bearer grant, with optional domain-wide delegation) and
 * Snowflake key-pair JWTs. Keys come from config and stay in memory; tokens are cached in memory,
 * per connection, principal and scope set, until half their lifetime is gone (design §4).
 */
export function createSigned(deps: SignedDeps) {
  const prepared = new Map<string, Prepared>();
  const cache = new Map<string, Minted>();
  const inflight = new Map<string, Promise<Minted>>();

  /** Reads the key and the identity once, at startup. Errors never repeat the key. */
  function prepare(
    connection: string,
    def: ConnectionDefinition,
    where = `Connection "${connection}"`,
  ): void {
    const key = loadRsaKey(def.privateKey, where);
    const config = def.connectionConfig ?? {};
    if (def.provider === "snowflake-jwt") {
      const identity = `${snowflakeAccount(config.accountIdentifier, where)}.${snowflakeUser(config.userName, where)}`;
      prepared.set(connection, { key, identity, fingerprint: publicKeyFingerprint(key) });
      return;
    }
    const email = config.serviceAccountEmailAddress ?? "";
    // The catalog's own pattern for a service account address.
    if (!/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.iam\.gserviceaccount\.com$/.test(email)) {
      throw new OpenConnectError(
        "config_error",
        `${where}: set connectionConfig.serviceAccountEmailAddress to the service account's email (…@….iam.gserviceaccount.com).`,
      );
    }
    const delegated = config.delegatedAccessEmailAddress;
    if (delegated !== undefined && !EMAIL.test(delegated)) {
      throw new OpenConnectError(
        "config_error",
        `${where}: connectionConfig.delegatedAccessEmailAddress isn't an email address.`,
      );
    }
    prepared.set(connection, { key, identity: email });
  }

  function preparedFor(connection: string): Prepared {
    const found = prepared.get(connection);
    if (!found) throw new OpenConnectError("config_error", `Connection "${connection}" has no signing key.`);
    return found;
  }

  /**
   * Who a Google token acts as. An `app` or `bot` tool (owner is the app) acts as the connection's
   * delegated user, or the service account itself; a `user` tool acts as the Workspace email
   * `impersonate` maps the principal to, and never as the app's delegate. No email means no token.
   */
  async function subject(
    connection: string,
    owner: Principal,
    kind: TokenOwner,
  ): Promise<string | undefined> {
    const def = deps.definition(connection);
    if (kind !== "user") {
      if (principalKey(owner) !== principalKey(APP_PRINCIPAL)) {
        throw new OpenConnectError("config_error", `A ${kind} tool must use the app's own token.`);
      }
      return def.connectionConfig?.delegatedAccessEmailAddress;
    }
    if (owner.type === "app") {
      throw new Refusal(
        "not_granted",
        "A user tool on a Google service account acts as a person, and an app principal isn't one. Use an app or bot tool for the app's own access.",
      );
    }
    const email = def.impersonate ? await def.impersonate(owner) : undefined;
    if (typeof email !== "string" || !EMAIL.test(email)) {
      throw new Refusal(
        "not_granted",
        `open-connect has no Google Workspace email for this ${owner.type}, so the service account can't act as them. An admin should map one with the connection's impersonate option.`,
      );
    }
    return email;
  }

  /**
   * Whether `owner` could get a token now, without calling the provider (for listTools). A Refusal
   * means no; anything else (an impersonate function that threw) is the caller's to report.
   */
  async function usable(connection: string, owner: Principal, kind: TokenOwner): Promise<boolean> {
    if (deps.definition(connection).provider !== "google-service-account") return true;
    try {
      await subject(connection, owner, kind);
      return true;
    } catch (error) {
      if (error instanceof Refusal) return false;
      throw error;
    }
  }

  async function googleToken(connection: string, sub: string | undefined, scopes: string[]): Promise<Minted> {
    const provider = deps.providerFor(connection);
    const { key, identity } = preparedFor(connection);
    if (!provider.token_url) {
      throw new OpenConnectError("config_error", `Provider "${provider.name}" has no token_url.`);
    }
    const issuedAt = deps.now();
    const iat = Math.floor(issuedAt / 1000);
    const assertion = signRs256(key, {
      iss: identity,
      scope: scopes.join(" "),
      aud: provider.token?.payload.aud ?? provider.token_url,
      iat,
      exp: iat + lifetimeSeconds(provider, GOOGLE_ASSERTION_MAX_S),
      ...(sub ? { sub } : {}),
    });
    // The catalog's token_params name the grant and put the assertion in `${token}`.
    const params = fillRecord(
      provider.token_params,
      { token: assertion },
      `Provider "${provider.name}" field token_params`,
    );
    let body: Record<string, unknown>;
    try {
      body = await postTokenEndpoint(deps.fetch(connection), provider, provider.token_url, params, {}, {});
    } catch (error) {
      if (!(error instanceof ProviderCallError)) throw error;
      throw new Refusal(
        "provider_error",
        `${provider.display_name} refused the service account's token request. ${error.message} Check the key and, with domain-wide delegation, that a Workspace admin authorized these scopes for the service account's client ID.`,
        { providerStatus: error.status, ...(error.errorCode ? { providerError: error.errorCode } : {}) },
      );
    }
    const tokens = parseTokenResponse(provider, body, issuedAt);
    if (!tokens || tokens.expiresAt === null) {
      throw new Refusal(
        "provider_error",
        `${provider.display_name} answered without a token and its lifetime.`,
      );
    }
    return { accessToken: tokens.accessToken, expiresAt: tokens.expiresAt, issuedAt };
  }

  function snowflakeToken(connection: string): Minted {
    const provider = deps.providerFor(connection);
    const { key, identity, fingerprint } = preparedFor(connection);
    const issuedAt = deps.now();
    const iat = Math.floor(issuedAt / 1000);
    const lifetime = lifetimeSeconds(provider, SNOWFLAKE_JWT_MAX_S);
    const accessToken = signRs256(key, {
      iss: `${identity}.SHA256:${fingerprint}`,
      sub: identity,
      iat,
      exp: iat + lifetime,
    });
    return { accessToken, expiresAt: (iat + lifetime) * 1000, issuedAt };
  }

  function sweep(now: number): void {
    for (const [k, v] of cache) if (v.expiresAt <= now) cache.delete(k);
  }

  /** A token for `owner` with exactly `scopes`, from the cache while it has half its life left. */
  async function token(
    connection: string,
    owner: Principal,
    kind: TokenOwner,
    scopes: string[],
  ): Promise<Minted> {
    const provider = deps.providerFor(connection);
    const sub =
      provider.name === "google-service-account" ? await subject(connection, owner, kind) : undefined;
    const wanted = [...new Set(scopes)].sort();
    const cacheKey = [connection, principalKey(owner), sub ?? "", wanted.join(" ")].join("\u0000");
    const now = deps.now();
    sweep(now);
    const cached = cache.get(cacheKey);
    if (cached && holds(cached, now)) return cached;
    const running = inflight.get(cacheKey);
    if (running) return running;
    const ready = preparedFor(connection);
    const work = (async () => {
      const minted =
        provider.name === "snowflake-jwt"
          ? snowflakeToken(connection)
          : await googleToken(connection, sub, wanted).catch((error: unknown) =>
              holdOver(error, cache.get(cacheKey), deps.now()),
            );
      sweep(deps.now());
      // A token minted with a key that was replaced meanwhile (a connector edited) isn't kept.
      if (prepared.get(connection) === ready) cache.set(cacheKey, minted);
      return minted;
    })();
    inflight.set(cacheKey, work);
    try {
      return await work;
    } finally {
      inflight.delete(cacheKey);
    }
  }

  /** Drops the keys, cached tokens and running requests of every connection `which` names. */
  function forget(which: (connection: string) => boolean): void {
    for (const connection of [...prepared.keys()]) if (which(connection)) prepared.delete(connection);
    for (const map of [cache, inflight] as Map<string, unknown>[]) {
      for (const key of [...map.keys()]) if (which(key.slice(0, key.indexOf("\u0000")))) map.delete(key);
    }
  }

  return { prepare, token, usable, forget };
}
