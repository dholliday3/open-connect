import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  type AuditOptions,
  type CatalogOptions,
  type ConnectionDefinition,
  type Grants,
  type GroupResolver,
  OpenConnectError,
  type ToolDefinition,
} from "@dholliday3/open-connect";

/** One service caller: a backend with its own service token. */
export interface CallerConfig {
  /** The connections in the config this caller may ask for tokens, links and lists on. */
  connections: string[];
  /**
   * Let this caller use every self-serve connector (docs/self-serve.md) the way it uses its
   * `connections`: tokens, links, lists, available connectors and their policy.
   */
  connectors?: boolean;
  /**
   * Let this caller call the connector admin routes. Each write still needs the actor it names to
   * hold `open-connect:admin` through a grant in the config, so only a caller trusted to say who
   * its user is should have this.
   */
  manageConnectors?: boolean;
  /** The sha256 of the caller's token, as hex. Safe to commit. */
  tokenSha256?: string;
  /**
   * The token itself, at least as long as `new-token` makes. In JSON, read it from the environment
   * with `{ "$env": "NAME" }`.
   */
  token?: string;
  /**
   * Put a connect link in this caller's not_connected, reconsent_required and missing_scope
   * refusals. Off by default: the link is a bearer link, and a refusal can reach a model or a shared
   * channel. Each link is audited with the caller.
   */
  refusalLinks?: boolean;
  /** Let this caller make connect links for, and revoke, the shared app credential (`app:app`). */
  manageShared?: boolean;
}

/** What the service's config file holds. Secrets come from the environment through `{ "$env": "NAME" }`. */
export interface ServiceConfig {
  connections: Record<string, ConnectionDefinition>;
  tools?: Record<string, ToolDefinition>;
  grants?: Grants;
  /** A resolver (in a JS or TS config), or principal → group names (`{ "user:alice": ["support"] }`). */
  groups?: GroupResolver | Record<string, string[]>;
  /** Origins a connect link's `returnTo` may point at. */
  allowedReturnOrigins?: string[];
  /** Caller name → its service token and connections. The name is recorded in every audit event. */
  callers: Record<string, CallerConfig>;
  /** Hosts self-serve connectors may reach although they aren't public https hosts (docs/self-serve.md). */
  allowHosts?: string[];
  /** Let people add personal connectors for themselves. Off by default. */
  allowUserConnectors?: boolean;
  /** How often each process checks for connector changes, in milliseconds. Default 5000. */
  definitionsRefreshMs?: number;
  /** The most personal connectors one owner may have. Default 20. */
  maxUserConnectorsPerOwner?: number;
  /**
   * `{ "retentionDays": 90 }`: how many days of audit events `open-connect-server prune-audit` keeps. The
   * service deletes nothing by itself, so run that command from a cron.
   */
  audit?: AuditOptions;
  /** Try a typed key against its provider before storing it. Default true. */
  checkKeys?: boolean;
  /**
   * Where providers are looked up. `{ "nangoFallback": false }` uses open-connect's own catalog
   * alone (docs/design.md, "The provider catalogs"). The OPEN_CONNECT_NANGO_FALLBACK variable wins.
   */
  catalog?: CatalogOptions;
}

function configError(message: string): OpenConnectError {
  return new OpenConnectError("config_error", message);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

/** Replaces every `{ "$env": "NAME" }` with that variable's value. A missing variable is an error. */
export function resolveEnv(value: unknown, env: NodeJS.ProcessEnv, path = "config"): unknown {
  if (Array.isArray(value)) return value.map((item, i) => resolveEnv(item, env, `${path}[${i}]`));
  if (!isPlainObject(value)) return value;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === "$env") {
    const name = value.$env;
    if (typeof name !== "string" || name === "") throw configError(`${path}: "$env" needs a variable name.`);
    const found = env[name];
    if (found === undefined || found === "")
      throw configError(`${path} needs the environment variable ${name}.`);
    return found;
  }
  return Object.fromEntries(keys.map((key) => [key, resolveEnv(value[key], env, `${path}.${key}`)]));
}

/** Checks the parts of a config the engine doesn't. The engine checks tools and grants at startup. */
export function checkConfig(value: unknown): ServiceConfig {
  if (!isPlainObject(value)) throw configError("The config must be an object.");
  const {
    connections,
    callers,
    groups,
    allowedReturnOrigins,
    allowHosts,
    allowUserConnectors,
    definitionsRefreshMs,
    maxUserConnectorsPerOwner,
    catalog,
  } = value;
  if (!isPlainObject(connections)) throw configError('The config needs "connections", an object.');
  if (!isPlainObject(callers) || Object.keys(callers).length === 0) {
    throw configError(
      'The config needs "callers": at least one caller with a service token and its connections.',
    );
  }
  for (const [name, caller] of Object.entries(callers)) {
    if (
      !isPlainObject(caller) ||
      !isStringList(caller.connections) ||
      (caller.connections.length === 0 && caller.connectors !== true)
    ) {
      throw configError(
        `Caller "${name}" needs "connections", a list of connection names (it may be empty when "connectors" is true).`,
      );
    }
  }
  if (
    groups !== undefined &&
    typeof groups !== "function" &&
    !(isPlainObject(groups) && Object.values(groups).every(isStringList))
  ) {
    throw configError('"groups" must be a function, or an object of principal → list of group names.');
  }
  if (allowedReturnOrigins !== undefined && !isStringList(allowedReturnOrigins)) {
    throw configError('"allowedReturnOrigins" must be a list of origins.');
  }
  if (allowHosts !== undefined && !isStringList(allowHosts)) {
    throw configError('"allowHosts" must be a list of host names.');
  }
  if (allowUserConnectors !== undefined && typeof allowUserConnectors !== "boolean") {
    throw configError('"allowUserConnectors" must be true or false.');
  }
  if (definitionsRefreshMs !== undefined && typeof definitionsRefreshMs !== "number") {
    throw configError('"definitionsRefreshMs" must be a number of milliseconds.');
  }
  if (maxUserConnectorsPerOwner !== undefined && typeof maxUserConnectorsPerOwner !== "number") {
    throw configError('"maxUserConnectorsPerOwner" must be a number.');
  }
  if (
    catalog !== undefined &&
    !(
      isPlainObject(catalog) &&
      Object.keys(catalog).every((key) => key === "nangoFallback") &&
      (catalog.nangoFallback === undefined || typeof catalog.nangoFallback === "boolean")
    )
  ) {
    throw configError('"catalog" must be an object with "nangoFallback": true or false.');
  }
  return value as unknown as ServiceConfig;
}

/** OPEN_CONNECT_NANGO_FALLBACK ("true" or "false") over the config's catalog.nangoFallback. */
export function withCatalogEnv(config: ServiceConfig, env: NodeJS.ProcessEnv): ServiceConfig {
  const raw = env.OPEN_CONNECT_NANGO_FALLBACK;
  if (raw === undefined || raw === "") return config;
  if (raw !== "true" && raw !== "false") {
    throw configError(`OPEN_CONNECT_NANGO_FALLBACK must be "true" or "false", not "${raw}".`);
  }
  return { ...config, catalog: { ...config.catalog, nangoFallback: raw === "true" } };
}

/**
 * Reads the config file: JSON, or a JS or TS module whose default export is the config (Node 22.18+
 * strips TypeScript types). `{ "$env": "NAME" }` anywhere is replaced from the environment.
 */
export async function loadConfig(file: string, env: NodeJS.ProcessEnv = process.env): Promise<ServiceConfig> {
  const path = resolve(file);
  let raw: unknown;
  if (extname(path) === ".json") {
    let text: string;
    try {
      text = await readFile(path, "utf8");
    } catch {
      throw configError(`Couldn't read the config file ${path}.`);
    }
    try {
      raw = JSON.parse(text);
    } catch {
      throw configError(`The config file ${path} isn't valid JSON.`);
    }
  } else {
    const module = (await import(pathToFileURL(path).href)) as { default?: unknown };
    raw = module.default;
  }
  return checkConfig(resolveEnv(raw, env));
}
