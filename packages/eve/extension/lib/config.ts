import type {
  GroupResolver,
  KeyMaterial,
  OpenConnect,
  OpenConnectOptions,
  Storage,
} from "@dholliday3/open-connect";
import type { defineMcpClientConnection } from "eve/connections";
import type { Pool } from "pg";
import { type ConnectorConnectionsOptions, EVE_CONNECTION_NAME, type PrincipalMapper } from "./runtime.js";

/** One eve connection the agent gets, on one open-connect tool's token. */
export interface EveConnectionConfig {
  /** The open-connect tool whose grant, scopes and token every call on this connection uses. */
  tool: string;
  /** What the model reads to pick this connection. */
  description: string;
  /** The MCP server's URL. Give this, or `spec` and `baseUrl` for an OpenAPI API. */
  url?: string | undefined;
  /** OpenAPI: the spec's URL. eve sends the token only to `baseUrl`, never to a server the spec names. */
  spec?: string | undefined;
  baseUrl?: string | undefined;
  /** eve's approval policy for this connection's tools, for example `always()` from `eve/tools/approval`. */
  approval?: Parameters<typeof defineMcpClientConnection>[0]["approval"];
  /**
   * For a tool on the shared token (`bot`, `app`): go on using it in a turn other people joined, when each of
   * them holds the tool's grant too. Off by default: such a turn is refused (`turn_steered`).
   */
  allowJoinedTurns?: boolean | undefined;
}

export interface ConnectExtensionConfig
  extends Omit<
    OpenConnectOptions,
    "storage" | "encryptionKeys" | "baseUrl" | "allowedReturnOrigins" | "groups"
  > {
  /** The agent's Postgres, as open-connect's own role. Unset at build time is fine; it's read on first use. */
  databaseUrl?: string | undefined;
  /** A pool you already have, instead of `databaseUrl`. */
  pool?: Pool | undefined;
  /** Connections in the pool made from `databaseUrl`. Default 3. */
  poolMax?: number | undefined;
  /** Storage other than Postgres, for tests. Skips `migrate`. */
  storage?: Storage | undefined;
  /** Default `open_connect`. */
  schema?: string | undefined;
  /**
   * Create or upgrade the tables on first use. Default true. Turn it off where open-connect's role can't create
   * a schema, and run `open-connect migrate` as a deploy step instead.
   */
  migrate?: boolean | undefined;
  /** As in core, except a key may be unset at build time: `{ current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } }`. */
  encryptionKeys: { current: string; keys: Record<string, KeyMaterial | undefined> };
  /**
   * The agent's public URL, like https://agent.example.com. The connect routes are served under it, at
   * `/eve/v1/open-connect`. Default: where eve sends sign-ins back (on Vercel production, the project's
   * production domain; elsewhere `WORKFLOW_LOCAL_BASE_URL`, then `VERCEL_URL`).
   */
  publicUrl?: string | undefined;
  /**
   * Who is in which group: a resolver as in core, or your access list (group name → member ids, read with
   * `groupsFromAccess`), for example `{ support: ["slack:T0123:U0456"] }`.
   */
  groups?: GroupResolver | Readonly<Record<string, readonly string[]>> | undefined;
  /** More origins a connect may return to. eve's own callback origins are added for you. */
  allowedReturnOrigins?: string[] | undefined;
  /**
   * The connections the agent gets, by eve name. Mounted as `connect.ts`, `linear` here is eve's
   * `connect__linear`, and its tools `connect__linear__<tool>`. From eve 1.26 the mount's name is left out:
   * `linear` and `linear__<tool>`, so pick names nothing else in the agent uses.
   */
  eveConnections?: Record<string, EveConnectionConfig> | undefined;
  /** eve caller → open-connect principal, for every connection. Default `evePrincipal`. */
  principal?: PrincipalMapper | undefined;
  /**
   * Also offer the self-serve connectors (docs/self-serve.md) each caller may use, every turn. Off by default.
   * A connector with a name one of `eveConnections` already uses is left out. `connectionName` names each one
   * for eve (default: its slug), for a slug the agent already uses.
   */
  connectors?: boolean | Omit<ConnectorConnectionsOptions, "principal" | "mounted" | "reserved"> | undefined;
  /** Called once open-connect is built, for example to keep it for your own tools or admin pages. */
  onReady?: ((connect: OpenConnect) => void) | undefined;
}

/** The Standard Schema shape eve's `defineExtension` takes. */
export interface Schema<T> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (
      value: unknown,
    ) => { readonly value: T; readonly issues?: undefined } | { readonly issues: ReadonlyArray<Issue> };
    readonly types?: { readonly input: T; readonly output: T } | undefined;
  };
}
export interface Issue {
  readonly message: string;
  readonly path?: ReadonlyArray<PropertyKey>;
}

const FUNCTIONS = [
  "authenticate",
  "fetch",
  "now",
  "onError",
  "emailOf",
  "verifyConnect",
  "principal",
  "onReady",
] as const;
const STRINGS = ["databaseUrl", "schema", "publicUrl"] as const;
const BOOLEANS = ["migrate", "allowBearerLinks", "allowUserConnectors", "checkKeys"] as const;
/** What `connectors` takes, and the types each may have. */
const CONNECTORS = {
  includePersonal: ["boolean"],
  filter: ["function"],
  connectionName: ["function"],
  approval: ["function"],
  allowJoinedTurns: ["boolean", "function"],
  offerDisconnected: ["boolean"],
  onUnavailable: ["function"],
} as const satisfies Record<
  keyof Omit<ConnectorConnectionsOptions, "principal" | "mounted" | "reserved">,
  readonly string[]
>;
const OBJECTS = ["tools", "grants", "catalog", "audit"] as const;

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * Checks the mount's shape only: values read from env vars may be unset while `eve build` runs, so
 * open-connect checks them, with its own messages, when it is first used.
 */
export const configSchema: Schema<ConnectExtensionConfig> = {
  "~standard": {
    version: 1,
    vendor: "open-connect",
    validate(value) {
      const issues: Issue[] = [];
      const fail = (path: string, message: string) => issues.push({ message, path: [path] });
      if (!isObject(value)) {
        return { issues: [{ message: "Pass connect({ encryptionKeys, connections, ... })." }] };
      }
      const keys = value.encryptionKeys;
      if (!isObject(keys) || typeof keys.current !== "string" || !isObject(keys.keys)) {
        fail(
          "encryptionKeys",
          'encryptionKeys is required: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } }.',
        );
      }
      if (!isObject(value.connections)) {
        fail("connections", 'connections is required, for example { linear: { provider: "linear", ... } }.');
      }
      for (const key of FUNCTIONS) {
        if (value[key] !== undefined && typeof value[key] !== "function")
          fail(key, `${key} must be a function.`);
      }
      for (const key of STRINGS) {
        if (value[key] !== undefined && typeof value[key] !== "string") fail(key, `${key} must be a string.`);
      }
      for (const key of BOOLEANS) {
        if (value[key] !== undefined && typeof value[key] !== "boolean")
          fail(key, `${key} must be true or false.`);
      }
      const groups = value.groups;
      const accessList = (v: unknown) =>
        isObject(v) &&
        Object.values(v).every((m) => Array.isArray(m) && m.every((x) => typeof x === "string"));
      if (groups !== undefined && typeof groups !== "function" && !accessList(groups)) {
        fail("groups", "groups must be a function, or an access list: { group: [member ids] }.");
      }
      for (const key of OBJECTS) {
        if (value[key] !== undefined && !isObject(value[key])) fail(key, `${key} must be an object.`);
      }
      if (
        value.poolMax !== undefined &&
        (!Number.isInteger(value.poolMax) || (value.poolMax as number) < 1)
      ) {
        fail("poolMax", "poolMax must be a whole number of 1 or more.");
      }
      if (
        value.connectors !== undefined &&
        typeof value.connectors !== "boolean" &&
        !isObject(value.connectors)
      ) {
        fail(
          "connectors",
          `connectors must be true, false, or an object with any of ${Object.keys(CONNECTORS).join(", ")}.`,
        );
      }
      for (const [key, option] of Object.entries(isObject(value.connectors) ? value.connectors : {})) {
        const path = `connectors.${key}`;
        if (!Object.hasOwn(CONNECTORS, key)) {
          fail(path, `${path} isn't an option. The options are ${Object.keys(CONNECTORS).join(", ")}.`);
          continue;
        }
        const types: readonly string[] = CONNECTORS[key as keyof typeof CONNECTORS];
        if (option !== undefined && !types.includes(typeof option)) {
          fail(path, `${path} must be a ${types.join(" or a ")}.`);
        }
      }
      if (value.eveConnections !== undefined) {
        if (!isObject(value.eveConnections)) fail("eveConnections", "eveConnections must be an object.");
        else checkEveConnections(value.eveConnections, isObject(value.tools) ? value.tools : {}, fail);
      }
      return issues.length > 0 ? { issues } : { value: value as unknown as ConnectExtensionConfig };
    },
  },
};

function checkEveConnections(
  connections: Record<string, unknown>,
  tools: Record<string, unknown>,
  fail: (path: string, message: string) => void,
): void {
  for (const [name, def] of Object.entries(connections)) {
    const path = `eveConnections.${name}`;
    if (!EVE_CONNECTION_NAME.test(name)) {
      fail(
        path,
        `"${name}" isn't a name eve takes: lowercase letters, digits and "-", starting with a letter.`,
      );
    }
    if (!isObject(def)) {
      fail(path, `${path} must be { tool, description, url } or { tool, description, spec, baseUrl }.`);
      continue;
    }
    if (typeof def.tool !== "string" || !Object.hasOwn(tools, def.tool)) {
      fail(`${path}.tool`, `${path}.tool must name one of tools.`);
    }
    if (typeof def.description !== "string" || def.description === "") {
      fail(
        `${path}.description`,
        `${path}.description is required: the model reads it to pick the connection.`,
      );
    }
    // Keys, not values: a URL read from an env var may be unset at build time.
    if (Object.hasOwn(def, "url") === Object.hasOwn(def, "spec")) {
      fail(path, `${path} needs a url (MCP) or a spec and baseUrl (OpenAPI), not both.`);
    }
    if (Object.hasOwn(def, "spec") && !Object.hasOwn(def, "baseUrl")) {
      fail(
        `${path}.baseUrl`,
        `${path}.baseUrl is required with spec, so the token goes only to the provider's API.`,
      );
    }
    if (def.approval !== undefined && typeof def.approval !== "function" && !isObject(def.approval)) {
      fail(`${path}.approval`, `${path}.approval must be an eve approval policy.`);
    }
    if (def.allowJoinedTurns !== undefined && typeof def.allowJoinedTurns !== "boolean") {
      fail(`${path}.allowJoinedTurns`, `${path}.allowJoinedTurns must be true or false.`);
    }
    const tool = typeof def.tool === "string" ? tools[def.tool] : undefined;
    if (def.allowJoinedTurns === true && isObject(tool) && tool.token === "user") {
      fail(
        `${path}.allowJoinedTurns`,
        `${path}.allowJoinedTurns is for a tool on the shared token: a person's own is never used once others join.`,
      );
    }
  }
}
