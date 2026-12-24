import { type PruneAuditResult, pruneAudit } from "./audit.js";
import { createChecks } from "./checks.js";
import { type ConnectSessionInput, createEngine } from "./engine.js";
import { createGitHub } from "./github.js";
import { createHandler } from "./routes.js";
import { createSelfServe } from "./self-serve.js";
import { createSlack, isInternalConnection } from "./slack.js";
import type { CredentialRow } from "./storage.js";
import type { OpenConnectOptions, Principal, TokenRequest, TokenResult } from "./types.js";

/** What a connection looks like to the app: never the secret, nor metadata that is a secret (it is sealed with it). */
export interface ConnectionInfo {
  connection: string;
  principal: Principal;
  provider: string;
  status: CredentialRow["status"];
  scopes: string[];
  metadata: Record<string, unknown>;
  expiresAt: number | null;
  createdAt: number;
  updatedAt: number;
}

function info(row: CredentialRow): ConnectionInfo {
  return {
    connection: row.connection,
    principal: row.principal,
    provider: row.provider,
    status: row.status,
    scopes: row.scopes,
    metadata: row.metadata,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

/**
 * Creates open-connect inside your app. `token()` is the one call your tools make; it either
 * returns a token for exactly that tool or throws a Refusal saying why.
 */
export function openConnect(options: OpenConnectOptions) {
  const engine = createEngine(options);
  const github = createGitHub(engine);
  const checks = createChecks(engine, github);
  const selfServe = createSelfServe(engine, checks);
  let handler: ((request: Request) => Promise<Response>) | undefined;
  return {
    /** Returns a token for one tool call, or throws a Refusal. */
    token: (request: TokenRequest): Promise<TokenResult> => checks.token(request),
    /** The tools this principal would get a token for right now. */
    listTools: (principal: Principal): Promise<string[]> => checks.listTools(principal),
    /**
     * Self-serve connectors stored in the database (docs/self-serve.md). Writes need the actor to
     * hold `open-connect:admin` through a grant in code, except a person's own personal connector
     * when allowUserConnectors is on.
     */
    admin: selfServe.admin,
    /** The self-serve connectors this principal may use, with where it stands with each. */
    listAvailableConnectors: selfServe.listAvailableConnectors,
    /**
     * The tools a connector's server offers (MCP tools/list, or an OpenAPI spec's operations), each
     * marked with whether the tool filter allows it. For anyone who may use the connector.
     */
    listRemoteTools: selfServe.listRemoteTools,
    /** The approval and DM-only rules the caller enforces for a connector's remote tool. */
    connectorPolicy: selfServe.connectorPolicy,
    /** A single-use link that starts connecting this principal to a connection. */
    connectUrl: (input: ConnectSessionInput): Promise<string> => checks.connectUrl(input),
    connections: {
      async list(filter: { principal?: Principal; connection?: string } = {}): Promise<ConnectionInfo[]> {
        await engine.ensureDefinitions();
        // A row made for another connector id is no connection: token() deletes it on use.
        return (await engine.storage.listCredentials(filter))
          .filter((row) => !isInternalConnection(row.connection) && engine.rowBelongs(row.connection, row))
          .map(info);
      },
      /** Revokes at the provider where it can, then deletes the stored credential. */
      revoke: (connection: string, principal: Principal) => engine.disconnect(connection, principal),
    },
    /** Slack: the manifest built from the enabled tools, its sync, and the app configuration token. */
    slack: createSlack(engine),
    /** GitHub App: link an installation to a principal; token() then mints narrowed installation tokens. */
    github: {
      async linkInstallation(input: Parameters<typeof github.linkInstallation>[0]) {
        // A GitHub App connector saved in another process is known here only after a refresh.
        await engine.ensureDefinitions();
        return github.linkInstallation(input);
      },
    },
    audit: {
      list: (query: { limit: number }) => engine.storage.listAudit(query),
      /**
       * Deletes events older than `audit.retentionDays`, in small batches; without that option it deletes
       * nothing. open-connect starts no timer, so call it from your scheduler, once a day say. `maxMs`
       * stops a long first run after about that long, with `done: false`.
       */
      async prune(input: { maxMs?: number } = {}): Promise<PruneAuditResult> {
        const retentionDays = options.audit?.retentionDays;
        if (retentionDays === undefined) return { deleted: 0, done: true };
        return pruneAudit({ storage: engine.storage, retentionDays, maxMs: input.maxMs, now: options.now });
      },
    },
    /**
     * The connect routes, as `(Request) => Promise<Response>`; mount it at `baseUrl`. Reading it
     * throws a config_error unless the options set `authenticate` or `allowBearerLinks`.
     */
    get handler() {
      handler ??= createHandler(engine, selfServe.listAvailableConnectors);
      return handler;
    },
    /** Lower-level engine for routes, the service and adapters. */
    engine,
  };
}

export type OpenConnect = ReturnType<typeof openConnect>;
