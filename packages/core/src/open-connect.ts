import { createChecks } from "./checks.js";
import { type ConnectSessionInput, createEngine } from "./engine.js";
import { createHandler } from "./routes.js";
import type { CredentialRow } from "./storage.js";
import type { OpenConnectOptions, Principal, TokenRequest, TokenResult } from "./types.js";

/** What a connection looks like to the app: never the secret. */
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
  const checks = createChecks(engine);
  let handler: ((request: Request) => Promise<Response>) | undefined;
  return {
    /** Returns a token for one tool call, or throws a Refusal. */
    token: (request: TokenRequest): Promise<TokenResult> => checks.token(request),
    /** The tools this principal would get a token for right now. */
    listTools: (principal: Principal): Promise<string[]> => checks.listTools(principal),
    /** A single-use link that starts connecting this principal to a connection. */
    connectUrl: (input: ConnectSessionInput): Promise<string> => engine.connectUrl(input),
    connections: {
      async list(filter: { principal?: Principal; connection?: string } = {}): Promise<ConnectionInfo[]> {
        return (await engine.storage.listCredentials(filter)).map(info);
      },
      /** Revokes at the provider where it can, then deletes the stored credential. */
      revoke: (connection: string, principal: Principal) => engine.disconnect(connection, principal),
    },
    audit: {
      list: (query: { limit: number }) => engine.storage.listAudit(query),
    },
    /**
     * The connect routes, as `(Request) => Promise<Response>`; mount it at `baseUrl`. Reading it
     * throws a config_error unless the options set `authenticate` or `allowBearerLinks`.
     */
    get handler() {
      handler ??= createHandler(engine);
      return handler;
    },
    /** Lower-level engine for routes, the service and adapters. */
    engine,
  };
}

export type OpenConnect = ReturnType<typeof openConnect>;
