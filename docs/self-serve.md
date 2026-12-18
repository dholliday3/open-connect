# Self-serve connectors

Connections, tools and grants written in code (`openConnect({ connections, tools, grants })`, or the service's config file) need a deploy to change. Self-serve connectors are stored in the database instead, so an admin can add an MCP server or a catalog provider while the app runs. This page says what a connector is, who may manage one, what open-connect enforces and what the caller (the eve bridge, a web UI) must enforce itself.

## The model

A connector is one row in `connector_definitions` (migration 3). It stands for three things the engine builds when it loads the row:

- **a connection** named by its `slug`: an MCP server (`protocol: "mcp"`) or a catalog provider's sign-in (`protocol: "openapi"`);
- **a tool** with the same name: `{ connection: slug, token: "user" | "app", capability: "connector:<slug>", scopes }`;
- **grants** of `connector:<slug>`: to `group:<name>` for each of `allowedGroups`, or, for a personal connector, to its owner alone.

The `connector:` capabilities belong to connectors alone. A tool in code whose capability starts with `connector:`, or a grant in code of one, is refused at startup (`config_error`): otherwise a person who names a personal connector after it (`linear-admin`) would unlock a tool in code, and a grant in code (`connector:notes: ["group:eng"]`) would widen anyone's connector of that name. To let a group use an org connector, list it in `allowedGroups`.

The tool is the whole connector: open-connect doesn't know an MCP server's tools, so the token it hands out reaches the whole server. `toolFilter` narrows that (below).

| Field | |
|---|---|
| `slug` | `^[a-z0-9][a-z0-9-]{0,62}$`, and not `callback`, `form` or `connections` (the connect routes' paths). It names the connection, the tool and the capability |
| `name`, `description` | shown to people; up to 100 and 1000 characters (our choice) |
| `protocol` | `mcp` or `openapi` |
| `url` | `mcp`: the MCP server URL. Leave it out to use a catalog MCP entry's own (`provider: "linear-mcp"`) |
| `specUrl` | `openapi`: where the spec is. Checked against the URL rules below; open-connect never fetches it |
| `provider` | a catalog provider whose sign-in the connector reuses. `mcp`: a catalog MCP entry (default `mcp-generic`). `openapi`: required, and its auth mode must be `OAUTH2`, `API_KEY` or `BASIC` |
| `authMode` | `user` (each person's own credential) or `app` (one shared credential, `app:app`) |
| `clientId`, `clientSecret` | an OAuth client registered ahead of time. `OAUTH2` providers need one. For `mcp`, leave both out to use dynamic client registration. The secret is sealed with the encryption keyring and never returned: reads say `hasClientSecret`. It is never copied into a connect flow or a credential: every code exchange and refresh reads the connector's current secret, so rotating or removing it takes effect for every credential at once |
| `authorizationServer` | `mcp` with a `clientSecret`: required. The issuer URL the client is registered with. A connect is refused when the MCP server's metadata names another, so the secret only ever goes to this issuer |
| `scopes` | provider scopes the tool needs; asked for at consent |
| `toolFilter` | `{ allow?, block? }`: remote tool names (enforced at token time, below). Names match exactly and case-sensitively, so prefer `allow`: a `block` list misses a tool the server adds later or names differently (`Delete` beside `delete`) |
| `approval` | `{ default: "always" \| "once" \| "never", perTool? }`, default `{ default: "always" }`. Stored only; the caller enforces it |
| `dmOnly` | default `true` when `authMode` is `user`. Stored only; the caller enforces it |
| `allowedGroups` | the groups (from your `groups` resolver) granted `connector:<slug>` |
| `ownerScope`, `owner` | `org` (default) or `user` with `owner` a user principal: a personal connector, for its owner only |
| `identity` | `{ emailDomains?, matchEmail? }`. Stored for the next step (checking the connected account's email at connect time); nothing checks it yet |
| `id`, `createdBy`, `createdAt`, `updatedAt` | set by open-connect |

A save sends the whole connector (no partial updates). A `clientSecret` left out keeps the stored one while the connector points at the same place; `null` removes it.

**Not allowed for a connector** (each needs a connection in code): Slack, GitHub Apps, signed providers (`JWT`, `TWO_STEP`), client credentials (`OAUTH2_CC`), and any catalog entry that needs `connectionConfig` (a subdomain, a region). A connector can't set `connectionConfig` or `overrides`: a catalog template filled from a database row could point a token request anywhere. Scopes on an `API_KEY` or `BASIC` provider, and a client on one, are refused.

## Code wins

A connector whose slug is a connection or tool in code is refused at save, and a row with such a slug (written before the code changed, or straight to the table) is ignored at load and reported through `onError`. The connection in code is used. `open-connect:admin` comes only from grants in code: a connector grants `connector:<slug>` and nothing else, so no row can make anyone an admin. Code never grants or requires a `connector:` capability (above), so neither side can reach into the other.

A row the engine can't use (an unknown provider, a URL the rules refuse, a client secret it can't decrypt, a personal connector while they are off) is skipped and reported through `onError` as a `config_error`. The rest keep working; the admin list shows it with `active: false` and `problem`.

## How changes reach every process

Each write (save, delete, a key rotation's re-seal) bumps one revision counter (`connector_revision`) in the same transaction, and stamps the row it wrote with that revision as its `version`. Every entry point (`token`, `listTools`, `connectUrl`, the connect routes, `disconnect`, the reads below) first checks it: at most once per `definitionsRefreshMs`, it reads the counter (one small query) and reloads the connectors only when it moved.

- `definitionsRefreshMs` defaults to 5000 (our choice): a change reaches other processes within about five seconds. `0` checks on every call.
- A write through this process's admin API reloads this process at once.
- Until a process has reloaded, which takes up to `definitionsRefreshMs`, it serves the connectors it had. A deleted connector's credentials are gone already (below), so it refuses most calls with `not_connected`; but in that window it can still finish a connect for the deleted connector and use the credential it stores. Once it reloads, such a credential (stamped with an id no connector has) is never used: `token()` deletes it and refuses with `not_connected`, the connection list leaves it out, and a disconnect deletes it without revoking it at a provider. To close the window, lower `definitionsRefreshMs` (`0` checks on every call).

## Security defaults

- **URLs.** A connector's own URLs (`url`, `specUrl`, a catalog MCP entry's server URL) are checked at save and again at load. The URLs the MCP discovery finds from there (authorization servers, metadata, registration, token endpoints) are checked when they are fetched. Every fetch goes through the guarded fetch: https only, no user name or password in the URL, no loopback, private, link-local or CGNAT address, DNS pinned (design §9). Connectors never get MCP dev mode, which only MCP URLs written in code get, so a stored loopback URL can't turn the guard off. The only exception is the engine's `allowHosts` option (default empty), for tests and self-hosted internal servers, and it applies to org connectors only: a personal connector never gets it, at save, at load or at fetch time, so a person can't point their own connector at an internal host the operator allowed for an org one. For `openapi`, the OAuth endpoints are the catalog's own, never the row's.
- **Personal connectors are off** unless the engine sets `allowUserConnectors: true`. When on, a person may create, change and delete their own (owner must be themselves, `authMode` must be `user`, `allowedGroups` must be empty) without being an admin, up to `maxUserConnectorsPerOwner` of them (default 20, our choice: room for the services one person uses, while one person can't fill the table every process loads). One more is refused `not_granted`.
- **Writes are checked against what they read.** A save or delete decides who may make it from the row it read, then writes only while the row is still that one: a create only while the slug is still free, a change or delete only while the row's `version` is the one read. Otherwise it is refused with `conflict` and nothing is written, so a person's create can't overwrite an admin's that landed meanwhile, and a stale read never decides which secret is kept.
- **Admins.** Every other write needs the actor to hold `open-connect:admin` through a grant in code.
- **Every write is audited** (`connector_save`, `connector_delete`) with the actor and the service caller, allowed or refused with its code. The client secret is never in an audit event, an error message, a read or a log line; tests check this.
- **Credentials don't outlive their connector.** Each connector has a random `id`, new whenever it is created or its target changes (protocol, provider, url, authMode, clientId, authorizationServer, owner). Credentials and connect links record it, and one recorded for another id is refused: a credential is deleted on use and refused with `not_connected` (the connectors are read again first, so one made for a connector this process hasn't loaded yet is kept, and the call refused `unavailable`), and a link with `flow_error`. Deleting a connector also deletes every principal's credential for it (revoking at the provider first where the catalog names a revoke URL) and its MCP client registrations. Repointing one deletes them too, without revoking: by then the connector names the new target, not the one the tokens came from.

## What open-connect enforces, and what the caller must

open-connect hands out tokens; it never runs a tool and never sees a channel. So:

| Rule | Who enforces it |
|---|---|
| Who may use the connector (`allowedGroups`, owner) | open-connect: the grant check in `token()` |
| Scopes | open-connect: the scope check |
| `toolFilter` | open-connect refuses the token (`not_granted`) when the request's `remoteTool` is blocked or not allowed, or when the connector has a filter and the request names no `remoteTool`. A `remoteTool` must be a tool name (1 to 128 letters, digits, `_`, `-` or `.`), and the token's audit event records it. The token still reaches the whole server, so the caller must also keep the model to the tools it asked for |
| `approval` | the caller: ask the person before running the tool. Read it with `connectorPolicy` |
| `dmOnly` | the caller: run the connector only in a direct message. Read it with `connectorPolicy` |
| `identity` | nothing yet |

## Library API

```ts
const connect = openConnect({
  storage: postgresStorage(pool),
  encryptionKeys,
  baseUrl: "https://app.example.com/connect",
  connections: {},
  grants: { "open-connect:admin": ["group:platform"] },
  groups: (principal) => lookUpGroups(principal),
  allowUserConnectors: false, // the default
  maxUserConnectorsPerOwner: 20, // the default
  definitionsRefreshMs: 5000, // the default
});

// Admin. Writes throw Refusal("not_granted") without open-connect:admin, OpenConnectError("bad_request")
// naming the field (never its value), or OpenConnectError("conflict") for a stale expectedRevision or a
// connector another write changed since this one read it.
const { revision, connectors } = await connect.admin.listConnectors();
await connect.admin.getConnector("notes"); // ConnectorInfo | null
await connect.admin.saveConnector(
  { slug: "notes", name: "Notes", protocol: "mcp", url: "https://mcp.notes.example/mcp", authMode: "user", allowedGroups: ["support"] },
  { type: "user", id: "admin-1" },
  { expectedRevision: revision, caller: "web" },
); // { revision, connector }
await connect.admin.deleteConnector("notes", { type: "user", id: "admin-1" }); // { deleted, credentialsDeleted }
await connect.admin.isAdmin({ type: "user", id: "admin-1" });

// A person's side.
await connect.listAvailableConnectors({ type: "user", id: "alice" });
// [{ slug, name, description?, protocol, authMode, status: "connected" | "not_connected" | "reconsent_required", canConnect }]
await connect.connectUrl({ connection: "notes", principal: alice }); // the usual connect link; not_granted unless alice may use it
await connect.connections.revoke("notes", alice); // the usual disconnect

// Each tool call.
await connect.token({ connection: "notes", principal: alice, tool: "notes", remoteTool: "search_notes" });
await connect.connectorPolicy("notes", alice, "search_notes"); // { approval, dmOnly, allowed }
// connectorPolicy refuses not_granted unless alice may use "notes", the same answer as for no such connector.
```

`canConnect` is false for an `app` connector: an admin connects the shared credential with `connectUrl({ principal: APP_PRINCIPAL })`. The library's settings route (`GET /connect/connections`, with `authenticate`) lists the connectors the signed-in person may use beside the connections in code.

## Service API

| Endpoint | Caller flag | Body or query | Answer |
|---|---|---|---|
| `GET /v1/connectors` | `manageConnectors` | `?actor=user:admin-1` (an admin) | `{ revision, connectors }` |
| `GET /v1/connectors/:slug` | `manageConnectors` | `?actor=` (an admin, or the personal connector's owner) | `{ connector }`; 404 `{ error: "connector_not_found" }` for an admin; 403 for anyone else, whatever the slug |
| `PUT /v1/connectors/:slug` | `manageConnectors` | `{ actor, connector, expectedRevision? }`; `connector.slug` must be the path's | `{ revision, connector }`; 409 `{ error: "conflict" }` for a stale revision |
| `DELETE /v1/connectors/:slug` | `manageConnectors` | `?actor=` | `{ deleted, credentialsDeleted }` |
| `POST /v1/connectors/available` | `connectors` | `{ principal }` | `{ connectors }` |
| `GET /v1/connectors/:slug/policy` | `connectors` | `?principal=user:alice&remoteTool=` | `{ approval, dmOnly, allowed }`; 403 `not_granted` unless the principal may use the connector, whether or not it exists |
| `POST /v1/token` | | `remoteTool?` added | |

Caller config:

```json
{
  "callers": {
    "web": { "tokenSha256": "…", "connections": [], "connectors": true, "manageConnectors": true },
    "bot": { "tokenSha256": "…", "connections": ["linear"], "connectors": true }
  },
  "grants": { "open-connect:admin": ["group:platform"] },
  "allowUserConnectors": false,
  "maxUserConnectorsPerOwner": 20,
  "definitionsRefreshMs": 5000,
  "allowHosts": []
}
```

- `connectors: true` lets the caller use every connector the way it uses its `connections`: tokens, links, the tool list, the connection list and revokes. `connections` may then be empty.
- `manageConnectors: true` lets the caller call the admin routes. The service has no session for the person, so it trusts the caller to name the actor truthfully; the actor still needs `open-connect:admin` from the config (or owns the personal connector). Give it only to a caller that authenticates its users, like your web UI's backend.
- A refused call is `403 not_granted` and audited with the caller.
- `PUT /v1/connectors/:slug` has its own body bound, the largest connector `CONNECTOR_LIMITS` allows with its actor and a revision: 614,381 bytes. Every other `/v1` route keeps the smaller bound (design §7).

The client mirrors these: `client.connectors.list(actor)`, `.get(slug, actor)` (null only for the route's own `connector_not_found` 404: another 404, such as an older server's, is `unavailable`), `.save(connector, actor, { expectedRevision? })`, `.delete(slug, actor)`, `.available(principal)`, `.policy(slug, principal, remoteTool?)`, and `client.token({ …, remoteTool })`. A 409 conflict comes back as `OpenConnectError("conflict")`.

## Storage

`Storage` gains `listDefinitions`, `getDefinition`, `saveDefinition(row, { expectedRevision?, expectedVersion?, ownerLimit? })` (returns `{ revision }` or `{ refused: "conflict" | "owner_limit" }`), `deleteDefinition(slug, { expectedVersion? })`, `definitionsRevision` and `swapDefinitionSecret`; a storage without the connector tables throws `DefinitionsMissingError` from them. A custom `Storage` must implement them; `@open-connect/storage-conformance` tests them. In Postgres, `connector_definitions` holds the slug, the id, the version, the connector as jsonb, the sealed client secret and its key id, and the times; `connector_revision` holds one row. Each write is one short transaction that first locks the revision row, so writes run one at a time and each check (revision, version, owner count) sees every write before it; a transaction-mode pooler keeps a transaction on one connection. `migrate` closes both tables like the others. `rotate-key` re-seals client secrets too.

**Upgrading:** run `migrate` before starting the new version. Until migration 3 has run, the engine uses no stored connector and reports that once through `onError`; connections in code keep working, and the admin API refuses with `unavailable`. Once `migrate` runs, the next check finds the tables, with no restart. `rotate-key` fails until then.

## What isn't tested

Everything here runs against the fake provider and the fake MCP server in `testing/`, on 127.0.0.1 through `allowHosts`; personal connectors, which never get `allowHosts`, reach it through an injected fetch that shows it at a public address. Nothing has been tried against a real MCP server or a real provider as a connector. An `openapi` connector on an OAuth provider is tested up to the authorize URL (client id, no secret in it), not through a real token exchange; on an API-key provider it is tested end to end through the connect form. The eve adapter (`openConnectAuth`) is built per tool in code and doesn't pick up connectors; the eve bridge that will use them, and the web UI, live in other repositories.
