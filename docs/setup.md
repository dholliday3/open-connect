# Set up open-connect

Step by step, for the library inside your app. Step 13 runs the same engine as a standalone service. For an eve agent, follow [eve.md](eve.md) instead: its extension runs the migrations, mounts the routes and sets `baseUrl` and the return origins for you (steps 4, 6 and 7).

Every name below (options, routes, commands, env vars, refusal codes) is the code's. The design and the reasons behind it are in [design.md](design.md).

**Before you rely on it:** everything here is tested against a local fake provider only. Read [Not yet run against real providers](#not-yet-run-against-real-providers) first.

## 1. Install

```sh
npm install @dholliday3/open-connect pg         # the library
npm install @dholliday3/open-connect-eve        # for an eve agent (pg comes as a peer)
npm install @dholliday3/open-connect-server     # the standalone service
```

| Package | What it is |
|---|---|
| `@dholliday3/open-connect` | the library: the engine (`openConnect()`, `token()`, the connect routes, in-memory storage); `/postgres`, Postgres storage and `migrate()`; `/client`, the service's HTTP client; and the `open-connect` CLI (`migrate`, `rotate-key`, `prune-audit`, `generate-key`) |
| `@dholliday3/open-connect-eve` | the eve extension; it depends on `@dholliday3/open-connect` |
| `@dholliday3/open-connect-server` | the standalone service; it depends on `@dholliday3/open-connect` |

`pg` is an optional peer of `@dholliday3/open-connect`: install it when you use `/postgres` or the CLI, not for the in-memory storage or the client alone. `eve` has `eve` and `pg` as peer dependencies, and eve itself needs Node 24. A backend that only calls the service needs just `@dholliday3/open-connect`, for `/client`, `isRefusal` and the `Refusal` type.

**From this repository instead** (an unreleased change, say): `pnpm install && pnpm pack:all` writes the three tarballs to `dist-pack/`. Install the ones you need in one command, the library's always among them, since the other two depend on it at exactly their own version: `npm install ./open-connect.tgz ./open-connect-eve.tgz pg`. With pnpm, also add an override that points `@dholliday3/open-connect` at its tarball.

The three tarballs were checked by installing them with npm into an empty project and importing each package and subpath (a `Refusal` from `/client` is an instance of the main entry's `Refusal`, migrations into a throwaway schema with `/postgres`, the service and the eve runtime import), type-checking those imports, and running both CLIs' `--help`.

**How the library is packed.** In this repository the library is still four workspace packages: `packages/core`, `packages/postgres` and `packages/client` are private, and `packages/open-connect` re-exports them. The build (`scripts/bundle-internal.mjs`) copies their built files into `@dholliday3/open-connect`'s `dist/_internal` and points its imports there, so the published package needs no private one. CI packs every published package and fails if one names or imports a private package (`scripts/check-pack.mjs`). Only `@dholliday3/open-connect` and its subpaths are public; `_internal` paths can change in any release.

**Publishing** (the maintainer starts it: Actions > publish > Run workflow, from main). Each published package has `files`, `exports`, `license`, `repository` and `publishConfig.access: "public"`, and all three share one version. To release:

1. Set the same `version` in `packages/open-connect`, `packages/eve` and `packages/server` (eve and server depend on the main package at exactly that version once packed). Keep the private packages' versions in step too.
2. `pnpm pack:all` and look over the tarballs' contents (`tar -tf dist-pack/<file>`). Each package's `prepublishOnly` runs the workspace build, so a publish never ships without `dist`.
3. Run the `publish` workflow. It runs the type-check, lint, tests, build and `scripts/check-pack.mjs`, then `pnpm -r publish --access public` with npm provenance, which skips the private packages, publishes `@dholliday3/open-connect` before `-eve` and `-server`, skips a version already on npm and rewrites `workspace:*` as `pnpm pack` does. It needs the `NPM_TOKEN` repo secret: a granular npm token that can publish to `@dholliday3`.
4. Tag the commit (`git tag v0.3.0 && git push origin v0.3.0`, with the version you set).

`@dholliday3/open-connect` and `-server` need Node 22.18 or later. `@dholliday3/open-connect-eve`, and building this workspace (eve's `eve extension build`), need Node 24; CI runs Node 24.

## 2. Make an encryption key

Credentials are encrypted with AES-256-GCM. A key is exactly 32 bytes, given as base64 (or raw bytes). Anything else stops startup with a `config_error`.

```sh
pnpm exec open-connect generate-key   # from @dholliday3/open-connect
# or
openssl rand -base64 32
```

Keep it outside the database, for example as `OPEN_CONNECT_KEY` in your secret store. Each stored row records the id of the key that sealed it, so you can rotate later ([step 12](#12-rotate-the-encryption-key)).

## 3. Give open-connect its own Postgres role

Tables live in one schema, `open_connect` by default. Each `migrate` revokes every grant in that schema from every other role, `PUBLIC` included, and fails if another role owns something there. So run open-connect, both `migrate` and the app's storage pool, as a role used only by open-connect.

As the database's owner (on RDS, Neon or Supabase, usually the admin user the host gave you), make the role and let it create its schema:

```sql
CREATE ROLE open_connect LOGIN PASSWORD '…';
GRANT CREATE ON DATABASE your_db TO open_connect;
```

Then run `open-connect migrate` as `open_connect` ([step 4](#4-run-the-migrations)). It creates the schema, owned by `open_connect`. Once it has run, you may `REVOKE CREATE ON DATABASE your_db FROM open_connect`: later runs find the schema and don't need it.

- **With a superuser** you can instead make the schema for the role and grant nothing on the database: `CREATE SCHEMA open_connect AUTHORIZATION open_connect;`. A non-superuser admin can't: on Postgres 16 and later it fails with `must be able to SET ROLE "open_connect"`. Don't get round that by granting the role to your admin user, since members of the role can read its rows.

- Give your app a second connection string for this role, for example `OPEN_CONNECT_DATABASE_URL`, and use it for open-connect's pool only.
- Three kinds of role can still read the rows, and Postgres can't stop them: superusers, members of the `open_connect` role, and members of `pg_read_all_data`. They see ciphertext only. Don't make your app's role a member.
- If the app and open-connect share one role, the schema is only as closed as that role.
- **Connection poolers.** Any URL works: a direct connection, a session-mode pooler, or a transaction-mode one (PgBouncer in transaction mode, Supabase's and Neon's pooled URLs, serverless). Credential locks are lease rows in Postgres, not session locks, so no query needs to land on the same server connection as another. `postgresStorage(pool, { leaseMs })` sets how long a lock lasts without renewal; the default is 60 seconds ([design.md §8](design.md#8-data-model)). The holder renews its lease on the same pool as everything else, so size the pool so renewals aren't starved.

## 4. Run the migrations

```sh
OPEN_CONNECT_DATABASE_URL=postgres://open_connect:…@host/db pnpm exec open-connect migrate
```

| Flag | Default |
|---|---|
| `--database-url <url>` | `$OPEN_CONNECT_DATABASE_URL`, then `$DATABASE_URL`. Prefer the variable: other users on the machine can see command lines |
| `--schema <name>` | `open_connect` |

It prints `Applied migrations 1, 2, 3, 4, 5 to open_connect.` or `open_connect is up to date.` Running it again is safe; concurrent runs wait on a transaction-scoped advisory lock, and each run is one transaction, so it works through a transaction-mode pooler too. After a rollback to an older version, it applies nothing and leaves the newer migrations in place: migrations only add.

From code, `migrate(pool)` (or `migrate(pool, { schema })`) from `@dholliday3/open-connect/postgres` does the same; the examples call it at startup.

### Audit retention

Every `token()` call writes a row to `audit_events`, and by default none is ever deleted. To keep a number of days:

```ts
openConnect({ …, audit: { retentionDays: 90 } });
```

That says what to keep; open-connect runs no timer, so something has to run the clean-up. Pick one:

- **An eve agent:** put `audit: { retentionDays: 90 }` in the mount. The extension's schedule does it once a day.
- **Your own scheduler:** call `await connect.audit.prune()`. It returns `{ deleted, done }`. On a host with a time limit pass `{ maxMs: 60_000 }`; `done: false` means the next run goes on from there.
- **A command,** by hand or from cron: `open-connect prune-audit --days 90`, or for the service `open-connect-server prune-audit` (its config's `audit.retentionDays`, or `--days`).

It deletes 1,000 rows at a time, oldest first, one short statement each, and skips rows another process is deleting, so it is safe beside the running app, through a transaction-mode pooler, and in several processes at once. Rows it deletes are gone: export them first if you must keep them. The first run on a table that has grown for long may take minutes; let autovacuum, or a `VACUUM`, make the space reusable.

### Upgrading

**From 0.2.2 to 0.3.0.** No migration, and nobody connects again. Stored connectors keep their settings. In this order:

1. Upgrade the service before its clients: `connectors.tools()` needs the new one.
2. Upgrade every process on a database before you save a connector with `reviewedTools` or mode `writes`. An older process ignores `reviewedTools` (and drops it when it saves the connector), and asks every time for `writes`.
3. Have your settings page send `reviewedTools` and `newTools` back, or its next save removes them.

Breaking changes:

- **`connectorPolicy`** (and the client's `connectors.policy`) takes the tool as an object, and answers `always`, `once` or `never` only:

  ```ts
  await connect.connectorPolicy("notes", alice, "search"); // before
  await connect.connectorPolicy("notes", alice, { name: "search", readOnly: true }); // after; readOnly if the server marks it so
  ```
- **A shared (`app`) connector that nobody connected, or that must be connected again, is now offered to an eve agent**, whose call fails with the reason. To leave it out as before, set `connectors: { offerDisconnected: false }` in the mount. On eve 1.26 and later its name now counts before it is connected: a connector called `lookup` beside the agent's own tool `lookup` fails every turn ([names from eve 1.26](eve.md#names-from-eve-126)).
- **`onError` hears of more.** A connector an eve agent can't use is reported once a turn, also when open-connect itself can't be built. The error says which connector or what couldn't be read; what was thrown, with its `code`, is its `cause`. Give `connectors: { onUnavailable }` to get these apart from other errors.
- **The mount refuses a `connectors` option it doesn't know,** or one of the wrong type. Its functions must answer at once: a connector whose `filter` returns a promise is now left out, where it was let through.
- **OpenAPI names.** `toolFilter` and `approval.perTool` have always gone by eve's name for an operation in eve. A block or a stricter mode now counts under that name in `token()`, `connectorPolicy` and `listRemoteTools` too: a block on `report_delete` also blocks the `operationId` `report.delete` there. An allow list under eve's name now shows in `listRemoteTools`, but `token()` and `connectorPolicy` still need the `operationId`.
- **An eve agent reads an OpenAPI connector's spec** when the connector has a block list or a `perTool` mode, so that both hold for the operation and not only for its name. A tool never asks less often than before. With both an allow list and a block list and a spec open-connect can't read (YAML), a name eve could give a blocked operation now asks before every call.
- **A custom `Storage`** must keep `reviewedTools` and `newTools` with the rest of the connector, or new tools aren't held back. Run the conformance suite again.
- **The service refuses `alsoFor`** on `POST /v1/token`, since only the library checks it.
- **`listAvailableConnectors`** returns the rules to enforce: `toolFilter` and `approval` with `newTools` worked in, so `toolFilter` can have both lists. Read the admin's own settings with `admin.getConnector`. `ApprovalMode` has a fourth value, `writes`; code that handles each mode by name should ask for one it doesn't know.
- **A custom reader of `listRemoteTools`** gets `approval` on each tool and `missing` on the list.

New: [tools nobody has reviewed](self-serve.md#tools-nobody-has-reviewed), [mode `writes`](self-serve.md#when-a-tool-asks), and for eve agents [your own approval rule](eve.md#your-own-approval-rule), [turns other people join](eve.md#turns-other-people-join) and [connectors something is wrong with](eve.md#connectors-something-is-wrong-with).

To protect a connector you already have against renamed tools, list its tools, check them, and save it again with their names in `reviewedTools`.

**From 0.2.0 to 0.2.2.** No migration (0.2.1 was never published). Tool sources now list the server of every catalog MCP entry with a fixed URL, and `highlevel-mcp`, `justworks-mcp`, `lattice-mcp`, `noon-mcp`, `ramp-mcp`, `campfire-mcp`, `prosperstack-mcp` and `salesmsg-mcp` are new. Upgrade every process on a database before you save a connector for `meta-mcp`, `google-calendar-mcp`, `google-mail-mcp` or `stitch-mcp`. The eve mount's `connectors` option takes `connectionName`. Moving an agent to eve 1.26 or later changes the names of its connector tools: read [names from eve 1.26](eve.md#names-from-eve-126) first.

**From 0.1.0 to 0.2.0.** No migration. Upgrade every process on a database before you save a connector with `mcpAuth`.

- **A key in the query string or body.** A connection in code to a provider whose catalog entry puts its key only there now fails at startup ([which ones](self-serve.md#the-model)). If your own code places `token()`, or eve's OpenAPI client places it by the spec's security scheme, add `overrides: { proxy: { query: {} } }` (or `body`). A stored connector to one is ignored and reported to `onError`; there is no override for it, so move it to a connection in code.
- **Typed keys are tried before they are stored** ([how](self-serve.md#a-typed-key-is-tried-first)), so tests that save made-up keys may fail: set `checkKeys: false` there.
- **Salesforce tokens** are refreshed about every 7 minutes of use, since Salesforce doesn't say how long they last. One with no refresh token (the `refresh_token` scope wasn't granted) is handed out as it is; when Salesforce turns it down, ask the person to connect again. Where your org's session timeout is longer than 15 minutes you can set `overrides: { token_expires_in_ms }`.
- **eve approvals.** On eve 1.26 and later, connectors with `approval` `never` or `once` asked every time; they now follow their setting.
- **A custom `Storage`** needs `pruneAudit` only for `audit.retentionDays`.

**Upgrading to a version with migration 4.** Migration 4 adds two audit columns: `tool_filter_enforced` (a connector token the eve bridge asked for, which applies the tool filter itself) and `host` (the host an MCP probe reached). Until it runs, audit events are written without them.

**Upgrading to a version with migration 3.** Migration 3 adds the `connector_definitions` and `connector_revision` tables for [self-serve connectors](self-serve.md). Run `migrate` before starting the new version. Until it has run, a process uses no stored connector and reports that once through `onError`; connections in code keep working, the admin API refuses with `unavailable`, and `rotate-key` fails. The tables are picked up at the next check once `migrate` runs.

**Upgrading from a version without migration 2.** Earlier versions locked credentials with Postgres advisory locks; this one uses lease rows. During a rolling deploy, old and new processes don't exclude each other, so two of them can refresh the same credential at once. Stop the old processes before starting new ones, or accept a brief risk of a double refresh, which a provider that rotates refresh tokens may answer by revoking one of them (the user reconnects).

## 5. Configure it

```ts
// lib/connect.ts
import { openConnect, type Principal } from "@dholliday3/open-connect";
import { postgresStorage } from "@dholliday3/open-connect/postgres";
import pg from "pg";

// Your app's own sign-in and group lookup.
declare function sessionPrincipal(request: Request): Promise<Principal | null>;
declare function groupsOf(principal: Principal): Promise<string[]>;

// The open_connect role from step 3.
const pool = new pg.Pool({ connectionString: process.env.OPEN_CONNECT_DATABASE_URL });
// Without a listener, one idle connection dropped by the database ends the process.
pool.on("error", (error) => console.error("Lost an idle database connection:", error.message));

export const connect = openConnect({
  // Pass { schema } if you changed it.
  storage: postgresStorage(pool),
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY! } },
  // The public URL the connect routes are mounted at (step 6).
  baseUrl: "https://app.example.com/connect",
  connections: {
    linear: {
      provider: "linear",
      clientId: process.env.LINEAR_CLIENT_ID!,
      clientSecret: process.env.LINEAR_CLIENT_SECRET!,
    },
    posthog: { provider: "posthog", connectionConfig: { subdomain: "us" } },
  },
  tools: {
    "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" },
    "linear.write": { connection: "linear", scopes: ["write"], token: "user", capability: "linear.write" },
    "posthog.query": { connection: "posthog", token: "app", capability: "analytics" },
  },
  grants: {
    "linear.read": ["group:engineering", "group:support"],
    "linear.write": ["group:engineering"],
    analytics: ["group:engineering", "agent:triage-bot"],
  },
  groups: (principal) => groupsOf(principal),
  authenticate: (request) => sessionPrincipal(request),
  onError: (error) => console.error("open-connect:", error.message),
});
```

**connections.** Name → `{ provider, ... }`. `provider` is a name from open-connect's catalog ([providers.md](providers.md)) or, while `catalog.nangoFallback` is on (the default), from the pinned `@nangohq/providers` catalog. A name must match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` and can't be `callback`, `form` or `connections`, since it becomes a path segment. Fields you may set, from `ConnectionDefinition` in `packages/core/src/types.ts`:

| Field | For |
|---|---|
| `clientId`, `clientSecret` | your OAuth app |
| `scopes` | scopes asked for at every consent, on top of the tools' |
| `connectionConfig` | values for the catalog's `${connectionConfig.*}` templates (a subdomain, a host, an account) |
| `overrides` | replace catalog fields for this connection, for example `{ proxy: { base_url: "https://posthog.acme.com" } }` |
| `appId`, `privateKey` | GitHub App; `privateKey` also for Google service accounts and Snowflake |
| `impersonate` | Google service account: principal → Workspace email |
| `slackAppId`, `slackTeamId`, `slackManifest` | Slack ([step 11](#11-provider-specific-setup)) |
| `clientMetadataUrl` | an MCP server that takes client ID metadata documents |
| `authorizationServer` | MCP with `clientId` and `clientSecret`: the issuer the client is registered with; the secret is never sent to another |
| `identity` | Google OAuth: which account may connect (`emailDomains`, `hostedDomains`, `matchEmail` with the `emailOf` option), checked at the callback ([self-serve.md](self-serve.md#identity-check-at-connect-time)) |
| `exactScopes` | OAuth and MCP: refuse a token that carries scopes the connection didn't ask for ([self-serve.md](self-serve.md#exact-scopes)) |

**tools.** Name → `{ connection, scopes?, token, capability }`, plus `permissions` and `allRepositories` on a GitHub App. `token` says whose credential the tool uses:
- `"user"`: the caller's own. Each person connects their own account.
- `"bot"` or `"app"`: the app's one shared credential, held by `app:app` (`APP_PRINCIPAL`). An admin connects it once.

Consent asks for the union of the enabled tools' scopes on that connection (plus the connection's `scopes` and the catalog's defaults).

**grants.** Capability → list of holders: `user:<id>`, `agent:<id>`, `app:app`, or `group:<name>`.

**groups.** `(principal) => string[]`, sync or async, returning bare group names (`"engineering"`, not `"group:engineering"`). It runs on every token request. If it throws, the request is refused `unavailable` and the error goes to `onError`.

**Changing `identity` or `exactScopes` in code** checks new connects and refreshes (`exactScopes`) only: credentials connected before keep working. To make everyone pass the new rule, disconnect them once:

```ts
for (const { principal } of await storage.listCredentials({ connection: "drive" })) {
  await connect.connections.revoke("drive", principal);
}
```

A self-serve connector does this by itself ([self-serve.md](self-serve.md#the-model)).

**emailOf and verifyConnect.** `emailOf: (principal) => Promise<string | null>` says a principal's email, for `identity.matchEmail`. `verifyConnect: (context) => true | { refuse }` adds your own check at every OAuth and MCP callback, after the built-in ones, with the verified identity claims and granted scopes (never a token). Both are described in [self-serve.md](self-serve.md#identity-check-at-connect-time).

**Principals** are `{ type: "user" | "agent" | "app", id }`. `user` is a person, by your app's user id; `agent` is an agent acting as itself; `app` is the app as a whole.

**authenticate or allowBearerLinks.** Reading `connect.handler` throws a `config_error` unless one is set.
- `authenticate: (request) => Principal | null` reads your own session. With it, a connect link opens only for the principal it names, the callback finishes only for that same principal, and the list and disconnect routes are on. Your session cookie must be `SameSite=Lax` (or `None`): the callback is a cross-site navigation from the provider, so a `Strict` cookie isn't sent.
- `allowBearerLinks: true` serves the routes without it. A link then connects whoever opens it within 10 minutes to the principal it names. Send it only in a private message.

**Checked at startup:** tool and grant shapes, connection names, that every tool's connection exists, that each connection's auth mode has a flow here (no `APP` entry but `github-app`; no `AWS_SIGV4`, `CUSTOM` or `INSTALL_PLUGIN` entry; a `TWO_STEP`, `JWT`, `SIGNATURE`, `BILL`, `OAUTH1` or `TBA` entry only in a shape open-connect runs, [design.md §4](design.md#credentials-the-catalog-declares-two_step-jwt-signature-bill)), and provider rules (a GitHub App tool needs `permissions` and can't be `user`; a Snowflake tool can't be `user` or declare scopes; a Google service-account tool must declare scopes). A bad config throws `OpenConnectError` with code `config_error` from `openConnect()`.

**Connectors added at runtime.** Everything above is code, and changes with a deploy. An admin can also add MCP and catalog connectors while the app runs; they are stored in Postgres, and code-defined connections win over them. Four options govern them: `allowHosts` (hosts an org connector URL may use over plain http or on an internal address, default none), `allowUserConnectors` (personal connectors, default off), `maxUserConnectorsPerOwner` (default 20) and `definitionsRefreshMs` (how often each process checks for changes, default 5 seconds). Admins are the holders of the `open-connect:admin` capability in `grants` above. See [self-serve.md](self-serve.md).

## 6. Mount the connect routes

`connect.handler` is one `(Request) => Promise<Response>`. Mount it so its path is the path of `baseUrl`: the handler answers 404 for anything else.

**Hono** (`examples/hono`, `baseUrl` `${PUBLIC_URL}/connect`):

```ts
app.all("/connect/*", (c) => connect.handler(c.req.raw));
```

**Next.js App Router** (`examples/next`, `baseUrl` `${PUBLIC_URL}/api/connect`):

```ts
// app/api/connect/[...path]/route.ts
import { connect } from "../../../../lib/connect";

async function handler(request: Request): Promise<Response> {
  return connect.handler(request);
}

export { handler as DELETE, handler as GET, handler as POST };
export const dynamic = "force-dynamic";
```

In `next.config.ts`, set `serverExternalPackages: ["pg"]`. Next can load a module more than once, so the example keeps one instance on `globalThis` (`examples/next/lib/connect.ts`).

The routes, under `baseUrl`:

| Route | Does |
|---|---|
| `GET /:connection?session=…` | shows a Continue button; doesn't use up the link (link previews send GETs) |
| `POST /:connection` | starts the connect: a page that forwards to the provider, or a form for API-key and basic-auth providers |
| `GET /callback` | finishes an OAuth connect |
| `POST /form` | stores what a connect form posted |
| `GET /connections` | the signed-in principal's connections, every configured one with `connected` (needs `authenticate`) |
| `DELETE /connections/:connection` | deletes the signed-in principal's credential, revoking it at the provider only with `revoke_url` ([step 8](#8-connect-a-person)) (needs `authenticate`) |

## 7. Set baseUrl, allowedReturnOrigins and the callback URL

- **`baseUrl`** is the public URL of the mount, for example `https://app.example.com/connect`. Over `https`, the browser cookie gets the `__Host-` prefix.
- **The callback URL** is `${baseUrl}/callback`. Register it with each OAuth provider:

  | Where open-connect runs | Callback URL |
  |---|---|
  | `examples/hono` | `${PUBLIC_URL}/connect/callback` |
  | `examples/next` | `${PUBLIC_URL}/api/connect/callback` |
  | an eve agent ([eve.md](eve.md)) | `${AGENT_URL}/eve/v1/open-connect/callback` |
  | the service | `${PUBLIC_URL}/connect/callback` |

  | Provider | What to register |
  |---|---|
  | OAuth2 (Linear, Notion, Google, HubSpot, Ramp…) | the callback URL, in the provider's OAuth app |
  | Slack | nothing by hand: `slack.manifest()` and `slack.syncManifest()` add it to `oauth_config.redirect_urls` |
  | MCP with dynamic registration | nothing: open-connect registers a client with the callback |
  | MCP with `clientMetadataUrl` | your client ID metadata document's `redirect_uris` must include it |
  | GitHub App, Google service account, Snowflake, API-key and basic-auth providers | nothing: no OAuth redirect |

- **`allowedReturnOrigins`** lists the origins a `returnTo` may point at. Unset, it is `baseUrl`'s origin alone. Setting it replaces that default, so list `baseUrl`'s origin too if you still send people back there. A `returnTo` elsewhere makes `connectUrl()` throw `bad_request`. Add the origin of every page you send people back to (eve's callback origin, for an eve agent).

When an OAuth connect ends, the browser goes to `returnTo` with `connected=<connection>`, or with `connect_error=<code>&connection=<connection>`. `<code>` is one of:

| `connect_error` | When |
|---|---|
| the provider's own `error` value, such as `access_denied` | the provider sent the person back with an error (they clicked Deny, or the provider refused the request). A value that isn't 1 to 64 letters, digits, `_`, `.` or `-` becomes `error` |
| `provider_error` | the code exchange failed or timed out, the answer had no token, or it didn't say which account was connected (HubSpot's hub id, Google's ID token, Slack's workspace) |
| `not_granted` | a Slack install or consent came from another workspace than the connection's |
| `not_connected` | a person consented on Slack before the bot was installed, and the connection sets no `slackTeamId` |
| `flow_error` | the answer came from another MCP authorization server than the one the person was sent to (RFC 9207 `iss`), the callback had no code, or a Google top-up was signed in to another Google account |
| `config_error` | the connection's configuration can't finish the exchange (for example a catalog entry with no `token_url`) |
| `unavailable` | anything else, such as storage being down; the cause goes to `onError` |

A failure before the callback's state is checked (an expired or used state, another browser, another signed-in person) shows an error page instead, since the `returnTo` can't be trusted yet. Without a `returnTo`, the browser gets a short "Connected" page, or the error page.

## 8. Connect a person

```ts
const url = await connect.connectUrl({
  connection: "linear",
  principal: { type: "user", id: userId },
  returnTo: "https://app.example.com/settings",
});
// Redirect the signed-in person to url.
```

- The link is single use and lives 10 minutes (`FLOW_TTL_MS`). It names the principal; the principal is never read from the query string.
- `scopes` asks for fewer scopes than the enabled tools need. It must be a subset.
- `connect.connections.list({ principal })` lists stored connections (no secrets). `connect.connections.revoke(connection, principal)` deletes the stored credential. It revokes the token at the provider first when the provider has a `revoke_url`, an RFC 7009 revocation endpoint: open-connect's catalog sets one where the provider documents it, and a connection can set or replace it with `overrides: { revoke_url }`. Nango's catalog sets none. With one, `revoke()` first posts `token` (the refresh token if there is one, else the access token) and `token_type_hint` to that URL, with the client authentication and body format the catalog gives for the token endpoint. A failed call doesn't stop the delete; `revokedAtProvider` in the answer says whether it worked.

  ```ts
  connections: {
    crm: {
      provider: "your-provider",
      clientId: process.env.CRM_CLIENT_ID!,
      clientSecret: process.env.CRM_CLIENT_SECRET!,
      // The provider's RFC 7009 revocation endpoint, from its docs: one that takes a form or JSON POST of `token`.
      overrides: { revoke_url: "https://auth.example.com/oauth/revoke" },
    },
  },
  ```

**The shared credential** (`bot` and `app` tools) belongs to `app:app`. Make its link with `connect.connectUrl({ connection, principal: APP_PRINCIPAL })` and give it to an admin. Refusals never carry a link for it, because whoever opened one would bind their own account as everyone's credential. With `authenticate` set, the link opens only when `authenticate` returns `app:app` for that request; there is no built-in admin flow for this yet. For an API-key or basic-auth credential you can skip the routes: `connect.engine.saveCredentials({ connection, principal: APP_PRINCIPAL, credentials: { apiKey } })` checks the key against the catalog's pattern and stores it. The field names are the catalog's: `apiKey` for API keys, `username` and `password` for basic auth.

## 9. Ask for a token

Call `token()` in the tool, right before the provider call:

```ts
import { isRefusal } from "@dholliday3/open-connect";

try {
  const { headers } = await connect.token({
    connection: "linear",
    principal: { type: "user", id: userId },
    tool: "linear.read",
  });
  await fetch("https://api.linear.app/graphql", {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ query: "{ viewer { id } }" }),
  });
} catch (error) {
  if (!isRefusal(error)) throw error;
  // error.code, error.message, error.connectUrl: see step 10.
}
```

It returns `{ token, headers, expiresAt?, baseUrl?, metadata? }`:
- `headers` are ready to send (`authorization: Bearer …`, or the provider's API-key header).
- `expiresAt` is milliseconds since the epoch. A token that expires within the catalog's `token_expiration_buffer` is refreshed first, under the credential's lock, so two callers make one refresh. When the catalog sets no buffer, the window is half the token's lifetime (from when it was issued or last refreshed). A refresh answer that leaves the lifetime out keeps the last one. When the provider never says and the catalog doesn't either, the token is used until you report it with `rejectedToken`. None of the providers in the README's table sets one; a few other catalog entries do (`exact-online` 30 seconds, `hibob-oauth` and `hoursquare` 60).
- `baseUrl` is the provider's API base with this connection's host filled in (self-hosted PostHog, Metabase).
- `metadata` holds only allowlisted keys, today HubSpot's `portalId`.
- GitHub App tools take `repositories` (required unless the tool sets `allRepositories: true`) and, optionally, narrower `permissions`.
- If the provider answers a call with 401, pass the token back once as `rejectedToken` on the next `token()` call: when it is still the token open-connect holds and it can make another (a refresh token, a login, client credentials, a GitHub App installation token), it makes one first. Otherwise, or when that token was made less than a minute ago, it is ignored. Retry the provider call once with what comes back, not in a loop.

Every call writes an audit event, allowed or refused: `connect.audit.list({ limit: 50 })`. `connect.listTools(principal)` returns the tools that would pass both checks now, without calling any provider, so you can show a model only those.

## 10. Handle refusals

`token()` and `listTools()` only ever throw a `Refusal`. Its `code` is one of six:

| Code | Means | What to do |
|---|---|---|
| `not_granted` | the principal doesn't hold the tool's capability; or the tool isn't enabled, is on another connection, or asks for GitHub permissions or repositories outside what it declared | grant the capability, or fix the call. No link |
| `missing_scope` | the credential lacks scopes the tool declares; `missingScopes` names them | for a `user` tool, send the person `connectUrl`: it asks for the union of the enabled tools' scopes. For a shared credential, an admin connects again |
| `not_connected` | no credential for this connection and principal | send the person `connectUrl` |
| `reconsent_required` | the credential was revoked: the provider refused the refresh token, the OAuth client id or the MCP server URL in config changed, or the GitHub App installation is gone | send the person `connectUrl` |
| `provider_error` | the provider failed or timed out (30 seconds); `providerStatus` and `providerError` carry its status and OAuth error code, never a secret | retry later |
| `unavailable` | storage is down, a stored row can't be decrypted, the groups resolver threw, or the config is wrong; the cause goes to `onError` | check `onError`; retry |

- `connectUrl` is set only for `not_connected`, `reconsent_required` and `missing_scope` on a person's own credential. Pass `refusalLinks: false` to `token()` to leave it out, for example when the refusal goes back to a model or a shared channel.
- `connectUrl()` and the setup calls throw `OpenConnectError` instead, with code `config_error` (bad config) or `bad_request` (a bad argument, such as a `returnTo` on an origin not allowed, or a connection nobody connects through a link: client credentials, a GitHub App, a Google service account or a Snowflake key pair). Refusals for those connections carry no `connectUrl`.
- The eve adapter adds its own reasons (`principal_required`, `turn_steered`, `config_error`): see [eve.md](eve.md#handle-what-goes-wrong).

## 11. Provider-specific setup

**OAuth2 (Linear, Notion, Google, HubSpot, Ramp).** `clientId` and `clientSecret`, and the callback URL registered (step 7). Google always gets `access_type=offline`, `include_granted_scopes=true` and `openid`; HubSpot's hub id is stored as `portalId`.

**MCP servers.** No client id:

```ts
connections: {
  linear: { provider: "linear-mcp" },
  notion: { provider: "notion-mcp" },
  internal: { provider: "mcp-generic", connectionConfig: { mcp_server_url: "https://mcp.example.com/mcp" } },
},
```

open-connect discovers the server's authorization server, registers a client (or uses `clientMetadataUrl`), and stores the registration sealed. A tool with no `scopes` asks for what the server lists.

**Slack.** Set `slackAppId`, `slackManifest` (with `display_information.name` at least) and, optionally, `slackTeamId`. Tools with `token: "bot"` or `"app"` give the bot scopes; tools with `token: "user"` give the user scopes.
1. `connect.slack.manifest("slack")` returns the manifest to create the app from, with scopes and the callback filled in.
2. To keep a live app in step: make an app configuration token at api.slack.com/apps, save it once with `connect.slack.saveConfigToken("slack", { token, refreshToken })`, then call `connect.slack.syncManifest("slack")`. When it returns `permissionsUpdated: true`, the app must be installed again to get the new scopes.
3. An admin installs the bot through `connectUrl({ connection: "slack", principal: APP_PRINCIPAL })`. Each person then consents for their own user token through their own link.

**GitHub App.** `{ provider: "github-app", appId, privateKey }`. Every tool needs `permissions` and `token: "app"` or `"bot"`. An admin links the installation once (an admin-only call: it picks whose repositories the app's tools reach):

```ts
await connect.github.linkInstallation({ connection: "github", principal: APP_PRINCIPAL, installation: { org: "acme" } });
```

`installation` also takes `{ user }` or `{ installationId }`. Each `token()` then gets an installation token narrowed to the tool's permissions and the `repositories` the request names (at most 500), reused from memory for the same narrowing until half its hour is gone.

**Google service account.** `{ provider: "google-service-account", privateKey, connectionConfig: { serviceAccountEmailAddress, delegatedAccessEmailAddress? }, impersonate }`. `user` tools act as the email `impersonate` returns for the principal; `app` and `bot` tools act as `delegatedAccessEmailAddress`, or as the service account. Nothing to connect.

**Snowflake.** `{ provider: "snowflake-jwt", privateKey, connectionConfig: { subdomain, accountIdentifier, userName } }`, with tools on `token: "app"` or `"bot"` and no scopes. `accountIdentifier` and `subdomain` take the org-account form (`MYORG-MYACCOUNT`) or a legacy locator with the region and cloud Snowflake lists for it (`xy12345.us-east-2.aws`, `xy12345.us-east-1`); the JWT uses the locator without its region. `accountIdentifier` also takes SQL's `MYORG.MYACCOUNT`, sent as `MYORG-MYACCOUNT`.

**API keys and basic auth** (PostHog, Metabase, ClickHouse, GrowthBook, Sybill). The connect link shows a form built from the catalog's fields. A `user` tool uses each person's own key; an `app` or `bot` tool uses the one connected for `app:app`. Tools on these connections declare no scopes. Self-hosted hosts go in `connectionConfig` or `overrides.proxy.base_url`; see design.md §5.

## 12. Rotate the encryption key

1. Make a new key: `open-connect generate-key`.
2. Set it as current in every process, keeping the old one: `encryptionKeys: { current: "k2", keys: { k1: oldKey, k2: newKey } }`. Deploy.
3. Re-encrypt every credential, MCP registration and connector client secret:

   ```sh
   OPEN_CONNECT_DATABASE_URL=… \
   OPEN_CONNECT_ENCRYPTION_KEYS='{"current":"k2","keys":{"k1":"<old>","k2":"<new>"}}' \
   pnpm exec open-connect rotate-key
   ```

   It exits 1 while any row still uses an old key (a process still on the old `current` may have written one meanwhile). Run it again until it prints `No rows use an old key.`
4. Drop `k1` from config once 10 minutes have passed since step 2, so connects already in progress can finish.

## 13. Run it as a service

The same engine over HTTP, with its own Postgres. Backends call it with `@dholliday3/open-connect/client` and a service token. Reference: [packages/server/README.md](../packages/server/README.md) and [design.md §7](design.md#7-service-api).

**Config file.** Start from [`packages/server/open-connect.example.json`](../packages/server/open-connect.example.json): `connections`, `tools`, `grants`, `groups`, `allowedReturnOrigins` and `callers`. `{ "$env": "NAME" }` anywhere reads an env var, and a missing one stops startup. `groups` is a map in JSON (`{ "user:alice": ["engineering"] }`), or a function in a JS or TS config (a module whose default export is the config). Options that are functions, such as `impersonate`, need a JS or TS config too.

**Service tokens.** One per caller:

```sh
open-connect-server new-token
# token:       oc_…
# tokenSha256: …
```

Give the token to the caller as a secret. In its entry under `callers`, put `"tokenSha256"` (only hashes from `new-token`), or `"token": { "$env": "TRIAGE_BOT_SERVICE_TOKEN" }` (at least 46 characters, the length `new-token` makes), and `"connections"`, the connections it may use. Two flags, both off by default, and both hand out bearer links (the service's links connect whoever opens them within 10 minutes, `FLOW_TTL_MS`):

- `"refusalLinks": true` puts a live connect link in the caller's `not_connected`, `reconsent_required` and `missing_scope` refusals. Refusals often go on to a model or a shared channel, and anyone there who opens the link first binds their own account to the person it names. Leave it off and mint links with `POST /v1/connect-url` for the signed-in person instead.
- `"manageShared": true` lets the caller make links for, and revoke, `app:app`, the shared credential every `bot` and `app` tool uses. Whoever opens such a link binds their account as that shared credential, so give it only to an admin tool.

Two more flags, also off by default, cover [self-serve connectors](self-serve.md): `"connectors": true` lets the caller use connectors stored in Postgres and list the ones a principal may use, and `"manageConnectors": true` lets it call the admin routes (the principal it names must still hold `open-connect:admin` from the config's grants).

**Environment.**

| Variable | |
|---|---|
| `OPEN_CONNECT_CONFIG` | the config file, or `--config <file>` |
| `DATABASE_URL` | the service's own Postgres, as a role only open-connect uses (`OPEN_CONNECT_DATABASE_URL` wins if set) |
| `OPEN_CONNECT_KEY` | one base64 32-byte key, used as key id `k1` |
| `OPEN_CONNECT_ENCRYPTION_KEYS` | instead, the JSON key set: `{"current":"k2","keys":{"k1":"…","k2":"…"}}`. Not both |
| `PUBLIC_URL` | the origin people and providers reach the service at, no path. Callback: `${PUBLIC_URL}/connect/callback` |
| `PORT` | default 3000 |
| `OPEN_CONNECT_SCHEMA` | default `open_connect` |
| `DATABASE_CONNECT_TIMEOUT_MS` | how long to wait for a new Postgres connection; unset means pg waits forever |
| `OPEN_CONNECT_NANGO_FALLBACK` | `false` looks providers up in open-connect's own catalog only; default `true` |

**Run it.** `serve` (the default command) checks the config and every provider, applies pending migrations, then listens. Other commands: `migrate`, `rotate-key`, `new-token`.

```sh
# Node 22.18 or later
pnpm install && pnpm build
OPEN_CONNECT_CONFIG=./open-connect.json node packages/server/dist/main.js

# Docker, from the repository root
docker build -f packages/server/Dockerfile -t open-connect-server .
docker run -p 3000:3000 \
  -v "$PWD/open-connect.json:/config/open-connect.json:ro" -e OPEN_CONNECT_CONFIG=/config/open-connect.json \
  -e DATABASE_URL -e OPEN_CONNECT_KEY -e PUBLIC_URL -e LINEAR_CLIENT_ID -e LINEAR_CLIENT_SECRET -e TRIAGE_BOT_SERVICE_TOKEN \
  open-connect-server

# One binary, with Bun
pnpm build && pnpm --filter @dholliday3/open-connect-server build:binary
OPEN_CONNECT_CONFIG=./open-connect.json packages/server/bin/open-connect-server
```

The image runs as the `node` user and checks `/healthz`. Terminate TLS in front of it; `PUBLIC_URL` should be `https://` in production.

**Endpoints.** Every `/v1` request sends `Authorization: Bearer <service token>`.

| Endpoint | Body or query | Answer |
|---|---|---|
| `POST /v1/token` | `{ connection, principal, tool, repositories?, permissions?, remoteTool?, request?, rejectedToken? }` | `{ token, expiresAt?, headers, baseUrl?, metadata? }`, or a refusal |
| `POST /v1/tools/list` | `{ principal }` | `{ tools }` on the caller's connections |
| `POST /v1/connect-url` | `{ connection, principal, returnTo?, scopes? }` | `{ url }` |
| `GET /v1/connections` | `?principal=user:alice&connection=linear`, both optional | `{ connections }`, no secrets, no metadata |
| `DELETE /v1/connections/:connection` | `?principal=user:alice` | `{ deleted, revokedAtProvider }` |
| `/connect/...` | | the connect routes, as bearer links |
| `GET /healthz` | | `{ ok: true }` |

Refusal statuses: `not_granted` and `missing_scope` 403, `not_connected` and `reconsent_required` 409, `provider_error` 502, `unavailable` 503. A missing or unknown service token is 401; a connection outside the caller's list is 403 `not_granted`, audited with the caller.

**Call it.**

```ts
import { createClient } from "@dholliday3/open-connect/client";
import { isRefusal } from "@dholliday3/open-connect";

const connect = createClient({
  url: "https://connect.internal.example.com",
  token: process.env.OPEN_CONNECT_SERVICE_TOKEN!,
  timeoutMs: 45_000, // default: 2 minutes; 0 means none
});

const principal = { type: "user", id: "alice" } as const;
try {
  const { headers } = await connect.token({ connection: "linear", principal, tool: "linear.read" });
} catch (error) {
  if (!isRefusal(error)) throw error;
  if (error.code === "not_connected") {
    // Mint a link for the signed-in person and send it to them privately.
    const url = await connect.connectUrl({ connection: "linear", principal });
  }
}
```

- The client has `token()`, `listTools()`, `connectUrl()` and `connections.list()` / `.revoke()`, each taking an optional `{ signal }`. It throws the library's `Refusal`; a network failure, a 401, a redirect, a timeout or an unreadable answer is `unavailable`. It never retries and never follows redirects.
- Its `token()` takes and returns the same fields as the library's: `repositories` and `permissions` for GitHub App narrowing go to the service, and `baseUrl` and allowlisted `metadata` come back.
- The service's connect links are bearer links: whoever opens one within 10 minutes connects their account to the principal it names. Send each one only to that person.
- The eve adapter takes the library, not the client.

**Rotate the key.** Switch from `OPEN_CONNECT_KEY` to `OPEN_CONNECT_ENCRYPTION_KEYS` with the old key as `k1` and the new one as current, restart, then run `open-connect-server rotate-key` (or `docker run … open-connect-server rotate-key`) until it exits 0.

## Not yet run against real providers

Everything above is tested only against `testing/fake-provider` (a local OAuth2 server, fake Slack, fake GitHub, a fake MCP server, and a Snowflake JWT verifier), which follows each provider's docs as read when it was built. No manual check from PLAN.md has been done yet. What to check first on real accounts, in the order an eve agent would meet it:

**Live smoke tests.** [smoke-tests.md](smoke-tests.md) runs open-connect's refresh path and one read-only call against real Google, Linear, Notion, Slack and HubSpot accounts, when you give it credentials (`OPEN_CONNECT_SMOKE=1 pnpm smoke`). It covers the refresh and scope items below for those five, and an optional browser connect. It has not been run against a real provider yet.

**Linear OAuth and eve** (PLAN.md M6 manual check)
- A real Linear OAuth app accepts the callback URL and the `read` and `write` scope names. Linear supports PKCE, and open-connect sends it.
- Whether Linear's token response reports the granted `scope`. If a provider doesn't, open-connect records the scopes it asked for, so the scope check trusts the consent.
- Whether a refresh token comes back and refresh works. An expired credential with no refresh token drops out of `listTools()`.
- Whether `mcp.linear.app` accepts an access token from your own Linear OAuth app (the `linear` provider), or needs one registered through `linear-mcp`.
- An eve agent reading Linear through open-connect in Slack: the private Connect button, eve's callback origin in `allowedReturnOrigins`, and the turn resuming.

**Rules for tools**
- Whether the MCP servers you use mark their read-only tools with `readOnlyHint: true`. One that marks none makes mode `writes` ask every time: `listRemoteTools` shows each tool's `annotations`.

**MCP OAuth** (PLAN.md M5 manual check: Notion's and Linear's MCP servers)
- Discovery is strict: the protected-resource metadata must exist and cover the server URL, the authorization server must list `S256` and the `code` response type, and its `issuer` must match. A real server that skips one is refused with `provider_error`.
- Dynamic registration (`client_secret_basic` when allowed, no `scope` in the request) and the stored registration's reuse.
- A client ID metadata document (`clientMetadataUrl`) against a server that takes them.
- The RFC 8707 `resource` on authorize, code and refresh, and the RFC 9207 `iss` check at the callback.

**Slack** (design.md §5, PLAN.md M7 manual check)
- Slack accepting a user-scope-only authorize for a person, and a bot-scope-only one for the admin.
- `apps.manifest.export` then `apps.manifest.update` taking the manifest open-connect sends, and what Slack does when the redirect URLs change.
- `tooling.tokens.rotate`, and its error codes for a used or deleted refresh token.
- The shape of the refresh answer for a rotated user token.
- A real sync and install on a test workspace.

**GitHub App** (design.md §5, PLAN.md M7 manual check)
- A real narrowed installation token, then a refusal outside its permissions.
- GitHub's status and body for an over-broad permissions request (the fake answers 422), the format of `expires_at`, and whether a narrowed token's answer adds `metadata: read`.
- Installation lookups by `{ installationId }` (`GET /app/installations/{id}`), `{ org }` and `{ user }`.

**Google** (design.md §5)
- Incremental consent: a top-up without `prompt=consent`, with `login_hint` set to the stored `sub`, and `include_granted_scopes=true`.
- The ID token's `iss`, `aud`, `exp` and `sub` as Google sends them, and the refresh token kept through a top-up.
- That a partial grant reports only the ticked scopes.
- Service account: the JWT bearer grant, domain-wide delegation for `impersonate`, and Google's `unauthorized_client` for a scope an admin hasn't delegated.

**Snowflake** (design.md §5): the SQL API accepting the JWT (`iss` with the key fingerprint, uppercase account and user) with `X-Snowflake-Authorization-Token-Type: KEYPAIR_JWT`, for an org-account identifier and for a legacy locator with its region and cloud (the JWT then carries the locator alone).

**HubSpot** (design.md §5): `hub_id` in the token response, the introspection fallback at `POST {token_url}/introspect` (the catalog's token URL is `https://api.hubapi.com/oauth/2026-09/token`), and the `scopes` array.

**API-key providers**: each header and base URL (PostHog Bearer, Metabase `x-api-key`, ClickHouse Basic, GrowthBook Bearer, Sybill Bearer) and that the catalog's patterns (`phx_`, `mb_`, `sk_live_`) accept real keys. Ramp: the client in a Basic header on the token call.
- ClickHouse: the catalog allows only letters and digits (`^[a-zA-Z0-9]+$`) in both the key id and the key secret. A real key with any other character is refused at the form.
- GrowthBook: our spec has no pattern, so any value is stored, and a wrong key only shows up as the provider's error on first use.

**Notion OAuth2** (`notion`, not `notion-mcp`): the catalog sends the client in a Basic header (`authorization_method: header`), the token request as JSON (`body_format: json`) and `owner=user` on authorize. Each is a fake-provider switch only.

**Client credentials** (`OAUTH2_CC` entries): the `client_credentials` grant, with the union of the connection's tools' scopes as `scope`, stored as one credential under `app:app` and fetched again when it expires. Tested only against the fake provider with a catalog entry switched to `OAUTH2_CC`, never a real `OAUTH2_CC` entry.

**Revocation at the provider**: `revoke()` and `DELETE /v1/connections/:connection` revoke the token first only where the provider has a `revoke_url`: 16 entries of open-connect's own catalog set one (Asana, Box, Canva, Close, Discord, GitLab, HubSpot, Klaviyo, Linear, Monday, Notion, Pipedrive, Ramp, Salesforce and its sandbox, Zoom; [providers.md](providers.md)), each from the provider's docs, and any other connection only with `overrides: { revoke_url }` ([step 8](#8-connect-a-person)). That path is tested against the fake provider's RFC 7009 endpoint only, never a real one.

**Tableau** (`tableau`): the PAT sign-in, `X-Tableau-Auth`, and that a session token renewed every hour (half the 120-minute cap) is never signed out under it. A Tableau Server with a shorter `wgserver.session.idle_limit` needs `overrides: { token_max_age_ms }`.

**Credential logins that fail**: that a provider's refused login really answers 400, 401 or 403 (open-connect then stops logging in and asks for a reconnect), and which providers answer a temporary failure with one of those statuses without a temporary OAuth error code.

**Private keys** (GitHub App, Snowflake, Google service account): read with Node's `createPrivateKey` and no passphrase, so the PEM must be unencrypted. An encrypted key (`BEGIN ENCRYPTED PRIVATE KEY`, which Snowflake's key-pair guide can produce) is a `config_error`: at startup for Snowflake and Google, and on first use for a GitHub App (`github.linkInstallation()` throws it, `token()` refuses `unavailable`). Decrypt it first, for example `openssl pkey -in rsa_key.p8 -out rsa_key.pem`. All three may carry literal `\n` in place of line breaks, as when pasted into an env var. Not checked against a key downloaded from GitHub, Snowflake or Google.

**Postgres setup**: CI runs Postgres 16 in Docker. `migrate` is run there as a superuser and, in the postgres tests, as a non-superuser role with `CREATE` on the database or a schema made for it. Not checked: step 3 on a managed host (RDS, Neon, Supabase) with the admin user it gives you, or a hosted pooler. CI also runs the postgres and server tests through PgBouncer in transaction mode.
