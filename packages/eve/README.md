# @dholliday3/open-connect-eve

open-connect for [eve](https://www.npmjs.com/package/eve) agents: one mount file gives an agent connect links and provider tokens from its own Postgres, instead of from Vercel Connect or env vars. Every token eve asks for passes open-connect's grant check and scope check, is refreshed when it needs to be, and is audited.

```sh
pnpm add @dholliday3/open-connect-eve
```

```ts
// agent/extensions/connect.ts
import connect from "@dholliday3/open-connect-eve";

export default connect({
  databaseUrl: process.env.OPEN_CONNECT_DATABASE_URL,
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } },
  publicUrl: process.env.AGENT_URL,
  allowBearerLinks: true,
  connections: {
    linear: { provider: "linear", clientId: process.env.LINEAR_CLIENT_ID, clientSecret: process.env.LINEAR_CLIENT_SECRET },
  },
  tools: { "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" } },
  grants: { "linear.read": ["group:support"] },
  groups: { support: ["slack:T0123:U0456"] },
  eveConnections: {
    linear: { tool: "linear.read", url: "https://mcp.linear.app/mcp", description: "Linear: issues and projects." },
  },
});
```

[docs/eve.md](../../docs/eve.md) walks through it end to end: env vars, the Postgres role, the OAuth app, Vercel and self-hosted notes. eve 1.0.0 or later (peer `eve: *`, built with 1.0.0; CI tests 1.0.0, 1.20.0 and the newest), `pg` 8 as a peer, Node 24.

## What the mount adds

- **Routes:** `GET` and `POST /eve/v1/open-connect/:path`, open-connect's connect routes (Continue, the form, the provider callback), under `EVE_PUBLIC_ROUTE_PREFIX` when set.
- **Connections:** one per `eveConnections` entry, named `<mount>__<name>` by eve (`connect__linear`; from eve 1.26 `linear`, so [check for names the agent already uses](https://github.com/dholliday3/open-connect/blob/main/docs/eve.md#names-from-eve-126)), and with `connectors` the self-serve connectors each caller may use.
- **Origins:** eve's sign-in callback origins (`VERCEL_PROJECT_PRODUCTION_URL` on Vercel production, `WORKFLOW_LOCAL_BASE_URL`, `VERCEL_URL`) join `allowedReturnOrigins`.
- **A schedule:** `<mount>__audit-retention`, once a day. It deletes audit events older than `audit.retentionDays` and does nothing without that option.
- **Tables:** created or upgraded on first use, as the role in `databaseUrl`.

Nothing is built when the module loads. The first request that needs open-connect builds it, once per process. A key or URL that isn't set is a `config_error`: the routes answer `503` and log it, and a tool call fails with it as eve's `ConnectionAuthorizationFailedError` (`reason: "config_error"`). A database that's down is tried again on the next request.

## Mount options

Everything in open-connect's own options ([setup.md, step 5](../../docs/setup.md#5-configure-it)) except `storage`, `baseUrl` and `encryptionKeys`, which the mount sets for you, plus:

| Option | Default | |
|---|---|---|
| `databaseUrl` | | the agent's Postgres, as open-connect's own role; a pooled URL works |
| `pool` | | a `pg.Pool` you made, instead of `databaseUrl` |
| `poolMax` | 3 | connections in the pool made from `databaseUrl` |
| `schema` | `open_connect` | |
| `migrate` | `true` | create or upgrade the tables on first use; `false` where a deploy step runs `open-connect migrate` |
| `storage` | | storage other than Postgres, for tests; skips `migrate` |
| `encryptionKeys` | required | as in core, but a key may be unset at build time |
| `publicUrl` | eve's callback origin | the agent's public URL; the connect routes live under it |
| `allowedReturnOrigins` | | more origins a connect may return to, besides the agent's and eve's |
| `groups` | | a resolver as in core, or an access list (group name → member ids) read with `groupsFromAccess` |
| `eveConnections` | | eve name → `{ tool, description, url }` (MCP) or `{ tool, description, spec, baseUrl }` (OpenAPI), and optional `approval` and `allowJoinedTurns` ([below](#connectors)) |
| `principal` | `evePrincipal` | eve caller → open-connect principal, for every connection |
| `connectors` | `false` | `true`, or an object with [the options below](#connectors): offer the self-serve connectors each caller may use |
| `onReady` | | called with the built open-connect, for your own tools or admin pages |
| `onError` | prints to stderr | open-connect's errors, which never carry a secret |

The mount checks only the shape of what it's given, because env vars are unset while `eve build` runs: a function where a function goes, an `eveConnections` entry that names one of `tools` and has a URL key, no `connectors` option it doesn't know.

### `connectors`

| Option | Default | |
|---|---|---|
| `includePersonal` | `false` | offer connectors a person made for themselves |
| `filter` | | `(connector) => boolean`: keep only these |
| `connectionName` | the slug | `(connector) => string`: the name eve gets |
| `approval` | | `(connector, base) => policy`: [your own rule](https://github.com/dholliday3/open-connect/blob/main/docs/eve.md#your-own-approval-rule) for a connector's tools. If it fails, the call is denied, and a tool the connector blocks stays blocked |
| `allowJoinedTurns` | `false` | `true`, or `(connector) => boolean`: go on using a shared connector in [a turn other people joined](https://github.com/dholliday3/open-connect/blob/main/docs/eve.md#turns-other-people-join), when each of them may use it |
| `offerDisconnected` | `true` | offer a shared connector that isn't connected, so the agent can say what's wrong; `false` leaves it out |
| `onUnavailable` | `onError` | called once a turn for each connector [something is wrong with](https://github.com/dholliday3/open-connect/blob/main/docs/eve.md#connectors-something-is-wrong-with) |

## How a token is asked for

Each eve connection's `auth` is `openConnectAuth(connect, { connection, tool, principal? })`. The open-connect `tool` decides its shape:

- **A tool on the caller's own token (`token: "user"`)** becomes an interactive, user-scoped eve connection. eve passes the person; open-connect checks their grant and returns their token. When they haven't connected, or must connect again, eve pauses the turn and privately sends them an open-connect link. When they finish, open-connect sends the browser back to eve, which resumes the turn.
- **A tool on the shared token (`token: "bot"` or `"app"`)** becomes an app-scoped eve connection that uses the app's one credential. The grant check still applies to whoever called the agent. Only a turn with no caller, or one that runs as eve's own app identity (`appAuth`, what schedules run as), is checked as `app:app`. Any other caller that isn't a person (a Slack bot's message, a service with a JWT, local development) is refused with `principal_required` unless your `principal` mapping names it. A turn another person has joined is refused with `turn_steered`, like eve's own user-scoped connections, unless `allowJoinedTurns` is on and each of them holds the grant too. That check runs when a token is fetched: eve caches the resolved auth and token per context, and keeps the MCP client for the turn, so a person who joins after the first call may still be served the token already fetched for the rest of that turn. eve 1.9.0 has no hook to drop it on a steer (its `evict` hook runs only when a token is rejected).

eve's caller becomes an open-connect principal through `principal`, which defaults to `evePrincipal`:

| eve caller | open-connect |
|---|---|
| a person, `{ type: "user", id }` (Slack: `slack:<team>:<user>`) | `{ type: "user", id }` |
| no caller, or eve's `appAuth`: `{ type: "app" }` | `{ type: "app", id: "app" }` |
| anything else, `{ type: "service", principalType, id, authenticator, issuer?, attributes }` (Slack bot: `slack:<team>:bot:<id>`) | refused (`principal_required`) |

A person or other caller also carries `login`, the login eve authenticated, whole (`EveLogin`), so a directory can map several logins to one person ([docs/eve.md](https://github.com/dholliday3/open-connect/blob/main/docs/eve.md#people-who-sign-in-more-than-one-way)). Pass your own `principal` to use another id, or to name a bot or service caller, for example `{ type: "agent", id: "triage-bot" }`. Return `null` to refuse. On a `user` tool the mapping must return a `user`: the person connects their own account to it, so an `app` or `agent` principal is refused with `principal_required` and no link is made. A mapping that throws fails closed as `unavailable`; its error goes to `onError`, never to the model.

**A token the provider turned down.** On a 401 eve calls the auth's `evict`, asks for a token again and retries once. open-connect then makes another token where it can (a refresh token, client credentials, or a login whose token is a bearer token), so the person notices nothing. Where it can't, eve asks the person to connect again; for a shared credential the call fails and an admin connects it again. eve tells the bridge nothing about a credential sent in another header (`sendAs`), so a refused one stays refused until it is replaced or its lifetime ends.

Refusals become eve's errors. Messages are open-connect's own: they say what to do and never carry a token or secret.

| open-connect refusal | user tool | bot or app tool |
|---|---|---|
| `not_connected`, `reconsent_required`, `missing_scope` | `ConnectionAuthorizationRequiredError`: eve asks the person to connect | `ConnectionAuthorizationFailedError`, final: an admin connects the shared credential |
| `not_granted` | `ConnectionAuthorizationFailedError`, final | same |
| `provider_error`, `unavailable` | `ConnectionAuthorizationFailedError`, retryable | same |
| the adapter's own: `principal_required`, `config_error` (eve's callback origin isn't allowed), `turn_steered` (shared token only) | `ConnectionAuthorizationFailedError`, final | same |

The Failed error's `reason` is the refusal code. Just after a sign-in, every refusal is final, so eve never asks again in a loop. A person who declines at the provider ends the sign-in with the provider's code as the reason, for example `access_denied` (a code that isn't a plain lowercase word becomes `provider_error`).

**A scope the provider never grants.** `missing_scope` asks for a sign-in. If the provider (or the person, or their admin) never grants that scope, the sign-in ends with `missing_scope` as a final error for that turn, but the next turn asks for a sign-in again, every turn. Fix the tool's `scopes` or the provider app's settings; open-connect can't tell a scope that will never come from one the person skipped.

**When a change takes effect.** eve keeps an MCP client, and the token it connected with, for the rest of a turn, and caches a resolved token per step. Removing someone's grant, or removing them from a group, takes the tool away on their next turn, and the audit log records the refusal.

## The low-level adapter: `@dholliday3/open-connect-eve/runtime`

For an agent that writes its own connection files, or a host that builds its own connector set:

- `openConnectAuth(connect | () => connect, { connection, tool, principal?, allowJoinedTurns? })`: eve's connection `auth`. Pass a getter so `eve build` needs no secrets; a getter that throws becomes a `config_error` or `unavailable` refusal on the token request.
- `connectorConnections(connect | () => connect, ctx, options?)`: for a `defineDynamic` in `eve/connections`. The options are those of [`connectors`](#connectors), with `principal`, `mounted` and `reserved`.
- `connectorConnection`, `approvalFor(connector, connectionName?, { mounted?, operations? })`, `allowedIn`, `toolFilterFor`: the pieces. `mounted` reads eve's tool names under an extension mount's prefix (`<mount>__<connection>__<tool>`), and without it, as eve 1.26 names them.
- `openConnectCredentials(connect | () => connect, { connection, tool, sendAs, perPerson, principal?, allowJoinedTurns? })`: `{ auth?, headers? }` to spread into a connection whose server may not read a bearer token. `sendAsOf` from `@dholliday3/open-connect` gives `sendAs` for a catalog entry.
- `evePrincipal`, `groupsFromAccess`, `eveCallbackOrigins()`, `evePublicUrl()`, `connectRoutePath()`, `EVE_CONNECTION_NAME`, and the types `EveCaller`, `EveLogin`, `PrincipalMapper`, `ConnectSource`.

## Limits

- A person's own key that goes in `Authorization` with a scheme other than Bearer can't use eve's sign-in: eve refuses that header beside `auth`. Before they connect, the tool call fails and says where to.
- A provider whose key goes in the query string isn't supported ([self-serve.md](../../docs/self-serve.md#the-model) says why).
- The adapter takes the library (`openConnect`). The HTTP client for the open-connect service is not supported yet.
- Approval mode `writes` and `newTools: "ask"` go by the MCP server's own `readOnlyHint`. For an OpenAPI connector they go by the spec, which must be JSON; with one open-connect can't read, eve's name for the tool decides ([how](https://github.com/dholliday3/open-connect/blob/main/docs/eve.md#approval-and-eves-openapi-names)).
- With `allowJoinedTurns`, someone who joins after eve fetched the token isn't checked until the next turn, and the audit event names only the caller.
- One eve connection maps to one open-connect tool. For read and write with different grants, add two `eveConnections` entries.
- Nothing here has run against a real provider that needs a credential, with a real model, or in a deployed agent yet. CI builds [examples/eve-minimal](../../examples/eve-minimal) with no env vars and checks its built server's routes and token refusals, and builds [testing/eve-agent](../../testing/eve-agent), whose scripted model calls tools on fake MCP servers in real turns, renamed tools and turns other people join included.
