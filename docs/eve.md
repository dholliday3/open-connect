# Wire open-connect into an eve agent

A checklist, start to finish, for giving an eve agent its connection tokens from open-connect instead of env vars or Vercel Connect. It uses Linear as the example and fits an agent that talks to people in Slack and has its own Postgres. When you're done:

- the first time a person asks for something that needs Linear, eve privately sends them a Connect button;
- they connect their own Linear account once, and the turn resumes;
- every later call gets their token only if they hold the tool's capability, through your existing access groups, and is audited.

[packages/eve/README.md](../packages/eve/README.md) is the package reference: every option, the principal mapping and the error table. This page is the walkthrough.

**Status.** The adapter is built for eve 1.9.0 and later; CI tests it with eve 1.16.0 and the fake provider. Nobody has run it against real Linear or real Slack yet (PLAN.md M6's manual check is still to do). Read [Not yet run against real providers](setup.md#not-yet-run-against-real-providers) before you start.

## Checklist

- [ ] 1. Add the packages
- [ ] 2. Set the env vars
- [ ] 3. Create the Postgres role and run `open-connect migrate`
- [ ] 4. Register the OAuth app with the callback URL
- [ ] 5. Create `connect`
- [ ] 6. Mount the connect routes in eve
- [ ] 7. Define the eve connection
- [ ] 8. Map Slack people to principals and groups
- [ ] 9. Deploy and verify

## 1. Add the packages

```sh
pnpm add @open-connect/core @open-connect/postgres @open-connect/eve pg
```

Peer dependency: `eve@^1.9.0`. The packages aren't on npm yet; until they are, pack them from this repository as in [setup.md, step 1](setup.md#1-install) (`core`, `postgres` and `eve`).

## 2. Set the env vars

| Variable | Value |
|---|---|
| `OPEN_CONNECT_KEY` | a base64 32-byte key: `pnpm exec open-connect generate-key` or `openssl rand -base64 32`. Keep it in your secret store, never in the database |
| `OPEN_CONNECT_DATABASE_URL` | the agent's Postgres, as the `open_connect` role from step 3. A direct or pooled URL; transaction-mode poolers work |
| `LINEAR_CLIENT_ID`, `LINEAR_CLIENT_SECRET` | from the OAuth app in step 4 |
| `AGENT_URL` | the agent's public URL, for example `https://agent.example.com`. Your code reads it; eve doesn't |
| `WORKFLOW_LOCAL_BASE_URL` | off Vercel only: the agent's public URL, so eve's sign-in callback isn't built on `localhost` |
| `SLACK_TEAM_ID` | only if your access list uses bare Slack user ids (step 8) |

Remove the old Linear token from the agent's env vars once step 9 passes.

## 3. Create the Postgres role and migrate

Each `migrate` closes the `open_connect` schema to every other role, so open-connect gets a role of its own ([setup.md, step 3](setup.md#3-give-open-connect-its-own-postgres-role)). As the database's owner (on RDS, Neon or Supabase, usually the admin user the host gave you):

```sql
CREATE ROLE open_connect LOGIN PASSWORD '…';
GRANT CREATE ON DATABASE your_db TO open_connect;
```

Then, once per environment, migrate as `open_connect`. It creates the schema, owned by `open_connect`:

```sh
OPEN_CONNECT_DATABASE_URL=postgres://open_connect:…@host/db pnpm exec open-connect migrate
# Applied migrations 1, 2, 3, 4 to open_connect.
```

Or call `migrate(pool)` from `@open-connect/postgres` at startup, with the same pool as step 5. With a superuser you can instead run `CREATE SCHEMA open_connect AUTHORIZATION open_connect;` and skip the `GRANT`; a non-superuser admin gets `must be able to SET ROLE "open_connect"` on Postgres 16 and later.

## 4. Register the OAuth app

In Linear: Settings → API → OAuth applications. Set the callback URL to:

```
${AGENT_URL}/eve/v1/open-connect/callback
```

That is `baseUrl` (step 5) plus `/callback`, the path open-connect's callback route answers on. Keep the client id and secret as `LINEAR_CLIENT_ID` and `LINEAR_CLIENT_SECRET`.

For another OAuth provider, register the same URL. For Slack, open-connect adds it to the manifest's `redirect_urls` itself ([setup.md, step 11](setup.md#11-provider-specific-setup)).

## 5. Create `connect`

```ts
// agent/lib/open-connect.ts
import { openConnect } from "@open-connect/core";
import { groupsFromAccess } from "@open-connect/eve";
import { postgresStorage } from "@open-connect/postgres";
import pg from "pg";
import { access } from "../../config/access.js"; // group name → member ids

const agentUrl = process.env.AGENT_URL!;

// The origin eve builds its sign-in callback on. open-connect sends the browser back there.
const eveOrigin =
  process.env.VERCEL_ENV === "production" && process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : process.env.WORKFLOW_LOCAL_BASE_URL ||
      (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : agentUrl);

export const connect = openConnect({
  storage: postgresStorage(new pg.Pool({ connectionString: process.env.OPEN_CONNECT_DATABASE_URL })),
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY! } },
  baseUrl: `${agentUrl}/eve/v1/open-connect`,
  allowedReturnOrigins: [agentUrl, eveOrigin],
  // Slack users have no web session on the agent, so links are bearer links. Read the warning below.
  allowBearerLinks: true,
  connections: {
    linear: {
      provider: "linear",
      clientId: process.env.LINEAR_CLIENT_ID!,
      clientSecret: process.env.LINEAR_CLIENT_SECRET!,
    },
  },
  tools: {
    "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" },
  },
  grants: { "linear.read": ["group:support", "group:engineering"] },
  groups: groupsFromAccess(access),
  onError: (error) => console.error("open-connect:", error.message),
});
```

**Why `eveOrigin`.** eve 1.9.0 doesn't build its callback from the request that started the turn. It uses, in order: `https://${VERCEL_PROJECT_PRODUCTION_URL}` on Vercel production (the project's production domain, which may differ from `AGENT_URL`); then `WORKFLOW_LOCAL_BASE_URL`; then the URL the workflow step runs at (`https://${VERCEL_URL}` on Vercel, so each preview has its own; `http://localhost:<port>` off Vercel). If that origin isn't in `allowedReturnOrigins`, every sign-in fails with `config_error`. `EVE_PUBLIC_ROUTE_PREFIX` changes the path, not the origin.

**Bearer links: read this before setting `allowBearerLinks`.** A bearer link works for whoever opens it first within 10 minutes, and that person binds their own Linear account as the credential of the person the link names. eve doesn't keep the link private: it stores it in the turn's journaled interaction challenge, so it goes to eve's event log, every stream subscriber and traces. Use `allowBearerLinks` only where eve delivers sign-ins privately. eve's Slack channel does: it sends the button as a direct or ephemeral message to that person. A channel that shows interactions to the whole session (a shared web chat, a group thread) may hand the link to everyone in it. Where your eve users also have a web session on the agent's origin, set `authenticate` instead, so a link works only for the person it was made for.

## 6. Mount the connect routes in eve

The person's browser goes through open-connect's routes (Continue, the provider, the callback). Serve them with a route-only eve channel:

```ts
// agent/channels/open-connect.ts
import { defineChannel, GET, POST } from "eve/channels";
import { connect } from "../lib/open-connect.js";

const routes = (request: Request) => connect.handler(request);

export default defineChannel({
  routes: [GET("/eve/v1/open-connect/:path", routes), POST("/eve/v1/open-connect/:path", routes)],
});
```

- `/eve/v1/connections` and `/eve/v1/callback` are eve's own, so open-connect lives under `/eve/v1/open-connect`.
- eve runs its `auth` walk on a custom channel's routes only if the route calls `routeAuth`, so a person's browser reaches these without an eve session, which is what a connect link needs.
- One path segment covers everything a bearer-link setup uses: `/:connection`, `/callback` and `/form`. The list and disconnect routes need `authenticate`, so they're off here anyway.
- If the agent runs on a named mount or under `EVE_PUBLIC_ROUTE_PREFIX`, `baseUrl` must be the public path, and the handler only answers requests whose path starts with `baseUrl`'s path. Check it in step 9.

## 7. Define the eve connection

```ts
// agent/connections/linear.ts
import { openConnectAuth } from "@open-connect/eve";
import { defineMcpClientConnection } from "eve/connections";
import { connect } from "../lib/open-connect.js";

export default defineMcpClientConnection({
  url: "https://mcp.linear.app/mcp",
  description: "Linear: issues, projects, cycles and comments.",
  auth: openConnectAuth(connect, { connection: "linear", tool: "linear.read" }),
});
```

- `openConnectAuth` checks the tool exists and is on that connection when the module loads (`config_error` otherwise).
- A `token: "user"` tool becomes an interactive, user-scoped eve connection. A `token: "bot"` or `"app"` tool becomes an app-scoped one that uses the shared credential ([below](#tools-on-the-shared-credential)).
- One eve connection maps to one open-connect tool. For read and write with different grants, define two eve connections.
- eve sends the token as `Authorization: Bearer`. A provider that wants another header needs eve's `headers` option instead of `auth`.

**Alternative: Linear's MCP OAuth.** With `connections: { linear: { provider: "linear-mcp" } }`, open-connect discovers Linear's MCP authorization server and registers a client itself, so step 4 isn't needed. Leave the tool's `scopes` out unless you know the server's scope names: with none, consent asks for what the server lists. Both routes are tested only against fakes; which one Linear's MCP server accepts is a [first check](setup.md#not-yet-run-against-real-providers).

## 8. Map Slack people to principals and groups

The default mapping, `evePrincipal`:

| eve caller | open-connect principal |
|---|---|
| a person, `{ type: "user", id }`; eve's Slack channel names one `slack:<team>:<user>` | `{ type: "user", id }` |
| no caller, or eve's own `appAuth` (what schedules run as) | `app:app` |
| anything else: a Slack bot (`slack:<team>:bot:<id>`), a JWT service, local development | refused with `principal_required` |

`groupsFromAccess(access)` turns your access groups (group name → member ids) into the `groups` resolver, read on every token request. A member that parses as a principal key (`user:…`, `agent:…`, `app:app`) names that principal only. Any other member is a bare user id: `slack:T0123:U0456` matches the person eve calls `slack:T0123:U0456`.

If your access list holds bare Slack user ids (`U0456`) instead, map eve's caller to that id, and pass the same mapping to every `openConnectAuth`. Read the id from eve's principal id, never from `attributes.user_id` (any authenticator can set that), and only for your own workspace:

```ts
// agent/lib/slack-user.ts
import { type EveCaller, evePrincipal } from "@open-connect/eve";

const team = process.env.SLACK_TEAM_ID!; // the workspace the agent is installed in

export const slackUser = (caller: EveCaller) => {
  if (caller.type !== "user") return evePrincipal(caller);
  // eve's Slack channel names a person `slack:<team>:<user>`.
  const [source, callerTeam, user, ...rest] = caller.id.split(":");
  if (source !== "slack" || callerTeam !== team || !user || rest.length > 0) return null;
  return { type: "user" as const, id: user };
};

// auth: openConnectAuth(connect, { connection: "linear", tool: "linear.read", principal: slackUser }),
```

For more than one workspace, keep the team in the id (`` `${callerTeam}:${user}` ``) and list members the same way. To let a Slack bot or a service call the agent, return a principal for it from your mapping, for example `{ type: "agent", id: "triage-bot" }`, and grant `agent:triage-bot`. On a `user` tool the mapping must return a `user`.

## 9. Deploy and verify

1. **The routes are mounted.** Open `${AGENT_URL}/eve/v1/open-connect/linear` in a browser. Expect open-connect's "Couldn't connect" page saying the link is missing its session. A JSON `{"error":"not_found","message":"Not a connect route."}` means the path eve hands the handler doesn't start with `baseUrl`'s path (step 6).
2. **First call asks to connect.** In Slack, ask the agent something that needs Linear. eve posts that it's waiting and sends you a private Connect Linear button.
3. **Connect.** Press it, then Continue, then allow in Linear. The browser lands on eve's "Sign-in response received" page and the agent answers. If the browser shows open-connect's error page instead, a callback URL mismatch or a `returnTo` origin missing from `allowedReturnOrigins` is the usual cause; `onError` logs the rest.
4. **The next call just works.** Ask again: no button this time. `connect.audit.list({ limit: 5 })` shows `token` rows with `decision: "allowed"`, and `connect.connections.list({ principal: { type: "user", id: "slack:T0123:U0456" } })` shows the Linear credential (no secret).
5. **A missing scope asks again.** Add a write tool and its own eve connection:

   ```ts
   // in tools:  "linear.write": { connection: "linear", scopes: ["write"], token: "user", capability: "linear.write" },
   // in grants: "linear.write": ["group:engineering"],

   // agent/connections/linear-write.ts
   export default defineMcpClientConnection({
     url: "https://mcp.linear.app/mcp",
     description: "Linear: create and update issues.",
     auth: openConnectAuth(connect, { connection: "linear", tool: "linear.write" }),
   });
   ```

   Redeploy and ask for a write. Your credential lacks `write`, so `token()` refuses with `missing_scope` and eve sends a new Connect button. That consent asks for every enabled tool's scopes on the connection (`read` and `write`), and the write goes through. If the provider never grants the scope, the sign-in ends with `missing_scope` for that turn, and the next turn asks again.
6. **Removing the grant takes the tool away.** Remove yourself from the group in your access list (or drop the grant) and redeploy. On your next turn the call fails with "doesn't hold "linear.read"", and the audit log shows a `refused` row with code `not_granted`. eve keeps the MCP client and its token for the rest of a turn, so the change applies from the next turn.

## Handle what goes wrong

Refusals become eve's errors, with open-connect's own message, which never carries a token, a secret or a link:

| Refusal | `user` tool | `bot` or `app` tool |
|---|---|---|
| `not_connected`, `reconsent_required`, `missing_scope` | eve asks the person to connect (`ConnectionAuthorizationRequiredError`) | final `ConnectionAuthorizationFailedError`: an admin connects the shared credential |
| `not_granted` | final | final |
| `provider_error`, `unavailable` | retryable | retryable |
| the adapter's own: `principal_required` (no principal for this caller), `config_error` (eve's callback origin isn't in `allowedReturnOrigins`), `turn_steered` (another person joined the turn; shared token only) | final | final |

The failed error's `reason` is the code. Right after a sign-in every refusal is final, so eve never loops. A person who declines at Linear ends the sign-in with the provider's code, such as `access_denied`.

## Tools on the shared credential

A tool with `token: "bot"` or `"app"` uses one credential held by `app:app`. The grant check still applies to whoever called the agent; a turn with no caller (a schedule) is checked as `app:app`, so grant `app:app` for scheduled use. A refusal never sends a sign-in: an admin connects the shared credential once, with a link made by `connect.connectUrl({ connection, principal: APP_PRINCIPAL })`. With `allowBearerLinks`, that link connects whoever opens it as everyone's credential, so hand it to the admin directly.

## Self-serve connectors

Connectors an admin stores at runtime ([self-serve.md](self-serve.md)) need no file each. One dynamic connection file offers each caller the connectors they may use, every turn:

```ts
// agent/connections/connectors.ts
import { connectorConnections } from "@open-connect/eve";
import { defineDynamic } from "eve/connections";
import { connect } from "../lib/open-connect.js";
import { slackUser } from "../lib/slack-user.js"; // step 8

export default defineDynamic((ctx) =>
  connectorConnections(connect, ctx, { principal: slackUser, connectionName: (c) => `oc-${c.slug}` }),
);
```

**Name connectors apart from your static connections.** eve lets a dynamic connection replace a static one with the same name, so with the default naming (the slug) an admin who saves a connector slugged `linear` would replace an agent's own `linear` connection for that turn. `connectionName` gives connectors their own space; `oc-<slug>` above is one choice. eve's names are lowercase letters, digits and dashes, start with a letter and run to 64 characters (`EVE_CONNECTION_NAME`); a connector whose name doesn't fit (a slug like `1password` under the default), or that another connector already took this turn, is left out and reported to `onError`. With `oc-`, a slug over 61 characters no longer fits and is left out the same way.

`connectorConnections` returns an eve connection set keyed by `connectionName` (the slug by default; eve names the tools `<name>__<tool>`), built with eve's own `defineMcpClientConnection` or `defineOpenAPIConnection`:

| Connector | eve connection |
|---|---|
| `url` (MCP) or `specUrl` (OpenAPI) | `url`, or `spec` (eve fetches the spec itself) |
| `baseUrl` (OpenAPI: the provider's catalog `proxy.base_url`, the base URL `token()` returns) | `baseUrl`, so eve sends the token to the provider's API, never to a server the spec's `servers` names. An OpenAPI connector without one isn't offered |
| `description`, else `name` | `description` |
| `id` | `instanceKey: "open-connect:<slug>:<id>"`, which changes when the connector is re-created, repointed, or given a new `identity` or `exactScopes` ([self-serve.md](self-serve.md#the-model)) |
| `authMode: "user"` | interactive auth on the caller's own credential, like a `token: "user"` tool |
| `authMode: "app"` | app-scoped auth on the shared credential, checked against the caller's grant |
| `toolFilter` | `tools` (MCP) or `operations` (OpenAPI). eve takes an allow list or a block list, so an allow list drops the names its block list also names |
| `approval` | `approval`: a policy that reads the tool's name after `<slug>__` and runs eve's `always()`, `once()` or `never()` for its mode (`perTool`, else `default`). A tool name that isn't this connection's asks every time. OpenAPI names: [below](#approval-and-eves-openapi-names) |
| `dmOnly` | left out of the set unless `ctx.conversation.space.type` is `"direct"`; a conversation eve doesn't describe counts as shared |

It also leaves out a shared (`app`) connector whose credential nobody connected, and personal connectors unless you pass `includePersonal: true`. The reason: eve calls a connector's MCP server, spec URL and API with its own fetch, not open-connect's guarded one (no address pinning, no allowHosts), so a person's own connector could point the agent's network requests at an internal address. Turn it on only where the agent's host can reach nothing private. The same holds for org connectors: open-connect checked their MCP and spec URLs when the admin saved them, but eve's fetch resolves the name again on each call, so a name that later points at an internal address reaches it. `filter: (connector) => boolean` narrows the set further.

What still happens on each tool call: `connect.token()` with the grant check, the scope check, refresh and an audit event, exactly as for a tool in code. eve's token callback isn't told which tool is being called, so the request can't name the remote tool; it says `toolFilterEnforced: true` instead, which open-connect accepts in-process only, because the same definition gave eve the filter. The token's audit event records `toolFilterEnforced: true`, so the log shows which tokens open-connect handed out without checking a remote tool. A filter that changes reaches eve on the next turn, when the dynamic connection is resolved again. The list itself is read once per turn through `ctx.memo`. A mapping that refuses or throws, or a list that can't be read, gives no connectors for that turn rather than a failed turn; errors go to `onError`.

### Approval and eve's OpenAPI names

eve 1.9.0 keeps an MCP tool's name, so `perTool` is read as written. It renames OpenAPI operations: each run of characters other than letters, digits, `_` and `-` becomes `_`, leading and trailing `_` and `-` go, the name is cut at 64 characters, and a name an earlier operation took gets `_2`, `_3`… (`openApiToolName` in core does the first three). The approval policy sees only eve's name, not the operationId, so for an OpenAPI connector:

- An operationId eve keeps (`list_invoices`) gets its own mode.
- A renamed one (`invoices.delete` → `invoices_delete`) gets the stricter of its mode and `default`: another operation's own ID could be `invoices_delete`, so a renamed name can make approval stricter than the default, never looser.
- A name that could be a renamed one with eve's `_N` added (`invoices_delete_2`) gets the strictest of `default` and every mode it could stand for.
- Any other name gets `default`.

A save is refused (`bad_request`) when two `perTool` names on an OpenAPI connector are one name to eve (`a.b` and `a_b`), or when eve keeps nothing of a name (`...`). An operationId eve keeps is trusted as the spec's own: a spec that has both `a.b` and `a_b`, with `a.b` first, gives `a.b` the name `a_b` and so the mode set for `a_b`. The tool filter isn't affected: eve matches `operations` against the operationId as well as its own name.

The pieces, for a host that builds its own set: `connectorConnection(connect, connector, { principal?, connectionName?, description? })` (one connector, or null with no URL or spec), `approvalFor(connector, connectionName?)`, `allowedIn(connector, spaceType)` and `toolFilterFor(connector)`. eve 1.9.0 can register connections dynamically (`defineDynamic` in `eve/connections`); none of this has run inside a real eve agent, only against eve's types and helpers in tests.
