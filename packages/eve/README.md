# @open-connect/eve

Gives an [eve](https://www.npmjs.com/package/eve) agent its connection tokens from open-connect, in the agent's own Postgres, instead of from Vercel Connect or env vars. Every token eve asks for passes open-connect's grant check and scope check, is refreshed when it needs to be, and is audited.

Built and tested against eve 1.9.0 (`eve/connections`). Peer dependency: `eve@^1.9.0`.

```ts
import { defineMcpClientConnection } from "eve/connections";
import { openConnectAuth } from "@open-connect/eve";

export default defineMcpClientConnection({
  url: "https://mcp.linear.app/mcp",
  description: "Linear: issues, projects, cycles and comments.",
  auth: openConnectAuth(connect, { connection: "linear", tool: "linear.read" }),
});
```

## What it does

`openConnectAuth(connect, { connection, tool, principal? })` returns eve's connection `auth`. The open-connect `tool` decides its shape:

- **A tool on the caller's own token (`token: "user"`)** becomes an interactive, user-scoped eve connection. eve passes the person; open-connect checks their grant and returns their token. When they haven't connected, or must connect again, eve pauses the turn and privately sends them an open-connect link. When they finish, open-connect sends the browser back to eve, which resumes the turn.
- **A tool on the shared token (`token: "bot"` or `"app"`)** becomes an app-scoped eve connection that uses the app's one credential. The grant check still applies to whoever called the agent. Only a turn with no caller, or one that runs as eve's own app identity (`appAuth`, what schedules run as), is checked as `app:app`. Any other caller that isn't a person (a Slack bot's message, a service with a JWT, local development) is refused with `principal_required` unless your `principal` mapping names it. A turn another person has joined is refused with `turn_steered`, like eve's own user-scoped connections. That check runs when a token is fetched: eve caches the resolved auth and token per context, and keeps the MCP client for the turn, so a person who joins after the first call may still be served the token already fetched for the rest of that turn. eve 1.9.0 has no hook to drop it on a steer (its `evict` hook runs only when a token is rejected).

eve's caller becomes an open-connect principal through `principal`, which defaults to `evePrincipal`:

| eve caller | open-connect |
|---|---|
| a person, `{ type: "user", id }` (Slack: `slack:<team>:<user>`) | `{ type: "user", id }` |
| no caller, or eve's `appAuth`: `{ type: "app" }` | `{ type: "app", id: "app" }` |
| anything else, `{ type: "service", principalType, id, authenticator, issuer?, attributes }` (Slack bot: `slack:<team>:bot:<id>`) | refused (`principal_required`) |

Pass your own `principal` to use another id, or to name a bot or service caller, for example `{ type: "agent", id: "triage-bot" }`. Return `null` to refuse. On a `user` tool the mapping must return a `user`: the person connects their own account to it, so an `app` or `agent` principal is refused with `principal_required` and no link is made. A mapping that throws fails closed as `unavailable`; its error goes to `onError`, never to the model.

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

## Wiring it into an eve agent

These steps fit an agent like Dwight: eve on Slack, its own Postgres, an access list in `config/access.ts`. File paths follow eve's layout; adjust them to yours.

### 1. Install

```sh
pnpm add @open-connect/core @open-connect/postgres @open-connect/eve pg
```

Create a key and keep it outside the database: `openssl rand -base64 32`, stored as `OPEN_CONNECT_KEY`.

### 2. Create a Linear OAuth app

In Linear, Settings → API → OAuth applications. Set its callback URL to `${AGENT_URL}/eve/v1/open-connect/callback`, where `AGENT_URL` is the agent's public URL. Keep its client id and secret as `LINEAR_CLIENT_ID` and `LINEAR_CLIENT_SECRET`.

**eve's callback origin.** After the provider, open-connect sends the browser back to eve's callback URL, and that URL must be on an origin in `allowedReturnOrigins`, or every sign-in fails with `config_error`. eve 1.9.0 doesn't build it from the request that started the turn. It uses, in order:

1. on Vercel production (`VERCEL_ENV=production`), `https://${VERCEL_PROJECT_PRODUCTION_URL}`: the project's production domain, which may not be the domain you call `AGENT_URL`;
2. otherwise `WORKFLOW_LOCAL_BASE_URL`, if set;
3. otherwise the URL the workflow step runs at: `https://${VERCEL_URL}` on Vercel, so a preview gets its own deployment URL that changes on every deploy, and `http://localhost:<port>` off Vercel.

`EVE_PUBLIC_ROUTE_PREFIX` changes the path, not the origin. List the origin eve will use, as below. Off Vercel, set `WORKFLOW_LOCAL_BASE_URL` to the agent's public URL, or eve's callback points at localhost.

### 3. Create `connect`

```ts
// agent/lib/open-connect.ts
import { openConnect } from "@open-connect/core";
import { groupsFromAccess } from "@open-connect/eve";
import { postgresStorage } from "@open-connect/postgres";
import pg from "pg";
import { access } from "../../config/access.js";

const agentUrl = process.env.AGENT_URL!; // for example https://dwight.servicepro.co

// The origin eve builds its sign-in callback on (see step 2).
const eveOrigin =
  process.env.VERCEL_ENV === "production" && process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : process.env.WORKFLOW_LOCAL_BASE_URL ||
      (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : agentUrl);

export const connect = openConnect({
  // OPEN_CONNECT_DATABASE_URL connects as the role used only by open-connect, the same one migrate runs as.
  storage: postgresStorage(new pg.Pool({ connectionString: process.env.OPEN_CONNECT_DATABASE_URL })),
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY! } },
  baseUrl: `${agentUrl}/eve/v1/open-connect`,
  // The connect link returns to eve's callback.
  allowedReturnOrigins: [agentUrl, eveOrigin],
  // Slack users have no web session here, so the link is a bearer link. Read the warning below.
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
  // config/access.ts: { support: ["slack:T0123:U0456", ...], engineering: [...] }
  groups: groupsFromAccess(access),
  onError: (error) => console.error("open-connect:", error.message),
});
```

Run the migrations once, as the role used only by open-connect (see [docs/setup.md, step 3](../../docs/setup.md#3-give-open-connect-its-own-postgres-role)): `OPEN_CONNECT_DATABASE_URL=... pnpm exec open-connect migrate` (from `@open-connect/postgres`), or `migrate(pool)` at startup with the pool above. `migrate` revokes every other role's grants on the schema, so don't run it as your app's shared role, and don't point the pool at your app's `DATABASE_URL`.

`groupsFromAccess` reads the access groups on every token request. A member that parses as an open-connect principal key (`user:slack:T0123:U0456`, `agent:dwight`, `app:app`) names that principal only; any other member is a bare user id. So a person whose id itself looks like a key (`agent:dwight`) is listed as `user:agent:dwight`. With the default `principal` mapping, a Slack person's id is eve's `slack:<team>:<user>`. If `config/access.ts` lists bare Slack user ids (`U0456`), map eve's principal to that id instead, and use the same mapping in every `openConnectAuth`. Read the id from eve's own principal id, never from `attributes.user_id` (any authenticator can set that), and only for your own workspace, so a user id from another Slack team or another sign-in can't match:

```ts
import { evePrincipal, type EveCaller } from "@open-connect/eve";

const team = process.env.SLACK_TEAM_ID!; // the workspace the agent is installed in, for example T0123

export const slackUser = (caller: EveCaller) => {
  if (caller.type !== "user") return evePrincipal(caller);
  // eve's Slack channel names a person `slack:<team>:<user>`.
  const [source, callerTeam, user, ...rest] = caller.id.split(":");
  if (source !== "slack" || callerTeam !== team || !user || rest.length > 0) return null;
  return { type: "user" as const, id: user };
};
```

For more than one workspace, keep the team in the id instead (`` id: `${callerTeam}:${user}` ``) and list members the same way.

**Bearer links: read this before setting `allowBearerLinks`.** With it, the sign-in link works for whoever opens it first, and that person binds their own provider account as the credential of the person the link names. The link doesn't stay private to that person: eve stores it in the turn's journaled interaction challenge, so it is written to eve's event log, sent to every stream subscriber and recorded in traces, and it works for the flow's whole lifetime (10 minutes). On a channel that shows interactions to the whole session (a shared web chat, a group thread), every participant may receive it. Use `allowBearerLinks` only where eve delivers sign-ins privately: its Slack channel sends the button as a direct message or an ephemeral message to that person. Wherever your eve users also have a web session, set `authenticate` instead, so a link works only for the person it was made for.

### 4. Mount the connect routes

The person's browser goes through open-connect's routes. Serve them from the agent with a route-only eve channel:

```ts
// agent/channels/open-connect.ts
import { defineChannel, GET, POST } from "eve/channels";
import { connect } from "../lib/open-connect.js";

const routes = (request: Request) => connect.handler(request);

export default defineChannel({
  routes: [GET("/eve/v1/open-connect/:path", routes), POST("/eve/v1/open-connect/:path", routes)],
});
```

`/eve/v1/connections` and `/eve/v1/callback` are eve's own, so open-connect lives under `/eve/v1/open-connect`.

### 5. Define the connection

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

Remove the Linear token from the agent's env vars once this works.

### 6. Check it

1. In Slack, ask the agent something that needs Linear. eve posts that it is waiting and sends you a private Connect Linear button.
2. Press it, then Continue, then allow in Linear. The browser lands on eve's "Sign-in response received" page and the agent answers.
3. Remove yourself from the group in `config/access.ts` and redeploy, or drop the grant. On your next message the Linear call fails with "doesn't hold linear.read", and `connect.audit.list({ limit: 5 })` shows a `refused` row with code `not_granted`.

## Limits

- eve sends the token as `Authorization: Bearer`. A provider that wants another header (an API key header) needs eve's `headers` option instead of `auth`.
- The adapter takes the library (`openConnect`). The HTTP client for the open-connect service is not supported yet.
- One eve connection maps to one open-connect tool. For read and write with different grants, define two eve connections, or one per grant.
