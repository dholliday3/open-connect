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
- **A tool on the shared token (`token: "bot"` or `"app"`)** becomes an app-scoped eve connection that uses the app's one credential. The grant check still applies to the person who called the agent. A turn with no person (a schedule, a service caller) is checked as `app:app`. A turn another person has joined is refused, like eve's own user-scoped connections.

eve's principal becomes an open-connect principal through `principal`, which defaults to `evePrincipal`:

| eve | open-connect |
|---|---|
| `{ type: "user", id }` (Slack: `slack:<team>:<user>`) | `{ type: "user", id }` |
| `{ type: "app" }` | `{ type: "app", id: "app" }` |

Pass your own `principal` to use another id, for example the Slack user id that your access config lists (`principal.attributes.user_id`). Return `null` to refuse.

Refusals become eve's errors. Messages are open-connect's own: they say what to do and never carry a token or secret.

| open-connect refusal | user tool | bot or app tool |
|---|---|---|
| `not_connected`, `reconsent_required`, `missing_scope` | `ConnectionAuthorizationRequiredError`: eve asks the person to connect | `ConnectionAuthorizationFailedError`, final: an admin connects the shared credential |
| `not_granted` | `ConnectionAuthorizationFailedError`, final | same |
| `provider_error`, `unavailable` | `ConnectionAuthorizationFailedError`, retryable | same |

The Failed error's `reason` is the refusal code. Just after a sign-in, every refusal is final, so eve never asks again in a loop. A person who declines at the provider ends the sign-in with the provider's code as the reason, for example `access_denied`.

**When a change takes effect.** eve keeps an MCP client, and the token it connected with, for the rest of a turn. Removing someone's grant, or removing them from a group, takes the tool away on their next turn, and the audit log records the refusal.

## Wiring it into an eve agent

These steps fit an agent like Dwight: eve on Slack, its own Postgres, an access list in `config/access.ts`. File paths follow eve's layout; adjust them to yours.

### 1. Install

```sh
pnpm add @open-connect/core @open-connect/postgres @open-connect/eve pg
```

Create a key and keep it outside the database: `openssl rand -base64 32`, stored as `OPEN_CONNECT_KEY`.

### 2. Create a Linear OAuth app

In Linear, Settings → API → OAuth applications. Set its callback URL to `${AGENT_URL}/eve/v1/open-connect/callback`, where `AGENT_URL` is the agent's public URL. Keep its client id and secret as `LINEAR_CLIENT_ID` and `LINEAR_CLIENT_SECRET`.

### 3. Create `connect`

```ts
// agent/lib/open-connect.ts
import { openConnect } from "@open-connect/core";
import { groupsFromAccess } from "@open-connect/eve";
import { postgresStorage } from "@open-connect/postgres";
import pg from "pg";
import { access } from "../../config/access.js";

const agentUrl = process.env.AGENT_URL!; // for example https://dwight.servicepro.co

export const connect = openConnect({
  storage: postgresStorage(new pg.Pool({ connectionString: process.env.DATABASE_URL })),
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY! } },
  baseUrl: `${agentUrl}/eve/v1/open-connect`,
  // eve's sign-in callback is on the agent's origin; the connect link returns there.
  allowedReturnOrigins: [agentUrl],
  // Slack users have no web session here, so the link is a bearer link. eve sends it privately.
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

Run the migrations once, as the role open-connect uses: `DATABASE_URL=... pnpm exec open-connect migrate` (from `@open-connect/postgres`), or `migrate(pool)` at startup.

`groupsFromAccess` reads the access groups on every token request. A member is an open-connect principal key (`user:slack:T0123:U0456`, `agent:dwight`) or a bare user id. With the default `principal` mapping, a Slack person's id is eve's `slack:<team>:<user>`. If `config/access.ts` lists bare Slack user ids (`U0456`), map eve's principal to that id instead, and use the same mapping in every `openConnectAuth`:

```ts
import type { ConnectionPrincipal } from "eve/connections";
import { evePrincipal } from "@open-connect/eve";

export const slackUser = (principal: ConnectionPrincipal) =>
  principal.type === "user" && typeof principal.attributes?.user_id === "string"
    ? { type: "user" as const, id: principal.attributes.user_id }
    : evePrincipal(principal);
```

If the agent also has a signed-in web app, set `authenticate` instead of `allowBearerLinks`, so a link works only for the person it was made for.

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
