# Add open-connect to an eve agent

Install one package, mount it in one file, set the env vars, deploy. The agent then gets its connection tokens from open-connect, in its own Postgres, instead of from env vars or Vercel Connect:

- the first time a person asks for something that needs Linear, eve privately sends them a Connect button;
- they connect their own Linear account once, and the turn resumes;
- every later call gets their token only if they hold the tool's capability, and is audited.

It is built for self-hosted eve (one long-running Node process: a VM, a container, Dokku) and for eve on Vercel (functions that freeze after the response, many warm instances, a pooled Postgres URL). `eve build` needs none of the env vars: open-connect is built the first time it's used.

[packages/eve/README.md](../packages/eve/README.md) lists every mount option and the low-level API. This page is the walkthrough. It uses Linear and an agent that talks to people in Slack.

**Status.** Built with eve 1.0.0 and works on later 1.x releases; CI tests 1.0.0, 1.20.0 and the newest. [examples/eve-minimal](../examples/eve-minimal) is built with no env vars in CI and its server is checked with real requests through PgBouncer in transaction mode. Nobody has run it against real Linear or real Slack yet; read [Not yet run against real providers](setup.md#not-yet-run-against-real-providers) first.

## 1. Install

```sh
pnpm add @dholliday3/open-connect-eve
```

`eve` (1.0.0 or later; eve refuses an extension built with a newer eve than the agent's, so it's built with 1.0.0) and `pg` are peer dependencies; pnpm and npm install `pg` for you unless you turned that off. eve needs Node 24.

## 2. Mount it

```ts
// agent/extensions/connect.ts
import connect from "@dholliday3/open-connect-eve";

export default connect({
  databaseUrl: process.env.OPEN_CONNECT_DATABASE_URL,
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } },
  publicUrl: process.env.AGENT_URL,
  // Slack users have no web session on the agent, so links are bearer links. Read the warning below.
  allowBearerLinks: true,
  connections: {
    linear: {
      provider: "linear",
      clientId: process.env.LINEAR_CLIENT_ID,
      clientSecret: process.env.LINEAR_CLIENT_SECRET,
    },
  },
  // Scopes in code...
  tools: { "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" } },
  // ...permission in config. groups takes your access list as it is: group name → member ids.
  grants: { "linear.read": ["group:support", "group:engineering"] },
  groups: { support: ["slack:T0123:U0456"], engineering: ["slack:T0123:U0789"] },
  // The connections the model gets. Mounted as connect.ts, this one is eve's `connect__linear` (`linear` from eve 1.26).
  eveConnections: {
    linear: { tool: "linear.read", url: "https://mcp.linear.app/mcp", description: "Linear: issues and projects." },
  },
});
```

That file is all the code. The extension adds:

| What | Where |
|---|---|
| the connect routes a person's browser goes through (Continue, the provider, the callback) | `GET` and `POST /eve/v1/open-connect/:path` |
| one eve connection per `eveConnections` entry, with open-connect's auth | `connect__<name>`, tools `connect__<name>__<tool>`; from eve 1.26, `<name>` and `<name>__<tool>` |
| the self-serve connectors each caller may use, with `connectors: true` | `connect__<slug>`; from eve 1.26, `<slug>` |
| a daily clean-up of old audit events, which does nothing unless you set `audit: { retentionDays }` | the schedule `connect__audit-retention`, 03:17 (UTC on Vercel, the server's time zone elsewhere) |
| eve's sign-in callback origins, added to the allowed return origins | read from `VERCEL_*` and `WORKFLOW_LOCAL_BASE_URL`, as eve does |
| its tables, created on first use | the `open_connect` schema, or `schema` |

Every mount option besides those is open-connect's own ([setup.md, step 5](setup.md#5-configure-it)), passed through: `grants`, `groups`, `authenticate`, `catalog`, `allowHosts`, `verifyConnect`, `onError` and the rest.

- **Name the mount anything but a connection's name.** eve reserves every name that starts with `<connection>__`, so a mount called `linear.ts` next to a `linear` connection is refused at build.
- **One eve connection per open-connect tool.** For read and write with different grants, add two entries, for example `linear` and `linear-write`.
- **A credential goes where the provider reads it.** An OAuth token or bearer key goes in `Authorization: Bearer`, a key with a header of its own (`X-Api-Key`) in that header, and a server with no sign-in gets nothing. eve asks the person to connect in each case but one: a person's own key in `Authorization` with another scheme (`Token …`, Basic). eve can't start a sign-in for that one, so they connect it first, on your app's connections page or with a link from `connect.connectUrl()`.
- **A token the provider turns down is replaced.** On a 401 eve asks again, and open-connect refreshes the token before it answers, so the call goes on. When there is nothing to refresh with, the person is asked to connect again.
- **Old audit events.** Every tool call writes one, and by default they are all kept. `audit: { retentionDays: 90 }` in the mount deletes older ones once a day ([setup.md](setup.md#audit-retention)). To change the time, put your own `schedules/audit-retention.ts` in the mount directory.
- **`onReady`** gets the built open-connect, if your own tools or an admin page need `connect.token()`, `connect.audit` or `connect.admin`.

## 3. Set the env vars

| Variable | Value |
|---|---|
| `OPEN_CONNECT_KEY` | a base64 32-byte key: `openssl rand -base64 32`. Keep it in your secret store, never in the database |
| `OPEN_CONNECT_DATABASE_URL` | the agent's Postgres, as the `open_connect` role from step 4. A direct or pooled URL |
| `LINEAR_CLIENT_ID`, `LINEAR_CLIENT_SECRET` | from the OAuth app in step 5 |
| `AGENT_URL` | the agent's public URL, for example `https://agent.example.com`. On Vercel production you can leave it out: the extension uses the project's production domain |
| `WORKFLOW_LOCAL_BASE_URL` | off Vercel only: the agent's public URL. eve builds its sign-in callback on it; without it eve uses `localhost` and every sign-in fails |

A value that isn't set doesn't stop the build or the server. The first request that needs open-connect gets a `config_error` that names it: the connect routes answer `503` and log the reason, and a tool call fails with the reason in eve's error.

## 4. Give open-connect its own Postgres role

Each migration closes the `open_connect` schema to every other role, so open-connect gets a role of its own ([setup.md, step 3](setup.md#3-give-open-connect-its-own-postgres-role)). As the database's owner (on RDS, Neon or Supabase, usually the admin user the host gave you):

```sql
CREATE ROLE open_connect LOGIN PASSWORD '…';
GRANT CREATE ON DATABASE your_db TO open_connect;
```

With that, the extension creates the schema and its tables on the first request, and upgrades them after a deploy that adds a migration. It takes a transaction-scoped lock, so two instances starting at once don't race, and it works through a transaction-mode pooler. After a rollback it leaves newer migrations alone. Once the schema exists you may `REVOKE CREATE ON DATABASE your_db FROM open_connect`.

Where the role can't create a schema, or you'd rather migrate in a deploy step, set `migrate: false` and run the CLI as the role:

```sh
OPEN_CONNECT_DATABASE_URL=postgres://open_connect:…@host/db pnpm exec open-connect migrate
```

The `open-connect` CLI comes with `@dholliday3/open-connect`, which the extension depends on. Add it to the agent's own dependencies (`pnpm add @dholliday3/open-connect`) so `pnpm exec` finds it.

## 5. Register the OAuth app

In Linear: Settings → API → OAuth applications. Set the callback URL to:

```
${AGENT_URL}/eve/v1/open-connect/callback
```

With `EVE_PUBLIC_ROUTE_PREFIX` set, the prefix goes before `/eve`. For another OAuth provider, register the same URL. For Slack, open-connect adds it to the manifest's `redirect_urls` itself ([setup.md, step 11](setup.md#11-provider-specific-setup)).

**Alternative: Linear's MCP OAuth.** With `connections: { linear: { provider: "linear-mcp" } }`, open-connect discovers Linear's MCP authorization server and registers a client itself, so this step isn't needed. Leave the tool's `scopes` out unless you know the server's scope names. Which route Linear's MCP server accepts is a [first check](setup.md#not-yet-run-against-real-providers).

## 6. Deploy and verify

1. **The routes are mounted.** Open `${AGENT_URL}/eve/v1/open-connect/linear`. Expect open-connect's "Couldn't connect" page saying the link is missing its session. A `503` with `"error":"unavailable"` means open-connect couldn't start: the agent's log says why (an env var that isn't set, or a role that can't migrate).
2. **First call asks to connect.** In Slack, ask the agent something that needs Linear. eve posts that it's waiting and sends you a private Connect Linear button.
3. **Connect.** Press it, then Continue, then allow in Linear. The browser lands on eve's "Sign-in response received" page and the agent answers. If the browser shows open-connect's error page instead, a callback URL mismatch is the usual cause; `onError` logs the rest.
4. **The next call just works.** Ask again: no button this time. With `onReady` keeping the instance, `connect.audit.list({ limit: 5 })` shows `token` rows with `decision: "allowed"`.
5. **A missing scope asks again.** Add a write tool, its grant and an entry `linear-write: { tool: "linear.write", url: "https://mcp.linear.app/mcp", description: "Linear: create and update issues." }`, and redeploy. Your credential lacks `write`, so `token()` refuses with `missing_scope` and eve sends a new Connect button. That consent asks for every enabled tool's scopes on the connection.
6. **Removing the grant takes the tool away.** Remove yourself from the group and redeploy. On your next turn the call fails with "doesn't hold "linear.read"", and the audit log shows a `refused` row with code `not_granted`. eve keeps the MCP client and its token for the rest of a turn, so the change applies from the next turn.

## Hosting

### eve on Vercel

- **A pooled URL is fine.** Neon's `-pooler` URL and Supabase on port 6543 run in transaction mode. Credential locks are lease rows, and migrations take a transaction-scoped lock, so neither needs a session. CI runs the example agent through PgBouncer in transaction mode.
- **Connections add up per instance.** The extension's pool holds at most 3 connections (our choice, not a measurement: a token request, a connect route and a lease renewal at once; a lock holds no connection while its work runs, so 1 works too). Every warm instance has its own, so a burst of 50 instances can open 150. Lower it with `poolMax`, or make the pool yourself and pass it as `pool` (for example one you hand to `attachDatabasePool` from `@vercel/functions`, Vercel's helper for pools on Fluid compute; not tried here).
- **Nothing runs on a timer.** The only timer renews a lease while a refresh is in flight, inside the request. OAuth state, connect sessions and credentials are all in Postgres, so any instance can finish a flow another started.
- **No schedules,** so the Hobby plan's cron limits don't apply.
- **Previews.** eve sends a preview's sign-ins back to that deployment's own URL (`VERCEL_URL`), which the extension allows. The provider still calls back to `AGENT_URL`, so a preview works only if it shares the production database (the flow's state lives there). Deployment Protection on a preview blocks eve's callback; see eve's interactive OAuth docs.

### Self-hosted eve

- **Set `WORKFLOW_LOCAL_BASE_URL`** to the agent's public URL. `publicUrl` defaults to it, so `AGENT_URL` can be left out.
- A direct Postgres URL is fine; so is any pooler.
- An idle connection the server drops doesn't take the process down: the pool has an `error` listener, and the next query opens a new connection.

## Using it with Prisma or Drizzle

open-connect keeps its tables, and its migration history (`schema_migrations`), in the Postgres schema `open_connect`. Set another name with the mount's `schema` option, and `--schema` for the CLI. Keep it out of `public`, and don't share it with another library: open-inbox, open-memory and open-connect each keep a `schema_migrations` table in their own schema.

Your ORM only has to stay out of that schema:

- **Prisma:** leave `open_connect` out of the datasource. With no `schemas` list, Prisma manages only the URL's schema (`public`), so the default works:

  ```prisma
  datasource db {
    provider = "postgresql"
    // schemas = ["public"]  // if you list schemas, list only your own
  }
  ```

  With `open_connect` in `schemas`, `prisma migrate diff` plans a `DROP TABLE` for each of its tables, and `prisma migrate dev` says it must reset that schema and yours. Behind a pooler, give the Prisma CLI a direct URL (`datasource.url` in `prisma.config.ts`), as Prisma Migrate requires; the app's queries and open-connect can use the pooled URL.
- **Drizzle:** keep drizzle-kit's `schemaFilter` to your own schemas. `["public"]` is the default; writing it out stops anyone widening it:

  ```ts
  // drizzle.config.ts
  export default defineConfig({ dialect: "postgresql", schema: "./db/schema.ts", schemaFilter: ["public"] });
  ```

  With `open_connect` in the filter, `drizzle-kit push` asks to delete the schema and its tables. `tablesFilter` isn't needed: open-connect puts nothing in your schemas.

Either migration can run first: the ORM's, or open-connect's (on first use, or `pnpm exec open-connect migrate` as a deploy step). The [harness](https://github.com/dholliday3/open-inbox/tree/main/harness) checks all of this with a Prisma app and a Drizzle app on eve 1.0.0, 1.20.0 and the newest release, directly and through PgBouncer in transaction mode: both orders, then `prisma migrate status` and `migrate diff`, and `drizzle-kit generate`, `check`, `push` and `pull`, find nothing to change in open-connect's tables.

## Bearer links: read this before setting `allowBearerLinks`

A bearer link works for whoever opens it first within 10 minutes, and that person binds their own Linear account as the credential of the person the link names. eve doesn't keep the link private: it stores it in the turn's journaled interaction challenge, so it goes to eve's event log, every stream subscriber and traces. Use `allowBearerLinks` only where eve delivers sign-ins privately. eve's Slack channel does: it sends the button as a direct or ephemeral message to that person. A channel that shows interactions to the whole session (a shared web chat, a group thread) may hand the link to everyone in it. Where your eve users also have a web session on the agent's origin, set `authenticate` instead, so a link works only for the person it was made for.

## Who is asking

The default mapping, `evePrincipal`:

| eve caller | open-connect principal |
|---|---|
| a person, `{ type: "user", id }`; eve's Slack channel names one `slack:<team>:<user>` | `{ type: "user", id }` |
| no caller, or eve's own `appAuth` (what schedules run as) | `app:app` |
| anything else: a Slack bot (`slack:<team>:bot:<id>`), a JWT service, local development | refused with `principal_required` |

`groups` as an access list is read with `groupsFromAccess`, on every token request. A member that parses as a principal key (`user:…`, `agent:…`, `app:app`) names that principal only. Any other member is a bare user id: `slack:T0123:U0456` matches the person eve calls `slack:T0123:U0456`.

If your access list holds bare Slack user ids (`U0456`), pass a `principal` mapping in the mount that turns eve's caller into that id. Read the id from eve's principal id, never from `attributes.user_id` (any authenticator can set that), and only for your own workspace:

```ts
import { type EveCaller, evePrincipal } from "@dholliday3/open-connect-eve/runtime";

const team = process.env.SLACK_TEAM_ID; // the workspace the agent is installed in

export const slackUser = (caller: EveCaller) => {
  if (caller.type !== "user") return evePrincipal(caller);
  // eve's Slack channel names a person `slack:<team>:<user>`.
  const [source, callerTeam, user, ...rest] = caller.id.split(":");
  if (source !== "slack" || !team || callerTeam !== team || !user || rest.length > 0) return null;
  return { type: "user" as const, id: user };
};

// in the mount: principal: slackUser,
```

For more than one workspace, keep the team in the id (`` `${callerTeam}:${user}` ``) and list members the same way. To let a Slack bot or a service call the agent, return a principal for it, for example `{ type: "agent", id: "triage-bot" }`, and grant `agent:triage-bot`. On a `user` tool the mapping must return a `user`.

### People who sign in more than one way

`caller.login` is the login eve authenticated for the turn, whole: `{ authenticator, issuer?, principalId, principalType, attributes }`. Use it when your app keeps a directory of people and their logins, such as a roles and teams package. Map each login to one person, and give open-connect that person's groups:

```ts
import { type EveCaller, evePrincipal } from "@dholliday3/open-connect-eve/runtime";
import { people } from "../lib/people"; // your directory

// in the mount:
principal: async (caller: EveCaller) => {
  if (caller.type === "app") return evePrincipal(caller);
  const person = caller.login && (await people.findByLogin(caller.login));
  return person ? { type: "user", id: person.id } : null; // unknown or suspended: refused
},
groups: async (principal) => (principal.type === "user" ? people.groupsOf(principal.id) : []),
grants: { "linear.read": ["group:team:support"] },
```

- A person's Slack login and web login then share one set of grants and one connection, and audit rows name the person.
- Look the person up by `authenticator`, `issuer` and `principalId` together. Two sign-ins can issue the same id to different people.
- `login` is missing for eve's own app, and when eve asks for a person other than the one whose turn it is. Return `null` then.
- This changes who holds each credential, from the login to the person. People who connected before must connect again.

## Handle what goes wrong

Refusals become eve's errors, with open-connect's own message, which never carries a token, a secret or a link:

| Refusal | `user` tool | `bot` or `app` tool |
|---|---|---|
| `not_connected`, `reconsent_required`, `missing_scope` | eve asks the person to connect (`ConnectionAuthorizationRequiredError`) | final `ConnectionAuthorizationFailedError`: an admin connects the shared credential |
| `not_granted` | final | final |
| `provider_error`, `unavailable` | retryable | retryable |
| the adapter's own: `principal_required` (no principal for this caller), `config_error` (eve's callback origin isn't in `allowedReturnOrigins`), `turn_steered` (another person joined the turn, [unless you allow it](#turns-other-people-join); shared token only) | final | final |

The failed error's `reason` is the code. Right after a sign-in every refusal is final, so eve never loops. A person who declines at Linear ends the sign-in with the provider's code, such as `access_denied`.

## Tools on the shared credential

A tool with `token: "bot"` or `"app"` uses one credential held by `app:app`. The grant check still applies to whoever called the agent; a turn with no caller (a schedule) is checked as `app:app`, so grant `app:app` for scheduled use. A refusal never sends a sign-in: an admin connects the shared credential once, with a link made by `connect.connectUrl({ connection, principal: APP_PRINCIPAL })`. With `allowBearerLinks`, that link connects whoever opens it as everyone's credential, so hand it to the admin directly.

### Turns other people join

Where a channel lets one person's message join another's running turn (eve's `turnPolicy: { mode: "steer", principal: "retain" }`), open-connect refuses a shared token with `turn_steered` until the caller writes again, since someone else may be steering the call. `allowJoinedTurns` lets the turn go on when the caller and everyone who joined may use the tool:

```ts
eveConnections: { linear: { tool: "linear.triage", url, description, allowJoinedTurns: true } },
connectors: { allowJoinedTurns: ({ slug }) => slug === "linear" }, // or true for every shared connector
```

- Each person is mapped with `principal` and must hold the same grant. If one of them doesn't, or can't be identified, the call is refused as before.
- A person's own credential is never used in such a turn: eve refuses it, and open-connect does for one eve sends as a header.
- The check runs when eve asks for the token. eve can keep one for the rest of the turn ([why](../packages/eve/README.md#how-a-token-is-asked-for)), so someone who joins after the first call isn't checked until the next turn.
- The audit event names the caller, not the people who joined.

## Self-serve connectors

Connectors an admin stores at runtime ([self-serve.md](self-serve.md)) need no entry each. Set `connectors: true` in the mount, or an object with [any of its options](../packages/eve/README.md#connectors), and every turn the agent gets the connectors the caller may use, as `connect__<slug>` (`<slug>` from eve 1.26, [below](#names-from-eve-126)). A connector with a name one of `eveConnections` already uses is left out and [reported](#connectors-something-is-wrong-with).

| Connector | eve connection |
|---|---|
| `url` (MCP) or `specUrl` (OpenAPI) | `url`, or `spec` (eve fetches the spec itself) |
| `baseUrl` (OpenAPI: the provider's catalog `proxy.base_url`, the base URL `token()` returns) | `baseUrl`, so eve sends the token to the provider's API, never to a server the spec's `servers` names. An OpenAPI connector without one isn't offered |
| `description`, else `name` | `description` |
| `id` | `instanceKey: "open-connect:<slug>:<id>"`, which changes when the connector is re-created, repointed, or given a new `identity` or `exactScopes` ([self-serve.md](self-serve.md#the-model)) |
| `authMode: "user"` | interactive auth on the caller's own credential, like a `token: "user"` tool |
| `authMode: "app"` | app-scoped auth on the shared credential, checked against the caller's grant |
| `toolFilter` | `tools` (MCP) or `operations` (OpenAPI). eve takes an allow list or a block list, so an allow list drops the names its block list also names. With `newTools: "block"` it is always an allow list, of the reviewed tools |
| `mcpAuth` | `auth` for a bearer key, `headers` for any other header or for no sign-in. `headers` runs `connect.token()` too, so the grant check and the audit event stay |
| `approval` | `approval`: a policy that reads the tool's name after `connect__<slug>__` (or `<slug>__`, from eve 1.26) and runs eve's `always()`, `once()` or `never()` for its mode (`perTool`, else `default`, with [`newTools`](self-serve.md#tools-nobody-has-reviewed) worked in). Mode `writes` is `never()` for a tool eve says the server marks `readOnlyHint: true`, and `always()` for any other. A tool name that isn't this connection's asks every time. OpenAPI names: [below](#approval-and-eves-openapi-names) |
| `dmOnly` | left out unless `ctx.conversation.space.type` is `"direct"`; a conversation eve doesn't describe counts as shared |

It also leaves out personal connectors unless you pass `includePersonal: true`. The reason: eve calls a connector's MCP server, spec URL and API with its own fetch, not open-connect's guarded one (no address pinning, no allowHosts), so a person's own connector could point the agent's network requests at an internal address. Turn it on only where the agent's host can reach nothing private. The same holds for org connectors: open-connect checked their MCP and spec URLs when the admin saved them, but eve's fetch resolves the name again on each call.

What still happens on each tool call: `connect.token()` with the grant check, the scope check, refresh and an audit event, exactly as for a tool in code. eve's token callback isn't told which tool is being called, so the request says `toolFilterEnforced: true` instead, which open-connect accepts in-process only, because the same definition gave eve the filter; the audit event records it. The list is read once per turn through `ctx.memo`. A mapping that refuses or throws, or a list that can't be read, gives no connectors for that turn rather than a failed turn, and what went wrong is reported (below).

### Your own approval rule

A connector's settings go by tool name. For a rule that depends on the call's input or its caller, give `connectors.approval`. It gets the whole connector and `base`, the policy open-connect would have used, and returns an eve approval policy:

```ts
connectors: {
  approval: (connector, base) => {
    if (connector.slug !== "tickets") return undefined; // open-connect's own policy
    return async (ctx) => {
      const bot = ctx.session.auth.current?.principalType !== "user";
      if (bot && ctx.toolName.endsWith("__delete_ticket")) {
        return { type: "denied", reason: "Only a person can ask for a delete." };
      }
      return base(ctx);
    };
  },
},
```

- **Your answer is final.** A policy that answers `"not-applicable"` skips an approval the connector asks for, so end with `base(ctx)`. `undefined`, from the rule or its policy, means `base`.
- **A blocked tool stays blocked** whatever you answer, by the connector's filter or `newTools: "block"`.
- **It fails closed.** If the rule or its policy throws, or answers something eve can't take (a promise from the rule itself, say), the call is denied, the model is told that this agent's rule failed, and the error goes to `onError`.
- **eve's object form works too** (`{ request, prompt, response }`), for your own prompt or for who may answer it. eve handles an error in those two itself.
- `listRemoteTools` and `connectorPolicy` don't know about your rule: they report the connector's settings.
- An `eveConnections` entry has its own `approval`.

### Connectors something is wrong with

A connector that quietly disappears is hard to notice, so each problem is told once a turn, to `connectors.onUnavailable` if you give it and otherwise to `onError` (which prints by default):

```ts
connectors: {
  onUnavailable: ({ connector, reason, message, offered }) => alertOps(connector?.slug, reason, message),
},
```

| `reason` | What happened |
|---|---|
| `not_connected`, `reconsent_required` | nobody connected a shared (`app`) connector, or its credential no longer works |
| `config_error` | a name eve can't take or one in use, a connector open-connect can't load, a provider with no address to call, a function of the mount's that threw, or open-connect's own configuration |
| `unavailable` | the database, or the mapping from eve's caller to a principal, failed. `connector` is left out: no connector could be offered |

- **A shared connector that isn't connected is still offered** (`offered: true`), so eve tells the model why its tools can't be used and the agent can say so. Leave it out instead with `offerDisconnected: false`.
- **Its name counts too.** A shared connector that isn't connected gives way to one that works, but on eve 1.26 and later it still can't share a name with the agent's own tools or connections ([below](#names-from-eve-126)).
- **Not reported:** what is left out on purpose, by a grant, `dmOnly`, `filter` or `includePersonal`; and a person who hasn't connected their own account, whom eve asks. A connector open-connect can't load is reported in every turn, whoever is asking.
- The turn doesn't wait for your callback, and an error in it goes to `onError`.
- The mount's functions (`filter`, `connectionName`, `approval`, `allowJoinedTurns`) answer at once. A promise counts as a failure.

### Names from eve 1.26

Up to 1.25, eve puts the mount's name in front of every connection an extension makes, so nothing in the agent can share its name. From 1.26 (seen on 1.26.0 and 1.27.0; eve's docs still describe the prefix) it leaves the mount's name out for connections made each turn, which open-connect's all are. Before you move an agent to 1.26 or later:

- **Update anything that names these tools.** `connect__linear__list_issues` is now `linear__list_issues` in an agent-wide approval policy, instructions, skills and evals. A model finds the new name with `eve__search`; a policy that matches the old one stops matching.
- **Don't reuse a name of the agent's own connections.** A `linear` from open-connect replaces the agent's own `agent/connections/linear.ts`. If the agent's own one comes from `defineDynamic`, every turn that offers both fails.
- **Don't use a name the agent's tools or subagents use.** Every turn that offers both fails, whichever connector it needs: a connection `lookup` beside a tool `lookup`, `bash` beside eve's own tool, or `notes` beside a tool `notes__write` (from another extension's mount, or a memory), since eve reserves `<connection>__` for the connection. `eve` is reserved too.

You choose the names in `eveConnections`. For self-serve connectors, `connectionName` names each one, and stored connectors and credentials stay as they are:

```ts
connectors: { connectionName: ({ slug }) => `oc-${slug}` },
```

A call waiting for an approval or a sign-in when a name changes has to be asked for again. eve takes at most 64 characters, so a prefix leaves out a connector whose slug is too long for it, which is [reported](#connectors-something-is-wrong-with).

One more change on the way, from eve 1.25: when another person answers a question the agent asked in someone's turn, eve counts them as having joined it, so a tool on the shared credential is refused (`turn_steered`) until the caller sends a message, or [checked for each of them](#turns-other-people-join) if you allow it.

### Approval and eve's OpenAPI names

eve keeps an MCP tool's name, so `toolFilter` and `approval.perTool` are read as written. It renames OpenAPI operations: each run of characters other than letters, digits, `_` and `-` becomes `_`, leading and trailing `_` and `-` go, the name is cut at 64 characters, and a name an earlier operation took gets `_2`, `_3`… (`openApiToolName` in core does the first three). An operation with no `operationId` is named by its method and path (`get_invoices_id`). The approval policy sees only eve's name, not the operationId or the method.

So where a connector has a block list, a `perTool` mode, mode `writes` or `reviewedTools`, open-connect reads the spec itself, at most once a minute, and works out eve's name for each operation, `_2` included. Each operation then gets what `listRemoteTools` says of it, which also shows eve's name (`eveName`):

- A setting can use the operationId or eve's name. When eve's name for one operation is another's operationId (`a.b` and `a_b` in one spec), a mode under it can only make the first stricter.
- `reviewedTools` goes by operationId, so a new operation that eve gives a reviewed one's name is still new.
- With such a pair the agent can ask, or be refused, where `listRemoteTools` says less. Never the other way round. Beside `reviewedTools`, an allow list needs the operationId of an operation eve names with `_2`.
- With none of the new settings (`writes`, `reviewedTools`), an operation eve renamed goes on asking wherever it did in 0.2: `invoices.list` set to `never` under a default of `always` still asks. Set `reviewedTools`, or a default of `writes`, to have it follow its own mode.

**When open-connect can't read the spec**, it says so once through `onError`, and the name alone decides. If it read the spec before, that copy counts too, and the stricter answer holds. It reads JSON only, where eve also takes YAML.

- An operationId eve keeps (`list_invoices`) gets its own mode, or a mode of `writes` asks.
- A renamed one (`invoices.delete` → `invoices_delete`) gets the stricter of its mode and `default`.
- A name that could be a renamed one with eve's `_N` added (`invoices_delete_2`) gets the strictest of `default` and every mode it could stand for.
- With both an allow list and a block list, a name eve could give a blocked operation asks before every call.
- Any other name gets `default`. With `newTools: "ask"` that asks before every call.

eve reads the spec on its own, so a change counts up to a minute late: an operation that turns from `GET` into something else, or a new one that takes a reviewed one's name, can run unasked until then.

A save is refused (`bad_request`) when two `perTool` names on an OpenAPI connector are one name to eve (`a.b` and `a_b`), or when eve keeps nothing of a name (`...`).

## Wiring it by hand

`@dholliday3/open-connect-eve/runtime` is the adapter the extension is built on, for an agent that wants its own files (a provider that needs a header instead of `Authorization`, a connection with eve options the mount doesn't pass). Give it a getter, so nothing is built while `eve build` runs:

```ts
// agent/connections/linear.ts
import { openConnectAuth } from "@dholliday3/open-connect-eve/runtime";
import { defineMcpClientConnection } from "eve/connections";
import { getConnect } from "../lib/open-connect.js"; // () => OpenConnect, built on first call

export default defineMcpClientConnection({
  url: "https://mcp.linear.app/mcp",
  description: "Linear: issues, projects, cycles and comments.",
  auth: openConnectAuth(getConnect, { connection: "linear", tool: "linear.read" }),
});
```

With a getter, a failure to build (a key that isn't set) becomes a `config_error` refusal on the token request, not a crash at load. `connectorConnections(getConnect, ctx, options)` takes one too. The pieces for a host that builds its own connector set: `connectorConnection(connect, connector, { principal?, connectionName?, description?, mounted?, approval?, allowJoinedTurns? })`, `approvalFor(connector, connectionName?, { mounted?, operations? })`, `allowedIn(connector, spaceType)`, `toolFilterFor(connector)`, and `eveCallbackOrigins()` for `allowedReturnOrigins`.

## Limits

- **`writes` and `newTools: "ask"` trust the server's marking.** An MCP server that marks a tool `readOnlyHint: true` has it run unasked, whatever it does. Use `newTools: "block"` for a server you don't trust that far.
- **OpenAPI specs that open-connect can't read (YAML, say) go by eve's names alone.** Then an operation that takes another's name (`a.b` before `a_b`, both `a_b` to eve) gets that one's settings, new or not. Publish a JSON copy for `writes` and `reviewedTools` to work in full.
- **Very long tool lists.** eve remembers a turn's connectors in at most 1 MB. A connector with 1,000 reviewed tools takes about 0.1 MB, so about eight that size are too many for one person; none is offered then, and it is reported.
- **One mount per agent.** The connect routes live at a fixed path, `/eve/v1/open-connect/:path`, so a second mount of the package would claim the same route. Put every connection in one mount.
- **Callers from several sign-ins.** The default principal mapping uses eve's `principalId` for users. If your agent has two authenticators that can issue the same id (for example a Discord snowflake and a Twilio number space that overlap), pass your own `principal` mapping that includes the authenticator, so two people never share a credential. Access-list members match by id the same way.
