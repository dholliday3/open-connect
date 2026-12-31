# open-connect

OAuth and API-key connections to third-party tools, for AI agents. open-connect is a TypeScript library you import, the way you'd use Better Auth for sign-in, and its tables live in your own Postgres.

When an agent needs to use Linear, Slack, GitHub, Google or an MCP server, open-connect:

- makes a link where a person connects their own account, by OAuth or an API key, and lets an admin set up a shared app such as a Slack bot or a GitHub App;
- stores each credential encrypted, and refreshes a token before it expires;
- gives a tool call a token only when the code and the config both allow it.

Import it in your app, run it as a service, or add it to an [eve](https://www.npmjs.com/package/eve) agent with one file.

> **None of it has been run against the real provider APIs yet.** Every flow is tested in CI against a local fake provider. [Status](#status) says exactly what has been tested, and how.

- [docs/setup.md](docs/setup.md): set it up in your app, step by step, or run it as a service.
- [docs/eve.md](docs/eve.md): add it to an eve agent: one package, one mount file.
- [docs/design.md](docs/design.md): what it is, how it works, and why.
- [PLAN.md](PLAN.md): milestones, each with how it's proven.
- [AGENTS.md](AGENTS.md): guiding principles and rules for anyone, person or agent, working on it.

Siblings: [open-inbox](https://github.com/dholliday3/open-inbox) (an always-on inbox and outbox) and [open-memory](https://github.com/dholliday3/open-memory) (agent memory as sourced notes). open-memory reads the same groups resolver and grants format, so one access config covers what an agent may do and what it may remember.

## The idea in one example

An eve agent gets open-connect from one package and one file:

```ts
// agent/extensions/connect.ts
import connect from "@dholliday3/open-connect-eve";

export default connect({
  // The agent's Postgres, in its own schema, through a role only open-connect uses.
  databaseUrl: process.env.OPEN_CONNECT_DATABASE_URL,
  // A base64 32-byte key, kept outside the database.
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } },
  // The provider's callback is `${publicUrl}/eve/v1/open-connect/callback`.
  publicUrl: process.env.AGENT_URL,
  allowBearerLinks: true, // eve's Slack channel sends sign-in links privately; see docs/eve.md
  connections: {
    linear: { provider: "linear", clientId: process.env.LINEAR_CLIENT_ID, clientSecret: process.env.LINEAR_CLIENT_SECRET },
  },
  // Scopes in code...
  tools: { "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" } },
  // ...permission in config.
  grants: { "linear.read": ["group:engineering"] },
  groups: { engineering: ["slack:T0123:U0456"] },
  // The eve connection: every token eve asks for passes the grant check and the scope check.
  eveConnections: {
    linear: { tool: "linear.read", url: "https://mcp.linear.app/mcp", description: "Linear: issues and projects." },
  },
});
```

The extension serves the connect routes, gives the agent the `connect__linear` connection, works out where eve sends sign-ins back, and creates its tables on first use. `eve build` needs none of the env vars. It is built for self-hosted eve and for eve on Vercel (pooled Postgres URLs, nothing on a timer); neither has been deployed with it yet.

Outside eve, `openConnect({ storage, encryptionKeys, baseUrl, connections, tools, grants })` from `@dholliday3/open-connect` is the same engine: mount `connect.handler` (a Web `Request → Response` handler) in any framework, and a tool calls `connect.token({ connection, principal, tool })` to get `{ token, headers, expiresAt? }`, or a `Refusal` that says why and what to do. The [Hono and Next examples](examples) do that.

## Install

| Package | What it is |
|---|---|
| `@dholliday3/open-connect` | the library: the engine (`openConnect()`, `token()`, `listTools()`, the connect routes, in-memory storage) and the `open-connect` CLI (`migrate`, `rotate-key`, `prune-audit`, `generate-key`); `@dholliday3/open-connect/postgres` has Postgres storage and `migrate()`, and `@dholliday3/open-connect/client` the service's HTTP client, with the same `token()` |
| `@dholliday3/open-connect-eve` | an eve extension: one mount file with config; `@dholliday3/open-connect-eve/runtime` has the low-level adapter (`openConnectAuth()`, `groupsFromAccess()`) |
| `@dholliday3/open-connect-server` | the standalone service: HTTP API, service tokens, Docker image, Bun binary |

```sh
pnpm add @dholliday3/open-connect pg         # the library
pnpm add @dholliday3/open-connect-eve        # for an eve agent (pg comes as a peer)
pnpm add @dholliday3/open-connect            # to call the service, with @dholliday3/open-connect/client
```

## Pick a shape

- **Library in your app** (the default). Import `@dholliday3/open-connect` and `@dholliday3/open-connect/postgres`, mount the connect routes in your web framework, and call `connect.token()` in your tools. Tables live in your app's Postgres. With an `authenticate` hook, a connect link only works for the signed-in person it was made for. [docs/setup.md](docs/setup.md).
- **Standalone service plus client.** Run `@dholliday3/open-connect-server` (Node, Docker or one Bun binary) with its own Postgres, and call it from any backend with `@dholliday3/open-connect/client` and a service token scoped to named connections. Use it when the caller can't import TypeScript, or several apps share one set of connections. Its connect links are bearer links. [docs/setup.md, the service](docs/setup.md#13-run-it-as-a-service).
- **An eve agent.** `@dholliday3/open-connect-eve` and one mount file; it brings the library and its Postgres storage. [docs/eve.md](docs/eve.md).

Connections, tools and grants live in code. Admins can also add MCP and catalog connectors at runtime, stored in Postgres with client secrets encrypted; code wins on a name clash, and personal connectors are off by default. [docs/self-serve.md](docs/self-serve.md).

## Providers

Provider settings come from open-connect's own catalog of 168 providers, each written from the provider's docs with its sources recorded ([docs/providers.md](docs/providers.md)). For a name it lacks, Nango's `@nangohq/providers` catalog is a fallback, on by default. That package's repo is under the Elastic License 2.0: if you sell a managed service, review it, and turn the fallback off with `catalog: { nangoFallback: false }` (service: `OPEN_CONNECT_NANGO_FALLBACK=false`). See [design.md §10](docs/design.md#10-the-provider-catalogs).

Every row is tested only against `testing/fake-provider`, which follows each provider's docs. None has been run against the real API. See [what to check first](docs/setup.md#not-yet-run-against-real-providers).

| Provider (catalog name) | Auth | What open-connect does | Tested against | Real API |
|---|---|---|---|---|
| Linear (`linear`), Notion (`notion`) and other `OAUTH2` catalog entries | OAuth2 code and refresh | consent with PKCE, code exchange and refresh from catalog fields; revoke at the provider where the catalog entry has a `revoke_url` or the connection sets `overrides: { revoke_url }` | fake provider, with a switch per catalog quirk | not run |
| Linear MCP (`linear-mcp`), Notion MCP (`notion-mcp`), any MCP server (`mcp-generic`) | MCP OAuth 2.1 | discovery, dynamic client registration or a client ID metadata document, PKCE S256, `resource` | fake MCP server | not run |
| Any MCP server with a pasted key, or with no sign-in | API key in the headers the server reads, or none | connect form, the key tried first, sent only to that server | fake MCP server | not run |
| Slack (`slack`) | OAuth v2 and the app manifest | manifest from the enabled tools, manifest sync, the admin's bot install, each person's consent, token rotation | fake Slack | not run |
| GitHub App (`github-app`) | app JWT and installation tokens | installation tokens narrowed to each tool's permissions and the repositories named, reused from memory for the same narrowing for half their hour | fake GitHub | not run |
| Google (`google`, `google-drive`, `google-calendar` and other Google OAuth entries) | OAuth2 | incremental consent, same-account check on a top-up | fake provider | not run |
| Google service account (`google-service-account`) | signed JWT | domain-wide delegation, one token per tool's scopes | fake provider | not run |
| Snowflake (`snowflake-jwt`) | key-pair JWT | signs the JWT; no exchange | a verifier written from Snowflake's docs | not run |
| HubSpot (`hubspot`) | OAuth2 | `portalId` from the token response, or from token introspection | fake provider | not run |
| Ramp (`ramp`) | OAuth2, client in a Basic header | as OAuth2 | fake provider | not run |
| PostHog (`posthog`), Metabase (`metabase`) | API key | connect form, pattern check, `baseUrl` with the host filled in | fake provider | not run |
| ClickHouse Cloud (`clickhouse`) | basic auth | key id and secret as Basic | fake provider | not run |
| GrowthBook (`growthbook`), Sybill (`sybill`) | API key | connect form, `baseUrl` | fake provider | not run |
| Any `OAUTH2_CC` catalog entry | client credentials | fetches and caches tokens, no person involved | fake provider | not run |
| `TWO_STEP`, `JWT`, `SIGNATURE`, `BILL` catalog entries (AgencyZoom, Tableau, Epic, Ghost, Emarsys, Bill: 88 of Nango's entries) | the catalog's declared token request or JWT | connect form, token from the declared request (follow-up steps, JWT assertions, cookies), made again when it expires | a fake login, JWT-bearer endpoint and API | not run |
| OAuth 1.0a (`twitter`, `garmin`), NetSuite TBA (`netsuite-tba`) | signed requests | three-legged sign-in (OAuth 1.0a), and an `Authorization` header signed for each request the caller names; the secrets stay in open-connect | a fake OAuth 1.0a provider | not run |

Not built: any `APP` entry besides `github-app`; the `AWS_SIGV4`, `CUSTOM` and `INSTALL_PLUGIN` entries; OAuth clients that authenticate with a signed assertion or a client certificate; catalog token requests with an XML body or a SAML assertion, credentials in the API query string or body, and `PLAINTEXT` OAuth 1.0a (`openConnect()` refuses such a connection at startup with a `config_error`; [design.md §4](docs/design.md#catalog-modes-not-run) says why); GitHub user-to-server tokens; and narrowing a Google user token to one tool's scopes, which Google's refresh request has no documented parameter for (give a tool its own connection instead).

## Status

All 10 milestones in [PLAN.md](PLAN.md) are built, and every flow is tested in CI against a local fake provider (`testing/fake-provider`). A real browser (Playwright) runs only the generic OAuth2 connect, refresh and disconnect, the Deny path and the API-key form, through both example apps (in-memory storage) and through the service and its client (Postgres). Slack, the GitHub App, MCP, Google, Snowflake, HubSpot and the eve adapter are tested in-process, with in-memory storage, against the fake. An eve agent with a scripted model ([testing/eve-agent](testing/eve-agent)) calls tools on fake MCP servers with each kind of credential, on Postgres, on eve 1.0.0, 1.20.0 and the newest. A minimal eve agent ([examples/eve-minimal](examples/eve-minimal)) is built with no env vars and its built server is checked through PgBouncer in transaction mode. The Postgres storage passes the same conformance suite as the in-memory one, against Postgres 16. **None of it has been run against the real provider APIs yet** (Linear, Notion, Slack, GitHub, Google, Snowflake, HubSpot, the API-key providers, or any real MCP server). See [what to check first on real accounts](docs/setup.md#not-yet-run-against-real-providers). The packages are on npm; [setup.md](docs/setup.md#1-install) says how to install and publish them, and [what changes when you upgrade](docs/setup.md#upgrading).

## License

MIT. See [LICENSE](LICENSE).
