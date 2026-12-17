# open-connect plan

Daniel, 2026-12-16. Written from the Connie design note (`eve-internal-agent/docs/design/scopes-in-code.md`) and a survey of Nango, Arcade, Composio, Auth0 Token Vault and Vercel Connect.

## 1. Why

Every agent we build writes its own connector glue: an OAuth dance per provider, token refresh, somewhere to keep secrets, and a check of who may use what. The products that solve this run as someone else's service or as a heavy self-host:

- **Nango:** the free self-host covers auth and proxy only. It runs a Node server, Postgres and Redis, under ELv2.
- **Arcade:** self-hosting means Kubernetes and an enterprise contract.
- **Vercel Connect:** what eve uses for OAuth. It keeps refresh tokens on Vercel.
- **Composio:** closed runtime. It reported a credential breach in May 2026.

None of them lives in your own database the way Better Auth does, and none ties a provider's scopes to the code that uses them.

## 2. What it is

One engine, two ways to run it:

- **Library (the default).** Import it, run its migrations, mount its routes. Its tables live in your app's Postgres, in their own schema.
- **Service.** The same engine behind HTTP, with its own Postgres, for callers that can't import TypeScript (Quarry is in Go) or that want tokens kept apart from the app's database.

Both expose `token({ connection, principal, tool })`, so an app switches between them by swapping one import.

## 3. Scopes in code, permission in config

All the functionality is written in code. A tool works only when it is permitted. Every token request passes two gates, and both fail closed:

1. **Can the credential do it?** Each tool declares the provider scopes it needs and whose token it uses (`bot`, `user` or `app`). The config turns tools on, and the credential is cut from the tools that are on:
   - **Slack:** the app manifest is generated with exactly the enabled tools' scopes (`apps.manifest.create` / `apps.manifest.update`). A bot token can't be narrowed after install.
   - **GitHub:** each installation token is requested with only that tool's `permissions` and `repositories`. It lasts an hour.
   - **Google:** only the scopes the enabled methods need are requested.
2. **May this principal ask for it?** Each tool declares a capability, and the config grants capabilities to groups.
   - The caller can list the tools a principal may use, so a model only sees those.
   - Anything else is refused and audited.

```ts
tools: {
  "slack.channels.create":  { connection: "slack", scopes: ["channels:manage"], token: "bot",  capability: "slack.channels" },
  "slack.channels.archive": { connection: "slack", scopes: ["channels:manage"], token: "bot",  capability: "slack.admin" },
  "slack.profile.photo":    { connection: "slack", scopes: ["users.profile:write"], token: "user", capability: "slack.admin" },
},
grants: { "slack.admin": ["group:it-admins"], "slack.channels": ["group:everyone"] }
```

## 4. What we reuse, and what we write

**Reuse:**
- **Provider settings from Nango's catalog** (`@nangohq/providers` on npm, pinned):
  - 1,802 providers, each described in up to about 70 fields: authorize and token URLs, parameters, scope separator, PKCE, token response paths, refresh rules, MCP endpoints.
  - The valid scopes for 430 providers.
  - We read it as data at runtime and do not copy it. The Nango repo is ELv2; check the terms before publishing open-connect under a different license.
- **The MCP SDK's client auth:** discovery, dynamic client registration and PKCE, for vendors' MCP servers.
- **Vendors' hosted MCP servers for the tools themselves:** Notion, HubSpot, Linear, Sybill, Metabase, Snowflake, ClickHouse, PostHog, Ramp, and Google Calendar and Gmail. open-connect supplies their tokens; it does not wrap their APIs.

**Write:**
- **One generic engine that interprets the catalog.** Six auth modes cover about 95% of its providers: `API_KEY`, `OAUTH2`, `BASIC`, `OAUTH2_CC`, `TWO_STEP` and `MCP_OAUTH2`.
- **Per-provider code only where the catalog needs a hook,** and only for providers we use. 105 of the 1,802 need one, for example HubSpot's `portalId`.
- **The parts that make it ours:** the two gates, storage in your database, encryption, audit, the Slack manifest, GitHub token narrowing.

## 5. Shape

```
packages/core     catalog, auth flows, refresh, encryption, the two gates, audit events, a storage interface
packages/pg       Postgres storage: schema, migrations, advisory locks for refresh
packages/server   the service: HTTP API, service tokens per caller, its own Postgres
packages/client   HTTP client with the same token() call
packages/eve      a getToken adapter for eve connections
```

Routes are plain Web `Request → Response` handlers, so any framework can mount them.

**Tables, in their own schema:**

| Table | Holds |
|---|---|
| `connections` | provider, principal type and id, granted scopes, provider metadata, status |
| `credentials` | encrypted secret material, expiry, key id |
| `oauth_states` | state, PKCE verifier, redirect, expiry |
| `audit_events` | every token issued and every refusal: principal, tool, connection, outcome |

Grants live in config, not the database, for now.

## 6. Security rules

- **Encryption:** tokens are encrypted with AES-256-GCM under a key kept outside the database. Each row records its key id, so keys can rotate.
- **Database access:** the schema is closed to every database role except the one open-connect uses. Agents often get a read-only database URL, and it must not reach this schema. A test proves it.
- **Refresh:** a Postgres advisory lock per credential means one refresh at a time, so no Redis.
- **No token in a prompt:** `token()` returns a token to code, never to a prompt or a log.
- **Refusals first:** each refusal gets its test before the happy path gets a second one. The refusals:
  - a principal outside the grant;
  - a tool whose scopes the connection lacks;
  - another principal's connection;
  - an expired or revoked credential;
  - a state that doesn't match.
- **The service:** each caller has its own service token, limited to the connections it may use.

## 7. Milestones

Each step ends with its "Done when" proven by named tests.

**M0. Repo and catalog**
- pnpm workspace, TypeScript, Vitest, and a pinned `@nangohq/providers`.
- *Done when:* the configs for `linear`, `notion`, `slack`, `posthog` and `google` load and resolve aliases (`google-calendar` → `google`).

**M1. Core engine and in-memory storage**
- OAuth2 authorization code with refresh, API key, basic auth and client credentials. Encryption. A fake OAuth provider for tests.
- *Done when:* the fake provider completes consent, exchange and refresh, and every refusal in section 6 has a passing test.

**M2. The two gates**
- The tool registry, grants, a principal-groups resolver interface, `listTools(principal)`, and audit events.
- *Done when:* `token()` refuses outside the grant and outside the connection's scopes, and records both refusals.

**M3. Postgres storage**
- The `open_connect` schema, migrations, a CLI (`open-connect migrate`) and advisory locks.
- *Done when:* the storage conformance suite passes against Postgres, two concurrent refreshes make one call to the provider, and a read-only role can't read the schema.

**M4. Connect routes**
- Start, callback, disconnect, and list connections, plus Hono and Next.js examples.
- *Done when:* a browser run against the fake provider stores a connection.

**M5. Service and client**
- `packages/server` with service tokens, `packages/client`, a Docker image and a Bun single binary.
- *Done when:* the same end-to-end test passes through the library and through the client against the service.

**M6. MCP OAuth**
- Dynamic client registration and CIMD through the MCP SDK.
- *Done when:* Notion's and Linear's MCP servers connect with real consent, as a manual check.

**M7. Special providers**
- The Slack manifest generated from the enabled tools, plus its install. Narrowed GitHub App installation tokens. Snowflake key-pair JWT. Google service accounts.
- *Done when:* each has its "Done when" test, and Slack and GitHub get a real check.

**M8. eve adapter and first adopter**
- `packages/eve`, and Dwight (ServicePro `apps/dwight`) moves one connection to open-connect.
- *Done when:* Dwight uses Linear through open-connect, and a grant change takes the tool away.

## 8. First providers

The order follows what Daniel uses:

| Tool | Auth | Vendor MCP server |
|---|---|---|
| Linear | OAuth2 | `mcp.linear.app` |
| Notion | OAuth2 | `mcp.notion.com` |
| Slack | OAuth2 v2, app manifest | `mcp.slack.com` |
| Google Drive, Calendar | OAuth2, or a service account | Calendar and Gmail: yes. Drive: use the REST API |
| HubSpot | OAuth2 | `mcp.hubspot.com` |
| PostHog | API key or OAuth2 | hosted |
| GrowthBook | API key or PAT | `@growthbook/mcp`, or hosted OAuth for Cloud |
| Sybill | scoped API key | `mcp.sybill.ai/mcp` (the API is alpha) |
| Metabase | OAuth2 through Metabase | built into Metabase |
| Snowflake | OAuth2, PAT, key-pair JWT | Snowflake-managed |
| ClickHouse | OAuth2 or Cloud API key | `mcp.clickhouse.cloud/mcp` |
| Ramp | OAuth2 | hosted |

## 9. Not doing

- Syncs, unified APIs, or our own wrappers for vendor APIs. Vendor MCP servers and the caller's code do that.
- A hosted SaaS.
- A UI beyond the connect and callback pages and a JSON list of connections.

## 10. Open questions

- **License** for open-connect, given the catalog's ELv2.
- **Where groups come from:** in the library, the app resolves them. In the service, it syncs them from an identity provider, or trusts a signed claim from the caller.
- **Proxy mode** (tokens never leave the service): after M5, only if a caller needs it.
