# open-connect plan

What gets built, in what order, and how each step is proven. For how it works and why, read [docs/design.md](docs/design.md).

Started 2026-12-16, from an internal design note on scopes in code and a survey of Nango, Arcade, Composio, Auth0 Token Vault and Vercel Connect.

**Status, 22 December 2026:** M0 to M9 are built. What is left of each is its manual check against real accounts, listed in [docs/setup.md](docs/setup.md#not-yet-run-against-real-providers). The milestones stay below as the record of what was proven and by which test.

## 1. Goal

A TypeScript library that any agent or app imports to connect to third-party tools. It needs no second service and keeps its tables in the app's own Postgres. It:

- gets and refreshes credentials for any provider in Nango's catalog;
- gives each tool call a token only when the code and the config both allow it.

The same engine also runs as a standalone service.

**First adopter:** an eve agent that today keeps its tokens in env vars and its access list in `config/access.ts`.

## 2. Scope

**In:**
- **Auth modes:** `OAUTH2` (authorization code with refresh), `OAUTH2_CC`, `API_KEY`, `BASIC`, `MCP_OAUTH2`, and JWT for Snowflake and Google service accounts. The first five, plus `TWO_STEP`, cover about 95% of the catalog's 1,802 providers.
- **Postgres storage** with migrations in its own schema, and in-memory storage for tests.
- **The grant check and the scope check,** `listTools`, and audit events.
- **Connect, callback, form and disconnect routes** as `Request → Response` handlers.
- **Special providers:** the Slack manifest built from the enabled tools, and narrowed GitHub App tokens.
- **Packages:** an eve adapter, and the service plus client.

**Out:**
- Syncs, unified APIs, and wrappers for vendor APIs. Vendors' MCP servers and the caller's code do that.
- A hosted SaaS.
- A dashboard beyond JSON endpoints and the connect pages.

## 3. Repository layout

```
packages/open-connect   the published library: re-exports core, postgres and client, and ships the CLI
packages/core     catalog, auth flows, refresh, encryption, the two checks, audit events, storage interface, in-memory storage
packages/postgres Postgres storage: migrations, credential leases, the open-connect CLI (migrate, rotate-key)
packages/server   the service: HTTP API, service tokens, its own Postgres
packages/client   HTTP client with the same token() and listTools()
packages/eve      getToken adapter for eve connections
testing/fake-provider   local OAuth2 provider with a switch for each catalog quirk
examples/hono, examples/next
```

Three packages are published: `@dholliday3/open-connect` re-exports `core`, with subpaths `/postgres` and `/client` and the `open-connect` CLI; `@dholliday3/open-connect-eve` and `@dholliday3/open-connect-server` depend on it. `core`, `postgres` and `client` are private workspace packages, copied into the main package at build time.

**Tooling:**
- pnpm workspace, TypeScript (strict), Vitest.
- Node 24, the current LTS; Bun for the single-binary build.
- Exact pins for `@nangohq/providers` and the MCP SDK.

## 4. Milestones

Each milestone lands as one pull request with its tests. "Done when" items are named tests unless marked as a manual check.

### M0. Skeleton and catalog (about 1 day)
- Workspace, lint, type-check, test scripts, and CI on pull requests.
- `catalog.get(name)`: loads the pinned `@nangohq/providers`, resolves `alias`, returns a typed subset of the fields we use, and fills `${connectionConfig.*}` templates.

*Done when:*
- `linear`, `notion`, `slack`, `posthog` and `google-calendar` load with the right auth mode and URLs.
- A missing template variable is a clear error naming the variable.

### M1. Core engine (about 4 days)
- The storage interface, with in-memory storage.
- Encryption: AES-256-GCM, key ids, and decryption under old keys.
- `OAUTH2` connect (state, PKCE, authorize URL), callback exchange, refresh, and revoke, all driven by catalog fields.
- `API_KEY`, `BASIC` and `OAUTH2_CC`.
- The fake provider, covering scope separators, a JSON token body, basic auth on the token call, an alternate token path, `invalid_grant` on refresh, and PKCE on and off.

*Done when:*
- Consent, exchange and refresh work against every fake-provider quirk.
- A rejected refresh marks the credential revoked.
- A state used twice, expired or mismatched is refused.
- Ciphertext never contains the token.

### M2. The two checks and audit (about 3 days)
- Tool definitions (scopes, token type, capability) and grants.
- A group resolver supplied by the app.
- `token()`, `listTools()`, and the typed `Refusal`.
- An audit event for every decision.

*Done when:* the refusal table passes, one row per code:
- `not_granted`
- `missing_scope` (names the scopes)
- `not_connected` (with a connect URL)
- `reconsent_required`
- another principal's credential

Also:
- `listTools` returns exactly the tools that pass both checks.
- Every refusal writes an audit event.

### M3. Postgres storage (about 3 days)
- Migrations for the `open_connect` schema.
- A lock per credential around refresh: a lease row, so it works behind a transaction-mode pooler.
- CLI: `open-connect migrate`, `open-connect rotate-key`.
- The same storage conformance suite as in-memory storage.

*Done when:*
- The conformance suite passes on Postgres.
- Two concurrent `token()` calls on an expiring credential make one refresh call to the provider.
- A read-only role without a grant can't read the schema.
- Key rotation re-encrypts every row and old keys stop working.

### M4. Routes and examples (about 3 days)
- `connect.handler`: connect, callback, API-key form, disconnect, list.
- Example apps on Hono and Next.js.

*Done when:*
- A Playwright run against the fake provider connects, refreshes and disconnects through the example app.
- `return_to` must be on an allowed origin.

### M5. MCP OAuth (about 3 days)
- Discovery, dynamic client registration and CIMD through the MCP SDK's client auth, with registrations stored.
- Connections use the catalog's MCP entries (`linear-mcp`, `notion-mcp`, `mcp-generic`); CIMD needs the app's `clientMetadataUrl`. Pre-registered (`static`) MCP clients wait for a provider that needs them.

*Done when:*
- A fake MCP authorization server completes discovery, registration and consent.
- Manual check: real consent with Notion's and Linear's MCP servers, then a tool call through eve.

### M6. eve adapter and the first agent (about 3 days)
- `packages/eve`: `openConnectAuth(connect, { connection, tool, principal? })`, built with eve 1.0.0, the oldest release supported. A `user` tool is an interactive eve connection whose sign-in link is open-connect's; a `bot` or `app` tool is app-scoped and checks the turn's caller.
- `groupsFromAccess(access)`: an app's access groups feed the group resolver.
- The first agent moves Linear to open-connect. Its `config/access.ts` groups feed the group resolver. The steps are in `docs/eve.md`.
- Since then (the drop-in goal in AGENTS.md): `@dholliday3/open-connect-eve` is an eve extension, mounted in one file with config; the adapter above moved to `@dholliday3/open-connect-eve/runtime` and takes a getter. `examples/eve-minimal` is built with no env vars in CI and its built server is checked through PgBouncer.

*Done when:*
- Manual check: the agent reads Linear through open-connect in Slack.
- Removing the grant takes the tool away on the next turn, and the audit row shows the refusal (`packages/eve/test/eve.test.ts`, "takes the tool away on the next call when the grant goes, and audits the refusal"; eve itself asks again each turn).

### M7. Slack and GitHub (about 4 days)
- `slack.manifest()` and `slack.syncManifest()`, the configuration token kept as a credential, and the install storing the bot and user tokens.
- GitHub App: a signed app JWT, and installation tokens narrowed per tool's permissions and the repositories each request names.
- Decided while building (design §5): the admin's app install stores the bot token and each person's consent stores only their user token; the GitHub private key stays in config, never in the database; installation tokens are kept in memory for half their hour, never in the database; Slack's incoming webhook URL is sealed with the token; the sync edits the live manifest (export, then update); a Slack connection is pinned to one workspace; GitHub App tools act as the app only and must name repositories unless they declare `allRepositories`.

*Done when:*
- The manifest's scopes equal the union of the enabled tools.
- Removing a tool removes its scope on the next sync.
- A GitHub token is refused outside its permissions.
- Manual check: a real sync and install on a test Slack workspace, and a real narrowed GitHub token.

### M8. Service and client (about 4 days)
- `packages/server` on Hono: endpoints, service tokens scoped to connections, its own Postgres, a Docker image, a Bun single binary.
- `packages/client`.
- Connect links from the service are bearer links; groups come from the service's config (design §7).

*Done when:*
- The M2 refusal table and the M4 browser run pass through the client against the service. (`packages/server/test/service.test.ts`, and the `service` project in `testing/e2e`.)
- A service token refuses connections it isn't scoped to.
- CI builds the Docker image and the Bun binary and sends each a token request.

### M9. Remaining first providers (about 1 day each)
- Google: OAuth scopes per method; service account with domain-wide delegation.
- Snowflake key-pair JWT.
- HubSpot's `portalId` hook.
- API-key providers: PostHog, GrowthBook, Sybill, Metabase, ClickHouse.

*Done when:* each provider has a test against the fake provider or a recorded response, plus a manual check when we have an account.

*Built (M9):* tests in `packages/core/test/google.test.ts`, `signed.test.ts`, `hubspot.test.ts` and `api-keys.test.ts`, all against the fake provider. GrowthBook and Sybill are in open-connect's own catalog (`packages/core/src/providers/catalog/`). No manual check yet: no account for any of them.

**Total:** roughly 5 to 6 weeks of focused work. The estimates are guesses, to be replaced with measured times as milestones land.

## 5. Provider order

| # | Tool | Auth | Vendor MCP server | Milestone |
|---|---|---|---|---|
| 1 | Linear | OAuth2 | `mcp.linear.app` | M1, M5, M6 |
| 2 | Notion | OAuth2 | `mcp.notion.com` | M1, M5 |
| 3 | Slack | OAuth2 v2, app manifest | `mcp.slack.com` | M7 |
| 4 | GitHub | GitHub App | none needed | M7 |
| 5 | Google Drive, Calendar | OAuth2 or service account | Calendar and Gmail: yes. Drive: REST | M9 |
| 6 | HubSpot | OAuth2 | `mcp.hubspot.com` | M9 |
| 7 | PostHog | API key or OAuth2 | hosted | M9 |
| 8 | Snowflake | OAuth2, PAT, key-pair JWT | Snowflake-managed | M9 |
| 9 | ClickHouse | OAuth2 or Cloud API key | `mcp.clickhouse.cloud/mcp` | M9 |
| 10 | Metabase | OAuth2 through Metabase | built in | M9 |
| 11 | Ramp | OAuth2 | hosted | M9 |
| 12 | GrowthBook | API key or PAT | `@growthbook/mcp`, or hosted OAuth for Cloud | M9 |
| 13 | Sybill | scoped API key | `mcp.sybill.ai/mcp` (the API is alpha) | M9 |

## 6. Risks

| Risk | What we do |
|---|---|
| The catalog changes shape between versions | Pin exactly. Upgrade by pull request with the provider tests. Type only the fields we use |
| Nango's catalog is under ELv2 | open-connect is MIT with its own catalog; Nango's is an optional fallback an operator can turn off |
| Provider quirks the catalog doesn't capture | Overrides in config. A hook only for a provider we support, with a test |
| Slack's configuration token needs a manual click and expires | Store it with its refresh token as a credential. Show a clear refusal when it lapses |
| Refresh storms or races | A lease per credential; expiry buffer from the catalog |
| Scope creep toward Nango | Section 2's "Out" list. A request for syncs or unified APIs needs Daniel's yes |

## 7. Open questions

1. **Groups in service mode:** M8 reads them from the service's config (a resolver or a map). An identity-provider sync or a signed claim from the caller is still open.
2. **Proxy mode,** where tokens never leave the service: only if a caller needs it, after M8.
3. **Publishing:** when. The packages are ready under `@dholliday3`.
4. **Shared access config with open-memory:** both read the same `groups(principal)` resolver and grants format. Decide after open-memory's M3 whether that becomes a tiny shared package; until then, a shared fixture keeps the formats in step.
