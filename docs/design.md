# open-connect design

How open-connect works and why. [PLAN.md](../PLAN.md) says what gets built in what order. This document says what it is.

## 1. The problem

An agent that does real work needs other people's systems: Linear, Notion, Slack, Google, HubSpot, a warehouse. Each one needs the same glue:

1. Get a credential: an OAuth consent, an API key, an app install, a signed JWT.
2. Store it safely and refresh it before it expires.
3. Decide, on every call, whether this person or agent may use it for this action.
4. Keep a record of what was used, by whom, for what.

Today every agent rewrites steps 1 to 4 per provider, or hands them to a hosted service:

| Option | Where tokens live | Self-host | Ties scopes to code |
|---|---|---|---|
| Nango | Nango's Postgres | Free edition: auth and proxy only. Node server, Postgres, Redis. ELv2 | No |
| Arcade | Arcade's vault | Kubernetes, Helm, enterprise contract | Per tool, in its own runtime |
| Composio | Composio's cloud | Enterprise only. Reported a credential breach in May 2026 | No |
| Auth0 Token Vault, Scalekit | Their cloud | No | No |
| Vercel Connect (eve's default) | Vercel | No | No |
| Better Auth | Your Postgres | It's a library | No. It's built for sign-in, not tools |

open-connect is the missing cell: a library in your own Postgres, like Better Auth, that does steps 1 to 4 for connectors and ties each provider scope to the code that needs it.

## 2. Concepts

- **Provider:** a third-party system and how to authenticate with it, for example `linear`, `slack` or `google`. Provider settings come from Nango's catalog.
- **Connection:** a configured use of a provider in your app. It names the provider, your OAuth client or app credentials, and who holds its credentials. One provider can back several connections, for example two Slack apps for two agents.
- **Principal:** who a credential belongs to, or who is asking for a token.
  - `user`: a person, identified by your app's user id.
  - `agent`: an agent acting as itself.
  - `app`: the app as a whole, with one shared credential.
- **Credential:** the secret material for one connection and one principal: an access token, a refresh token, an API key, a private key. Always encrypted.
- **Tool:** a named action your code performs with a connection, for example `linear.issue.create`. It declares:
  - the provider scopes it needs;
  - whose token it uses (`bot`, `user` or `app`);
  - the capability it requires.
- **Capability:** a permission name, for example `linear.write` or `slack.admin`.
- **Grant:** config that gives a capability to principals or groups.
- **Token request:** `token({ connection, principal, tool })`. Returns a short-lived token for exactly that tool, or a refusal.

## 3. Scopes in code, permission in config

The code holds every tool. The config decides which tools are on and who may use them. A token request passes two checks, the grant check and then the scope check, and either can refuse.

**The grant check: may this principal use this tool?**
- The principal's groups come from a resolver the app supplies.
- The tool's capability must be granted to the principal or to one of their groups.
- If not: refusal `not_granted`.

**The scope check: can the credential do it?**
- The credential's granted scopes must include every scope the tool declares.
  - If not: refusal `missing_scope`, naming the missing scopes and how to re-consent.
- Where the provider can narrow a token, the token handed back is narrowed to the tool:
  - **GitHub App:** an installation token carrying only the tool's `permissions` and `repositories`.
  - **Google:** an access token for a subset of the granted scopes.
- Where the provider can't narrow a token, the scope set is cut at consent or install time instead:
  - **Slack:** the app manifest carries exactly the scopes of the enabled tools.
  - **OAuth providers in general:** consent asks only for the scopes of the enabled tools.

Every decision, allowed or refused, writes an audit event.

`listTools(principal)` returns the tools that would pass both checks, so a caller can show a model only those.

### Why both checks

The grant check alone leaves a token that can do more than the tool needs, so a bug or a prompt injection that reaches the token can go further. The scope check alone lets anyone who reaches the code use any enabled tool.

Together, the code can only do what is enabled, and only for the people the config names. It also works with a broad token: an app installed with every Slack scope is still held to the grants. That's how Dwight runs today.

## 4. Flows

### Connect (OAuth2 authorization code)

1. The app calls `connectUrl({ connection, principal, returnTo })` and sends the person to the link it returns: `GET /connect/:connection?session=…`. The route is mounted by the app, or served by the service.
   - The session is random, single-use and lives 10 minutes. It names the principal, so a link can't be edited to connect someone else's account.
   - A principal is never read from the query string.
   - The GET only shows a Continue button; the session is used when the person presses it (a POST), so link previews can't use it up.
   - With an `authenticate` hook, the route also checks that the signed-in principal is the one the link names, and the callback checks it again. Without it (only with `allowBearerLinks: true`), the link is a bearer link: whoever opens it in time connects their account to that principal.
2. open-connect works out the scopes:
   - the union of the enabled tools on that connection;
   - or the scopes the request names, if they are a subset of that union.
3. It stores a state row (state, PKCE verifier, principal, scopes, return URL, expiry), sets a cookie that ties the state to this browser, then redirects to the provider's authorize URL built from the catalog. The catalog supplies `authorization_params`, `scope_separator`, PKCE unless `disable_pkce` is set, and any `authorization_url_replacements`.
4. The provider redirects to `/connect/callback`. open-connect checks the state, the browser cookie and, with `authenticate`, that the person signed in is the one who started, consuming the state so it works only once, and exchanges the code. The catalog supplies `token_url`, `token_params`, `token_request_auth_method` and `body_format`.
5. It reads the token response using `token_response`, `alternate_access_token_response_path` and `token_response_metadata`. It stores the credential encrypted, along with the granted scopes the provider reported.
6. If the provider has a post-connection hook that we implement (for example HubSpot's `portalId`), it runs and fills in the connection metadata.
7. It redirects to `return_to` with `connected=<connection>`. When the provider sends the person back with an error (they clicked Deny) or the code exchange fails, it redirects with `connect_error=<code>&connection=<connection>` instead, where the code is the provider's (`access_denied`) or open-connect's (`provider_error`). Before the state and the browser cookie check out, `return_to` can't be trusted, so a bad callback gets a page, never a redirect.

### MCP OAuth

Vendors' MCP servers use OAuth 2.1 with discovery:
- protected-resource metadata;
- authorization-server metadata;
- client registration, either dynamic (DCR) or by a client ID metadata document (CIMD);
- PKCE.

The MCP SDK's client auth (`@modelcontextprotocol/sdk/client/auth.js`) does that discovery and registration. open-connect stores the client registration and the tokens through the same storage, so an MCP connection looks like any other connection to `token()`.

**Config.** An MCP connection names a catalog entry whose auth mode is `MCP_OAUTH2` or `MCP_OAUTH2_GENERIC`. It needs no client id: open-connect registers one.

```ts
connections: {
  linear: { provider: "linear-mcp" },
  notion: { provider: "notion-mcp" },
  // A server the catalog doesn't list:
  internal: { provider: "mcp-generic", connectionConfig: { mcp_server_url: "https://mcp.example.com/mcp" } },
  // A server that takes client ID metadata documents; the app serves the document at this URL:
  jira: { provider: "atlassian-mcp", clientMetadataUrl: "https://app.example.com/oauth/client.json" },
}
```

**Connect.** When the person presses Continue:
1. **Server URL:** the catalog's `mcp_server_url`, or else `proxy.base_url` joined with `mcp_endpoint`. `overrides.mcp_server_url` replaces it.
2. **Protected-resource metadata** (RFC 9728) for that URL. It must exist, its `resource` must cover the server URL, and it must name an authorization server.
3. **Authorization-server metadata** (RFC 8414, or OpenID discovery). Its `issuer` must match the URL it was found at, it must list PKCE `S256` and the `code` response type, and every endpoint must pass the host rules below.
4. **The client,** per connection and issuer:
   - a client ID metadata document, when the connection sets `clientMetadataUrl` and the server says it takes them;
   - else the stored registration, while it still names this app's callback and its secret hasn't expired;
   - else a new dynamic registration (`client_secret_basic` when the server allows it), stored in `client_registrations` with the whole client information sealed. The registration asks for no `scope`, so a later connect that needs more scopes isn't refused by a client limited to the first connect's.
   - A stored registration that can't be decrypted or read is deleted, and the connect is refused; the next try registers again.
   - A catalog entry with `client_registration: "static"` needs a client registered ahead of time; open-connect refuses it with a `config_error` for now.
5. **Authorize** with PKCE S256 and the RFC 8707 `resource` (the metadata's `resource`, verbatim). The scopes are the enabled tools' scopes; when there are none, the ones the protected-resource metadata lists.

Any failure in steps 2 to 5 is a `provider_error` refusal that names the check that failed. The message never repeats what the server sent (an issuer, a resource, an endpoint URL). Nothing is registered, and the connect link stays usable for a retry.

**Host rules.** A malicious MCP server or authorization server could point open-connect's server-side calls at the app's own network. So every URL from discovery (the authorization servers, the endpoints) and every URL the SDK fetches is checked. open-connect follows redirects itself, checks every hop, follows only same-origin hops (a request can carry a code, a verifier, a refresh token or a client secret) and stops after 20, the Fetch standard's limit:
- **Dev mode,** when the configured MCP server URL is itself loopback (`localhost`, `*.localhost`, 127.0.0.0/8, `::1`): https anywhere, plain http only to loopback, private or link-local hosts. No DNS check.
- **Otherwise:** https only. Refused: the names `localhost` and `*.localhost`, and IP literals that are loopback, unspecified (0.0.0.0/8, `::`), private (RFC 1918, `fc00::/7`), link-local (169.254.0.0/16, `fe80::/10`) or CGNAT (100.64.0.0/10), IPv4-mapped IPv6 included. Before each fetch the host name is looked up, and the fetch is refused if any address is in those ranges or the name doesn't resolve.
- This refusal carries no `providerStatus`, so it reveals nothing about what answers on an internal port.
- **Limit:** the lookup and the connect are separate, so DNS rebinding between them isn't stopped. Closing that needs the connect pinned to the checked address.

**Mix-up (RFC 9207).** The state row records whether the authorization server advertises `authorization_response_iss_parameter_supported`. At the callback, a present `iss` that isn't the issuer exactly is always refused, and a missing `iss` is refused when the server advertised it. Both are a `flow_error`, and no code is exchanged.

The state row also holds the issuer, the resource, the client id and its sealed secret. The callback is the same route as for OAuth2, and the code exchange sends the same `resource`.

**The credential** keeps the server URL, resource, issuer, client id and client authentication method in its metadata (`metadata.mcp`). The client secret is sealed inside the credential's secret, so a refresh never depends on a registration made later.

**Config binding.** A credential is used only while its `metadata.mcp.serverUrl` matches (normalised) the MCP server URL the connection names now. When the config names another server, `token()` refuses with `reconsent_required` and doesn't refresh against the old issuer.

**Refresh** fetches the authorization-server metadata again from the issuer and runs the same checks (issuer, S256, host rules), then refreshes with the same `resource`, under the credential's lock like any refresh.
- `invalid_grant`: the credential is revoked, as for any provider.
- `invalid_client`, at refresh or at the code exchange: the server no longer knows the client. open-connect deletes that registration, so the next connect registers again, and the person must connect again.

**Why the SDK's lower-level functions, not its `auth()`:** `auth()` expects a client provider that keeps its own state, PKCE verifier and tokens, and redirects by itself. open-connect already has those (single-use state, the browser cookie, the sealed verifier, credential locks). `auth()` also lets through what open-connect refuses: a server with no protected-resource metadata, or one that doesn't list S256.

**Limits:**
- A server that forgot a client usually rejects it on its own authorize page. It can't redirect back with an error (RFC 6749 §4.1.2.1), so open-connect only learns of it at the token endpoint.
- Disconnect deletes the credential without revoking it at the authorization server.
- The app serves its own client ID metadata document; its `redirect_uris` must include `{baseUrl}/callback`.

### Token request

1. The grant check.
2. Load the credential for `(connection, principal)`. If there isn't one: refusal `not_connected`, with a connect URL.
3. The scope check.
4. If the access token expires within the catalog's `token_expiration_buffer` (or a default taken from the provider's `expires_in`), refresh it under a Postgres advisory lock keyed on the credential. A second caller waits for the lock and then reads the refreshed token.
5. Narrow the token if the provider allows it.
6. Write an audit event and return `{ token, expiresAt, headers? }`.

### Provider calls

- Every call to a provider times out after 30 seconds, so a provider that hangs can't hold a credential's refresh lock forever. A slower answer is a `provider_error`, and the caller can try again. 30 seconds is our choice, not a provider's number; change it here first if a provider needs longer.
- Writes to a credential (connect, refresh, disconnect, a saved key) take the credential's lock, so a refresh in flight can't bring back a deleted or replaced credential.

### Refresh failure and revocation

- **A refresh rejected for good** (`invalid_grant`): the credential is marked revoked, and later requests get refusal `reconsent_required` with a connect URL.
- **A temporary failure:** retried by the caller, never in a loop.
- **Disconnect:** deletes the credential and, where the provider has a revoke endpoint, revokes it there first.

### API keys, basic auth, client credentials, JWT

- **API key or basic auth:** the key is entered through a form route (or set by an admin through the API), checked against the catalog's `credentials` pattern if there is one, then stored encrypted.
- **Client credentials** (`OAUTH2_CC`): open-connect fetches and caches tokens itself, with no person in the loop.
- **JWT** (Snowflake key pair, Google service accounts): open-connect signs the assertion with the stored private key and exchanges it.

## 5. Special providers

**Slack**
- `slack.manifest(connection)` builds the app manifest from the enabled tools:
  - bot scopes from tools with `token: "bot"`;
  - user scopes from tools with `token: "user"`.
- `slack.syncManifest(connection)` pushes it with `apps.manifest.update`, using the configuration token. That token needs one manual click to create and rotates every 12 hours, so open-connect stores it and its refresh token like any other credential.
- The install is OAuth v2. The bot token and the installing user's token are stored as two credentials: principal `app`, and the installing user.

**GitHub App**
- The app's private key is stored encrypted.
- `token()` signs an app JWT, then calls `POST /app/installations/{id}/access_tokens` with the tool's `permissions` and the repositories the request names.
- The token lasts an hour and can't exceed what the installation was granted.

**Google**
- **User OAuth:** each tool asks only for the scopes its methods need. Google's discovery documents list the scopes per method.
- **Service account:** for app-wide access, with optional domain-wide delegation.

## 6. Library API

```ts
const connect = openConnect({
  storage: postgres(pool, { schema: "open_connect" }),
  encryptionKeys: { current: "k2", keys: { k1: oldKey, k2: newKey } },
  baseUrl: "https://app.example.com/connect",
  connections: {
    linear: { provider: "linear", clientId, clientSecret },
    slack:  { provider: "slack", clientId, clientSecret, configToken: "secret" },
  },
  tools: { /* section 3 */ },
  grants: { /* section 3 */ },
  groups: async (principal) => lookUpGroups(principal),
});

connect.token({ connection, principal, tool })   // → { token, expiresAt } or throws a Refusal
connect.listTools(principal)                     // → tools that pass both checks
connect.connectUrl({ connection, principal, returnTo })
connect.handler                                  // (Request) => Promise<Response>: connect, callback, forms, disconnect
connect.connections.list({ principal }) / .revoke(connection, principal)
connect.audit.list({ limit })
```

**Connect routes.** `connect.handler` is one `(Request) => Promise<Response>`, mounted at `baseUrl`. With Hono: `app.all("/connect/*", (c) => connect.handler(c.req.raw))`. With Next.js: export it as `GET`, `POST` and `DELETE` from `app/api/connect/[...path]/route.ts`. Both are in `examples/`.

| Route | What it does |
|---|---|
| `GET {base}/:connection?session=…` | Shows a Continue button. It doesn't touch the link |
| `POST {base}/:connection` | Starts the connect when the person presses Continue: a page that forwards to the provider, or a form for API-key and basic-auth providers |
| `GET {base}/callback` | Finishes an OAuth connect |
| `POST {base}/form` | Stores what a connect form posted. A value the catalog's pattern rejects shows the form again |
| `GET {base}/connections` | The signed-in principal's connections, every configured one with `connected` (needs `authenticate`) |
| `DELETE {base}/connections/:connection` | Revokes and deletes the signed-in principal's credential (needs `authenticate`) |

- **authenticate:** `(request) => Principal | null`, from the app's own session. With it, a link opens only for the principal it names, the callback finishes only for that same principal, and the list and disconnect routes are on. The principal always comes from it, never from the request. A refusal at either step (wrong person, signed out, wrong path) puts the link back, so the right person can still use it.
- **allowBearerLinks:** the routes refuse to run (a `config_error` when `connect.handler` is first read) unless `authenticate` is set or `allowBearerLinks: true`. A bearer link connects whoever opens it to the principal it names, so it belongs in a private message only. Apps that never mount the routes need neither.
- **Why a forwarding page:** Chrome and Safari apply a page's CSP `form-action` to the redirects that follow a form post, and the provider's origin can't always be listed ahead of time (MCP servers are found by discovery). So the POST answers with a page that moves on by meta refresh, which CSP doesn't govern, plus a plain link.
- **authenticate's cookie must be SameSite=Lax (or None).** The callback is a cross-site navigation from the provider, so a Strict session cookie isn't sent and the callback refuses with a message that says so.
- **Why Continue:** link previews (Slack, mail scanners) and frameworks that fetch a redirect target on the server send GETs. The link is used only on the POST, so those can't use it up.
- **The browser cookie:** over https it is `__Host-oc_<hash of the state>` with `Path=/` and `Secure`, so a sibling subdomain or plain http can't plant one. Over http (local development) it is `oc_<hash of the state>` with `Path` the callback. Always `HttpOnly`, `SameSite=Lax`, and it lives as long as the state. Lax is what lets it ride the provider's top-level redirect back.
- **Pages:** no-store, no referrer (links and callbacks carry single-use secrets), no framing, and a CSP that only lets forms post to `baseUrl`'s origin. A failure shows a message written for people; anything unexpected shows a generic page and goes to `onError`.
- **Cross-site requests:** `DELETE` needs a CORS preflight these routes never approve. Every non-GET request that sends an `Origin` must send an allowed one, and the Continue and form POSTs also refuse `Sec-Fetch-Site: cross-site`, so another site can't start a flow in someone's browser.
- **Names:** a connection's name is a path segment, so it must match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` and can't be `callback`, `form` or `connections`. Checked at startup.

A refusal is a typed error:
- `code`: one of `not_granted`, `missing_scope`, `not_connected`, `reconsent_required`, `provider_error`, `unavailable`;
- `message`: plain words saying what failed and what to do;
- `missingScopes` for `missing_scope`, and `providerStatus` with the provider's OAuth error code for `provider_error`;
- `connectUrl`, where one helps. Never for a `bot` or `app` tool: the refusal goes back to the model and the user, and whoever opened that link would bind their own account as everyone's credential. An admin connects the shared credential with an explicit `connectUrl({ principal: { type: "app", id: "app" } })`.

`token()` and `listTools()` only ever throw a Refusal. Storage failures, a key that is missing for a stored row and other configuration faults become `unavailable`, and the original error goes to the `onError` option so operators can see it. Tool and grant definitions are checked at startup, because the service loads them from JSON. `listTools()` calls no provider, so a tool whose refresh token was revoked at the provider stays listed until `token()` finds out.

**eve adapter** (`@open-connect/eve`, against eve 1.9.0's `eve/connections`):
```ts
export default defineMcpClientConnection({
  url: "https://mcp.linear.app/mcp",
  description: "Linear: issues, projects, cycles and comments.",
  auth: openConnectAuth(connect, { connection: "linear", tool: "linear.read" }),
});
```
`openConnectAuth(connect, { connection, tool, principal? })` returns eve's connection `auth`, and each `getToken` calls `token()`, so the two checks, refresh and the audit event apply to every token eve asks for. It returns eve's `{ token, expiresAt }`, `expiresAt` in milliseconds. A tool that isn't defined, or is on another connection, is a `config_error` when the connection is defined.
- **Principals:** eve's user `{ type: "user", id }` becomes `{ type: "user", id }` (eve's Slack channel names a person `slack:<team>:<user>`). Only a turn with no caller, or one running as eve's own `appAuth` (what schedules run as), becomes `app:app`. Any other caller (a Slack bot, `slack:<team>:bot:<id>`, a JWT service, local development) reaches the mapping as `{ type: "service", principalType, id, ... }` and is refused with `principal_required` by default. The `principal` option replaces the mapping; `null` refuses, and a mapping that throws is `unavailable`, its error going to `onError` only. On a `user` tool the mapped principal must be a `user`, or the call is refused with `principal_required` and no link is made, because the person would bind their own account to it.
- **A `user` tool** is an interactive, user-scoped eve connection. `not_connected`, `reconsent_required` and `missing_scope` throw eve's `ConnectionAuthorizationRequiredError`: eve pauses the turn and calls `startAuthorization`, which returns a `connectUrl` whose `return_to` is eve's callback URL, so eve's origin must be in `allowedReturnOrigins` (a refused origin is a final `config_error`). eve 1.9.0 builds that origin as `https://${VERCEL_PROJECT_PRODUCTION_URL}` on Vercel production, else `WORKFLOW_LOCAL_BASE_URL`, else the URL the workflow step runs at (`https://${VERCEL_URL}`, a preview's own deployment URL, or `http://localhost:<port>` off Vercel), not from the request. eve's Slack channel sends the link to the person privately (a direct or ephemeral message), but eve also journals it in the interaction challenge (event log, stream subscribers, traces), and other channels may show it to everyone in the session; a bearer link is safe only where eve delivers it privately. open-connect's callback redirects to eve with `connected=<connection>` (or `connect_error=<code>`), and `completeAuthorization` calls `token()` again. Any refusal there is final, so eve never asks again in a loop.
- **A `bot` or `app` tool** is an app-scoped eve connection, written as an auth resolver so it can read the turn's caller: the grant check applies to the person who called the agent, a turn with no person (a schedule, a service caller) is checked as `app:app`, and a turn another person has joined is refused with `turn_steered`, as eve does for its own user-scoped connections. The steer is checked when a token is fetched; eve caches the resolved auth and token per context, so a person who steers after the first call may reuse the already-fetched token for the rest of that turn (eve 1.9.0's `evict` hook runs only on a rejected token). A refusal never asks for a sign-in: an admin connects the shared credential.
- **Errors:** `not_granted` and the refusals above that can't be fixed by a sign-in become `ConnectionAuthorizationFailedError` with `retryable: false`; `provider_error` and `unavailable` become `retryable: true`. `reason` is the refusal code and the message is open-connect's, which never carries a token, a secret or a connect link.
- **Groups:** `groupsFromAccess(access)` turns an app's access groups (group name → member ids, such as Dwight's `config/access.ts`) into the `groups` resolver. A member that parses as a principal key (`agent:dwight`) names that principal only; any other member is a bare user id, so a user id can never match a non-user key. It is read on every token request.
- **`missing_scope` that never comes:** a sign-in that ends without the scope is final for that turn, but each new turn asks again.
- **When a change takes effect:** eve keeps an MCP client, and the token it connected with, for the rest of a turn (its client pool is keyed on the session, the turn and the caller). A removed grant takes the tool away on the next turn.

## 7. Service API

The same engine, behind HTTP with its own Postgres:

| Endpoint | Does |
|---|---|
| `POST /v1/token` | `{ connection, principal, tool }` → `{ token, expiresAt }` or a refusal |
| `POST /v1/tools/list` | `{ principal }` → the tools that pass both checks |
| `GET /connect/...` | the same connect routes as the library |
| `GET /v1/connections`, `DELETE /v1/connections/:id` | list and revoke |
| `GET /healthz` | liveness |

- **Service tokens:** each caller has one, and it limits which connections that caller may request.
- **Client:** `open-connect/client` implements `token()` and `listTools()` over this API.
- **Groups:** in service mode they come from a configured resolver, either an identity-provider sync or a signed claim from the caller.

## 8. Data model

All tables live in one Postgres schema (default `open_connect`), created by open-connect's migrations.

| Table | Columns |
|---|---|
| `credentials` | id, connection, principal type and id (unique together), provider, status, granted scopes, metadata (JSON), ciphertext, key id, expires, created, updated and refreshed times |
| `flows` | id (a hash of the secret), kind (connect session, OAuth state or form session), connection, principal, expires at, data (JSON; the PKCE verifier inside is sealed) |
| `client_registrations` | MCP dynamic client registrations per connection and issuer: client id, and the client information the server returned, sealed (key id stored) |
| `audit_events` | time, action, decision, connection, principal, tool, refusal code, caller |
| `schema_migrations` | version, name, applied at |

Connection and credential are one row: a principal has one credential per connection, and a reconnect replaces it whole.

**Database role.** Run `open-connect migrate` as a role used only by open-connect. That role owns the schema and its tables. Each migrate revokes every grant in the schema to any other role, `PUBLIC` included, so default privileges, an earlier `GRANT` or a schema that already existed can't leave it open, and it fails if a grant can't be revoked or another role owns something there. Three kinds of role can still read the rows, and Postgres offers no way to stop them: superusers, members of the owning role, and members of `pg_read_all_data`. They see ciphertext only. If the app and open-connect share one role, the schema is only as closed as that role.

**Connections and poolers.** Credential locks are Postgres session advisory locks, so each pool client needs its own server session: a direct connection or a pooler in session mode. A transaction-mode pooler (PgBouncer in transaction mode, and many hosted "pooled" URLs) can send the lock and the unlock to different server connections. open-connect checks that every unlock succeeds and closes the connection when one doesn't, but it can't make transaction mode safe. Locks don't nest: taking a credential lock inside another throws, because two callers nesting in opposite orders would wait on each other forever.

Grants and tools live in config, so they are reviewed like code.

## 9. Security

**Threats and their answers:**

| Threat | Answer |
|---|---|
| A database dump or read-only role | Ciphertext only; the key is outside the database. The schema is closed to every role but open-connect's own; a test proves it |
| A model or prompt injection asking for a token | `token()` returns to code. Tools only reach a model through the caller's tool layer, and the grant check applies to the principal behind the request |
| One person using another's credential | Credentials are keyed by principal. Every lookup includes it, and there's a refusal test for it |
| A tool doing more than it should | The scope check, plus narrowing where the provider allows it |
| A replayed or forged OAuth state | The state is random and used once, with an expiry and PKCE |
| Refresh races corrupting tokens | An advisory lock per credential |
| A stolen service token | It is scoped to named connections, revocable, and audited |

- **Keys:** AES-256-GCM. Each row stores its key id. To rotate: add the new key and make it `current` in every process, run `open-connect rotate-key` (it re-encrypts every credential and registration, and exits 1 while any row still uses an old key, for example one a process with the old config wrote meanwhile), run it again until it reports none, then drop the old key once 10 minutes (the OAuth state lifetime) have passed since the switch.
- **Logs:** never contain tokens, codes or secrets. Tests check redaction on the error paths.

## 10. The catalog

- `@nangohq/providers` is pinned, read at startup, and kept as data. Aliases resolve (`google-calendar` → `google`).
- An upgrade is a pull request: bump the pin, run the provider tests, read the changelog for the providers we support.
- Overrides for one provider go in config, not in a fork of the catalog.
- **License:** the Nango repository is ELv2. Using the package as a dependency is fine for us. Before publishing open-connect under another license, check how ELv2 applies to a dependency used as data.

## 11. Testing

- **Fake provider:** a local OAuth2 server with authorize, token, refresh and revoke endpoints, and switches for each catalog quirk (scope separators, JSON bodies, basic auth on the token call, alternate token paths, rejected refresh). Every flow is tested against it.
- **Storage conformance suite:** one suite, run against in-memory storage and Postgres.
- **Refusal table:** one table-driven test covering every refusal code.
- **Live checks:** manual, recorded in the pull request. Real consent with Linear and Notion; Slack manifest sync and install; a GitHub App token narrowed and then refused outside its permissions.
