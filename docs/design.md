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

- **Provider:** a third-party system and how to authenticate with it, for example `linear`, `slack` or `google`. Provider settings come from open-connect's own catalog, or, for a provider it lacks, from Nango's catalog as an optional fallback (§10). A resolved provider says which one it came from (`source`).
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

The code holds every tool. The config decides which tools are on and who may use them. Self-serve connectors ([self-serve.md](self-serve.md)) are the exception: an admin adds them at runtime, each one a connection, one tool and its grants stored in the database, and code always wins over them. A connector may use every auth mode a connection in code runs, and set `connectionConfig` under stricter rules, but never `overrides`. A token request passes two checks, the grant check and then the scope check, and either can refuse.

**The grant check: may this principal use this tool?**
- The principal's groups come from a resolver the app supplies.
- The tool's capability must be granted to the principal or to one of their groups.
- If not: refusal `not_granted`.

**The scope check: can the credential do it?**
- The credential's granted scopes must include every scope the tool declares.
  - If not: refusal `missing_scope`, naming the missing scopes and how to re-consent.
- Where the provider can narrow a token, the token handed back is narrowed to the tool:
  - **GitHub App:** an installation token carrying only the tool's `permissions` and `repositories`.
- Where the provider can't narrow a token, the scope set is cut at consent or install time instead:
  - **Google:** its refresh request documents no `scope` parameter (only `client_id`, `client_secret`, `grant_type` and `refresh_token`, [Google: refreshing an access token](https://developers.google.com/identity/protocols/oauth2/web-server)), so there is no documented way to ask for a token carrying fewer scopes than the grant, and none is built (§5).
  - **Slack:** the app manifest carries exactly the scopes of the enabled tools.
  - **OAuth providers in general:** consent asks only for the scopes of the enabled tools.

Every decision, allowed or refused, writes an audit event.

`listTools(principal)` returns the tools that would pass both checks, so a caller can show a model only those.

### Why both checks

The grant check alone leaves a token that can do more than the tool needs, so a bug or a prompt injection that reaches the token can go further. The scope check alone lets anyone who reaches the code use any enabled tool.

Together, the code can only do what is enabled, and only for the people the config names. It also works with a broad token: an app installed with every Slack scope is still held to the grants.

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
3. It stores a state row (state, PKCE verifier, principal, scopes, return URL, expiry), sets a cookie that ties the state to this browser, then redirects to the provider's authorize URL built from the catalog. The catalog supplies `authorization_params`, `scope_separator`, PKCE unless `disable_pkce` is set, any `authorization_url_replacements`, and `authorization_url_fragment` (a single-page app's route, which goes before the query: `https://app.apollo.io/#/oauth/authorize?…`).
4. The provider redirects to `/connect/callback`. open-connect checks the state, the browser cookie and, with `authenticate`, that the person signed in is the one who started, consuming the state so it works only once, and exchanges the code. The code is read from `code`, or from the parameter `authorization_code_param_in_callback` names. The catalog supplies `token_url`, `token_params`, `token_request_auth_method` and `body_format`.
5. It reads the token response using `token_response`, `alternate_access_token_response_path` and `token_response_metadata`. It stores the credential encrypted, along with the granted scopes the provider reported.
6. If the provider has a post-connection hook that we implement (for example HubSpot's `portalId`), it runs and fills in the connection metadata.
7. It redirects to `return_to` with `connected=<connection>`. When the provider sends the person back with an error (they clicked Deny) or the code exchange fails, it redirects with `connect_error=<code>&connection=<connection>` instead, where the code is the provider's (`access_denied`) or open-connect's (`provider_error`). Before the state and the browser cookie check out, `return_to` can't be trusted, so a bad callback gets a page, never a redirect.

An `OAUTH2` or `OAUTH2_CC` entry open-connect can't run as declared is refused at startup, and when a connector for it is saved, with a message naming the field: `token_request_auth_method` `private_key_jwt` or `custom`, `require_client_certificate` (mutual TLS), an `authorization_code_param_in_callback` that isn't a code (`tenant`, Microsoft's admin consent), and `authorization_url_replacements` that rename `state` (Shopline), which would leave the callback without the value that ties it to its sign-in. In Nango's catalog that is ten names; `overrides` can change the field for an operator who knows another way in.

### MCP OAuth

Vendors' MCP servers use OAuth 2.1 with discovery:
- protected-resource metadata;
- authorization-server metadata;
- client registration, either dynamic (DCR) or by a client ID metadata document (CIMD);
- PKCE.

The MCP SDK's client auth (`@modelcontextprotocol/sdk/client/auth.js`) does that discovery and registration. open-connect stores the client registration and the tokens through the same storage, so an MCP connection looks like any other connection to `token()`.

**Config.** An MCP connection names a catalog entry whose auth mode is `MCP_OAUTH2` or `MCP_OAUTH2_GENERIC`. (A few MCP entries are `OAUTH2` or `API_KEY` instead, such as `meta-mcp` and `render-mcp`: they sign in like any provider of that mode, and the token goes to the server the entry names.) It needs no client id: open-connect registers one. A connection that sets `clientId` (and `clientSecret`, if the client has one) uses that client instead and registers nothing; the secret goes to the token endpoint by `client_secret_basic` unless the server lists only `client_secret_post`. That secret stays in the connection: flows and credentials never copy it, so each code exchange and refresh sends the connection's current secret, and rotating or removing it reaches every credential. With `authorizationServer` (the issuer URL the client is registered with), a connect is refused when the MCP server's metadata names another issuer, and a refresh is refused for a credential made with another, so the secret never goes to an authorization server the MCP server picked. Self-serve connectors with a secret must set it; for a connection in code it's recommended. A dynamic registration's secret lives in the stored registration and travels with the credential, as before.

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
2. **Protected-resource metadata** (RFC 9728) for that URL: where an unauthenticated `initialize` POST's 401 names it (`WWW-Authenticate: Bearer resource_metadata="…"`, through the guarded fetch like every other URL), else at the well-known URLs. It must exist, its `resource` must cover the server URL, and it must name an authorization server.
3. **Authorization-server metadata** (RFC 8414, or OpenID discovery). Its `issuer` must match the URL it was found at, it must list PKCE `S256` and the `code` response type, and every endpoint must pass the host rules below.
4. **The client,** per connection and issuer:
   - a client ID metadata document, when the connection sets `clientMetadataUrl` and the server says it takes them;
   - else the stored registration, while it still names this app's callback and its secret hasn't expired;
   - else a new dynamic registration (`client_secret_basic` when the server allows it), stored in `client_registrations` with the whole client information sealed. The registration asks for no `scope`, so a later connect that needs more scopes isn't refused by a client limited to the first connect's.
   - A stored registration that can't be decrypted or read is deleted, and the connect is refused; the next try registers again.
   - A catalog entry with `client_registration: "static"` needs a client registered ahead of time: without `clientId` on the connection, open-connect refuses it with a `config_error`.
5. **Authorize** with PKCE S256 and the RFC 8707 `resource` (the metadata's `resource`, verbatim). The scopes are the enabled tools' scopes; when there are none, the ones the protected-resource metadata lists.

Any failure in steps 2 to 5 is a `provider_error` refusal that names the check that failed. The message never repeats what the server sent (an issuer, a resource, an endpoint URL). Nothing is registered, and the connect link stays usable for a retry.

**Host rules.** A malicious MCP server or authorization server could point open-connect's server-side calls at the app's own network. So every URL from discovery (the authorization servers, the endpoints) and every URL the SDK fetches is checked. open-connect follows redirects itself, checks every hop, follows only same-origin hops (a request can carry a code, a verifier, a refresh token or a client secret) and stops after 20, the Fetch standard's limit:
- **Dev mode,** when the configured MCP server URL is itself loopback (`localhost`, `*.localhost`, 127.0.0.0/8, `::1`): https anywhere, plain http only to loopback, private or link-local hosts. No DNS check. Only for server URLs written in code (`options.connections`): the engine turns it on per connection, and a URL supplied at runtime (a self-serve connector's row) never gets it, or a stored loopback URL would turn the guard off. The guarded fetch never infers it from a URL.
- **Otherwise:** https only. Refused: the names `localhost` and `*.localhost`, and IP literals that are loopback, unspecified (0.0.0.0/8, `::`), private (RFC 1918, `fc00::/7`), link-local (169.254.0.0/16, `fe80::/10`) or CGNAT (100.64.0.0/10), IPv4-mapped IPv6 included, and IPv6 forms that embed or translate an IPv4 address (NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, Teredo `2001::/32`, 6to4 `2002::/16`). A host name is refused if any address it resolves to is in those ranges, or if it doesn't resolve.
- **Size:** each response body is capped at 1 MiB after decompression (`MCP_MAX_BYTES`, our choice: these are JSON documents of a few KB).
- These calls go through the guarded fetch (§9), so the address checked is the address connected to. With an injected `fetch` (tests, custom transports) the name is looked up before each hop instead, and DNS rebinding between that lookup and the injected fetch's own isn't stopped.
- This refusal carries no `providerStatus`, so it reveals nothing about what answers on an internal port.

**Mix-up (RFC 9207).** The state row records whether the authorization server advertises `authorization_response_iss_parameter_supported`. At the callback, a present `iss` that isn't the issuer exactly is always refused, and a missing `iss` is refused when the server advertised it. Both are a `flow_error`, and no code is exchanged.

The state row also holds the issuer, the resource, the client id and its sealed secret. The callback is the same route as for OAuth2, and the code exchange sends the same `resource`.

**The credential** keeps the server URL, resource, issuer, client id and client authentication method in its metadata (`metadata.mcp`). The client secret is sealed inside the credential's secret, so a refresh never depends on a registration made later.

**Config binding.** An MCP credential is used only while its `metadata.mcp.serverUrl` matches (normalised) the MCP server URL the connection names now. That binding stands in for the provider name ("Token request", step 2), so moving a connection from `mcp-generic` to the catalog's own name for the same server keeps people connected. When the config names another server, `token()` refuses with `reconsent_required` and doesn't refresh against the old issuer.

**Refresh** fetches the authorization-server metadata again from the issuer and runs the same checks (issuer, S256, host rules), then refreshes with the same `resource`, under the credential's lock like any refresh.
- `invalid_grant`: the credential is revoked, as for any provider.
- `invalid_client`, at refresh or at the code exchange, for a client open-connect registered: the server no longer knows it. open-connect deletes that registration, so the next connect registers again, and the person must connect again.
- `invalid_client` for a client registered ahead of time: the connection's `clientId` or `clientSecret` is wrong, not the person's grant. The refusal is `provider_error`, saying to check them, and the credential is kept, so putting the right secret back is enough. If the connection now names another `clientId` than the credential was made with, the refusal is `reconsent_required`, and the credential is still kept.

**Why the SDK's lower-level functions, not its `auth()`:** `auth()` expects a client provider that keeps its own state, PKCE verifier and tokens, and redirects by itself. open-connect already has those (single-use state, the browser cookie, the sealed verifier, credential locks). `auth()` also lets through what open-connect refuses: a server with no protected-resource metadata, or one that doesn't list S256.

**Limits:**
- A server that forgot a client usually rejects it on its own authorize page. It can't redirect back with an error (RFC 6749 §4.1.2.1), so open-connect only learns of it at the token endpoint.
- Disconnect deletes the credential without revoking it at the authorization server.
- The app serves its own client ID metadata document; its `redirect_uris` must include `{baseUrl}/callback`.

### Token request

1. The grant check.
2. Load the credential for `(connection, principal)`. If there isn't one: refusal `not_connected`, with a connect URL. If it was made with another provider than the connection names now (the config was changed): refusal `reconsent_required`. Its tokens never go to the new provider, for a call, a refresh or a revoke, and the row is kept until someone connects again, so changing the config back restores it. Client credentials just mint a new token.
3. The scope check.
4. If the access token expires within the catalog's `token_expiration_buffer` (or, when the catalog sets none, within half the token's lifetime), refresh it under the credential's lock (a lease row in Postgres). A second caller waits for the lock and then reads the refreshed token.
5. Narrow the token if the provider allows it.
6. Write an audit event and return `{ token, expiresAt, headers? }`.

### Provider calls

- Every call to a provider times out after 30 seconds (`PROVIDER_TIMEOUT_MS`), so a provider that hangs can't hold a credential's refresh lock forever: token, refresh, revoke and introspection calls, credentialed logins, OAuth 1.0a calls, GitHub App calls, Slack's configuration calls, and everything the guarded fetch makes (MCP discovery, registration, initialize and tool lists, OpenAPI specs). A slower answer is a `provider_error` whose message names no value (a refresh falls back to a token that is still valid: "Refresh failure" below), the credential's lock is released (the lock's work ends with the call), and the caller can try again. 30 seconds is our choice, not a provider's number; change it here first if a provider needs longer. A test runs a refresh against a provider that never answers.
- A token the provider just issued is stored with up to three more tries (after 0.1, 0.5 and 2 seconds, our choice): a provider that rotates refresh tokens has already dropped the old one, so losing the write would lose the connection. Trying again is safe, since only the lock's holder can write the row.
- Writes to a credential (connect, refresh, disconnect, a saved key) take the credential's lock, so a refresh in flight can't bring back a deleted or replaced credential.

### Refresh failure and revocation

- **A refresh rejected for good** (`invalid_grant`): the credential is marked revoked, and later requests get refusal `reconsent_required` with a connect URL.
- **An error sent with HTTP 200** (GitHub does this) is read like one sent with a 400. A 2xx with neither a token nor an error code (a maintenance page) is a temporary failure.
- **Another OAuth client.** A refresh token works only for the client it was issued to (RFC 6749 §6), so that client's id is sealed with the credential. When the connection names another one, open-connect doesn't send the token: the answer would be `invalid_grant`, which reads as the person having revoked it. The access token is used until it ends, then the refusal is `reconsent_required`. The row stays, so naming the first client again brings the connection back. Credentials stored by 0.1.0 get their client's id at their next refresh; one edited before then is still lost.
- **A lifetime nobody states.** Some answers have no `expires_in`. A refresh answer without one keeps the last stated lifetime. Where the provider never says, the catalog's `token_expires_in_ms` (Salesforce: 15 minutes) is a guess: the token is refreshed once half of it has passed, but a guess never ends a token, so without a refresh token, or while refreshing fails for now, it stays in use. A caller that reports it turned down (`rejectedToken`) gets a new one where there is a refresh token; where there is none, the same token comes back, and the caller asks the person to connect again. With neither a stated lifetime nor a guess, only `rejectedToken` refreshes it.
- **A temporary failure** (no answer, a name that doesn't resolve, an answer cut off, a timeout, a 429, a 5xx, or an error code that says to try later): while the stored token is still valid, `token()` returns it, so a short outage at a provider's token endpoint refuses nobody. The failed refresh is still audited. For the next minute (`REFRESH_RETRY_MS`, our choice, kept in each process's memory) callers use that token without asking the provider again, so they don't each wait out a provider that hangs. Once the token has expired, or when the caller reports it turned down (`rejectedToken`), the refusal is `provider_error`. The caller retries; open-connect never loops. A GitHub App or Google service account token kept in memory (§5) is held over an outage the same way.
- **Disconnect:** deletes the credential. It revokes it at the provider first where the provider has a `revoke_url` (an RFC 7009 endpoint): open-connect's catalog sets one wherever the provider documents one in a shape open-connect can send, except Google (below) ([providers.md](providers.md) lists which), and a connection can set or replace it with `overrides: { revoke_url }`. Nango's catalog sets none, so a provider resolved from it is revoked only with that override. A failed revoke call doesn't stop the delete, nor does a credential that can't be opened because its key was dropped; the answer's `revokedAtProvider` says whether the revoke succeeded.
- **A revoke can end more than one credential.** Google's revoke ends the whole grant the account gave the OAuth client, every scope, so one `google-*` connection's revoke ends every other `google-*` credential of the same account on the same client. Other providers hand back the same grant on a second consent. So open-connect doesn't revoke a token, on disconnect or when it refuses a fresh token at the callback (`exactScopes`, `identity`, `verifyConnect`) or at a refresh, while the same principal holds another active credential on the same `clientId` at the same provider (the same name, or the same token endpoint, as every `google-*` entry has); the credential is still deleted or refused. If that check itself fails, the token is left rather than revoked.
- **Google has no `revoke_url` by default.** Even with the check above, a revoke would end credentials of the same account held by another principal or by connections on another deployment sharing the client. An operator who gives each Google connection its own OAuth client, or who wants a disconnect to end every grant, opts in per connection with `overrides: { revoke_url: "https://oauth2.googleapis.com/revoke" }`.

### API keys, basic auth, client credentials, JWT

- **API key or basic auth:** the key is entered through a form route (or set by an admin through the API), checked against the catalog's `credentials` pattern if there is one, then stored encrypted.
- **Client credentials** (`OAUTH2_CC`): open-connect fetches and caches tokens itself, with no person in the loop. The row records the scopes each token was asked with. When a tool needs a scope the connection didn't ask for then, `token()` mints another before the scope check; a scope the provider was asked for and didn't grant is `missing_scope`, without asking again until the token is next due. A stored token that can't be opened because its encryption key was dropped is replaced by another.
- **JWT** (Snowflake key pair, Google service accounts): open-connect signs the JWT with the private key from config (never stored) and, for Google, exchanges it. See §5. Every other `JWT` and `TWO_STEP` entry runs from its catalog fields (below). `APP` runs only for `github-app`.

### Credentials the catalog declares (TWO_STEP, JWT, SIGNATURE, BILL)

These entries describe how to make a token from values a person types (or an admin types for `app:app`). open-connect reads the same fields Nango's runtime reads (credentialed.ts) and runs them; no provider has code of its own.

- **Entry.** The form shows the entry's `credentials` fields, minus those it marks `automated`, plus `assertion_option` and `integration_config` fields (Epic's client id and key, NetSuite's private key): in open-connect each credential carries them, typed by whoever connects. Values are checked against the catalog's `pattern`, sealed with the credential, and never returned. The same admin API (`saveCredentials`) takes them.
- **TWO_STEP.** The token request is the entry's `token_url` (or `refresh_url`), `token_request_method`, `token_params`, `token_headers` and `body_format` (`json`, the default, or `form`), filled from the typed values (`${credentials.x}` or `${x}`), `connectionConfig`, and the template functions the catalog uses: `base64(…)`, `sha256Hex(…)`, `sha256Base64(…)`, `${now}`, `${now:FORMAT}`, `${now+N:unit:FORMAT}` (UTC), `${random}` (a UUID, the same within one request), and ` || ` between alternatives. `additional_steps` run in order, each reading earlier answers as `${stepN.path}`. A `signature` plus `token` template signs a JWT first (`${credentials.token}`); an `assertion` signs a JWT client assertion for each request (`${credentials.assertion}`, RFC 7523). The answer is read at `token_response.token` (`""` for the whole body), the expiry at `token_expiration` (`expireAt`, the default, or `expireIn`, seconds or a duration like `1h`), else `token_expires_in_ms` (0 is no fixed lifetime), else a JWT token's `exp`. `token_response_headers: ["set-cookie"]` keeps the cookies (sealed) as `${credentials._cookies}`. A status other than 200 or 201, or an answer with no token, refuses the save (`bad_request`, the status only, never the body).
- **Refresh.** The token and its expiry are stored sealed with the credential; `token()` makes a new one under the credential lease lock when it is within the usual buffer of expiring. An entry with `refresh_token_params` or `refresh_token_headers` sends its refresh request with the stored refresh token, falling back to the full request if that is refused.
- **A refused login.** The provider refusing the stored values marks the credential revoked and later calls get `reconsent_required` without logging in again: a 400, 401 or 403, unless the body names a temporary OAuth error (`server_error`, `temporarily_unavailable` or `slow_down`: RFC 6749 §4.1.2.1, RFC 8628 §3.5), and `invalid_grant` or `invalid_client` with any status under 500. Sending a stale password on every `token()` call could lock the account at a provider that locks after failed logins, so a 400 with no error code counts as a refusal too. A 429, a 5xx, a timeout or a temporary error code is a temporary failure (above) and leaves the credential as it is.
- **A cap on a login token's age** (`token_max_age_ms`, open-connect's own field, also settable with `overrides`): the longest a token made by a login is used, for a provider whose session ends sooner than its answer says. open-connect's `tableau` entry sets 120 minutes: Tableau's sign-in answer gives the personal access token's own lifetime (`estimatedTimeToExpiration`), while the session token idles out after 120 minutes on Tableau Cloud and typically 240 on Tableau Server ([Tableau: signing in](https://help.tableau.com/current/api/rest_api/en-us/REST/rest_api_concepts_auth.htm)). Like any expiring token, it is renewed once half its life is gone.
- **A token the provider turned down.** A caller whose API call got a 401 can pass the token back as `rejectedToken` on its next `token()` call. When that is still the token open-connect holds and it can make another (a login, a signature, client credentials, a refresh token, or a GitHub App installation token), it makes one under the credential's lock before answering; any other value is ignored, so a token another caller already replaced doesn't cause a second login. A token made less than a minute ago is handed back as is (open-connect's choice, `REJECTED_MIN_AGE_MS`): a token that new isn't stale, and a caller retrying a 401 in a loop then costs at most one login, refresh or GitHub mint a minute per credential, not one per retry. This is how a `TWO_STEP` token whose entry names no expiry is renewed (17 Nango entries, among them `veeva-vault`, `semble` and `jobdiva`; counted in `@nangohq/providers` 0.72.10): unless the token is a JWT with an `exp`, open-connect otherwise uses it until it is refused. An operator who knows the provider's session length can also set `overrides: { token_max_age_ms }`. An API key or a token only a new connect can replace is handed back unchanged.
- **JWT.** The entry's `token` template (`signing_key`, `header`, `payload`, `expires_in_ms`) is signed with `node:crypto`: HS256/384/512 (key hex by default, `signature.hmac_secret_encoding: "utf8"` otherwise), RS*, PS* and ES* 256/384/512. `iat` and `exp` are added. Ghost's `id:secret` key is split as `${credentials.privateKey.id}` and `.secret`. A new JWT is signed when the last is near its `exp`.
- **SIGNATURE** (Emarsys): a WSSE UsernameToken, `PasswordDigest` = base64 of the hex SHA-1 of nonce, time and password, made fresh after `token.expires_in_ms`.
- **BILL** (`bill`, `bill-sandbox`): the entries name only the login URL. Bill's v3 login is a JSON POST of `username`, `password`, `organizationId` and `devKey` answering `sessionId` ([developer.bill.com/reference/login](https://developer.bill.com/reference/login)); a session expires after 35 idle minutes ([API login best practices](https://developer.bill.com/docs/api-login-best-practices)), so open-connect logs in again after 35 minutes; calls send `sessionId` and `devKey` headers ([v3 API in Postman](https://developer.bill.com/docs/bill-v3-api-in-postman)).
- **Headers.** `token()` returns `Authorization: Bearer <token>` unless the entry's `proxy.headers` carry the token or a cookie themselves (Tableau's `x-tableau-auth`, SAP's cookie, Ghost's `Ghost <jwt>`), plus those headers filled in. BILL sends no `Authorization`.
- **URLs.** A URL whose host comes from `connectionConfig` follows the usual host rules. A URL whose host comes from a typed value or an earlier answer (Docuware's discovery step, Sellercloud's server) is checked against the internal-address rules before the request and fetched through the guarded fetch, pinned to the address it checked, even for a connection in code (`allowHosts` applies to code and org connectors only); a refusal names the field, never the URL.
- **Refused at startup** (`config_error` naming the field) rather than half-run: an `xml` body (`sage-intacct`), a SAML assertion (`sap-success-factors`, which needs XML signing), credentials in the API query string (`shopvox`'s `proxy.query`: `token()` hands out headers), a template function or variable open-connect doesn't know, an algorithm it doesn't sign, an object parameter in a form body, a header reading the raw token answer, and `connectionConfig.allowSelfSignedCert: "true"` (TLS is always verified).

### Request signing (OAUTH1, TBA)

OAuth 1.0a tokens aren't bearer tokens: each request is signed with the consumer secret and the token secret (RFC 5849 §3.4). Handing those secrets to a caller would hand them to whatever model drives it, so they never leave open-connect. Instead the caller names the request:

```ts
const { headers } = await connect.token({
  connection: "twitter", principal, tool: "twitter.read",
  request: { method: "GET", url: "https://api.twitter.com/2/users/me", form: { /* a form body's fields, if any */ } },
});
await fetch(url, { headers }); // Authorization: OAuth oauth_consumer_key="…", oauth_signature="…", …
```

- The answer is the `Authorization` header for exactly that method, URL and form body (`token` holds the same value); another request needs another call. The URL must be on the connection's API base (same origin, under its path), or the call is refused `not_granted`, as is a call with no `request`. A missing or malformed `request` is refused before any refresh or login, so it costs no login at the provider. The service's `/v1/token` and the client pass `request` through.
- **OAUTH1 sign-in** (`twitter`, `garmin`): a request token from `request_url` (with `request_params`), the person approves at `authorization_url` (scopes joined with `scope_separator`, plus `authorization_params`), then the access token from `token_url` with `oauth_verifier`. The state rides in the callback URL and is checked like OAuth 2.0 state: random, used once, short-lived, bound to the browser cookie and the principal; the request token secret is sealed inside it, and the `oauth_token` the provider sends back must be the one this sign-in asked it to authorize. The request-token answer must carry `oauth_callback_confirmed=true` (RFC 5849 §2.1), or the sign-in stops with `provider_error`; a provider known to leave it out can be run with `overrides: { oauth_callback_confirmed: false }` (none in the catalog is marked so; Garmin's behaviour isn't confirmed from its docs). `clientId` and `clientSecret` are the consumer key and secret. `HMAC-SHA1` and `HMAC-SHA256` are signed. `PLAINTEXT` (`discogs`, `smugmug`) is refused at startup: its "signature" is the two secrets themselves. An operator whose provider also takes HMAC-SHA1 can set `overrides: { signature_method: "HMAC-SHA1" }`.
- **TBA** (`netsuite-tba`): the person (or an admin) types the token id and secret from NetSuite; the connection's `clientId` and `clientSecret` are the integration's consumer key and secret. Each request is signed HMAC-SHA256 with `realm` set to the account id in upper case with `-` as `_` (`connectionConfig.accountId` is required).
- **Per-request headers elsewhere.** An entry whose `proxy.headers` read `${endpoint}` (Avanan signs each request's path) needs `request` the same way.
- **NONE** (`unauthenticated`, `youcanbook-me-public`): no credential. `token()` returns an empty `token`, the API base and the catalog's headers to anyone the tool is granted to; there is nothing to connect.

### Catalog modes not run

Refused at startup for a connection in code and at save for a connector, with the reason:

- **AWS_SIGV4** (`aws-sigv4`): the entry needs the operator's AWS keys, an STS AssumeRole call and a SigV4 signature over every request's body hash; callers should use the AWS SDK.
- **CUSTOM** (`github-app-oauth`): a GitHub App combined with a user sign-in that Nango runs in its own code; `github-app` and `github` cover the two halves.
- **INSTALL_PLUGIN** (`crisp-plugin-install`): a provider-specific plugin install with no declared token request.

## 5. Special providers

**Slack**

```ts
connections: {
  slack: {
    provider: "slack", clientId, clientSecret,
    slackAppId: "A0123",
    slackTeamId: "T0123", // optional: the workspace every install must come from
    slackManifest: { display_information: { name: "Triage Bot" }, features: { bot_user: { display_name: "triage-bot" } } },
  },
},
```

- **The manifest.** `connect.slack.manifest("slack")` returns `slackManifest`, the manifest to create the app from, with two things filled in from the enabled tools:
  - `oauth_config.scopes.bot`: the scopes of tools with `token: "bot"` or `"app"`, plus the connection's own `scopes`;
  - `oauth_config.scopes.user`: the scopes of tools with `token: "user"`.
  - Both are sorted and deduped, and replace whatever `slackManifest` had there. The connect callback is added to `oauth_config.redirect_urls`.
  - Slack takes at most 255 scopes in each list ([app manifest reference](https://docs.slack.dev/reference/app-manifest)); more is a `config_error`.
- **The sync.** `connect.slack.syncManifest("slack")` reads the app's live manifest with `apps.manifest.export`, sets only `oauth_config.scopes` (bot and user, as above) and adds the callback to `oauth_config.redirect_urls` (keeping the others), and posts the result to `apps.manifest.update`, both with the app configuration token. Slack says update "entirely replaces any previous configuration", so the manifest "must contain both unmodified and modified fields" ([apps.manifest.update](https://docs.slack.dev/reference/methods/apps.manifest.update)): event subscriptions, slash commands and settings made by hand at api.slack.com/apps survive a sync because they are sent back as exported. `slackManifest` isn't used by the sync. Removing a tool removes its scope on the next sync. Slack's `permissions_updated` comes back as `permissionsUpdated`: when it's true, the app must be installed again to get the new scopes. Tokens already issued keep their old scopes until then; the grant check stops a removed tool at once, because it is no longer enabled.
- **The configuration token.** Slack makes it by hand at api.slack.com/apps, with a refresh token, and it expires 12 hours after it is made ([configuring apps with manifests](https://docs.slack.dev/app-manifests/configuring-apps-with-app-manifests/)). Save it once with `connect.slack.saveConfigToken("slack", { token, refreshToken, expiresAt? })`.
  - It is stored encrypted, as a credential of the app principal under the internal name `slack#slack-config`. Connection names can't contain `#`, so no tool can reach it, and listings leave it out.
  - Before a sync, a token past half its life is rotated with `tooling.tokens.rotate`, which returns a new token and a new refresh token. If the export or the update answers `token_expired` or `invalid_auth` anyway, open-connect rotates once and tries again.
  - If Slack won't rotate it (`invalid_refresh_token` or `token_revoked`), the row is marked revoked and every sync refuses with `reconsent_required`, saying to make a new token, until one is saved. Any other rotate error, `invalid_auth` included, is a `provider_error` and leaves the row as it is, because no Slack doc we found says that code means the refresh token is dead.
- **The install** is OAuth v2. Slack's authorize URL takes bot scopes as `scope` and user scopes as `user_scope`, and the two tokens go to two principals:
  - A connect link for the app principal (`connectUrl({ principal: APP_PRINCIPAL })`, made by an admin) asks for the bot scopes only and stores the bot token as the `app` credential.
  - A connect link for a person asks for the user scopes only and stores that person's token (`authed_user`) as their credential, with `authed_user.id` in its metadata.
  - A person's consent never writes the bot token, even if Slack's answer carries one. Otherwise anyone handed a connect link (refusals carry them) could replace the shared bot with one from another workspace. This differs from storing both tokens from one install: the admin installs the bot, and each person consents for their own token.
  - **One workspace.** A Slack token is good only in the workspace that issued it, so a connection is pinned to one: `slackTeamId` if set, otherwise the `team.id` (and `enterprise.id`, if any) of the stored bot install. At the callback, before anything is stored, an install or consent from another workspace (or another enterprise org) is refused `not_granted` and audited. With no `slackTeamId` and no bot install, only the admin's app install is taken, and it sets the workspace; a person's consent is refused `not_connected`, saying to install the app first or set `slackTeamId`. An admin's reinstall into another workspace is refused too, unless `slackTeamId` names the new one. An answer that names no team is refused `provider_error`.
- **Token rotation**, when the app has it on: tokens expire in 43,200 seconds and come with a refresh token ([token rotation](https://docs.slack.dev/authentication/using-token-rotation)). The ordinary refresh path handles it: `oauth.v2.access` with `grant_type=refresh_token`, under the credential's lock. Slack's `invalid_refresh_token` marks the credential revoked.
- **Secret metadata.** The catalog's `token_response_metadata` for Slack includes `incoming_webhook.url`, and Slack says that URL "contains a secret" ([incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks)). Such values are sealed inside the credential's ciphertext, not kept in the `metadata` column, and no listing returns them. The list is explicit, after reading every metadata key in the catalogs: `incoming_webhook.url` and `id_token` (an OpenID Connect ID token is a bearer assertion). The others are ids, names and API base URLs that apps need to read. Code can read the sealed values with `connect.engine.openSecret(row).metadata`.

**GitHub App**

```ts
connections: {
  github: { provider: "github-app", appId: "123456", privateKey: process.env.GITHUB_APP_PRIVATE_KEY },
},
tools: {
  "github.issue.create": { connection: "github", token: "app", permissions: { issues: "write" }, capability: "github.write" },
},
```

- **The private key** comes from config (an env var). It is never stored in the database, logged or put in an error: an unreadable key is a `config_error` that doesn't quote it.
- **The app JWT** is signed RS256 with `node:crypto`. `iat` is 60 seconds in the past and `exp` is `iat` plus 10 minutes, `iss` is the app id ([GitHub: generating a JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app): iat "60 seconds in the past", exp "no more than 10 minutes into the future"). Counting the 10 minutes from the backdated `iat` keeps a clock up to 60 seconds fast inside GitHub's limit.
- **Installations, linked to the app.** `connect.github.linkInstallation({ connection, principal: APP_PRINCIPAL, installation })` finds the app's installation by `{ installationId }`, `{ org }` or `{ user }` and stores it for the `app` principal: the installation id, the account, the permissions the installation granted and its repository selection, in `metadata`. The row holds no secret. It is an admin call: whoever makes it picks which account's repositories the app's tools reach, so expose it only to admins (the service doesn't expose it). Linking again replaces the link.
  - An installation token acts as the app, not as a person: GitHub attributes its actions to the app. So a GitHub App tool must use `token: "app"` or `"bot"`; one with `token: "user"` is a `config_error` at startup, and a link to any principal but `app` is a `bad_request`. Acting as a person needs a user-to-server (OAuth) token, which isn't built.
  - Linking from GitHub's setup URL (the `installation_id` it appends after an install) isn't built: that id can be edited by whoever follows the link, so it needs a check that the person owns the account first.
- **Tokens.** For a tool on a GitHub App connection, `token()` runs the grant check, then:
  1. **Declared permissions:** every GitHub App tool must declare `permissions`; one without them is a `config_error` at startup, because GitHub would grant every permission of the installation. A request may name `permissions` to narrow further. Anything outside the tool's declared permissions (another permission, or a higher level) is refused `not_granted`: it is something the code and config never enabled, the same kind of refusal as a tool on the wrong connection.
  2. **The installation's grant (the scope check):** if the installation didn't grant a permission at the level asked, the refusal is `missing_scope`, with `missingScopes` such as `administration:write`. The installation's grant plays the part of a credential's granted scopes, and fixing it is the same kind of re-consent: an owner accepts the app's new permissions on GitHub, then the installation is linked again. `listTools` applies the same check.
  3. **Repositories:** the request must name the repositories its token may reach, up to 500, as `repo` or `owner/repo` (GitHub: "You can list up to 500 repositories", [generating an installation access token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)). A request that names none is refused `not_granted`, because GitHub would give the token every repository the installation reaches, unless the tool declares `allRepositories: true`. More than 500, a name that isn't a repository name, or an owner other than the installation's account is refused `not_granted` before GitHub is called.
  4. `POST /app/installations/{id}/access_tokens` with `permissions` and `repositories`. GitHub's 422 (a repository or permission the installation doesn't have) is a `provider_error` with status 422. A 404 means the installation is gone: under the credential's lock, the row is read again and marked revoked only if it still holds that installation id (an admin may have linked another meanwhile, and then the request is refused `unavailable`, to try again), with an audit row `github_installation_gone`. Later requests refuse `reconsent_required` without calling GitHub.
  5. If GitHub's answer carries more permissions or repositories than were asked for, the token isn't returned (`provider_error`). When repositories were named, the answer must say `repository_selection: "selected"` and list only repositories that were named, compared without case as GitHub does. The one exception for permissions is `metadata: read`, which every GitHub App holds and a narrowed token may carry unasked.
- **Cached in memory.** Installation tokens last an hour (GitHub). Each one is kept in the process's memory, never in storage, keyed by connection, principal, the link's row and installation id, the app id and connector, the permissions and the repositories (names compared without case, in any order), so a token is only ever reused for exactly the narrowing it was minted for. It is reused until half its life is gone, the default rule in §4, then a new one is minted; concurrent requests for the same key share one mint. The link's row is read on every call first, so a revoked, deleted or relinked installation never gets a cached token. A token the caller reports turned down (`rejectedToken`, §4) is dropped and a new one minted once it is a minute old (§4), which also finds out when the installation is gone (GitHub's 404 then marks the link revoked as above).

**Never run against real Slack or GitHub.** Everything above is tested only against `testing/fake-provider`'s fake Slack and fake GitHub, which follow the reference pages read on 2026-12-17. Not yet seen for real:
- Slack accepting a user-scope-only authorize for a person, and a scope-only one for the admin; the exact shape of the refresh answer for a rotated user token; `apps.manifest.update` taking our manifest, and what Slack does when the redirect URLs change.
- `tooling.tokens.rotate` and its error codes for a used or deleted refresh token.
- GitHub's exact status and body for an over-broad permissions request (the fake answers 422), the format of `expires_at`, whether a narrowed token's answer adds `metadata: read`, and installation lookups by org and user.
- The manual checks in PLAN.md M7 (a real sync and install on a test Slack workspace, a real narrowed GitHub token) are still to do.

**Google**
- **User OAuth** (`google`, `google-drive`, `google-calendar` and the other catalog entries that sign in at `accounts.google.com`):
  - Each tool declares the scopes its methods need; Google's discovery documents list them per method. Consent asks for the union of the enabled tools' scopes, as for any OAuth provider.
  - A tool whose scope the credential lacks gets `missing_scope`, with a connect link that asks for the union again.
  - The authorize URL always carries `include_granted_scopes=true` and `access_type=offline`. Google's "Using OAuth 2.0 for Web Server Applications": with the first, "the new access token will also cover any scopes to which the user previously granted the application access"; with the second, a refresh token comes back only on the first authorization.
  - Consent also asks for `openid`, so the code exchange returns an ID token whose `sub` names the Google account. That token comes straight from Google's token endpoint over TLS, so per OpenID Connect Core 1.0 §3.1.3.7 (step 6) its signature isn't checked; `iss`, `aud` and `exp` are. No `sub` means the connect fails with `provider_error` and nothing is stored. The `sub` is kept in the credential's metadata (`googleSub`, not secret, never returned by `token()`).
  - A top-up is a connect for a principal whose credential is active, holds a refresh token and has a `sub`. Its URL has no `prompt=consent`, so the person sees Google's screen for the new scopes only, and carries `login_hint` with the stored `sub` (the same page: an app that "knows which user is trying to authenticate" can "provide a hint"; it takes an email or the `sub`).
  - Identity, not scopes, decides whether a top-up is the same account, because, as the same page says, "users may not grant your app access to all of them." If the new `sub` differs, the connect fails ("a different Google account") and the old credential is left exactly as it was. If it matches and Google sent no refresh token, the old one is kept: the same page says a refresh token "for the combined authorization" covers the whole combined grant.
  - The credential records the scopes Google's token response reports as granted, never the ones asked for, so a partial grant still refuses the unticked tool with `missing_scope`.
  - Any other connect (no credential, no refresh token, no stored `sub`) uses `prompt=consent` and replaces the credential whole, like any reconnect.
  - A Google user token carries every scope the person has consented to on that connection, across all its tools: a tool's `scopes` decide which tools may ask, not what the token can do. Per-tool narrowing isn't available for Google: its refresh request documents only `client_id`, `client_secret`, `grant_type` and `refresh_token`, no `scope` ([Google: refreshing an access token](https://developers.google.com/identity/protocols/oauth2/web-server)), so nothing documented asks for a token with fewer scopes than the grant. To keep a tool's token small, give that tool its own connection with only its scopes.
- **Service account** (`google-service-account`): nothing to connect. The key stays in config; open-connect signs and exchanges an assertion per token request.
  ```ts
  workspace: {
    provider: "google-service-account",
    privateKey: process.env.GOOGLE_SA_PRIVATE_KEY,             // PEM; literal "\n" is fine
    connectionConfig: {
      serviceAccountEmailAddress: "agent@acme-prod.iam.gserviceaccount.com",
      delegatedAccessEmailAddress: "admin@acme.com",           // optional: who `app` and `bot` tools act as
    },
    impersonate: (principal) => emailOf(principal),            // domain-wide delegation for `user` tools; null refuses
  }
  ```
  - The assertion follows Google's "Using OAuth 2.0 for Server to Server Applications": RS256, signed with `node:crypto`; `iss` the service account; `aud`, `grant_type` and the token URL from the catalog entry; `scope` exactly the tool's scopes, never the union; `exp` at most 1 hour after `iat` (the page's maximum, and the catalog's `expires_in_ms`).
  - `sub` is the impersonated user: for a `user` tool, the email `impersonate` returns for the principal. No function, or no email, is a `not_granted` refusal before any call to Google. An `app` principal on a `user` tool is `not_granted` too: it never borrows `delegatedAccessEmailAddress`. Only an `app` or `bot` tool acts as `delegatedAccessEmailAddress`, or as the service account itself when that is unset.
  - Tools on a service-account connection must declare scopes (checked at startup). Google refuses a scope a Workspace admin hasn't delegated with `unauthorized_client`, which becomes `provider_error`.
  - Tokens are cached in memory per connection, principal, subject and scope set, and reused until half their lifetime is gone (design §4's default). Nothing is written to the database. `listTools` lists a `user` tool only when `impersonate` maps the principal; it calls no provider, so an undelegated scope shows up at `token()`. If `impersonate` throws, `listTools` leaves that tool out and passes the error to `onError` only; `token()` refuses with `unavailable`, never the error's message. Expired cache entries are swept on every read.
  - An unreadable or non-RSA key, or a bad service-account address, is a `config_error` at startup that never repeats the key.

**Snowflake key pair** (`snowflake-jwt`)
```ts
snowflake: {
  provider: "snowflake-jwt",
  privateKey: process.env.SNOWFLAKE_PRIVATE_KEY,   // PKCS#8 PEM, RSA
  connectionConfig: { subdomain: "myorg-myaccount", accountIdentifier: "myorg-myaccount", userName: "svc_agent" },
}
```
- Per Snowflake's "Authenticating to the server" (SQL API): `iss` is `ACCOUNT.USER.SHA256:<fingerprint>`, `sub` is `ACCOUNT.USER`, both uppercase; the fingerprint is the base64 SHA-256 of the DER public key; the JWT "is valid for at most one hour", so open-connect signs it for one hour (also the catalog's `expires_in_ms`).
- The JWT itself is the token. The catalog's headers add `X-Snowflake-Authorization-Token-Type: KEYPAIR_JWT`.
- Account identifiers ([Snowflake: account identifiers](https://docs.snowflake.com/en/user-guide/admin-account-identifier)): `https://` and `.snowflakecomputing.com` stripped, then one of three forms. The org-account form `MYORG-MYACCOUNT` (letters, digits, `-`, `_`) goes into the JWT uppercased; SQL's `myorg.myaccount` (an organization name of letters and digits, then an account name of letters, digits and `_`; no region ID lacks a hyphen, so it can't be a locator) goes in with the period made a hyphen (key-pair auth: "If your account ID contains periods (.), you must replace them with hyphens (-)"). The legacy locator takes its region and, outside AWS US West (Oregon), the cloud, as Snowflake's table lists them: `xy12345` (US West), `xy12345.us-east-1`, `.eu-west-1`, `.eu-central-1`, `.ap-southeast-1` and `.ap-southeast-2` without a cloud, `xy12345.us-east-2.aws`, `xy12345.west-us-2.azure`, `xy12345.us-central1.gcp` and the like with one, and `xy12345.fhplus.us-gov-west-1.aws` or `.dod.` for government regions. The JWT's account is the locator alone, uppercased (key-pair auth: "exclude any region information from the account locator"); the host keeps every segment. China regions (`cn-…`, on `snowflakecomputing.cn`) and anything else with a period are refused at startup; the host field takes only the org-account and locator shapes, so it can't name another domain.
- The key is the app's, so tools on this connection use `token: "app"` or `"bot"` and declare no scopes (checked at startup). Cached like the service-account tokens.

**HubSpot**
- The catalog points to `hubspotPostConnection`, which records the hub id as `portalId`. After the code exchange open-connect reads `hub_id` from the token response (HubSpot added it on 18 August 2025, and its 2026-03 token docs show it). If it is missing it asks `POST {token_url}/introspect` (HubSpot's token introspection, client id and secret in the form body).
- No hub id means the connect fails with `provider_error` and nothing is stored, so a tool never runs without one.
- `portalId` lives in the credential's metadata (not secret). `token()` returns it in `metadata`, and `connections.list` shows it.
- `token()` returns metadata only from an explicit allowlist (`PUBLIC_METADATA` in `engine.ts`, today just `portalId`). A catalog's `token_response_metadata` can name secrets (Slack's `incoming_webhook.url`), so a key joins the allowlist only with a reason written beside it.
- HubSpot lists granted scopes as a `scopes` array, which open-connect reads when there is no `scope` string.

**API-key providers**
| Provider | Catalog | Credential | Base URL |
|---|---|---|---|
| PostHog | `posthog`, API_KEY, `phx_` pattern | Bearer | `https://{us,eu}.posthog.com`; self-hosted: `overrides: { proxy: { base_url: "https://posthog.acme.com" } }` |
| Metabase | `metabase` (Nango's catalog), API_KEY, `mb_` pattern | `x-api-key` | `https://{connectionConfig.hostname}`; no hostname fails closed |
| ClickHouse Cloud | `clickhouse`, BASIC | key id and secret as Basic | `https://api.clickhouse.cloud` |
| GrowthBook | `growthbook`, API_KEY | Bearer | `https://api.growthbook.io/api`; self-hosted: `connectionConfig.apiHost` |
| Sybill | `sybill`, API_KEY | Bearer, `sk_live_` pattern | `https://api.sybill.ai` |
| Ramp | `ramp`, OAUTH2 | OAuth, client in a Basic header | `https://api.ramp.com` |

- Keys come in through the connect form (or `saveCredentials`) and are sealed like any credential. A `user` tool uses the principal's own key; an `app` or `bot` tool uses the one an admin connected for `app:app`.
- `token()` returns `baseUrl`, the catalog's base URL with this connection's host filled in. A host must be https (plain http only for the loopback hosts `localhost`, `127.0.0.1` and `[::1]`), and a missing one is a `config_error`, so `token()` refuses with `unavailable` and `connectUrl` throws.
- open-connect never fetches `baseUrl`; the calling code does, and sends the key to whatever host the admin configured. Internal hosts are what self-hosting means, so there is no private-address block: choosing the host is the admin's trust decision, like choosing the key.
- GrowthBook's `apiHost` template is https-only. A self-hosted GrowthBook on its default `http://localhost:3100` uses `overrides: { proxy: { base_url: "http://localhost:3100/api" } }`, which the loopback rule allows.
- An override of `proxy.base_url` keeps the catalog's proxy headers.
- Sybill keys carry their own scopes (`ingest`, `read`, `ask_sybill`) that open-connect can't see, so tools on API-key connections declare no scopes.

**Never run against the real providers.** Every M9 flow is tested only against `testing/fake-provider`: Google's consent and JWT bearer grant, Snowflake's JWT checks (a verifier written from Snowflake's docs, not Snowflake), HubSpot's token and introspection answers, and each API-key header. The manual checks in PLAN.md M9 are still to do.

## 6. Library API

```ts
const connect = openConnect({
  storage: postgresStorage(pool, { schema: "open_connect" }),
  encryptionKeys: { current: "k2", keys: { k1: oldKey, k2: newKey } },
  baseUrl: "https://app.example.com/connect",
  connections: {
    linear: { provider: "linear", clientId, clientSecret },
    slack:  { provider: "slack", clientId, clientSecret, slackAppId, slackManifest },
  },
  tools: { /* section 3 */ },
  grants: { /* section 3 */ },
  groups: async (principal) => lookUpGroups(principal),
});

connect.token({ connection, principal, tool })   // → { token, expiresAt, headers, baseUrl, metadata } or throws a Refusal
                                                 //   refusalLinks: false leaves the connect link out of refusals
connect.listTools(principal)                     // → tools that pass both checks
connect.connectUrl({ connection, principal, returnTo })
connect.handler                                  // (Request) => Promise<Response>: connect, callback, forms, disconnect
connect.connections.list({ principal }) / .revoke(connection, principal)
connect.slack.manifest(connection) / .syncManifest(connection) / .saveConfigToken(connection, { token, refreshToken })
connect.github.linkInstallation({ connection, principal: APP_PRINCIPAL, installation: { org } | { user } | { installationId } })  // admin only
connect.audit.list({ limit }) / .prune({ maxMs? })   // prune: deletes events older than audit.retentionDays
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

`token()` and `listTools()` only ever throw a Refusal. Storage failures, a key that is missing for a stored row and other configuration faults become `unavailable`, and the original error goes to the `onError` option so operators can see it. Tool and grant definitions are checked at startup, because the service loads them from JSON. In `listTools()` a credential that can't be opened, or a connection whose configuration can't be used, takes only its own tools off the list and goes to `onError`; storage being down still refuses the whole call. `listTools()` calls no provider, so a tool whose refresh token was revoked at the provider stays listed until `token()` finds out.

**eve adapter** (`@dholliday3/open-connect-eve`, an eve extension, built with eve 1.0.0, the oldest release it supports). An agent mounts it in one file, `agent/extensions/connect.ts`, with open-connect's options and `eveConnections` (eve name → open-connect tool and MCP URL or OpenAPI spec). The extension serves the connect routes at `/eve/v1/open-connect/:path`, returns one dynamic eve connection per entry (eve names it `<mount>__<name>`), adds eve's callback origins to `allowedReturnOrigins`, and builds open-connect on first use, running `migrate` then unless told not to, so `eve build` needs no secrets ([eve.md](eve.md)). Underneath is `@dholliday3/open-connect-eve/runtime`:
```ts
export default defineMcpClientConnection({
  url: "https://mcp.linear.app/mcp",
  description: "Linear: issues, projects, cycles and comments.",
  auth: openConnectAuth(getConnect, { connection: "linear", tool: "linear.read" }),
});
```
`openConnectAuth(connect | () => connect, { connection, tool, principal? })` returns eve's connection `auth`, and each `getToken` calls `token()`, so the two checks, refresh and the audit event apply to every token eve asks for. It returns eve's `{ token, expiresAt }`, `expiresAt` in milliseconds. A tool that isn't defined, or is on another connection, is a `config_error` when the connection is defined.
- **Principals:** eve's user `{ type: "user", id }` becomes `{ type: "user", id }` (eve's Slack channel names a person `slack:<team>:<user>`). Only a turn with no caller, or one running as eve's own `appAuth` (what schedules run as), becomes `app:app`. Any other caller (a Slack bot, `slack:<team>:bot:<id>`, a JWT service, local development) reaches the mapping as `{ type: "service", principalType, id, ... }` and is refused with `principal_required` by default. The `principal` option replaces the mapping; `null` refuses, and a mapping that throws is `unavailable`, its error going to `onError` only. On a `user` tool the mapped principal must be a `user`, or the call is refused with `principal_required` and no link is made, because the person would bind their own account to it.
- **A `user` tool** is an interactive, user-scoped eve connection. `not_connected`, `reconsent_required` and `missing_scope` throw eve's `ConnectionAuthorizationRequiredError`: eve pauses the turn and calls `startAuthorization`, which returns a `connectUrl` whose `return_to` is eve's callback URL, so eve's origin must be in `allowedReturnOrigins` (a refused origin is a final `config_error`). eve 1.9.0 builds that origin as `https://${VERCEL_PROJECT_PRODUCTION_URL}` on Vercel production, else `WORKFLOW_LOCAL_BASE_URL`, else the URL the workflow step runs at (`https://${VERCEL_URL}`, a preview's own deployment URL, or `http://localhost:<port>` off Vercel), not from the request. eve's Slack channel sends the link to the person privately (a direct or ephemeral message), but eve also journals it in the interaction challenge (event log, stream subscribers, traces), and other channels may show it to everyone in the session; a bearer link is safe only where eve delivers it privately. open-connect's callback redirects to eve with `connected=<connection>` (or `connect_error=<code>`), and `completeAuthorization` calls `token()` again. Any refusal there is final, so eve never asks again in a loop.
- **A `bot` or `app` tool** is an app-scoped eve connection, written as an auth resolver so it can read the turn's caller: the grant check applies to the person who called the agent, a turn with no person (a schedule, a service caller) is checked as `app:app`, and a turn another person has joined is refused with `turn_steered`, as eve does for its own user-scoped connections, unless the host sets `allowJoinedTurns` and every one of them holds the grant too. The steer is checked when a token is fetched; eve caches the resolved auth and token per context, so a person who steers after the first call may reuse the already-fetched token for the rest of that turn (eve 1.9.0's `evict` hook runs only on a rejected token). A refusal never asks for a sign-in: an admin connects the shared credential.
- **Errors:** `not_granted` and the refusals above that can't be fixed by a sign-in become `ConnectionAuthorizationFailedError` with `retryable: false`; `provider_error` and `unavailable` become `retryable: true`. `reason` is the refusal code and the message is open-connect's, which never carries a token, a secret or a connect link.
- **Groups:** `groupsFromAccess(access)` turns an app's access groups (group name → member ids, such as an agent's `config/access.ts`) into the `groups` resolver. A member that parses as a principal key (`agent:triage-bot`) names that principal only; any other member is a bare user id, so a user id can never match a non-user key. It is read on every token request.
- **`missing_scope` that never comes:** a sign-in that ends without the scope is final for that turn, but each new turn asks again.
- **When a change takes effect:** eve keeps an MCP client, and the token it connected with, for the rest of a turn (its client pool is keyed on the session, the turn and the caller). A removed grant takes the tool away on the next turn.

## 7. Service API

The same engine, behind HTTP with its own Postgres. `packages/server` serves it on Hono; `packages/client` calls it.

| Endpoint | Body or query | Answer |
|---|---|---|
| `POST /v1/token` | `{ connection, principal, tool, repositories?, permissions?, remoteTool?, request?, rejectedToken? }` | `{ token, expiresAt?, headers, baseUrl?, metadata? }` or a refusal |
| `POST /v1/tools/list` | `{ principal }` | `{ tools }`: the tools that pass both checks, on the caller's connections |
| `POST /v1/connect-url` | `{ connection, principal, returnTo?, scopes? }` | `{ url }`: a single-use connect link |
| `GET /v1/connections` | `?principal=user:alice&connection=linear`, both optional | `{ connections }` on the caller's connections: connection, principal, provider, status, scopes and times. No secrets and no provider metadata, which can hold one (Slack's `incoming_webhook.url`) |
| `DELETE /v1/connections/:connection` | `?principal=user:alice` | `{ deleted, revokedAtProvider }` |
| `/v1/connectors/...` | | self-serve connectors: the admin routes, available connectors and their policy ([self-serve.md](self-serve.md#service-api)) |
| `/connect/...` | | the library's connect routes (section 6), as bearer links |
| `GET /healthz` | | `{ ok: true }`; liveness, no database call |

**Service tokens.**
- Every `/v1` request sends `Authorization: Bearer <token>`. Each caller in the config has one token and a list of connections it may use; `connectors: true` adds every self-serve connector, and `manageConnectors: true` the connector admin routes ([self-serve.md](self-serve.md#service-api)).
- The config holds the token's sha256 (`tokenSha256`), or the token itself read from the environment. A plain token must be at least as long as `new-token` makes; a hash can't be checked for that, so hashes should come from `new-token`. Only hashes stay in memory, and a lookup compares against every caller in constant time.
- A missing or unknown token gets `401 { error: "unauthenticated" }`.
- A request for a connection outside the caller's list gets `403` refusal `not_granted`, and is audited with the caller (actions `token`, `connect_url`, `list_connections`, `revoke`). Lists leave out what the caller can't reach.
- Every token request is audited with the caller's name in the `caller` column, through `token({ caller })`. Connect links and revokes are audited with the caller too.
- A plain `token` in the config must be at least as long as one `new-token` makes: `newToken()` is `oc_` plus 32 random bytes as base64url, 46 characters. A shorter one stops startup.
- **The shared credential.** A connect link or a revoke for an `app` principal (the shared credential, `app:app`) needs `manageShared: true` on the caller. Without it the answer is `403 not_granted`, audited with the caller. Otherwise any scoped caller could replace or delete the credential every user's `bot` and `app` tools use.
- **Scope first.** Every endpoint checks the caller's connections before anything else in the request, so an out-of-scope request is always `403` and audited, even when it is also malformed. `/v1/tools/list` with an invalid principal is `400`.

**Refusals** come back as the Refusal's JSON (`code`, `message`, and `connectUrl`, `missingScopes`, `providerStatus`, `providerError` where they apply), with a fixed status:

| Code | Status |
|---|---|
| `not_granted`, `missing_scope` | 403 |
| `not_connected`, `reconsent_required` | 409 |
| `provider_error` | 502 |
| `unavailable` | 503 |

A malformed request is `400 { error: "bad_request", message }`. Anything unexpected is `unavailable`, and the error goes to the operator's log, never into the answer.

**Connect links are bearer links.** The service has no session for the person, so it can't run `authenticate`. A trusted caller makes the link for a principal and sends it to that person privately; whoever opens it within 10 minutes connects their account to that principal. The routes keep everything else: Continue before the link is used, the browser cookie, the cross-site checks and the CSP. The library's `/connect/connections` routes need `authenticate`, so the service doesn't serve them; callers use `/v1/connections` instead.

**No links in refusals by default.** A `/v1/token` refusal (`not_connected`, `reconsent_required`, `missing_scope`) goes back to the caller's tool layer, and from there often to a model or a shared channel, where anyone who sees the link could open it. So the service puts no `connectUrl` in a refusal unless the caller's config sets `refusalLinks: true`; the engine then makes no link at all (`token({ refusalLinks: false })`). Callers mint a link for the signed-in person with `POST /v1/connect-url`, which is audited. When a caller does set `refusalLinks`, each link in a refusal is audited as a `connect_url` event with the caller, beside the `token` event.

**Request size limits.** `/connect/*` and `/v1/*` refuse a body larger than the largest legitimate request with `413 { error: "payload_too_large" }`, before reading it and before authentication. The limits are computed at startup from the config (`packages/server/src/limits.ts`), from these sizes:

| Field | Largest | Source |
|---|---|---|
| A link's `session`, a form's `form` | 43 characters | `randomToken()`: 32 random bytes as base64url |
| `principal.id` | 255 ASCII characters, 510 bytes once JSON escapes each `"` or `\` | OpenID Connect Core 1.0 §2: a `sub` is at most 255 ASCII characters |
| `returnTo` | 8000 octets | RFC 9110 §4.1: senders and recipients should support URIs of at least 8000 octets |
| `repositories` | 500 names of 100 characters | GitHub's installation token endpoint lists up to 500 repositories; GitHub caps a repository name at 100 characters |
| `permissions` | every permission any tool declares, each `"admin"` | a GitHub narrowing must stay within one tool's declared permissions, so the union of all of them bounds it |
| A credential typed in a connect form | 16 KiB, 3 bytes per byte once URL-encoded | Node's `http.maxHeaderSize` default: the credential reaches the provider in a request header |
| `connection`, `tool`, `scopes` | the longest configured name; every scope any connection or tool asks for | the config |
| A connector's `connection` and `tool`, its `scopes` | 63 characters; scopes that join to 8000 characters, as one-character scopes | `CONNECTOR_SLUG`; `CONNECTOR_LIMITS.scopesJoined`, RFC 9110's 8000 octets, since scopes travel in the authorize URL |
| `remoteTool` | 128 characters, 6 bytes each once JSON escapes a control character | the MCP spec's tool name limit; the service doesn't check it, so it counts the worst case |
| `request` | a URL of 8000 octets; its `form` has no bound of its own and fits in what the other fields leave | RFC 9110 §4.1, as for `returnTo` |
| `rejectedToken` | 16 KiB | Node's `http.maxHeaderSize` default: the token went to the provider in a request header, so it is printable and fits there |

- `/v1/*`: the byte length of compact JSON (what the client sends) holding every field of `/v1/token`, `/v1/connect-url`, `/v1/tools/list` and `/v1/connectors/available` at its largest at once, with the larger of the configured scopes and a connector's. With `open-connect.example.json` that is 152,108 bytes, almost all of it the probe's `url` (8000 characters at 6 bytes each), `repositories`, `rejectedToken`, a connector's scopes and `returnTo`.
- `PUT /v1/connectors/:slug`: the largest connector `CONNECTOR_LIMITS` allows, with its actor and a revision, 1,077,705 bytes ([self-serve.md](self-serve.md#service-api)).
- `/connect/*`: the larger of the Continue form (`session=` and 43 characters, 51 bytes) and the largest credentials form (`form=` and 43 characters, then `&field.<name>=` and 3 × 16 KiB per field the catalog lists) of any provider in the catalog, since an admin can add a connector for one at runtime, or of any connection in the config. Our pages post URL-encoded forms. With Nango's catalog on that is 245,897 bytes (five fields); with it off, 147,547 (three).

**Groups** come from the config: a resolver function in a JS or TS config, or a map of principal to groups in JSON (`{ "user:alice": ["engineering"] }`). A caller can't claim groups for a principal.

**Client.** `createClient({ url, token, timeoutMs? })` has the library's `token()`, `listTools()`, `connectUrl()` and `connections.list()` / `.revoke()`. It throws the library's `Refusal`, rebuilt from the JSON, and `OpenConnectError("bad_request")` for a 400. A network failure, a 401, an unknown code or a body it can't read is `unavailable`. It never retries.
- It never follows a redirect (`redirect: "error"`): the service never sends one, and following it would send the service token elsewhere. A redirect is `unavailable`.
- Each call takes `{ signal }`, an `AbortSignal`; `timeoutMs` bounds every call, 2 minutes by default (`DEFAULT_TIMEOUT_MS`), and `0` turns it off. A cancelled or timed-out call is `unavailable`. 2 minutes is our choice: `token()` can wait for another caller's refresh of the same credential (one provider call of up to 30 seconds, or a lease of 60 seconds by default when its holder died) and then make one provider call of its own (30 seconds), and 2 minutes covers both. A refresh that takes several calls (a refused refresh token, then a login with extra steps, each up to 30 seconds) can take longer; a caller of such a provider sets `timeoutMs` higher.

**Running it.** One config file (JSON, or a JS or TS module whose default export is the config) plus the environment:

| Variable | |
|---|---|
| `OPEN_CONNECT_CONFIG` | the config file, or `--config <file>` |
| `DATABASE_URL` | the service's own Postgres (`OPEN_CONNECT_DATABASE_URL` wins if set) |
| `OPEN_CONNECT_KEY` or `OPEN_CONNECT_ENCRYPTION_KEYS` | one base64 key (id `k1`), or the JSON key set that `rotate-key` reads |
| `PUBLIC_URL` | the origin people and providers reach the service at, with no path; the callback is `${PUBLIC_URL}/connect/callback` |
| `PORT` | default 3000 |
| `OPEN_CONNECT_SCHEMA` | default `open_connect` |
| `DATABASE_CONNECT_TIMEOUT_MS` | how long to wait for a new Postgres connection before failing. Unset means pg's own default, which waits forever; pick it from your network, since a value here would be a guess |

In JSON, `{ "$env": "NAME" }` anywhere is replaced by that variable, so secrets stay out of the file; a missing variable stops startup. `serve` checks the config and every connection's provider, applies pending migrations, then listens. It runs three ways: `node dist/main.js` (or `node src/main.ts` on Node 22.18+), the Docker image (`packages/server/Dockerfile`, non-root), and a Bun single binary (`build:binary`). `packages/server/README.md` has the commands.

## 8. Data model

All tables live in one Postgres schema (default `open_connect`), created by open-connect's migrations.

| Table | Columns |
|---|---|
| `credentials` | id, connection, principal type and id (unique together), provider, status, granted scopes, metadata (JSON, never a secret: secret metadata is sealed in the ciphertext, §5), ciphertext, key id, expires, created, updated and refreshed times |
| `flows` | id (a hash of the secret), kind (connect session, OAuth state or form session), connection, principal, expires at, data (JSON; the PKCE verifier inside is sealed) |
| `client_registrations` | MCP dynamic client registrations per connection and issuer: client id, and the client information the server returned, sealed (key id stored) |
| `audit_events` | time, action, decision, connection, principal, tool, refusal code, caller. Kept for ever unless `audit.retentionDays` is set and something runs the clean-up ([setup.md](setup.md#audit-retention)) |
| `credential_leases` | the credential lock: connection, principal, a random holder id, and when the lease runs out by the database clock |
| `connector_definitions` | self-serve connectors: slug, id, version (the revision of the write that stored it), the connector as JSON, its OAuth client secret sealed and its private key (GitHub App or signed provider) sealed, each with its key id (migration 5 adds the private key), created and updated times |
| `connector_revision` | one row: a counter every connector write locks and bumps in the same transaction, which each process reads to know when to reload |
| `schema_migrations` | version, name, applied at |

Connection and credential are one row: a principal has one credential per connection, and a reconnect replaces it whole.

**Metadata.** `credentials.metadata` holds the token-response fields the catalog's `token_response_metadata` names, as plain jsonb. The ones that are secrets (Slack's `incoming_webhook.url`, which lets anyone post to a channel, and `id_token`) are sealed in the ciphertext instead (§5), so neither the column, `token()` nor any listing carries them. `token()`, in the library and over the service, returns only allowlisted keys (§5, HubSpot), and the service's connection list returns no metadata at all.

**Database role.** Run `open-connect migrate` as a role used only by open-connect. That role owns the schema and its tables. Each migrate revokes every grant in the schema to any other role, `PUBLIC` included, so default privileges, an earlier `GRANT` or a schema that already existed can't leave it open, and it fails if a grant can't be revoked or another role owns something there. Three kinds of role can still read the rows, and Postgres offers no way to stop them: superusers, members of the owning role, and members of `pg_read_all_data`. They see ciphertext only. If the app and open-connect share one role, the schema is only as closed as that role. To set the role up, the database owner grants it `CREATE` on the database and `migrate` creates the schema; a superuser can instead create the schema with `AUTHORIZATION` the role. A non-superuser can't do the second on Postgres 16 and later (`must be able to SET ROLE`). `migrate` creates the schema only when it is missing, so after the first run the role no longer needs `CREATE` on the database.

**Connections and poolers.** Every query stands alone, so the pool can be a direct connection or any pooler, transaction mode included (PgBouncer in transaction mode, Supabase's and Neon's pooled URLs, serverless). A credential lock is a lease: a row in `credential_leases` naming a random holder and an expiry, `now()` plus `leaseMs` by the database clock, so clock skew between app instances doesn't matter.

- **Taking it** is one insert that wins only if no row exists or the row has expired. A caller that loses polls again: after 25 ms, doubling to at most 1 second, plus up to half again as jitter. These are our choices, not measurements: a waiter sees a release at most about 1.5 seconds late. In one process, callers for the same credential queue first, so only one of them polls.
- **Holding it:** while the locked work runs, the holder renews the lease every third of `leaseMs`. A missed renewal isn't fatal; the next one may land. A renewal that comes late, after the lease expired, still renews it if nobody took it over, since a takeover always changes the holder. Renewing stops only when the row is gone or names another holder. Renewals share the app's pool, so size the pool so they aren't starved.
- **Writing under it:** inside the lock, saving or deleting that credential is one statement that runs only while the lease row still names this holder (it locks the row `FOR SHARE`, so a takeover waits for the write to commit). An expired lease nobody took over still counts, so a late holder keeps a rotated refresh token. If another process took the lease over, the write throws and changes nothing, so a process that stalled past its lease can never overwrite a credential another process refreshed meanwhile. `token()` turns that into `unavailable`, to try again. A write started inside the lock and not awaited still counts as inside it: the lock is released only once it settles.
- **Letting go** deletes the row only if this holder still owns it. If that fails, or the process dies, the lease runs out by itself.
- **`leaseMs`** defaults to 60 seconds, twice the 30-second provider timeout: the lease outlives one whole provider call even if every renewal during it fails, and a holder that dies blocks its credential for at most that long. It must be at least 300 ms, a floor against renewals hammering the database, and at most three times `setTimeout`'s longest delay.

Locks don't nest: taking a credential lock inside another throws, because two callers nesting in opposite orders would wait on each other forever. `migrate` runs in one transaction under a transaction-scoped advisory lock (`pg_advisory_xact_lock`), so it is pooler-safe too, and a failed migrate changes nothing.

Grants and tools live in config, so they are reviewed like code. Self-serve connectors are the exception: an admin changes them at runtime, every change is audited with who made it, and code wins over them ([self-serve.md](self-serve.md)).

## 9. Security

**Threats and their answers:**

| Threat | Answer |
|---|---|
| A database dump or read-only role | Ciphertext only; the key is outside the database. The schema is closed to every role but open-connect's own; a test proves it |
| A model or prompt injection asking for a token | `token()` returns to code. Tools only reach a model through the caller's tool layer, and the grant check applies to the principal behind the request |
| One person using another's credential | Credentials are keyed by principal. Every lookup includes it, and there's a refusal test for it |
| A tool doing more than it should | The scope check, plus narrowing where the provider allows it |
| A replayed or forged OAuth state | The state is random and used once, with an expiry and PKCE |
| Refresh races corrupting tokens | A lease per credential, and writes under it that fail once another process has taken the lease over |
| A stolen service token | It is scoped to named connections, revocable, and audited |

- **Keys:** AES-256-GCM. Each row stores its key id. To rotate: add the new key and make it `current` in every process, run `open-connect rotate-key` (it re-encrypts every credential, registration, connector client secret and connector private key, and exits 1 while any row still uses an old key, for example one a process with the old config wrote meanwhile), run it again until it reports none, then drop the old key once 10 minutes (the OAuth state lifetime) have passed since the switch.
- **Logs:** never contain tokens, codes or secrets. Tests check redaction on the error paths.

### Outbound URLs from outside the code

URLs that an admin or a provider supplies at runtime (MCP servers and their authorization servers, every URL a self-serve connector stores, and every catalog URL filled from a connector's `connectionConfig`: its token, refresh, revoke and introspection calls, the Google service-account grant and GitHub App calls, [self-serve.md](self-serve.md#connectionconfig)) are checked and fetched with the guarded fetch from `@dholliday3/open-connect`, never in dev mode:

- **https only,** and no user name or password in the URL.
- **No internal address:** IP literals in the ranges of the MCP host rules (§4) are refused before any connect, and so are `localhost` and `*.localhost`.
- **Pinned DNS:** the socket's own lookup (an undici `Agent` with `connect.lookup`) resolves the name, refuses it if any address is internal, and hands the vetted addresses to the connect. The address checked is the address connected to, so DNS rebinding can't swap in an internal one. undici is a runtime dependency of `core` for this: its own `fetch` with its own `Agent`, so it doesn't depend on which undici the running Node bundles.
- **Redirects:** followed by hand, same origin only, each hop checked, at most 20 (the Fetch standard's limit). Authorization and Cookie headers never reach another origin, since cross-origin redirects are refused.
- **Limits:** the provider timeout (30 seconds, §4) and, when asked, `maxBytes` on the response body, counted after decompression. `maxBytes` must be a whole number, 0 or more.
- **Statuses** outside 200 to 599 are refused; only 301, 302, 303, 307 and 308 are followed, and any other 3xx is returned as it is.
- **Refusals** are `BlockedUrl`, a `provider_error` `Refusal` whose message never names the URL, a header or a query. Other failures (a bad header value, a network or TLS error) are `GuardedFetchError`, a `TypeError` that names only error classes and codes and has no `cause`, since undici's causes name hosts and a bad header's error repeats its value. An abort rejects with the signal's own reason.
- **One per config:** each `createGuardedFetch` makes its own connection pool (an undici `Agent`), so create one and reuse it.
- **The escape hatch** for tests and self-hosted internal providers is `allowHosts`: exact names, IP addresses or CIDR ranges that may be internal and may use http. Empty by default, and never applied to a person's own (personal) self-serve connector. A range must be a network address (no bits set past the prefix) inside one of the internal ranges, so `0.0.0.0/0`, `::/0` or `::ffff:0:0/96` can't switch the guard off; IPv6 ranges may be bracketed (`[fd00::]/8`), and zone ids (`%eth0`) are refused.

**What it doesn't cover:**
- An injected `fetch`. It isn't pinned; the MCP calls look the name up before each hop instead. It's called with the URL as a string and an init, never a `Request`.
- NAT64 prefixes an operator chose for its own network (RFC 6052 network-specific prefixes). Only the well-known `64:ff9b::/96` and the local-use `64:ff9b:1::/48` are refused; an operator-specific prefix looks like any public IPv6 address, so on such a network add egress rules for it.
- `HTTP_PROXY` and `HTTPS_PROXY`. The guarded fetch connects directly; behind an egress proxy, inject a `fetch` and enforce the rules at the proxy.
- Public addresses that reach something private, such as a cloud load balancer in front of an internal service. Only the address ranges are checked.
- Calls to catalog URLs (token endpoints, Slack, GitHub, Google) for a connection in code. They come from the catalogs or the code, not from runtime input, and still use `options.fetch` or global fetch. A self-serve connector's catalog calls use the guarded fetch (above).

## 10. The provider catalogs

A provider name resolves in one of two catalogs, both read through `catalog.get(name)` in `packages/core/src/catalog.ts`, so the engine doesn't care which one answered.

1. **open-connect's own catalog** (`packages/core/src/providers/catalog/`), about 170 entries for what a small or mid-sized business or a SaaS company connects: Google Workspace, Microsoft 365, Slack, GitHub, Atlassian, the CRMs, payments and accounting, support desks, and the hosted MCP servers. It is the default, and its entry wins whenever both catalogs have the name. [providers.md](providers.md) lists every entry, generated from the data by `pnpm providers-doc`.
2. **Nango's catalog** (`@nangohq/providers`, pinned), an optional fallback for a name open-connect's catalog lacks. On by default, so existing configs keep working.

One provider's entry comes from one catalog: fields are never merged across the two. A resolved provider carries `source: "open-connect" | "nango"`, which `connect.engine.providerSource(name)`, the admin connector API (`providerSource` on each connector) and the smoke tests' output show.

**Turning the fallback off.** `openConnect({ catalog: { nangoFallback: false } })`; in the service, `"catalog": { "nangoFallback": false }` in the config file or `OPEN_CONNECT_NANGO_FALLBACK=false` (the environment wins; any value but `true` or `false` is a config error). With the fallback off, a code connection whose provider is only in Nango's catalog fails at startup with a `config_error` naming the provider, and a runtime connector naming one is refused at save (the message says the provider is only in Nango's catalog and the fallback is off) or, if stored earlier, skipped at load. Nothing else changes.

**The exported `catalog`.** `import { catalog } from "@dholliday3/open-connect"` is a convenience for one-off lookups and always has the fallback on; it doesn't read an engine's `catalog` options. Code that must match an engine with the fallback off uses the engine (`connect.engine.providerSource(name)`) or its own `createCatalog({ nangoFallback: false })`.

**License.** The fallback comes from a package published by Nango whose repo is under the Elastic License 2.0; operators who sell a managed service should review it and can turn the fallback off. open-connect's own catalog doesn't come from Nango.

**Tool sources.** A catalog entry says how to sign in, not what to call. A generated index (`pnpm tool-sources`) maps catalog providers to MCP servers from the official MCP registry and OpenAPI specs from APIs.guru's directory, both CC0 data, matched only to the provider's own hosts, domains and registry namespaces. `connect.engine.toolSources(name)` reads it, and admins get it through `GET /v1/providers/:name/tool-sources`. It suggests sources and never picks one: [self-serve.md](self-serve.md#tool-sources).

**How an entry is written.** Each value comes from the provider's own developer docs or discovery metadata (RFC 8414 `/.well-known/oauth-authorization-server`, OpenID `/.well-known/openid-configuration`, MCP `/.well-known/oauth-protected-resource`), and the entry lists those pages in `source`. Nango's data is never the source of a value. Entries were compared with Nango's afterwards only to flag disagreements, and each disagreement was settled by reading the provider's docs again.

- `verified: true` means every value in the entry was found in those pages. An unverified entry has a `note` saying what couldn't be confirmed (docs behind a sign-in, conflicting pages). A value that couldn't be found is left out, never guessed.
- `revoke_url` is set only where the provider documents the request shape and open-connect can send it: a form body with `token` (and `token_type_hint`) and the entry's client authentication. A revoke that needs another shape (Square's `Authorization: Client`, Dropbox's bearer-authenticated call, Intuit's JSON body for QuickBooks) is left out and noted. Google's is left out on purpose (§4, "Refresh failure and revocation").
- **PKCE.** open-connect sends PKCE by default, but a provider that hasn't documented PKCE for a confidential client sending a client secret may reject it or, like Slack, treat a PKCE flow as a public client. So every OAuth 2 entry sets `disable_pkce: true` unless the provider's docs confirm PKCE alongside a secret: Google, Microsoft, Linear, Figma, monday, Airtable, Klaviyo, Canva, PagerDuty, Zoom, Zendesk and Calendly (each reason is in `PKCE_CONFIRMED` in `catalog/index.ts`; providers.md shows the column). A connection turns it back on with `overrides: { disable_pkce: false }`.
- **connectionConfig keys.** A key the resolved entry doesn't declare or read is a `config_error` naming the keys it takes, at startup for a code connection. Every value is checked against its field's `enum` or `pattern`, including values only a header reads. A runtime connector is held to the stricter rule in self-serve.md ("connectionConfig"), checked against the entry from whichever catalog the provider resolved from: only keys the templates (or a signed provider's code) read, not learned keys, and each value shaped for where it lands.
- **Learned values.** Some entries build a URL from a value the token response returns (Salesforce `instance_url`, Pipedrive and Zoho `api_domain`, Gong `api_base_url_for_customer`, Deputy `endpoint`); the entry declares it in `token_response_metadata` (and as an automated `connection_config` key where it has a schema). The API base, refresh URL or revoke URL built from one is left out of the resolved provider as `deferred` and filled from each credential at use, for connectors and connections in code alike, and checked like a value from config (shape, fixed suffix, the catalog's `allowed_hosts`, https, address rules and DNS); a credential that doesn't hold the value is refused (`reconsent_required`), and a refresh never falls back to `token_url` (self-serve.md, "Values learned per credential"). A template with a fixed alternative falls back to it when the credential holds none: open-connect's Mailchimp entry, whose `dc` the token response doesn't carry, uses `|| https://api.mailchimp.com`; its Gong entry has no shared base, so a Gong credential without `api_base_url_for_customer` is refused. Each owned entry whose host comes from a value lists `allowed_hosts` (Salesforce, Pipedrive, Gong, Zendesk, Intercom, Smartsheet, Typeform, the Zoho family), and `catalog-compat.test.ts` fails if an owned entry lists none where Nango's lists some. A sign-in URL that needs such a value, or an API base or refresh URL that needs a value the provider never sends in its token answer and config doesn't set, fails at startup. A connection in code can set a learned key in `connectionConfig` or `overrides`; a connector can't.

**Compatibility with Nango's entries.** For a name Nango's catalog also has, the owned entry must not break a connection or stored credential written against Nango's entry: the same `auth_mode`, the same `connection_config` keys or more (same names), the same `proxy.base_url` host and path depth, the same MCP server URL, the same proxy header names, and `allowed_hosts` wherever Nango's entry has them. New APIs or products go under new names (`supabase-management`, `cloudflare-api-mcp`, `render-mcp-oauth`). `packages/core/test/catalog-compat.test.ts` compares every such entry with `@nangohq/providers` and fails on any difference not in its allow-list, which is the list below.

**Changes from the Nango entries.** Each is kept because the provider's docs say the old value doesn't work, or because the old value can't be sourced from the provider:

- `google-service-account`: auth mode `JWT`, where Nango's is `TWO_STEP`. Same grant (an RS256 JWT exchanged at Google's token URL) and the same credential fields.
- `trello`: `API_KEY` (key and token in the `Authorization` header, Trello's documented REST authorization); OAuth 1.0a isn't supported.
- `google-analytics`: base `https://analyticsdata.googleapis.com`. Google sunset the Universal Analytics APIs under www.googleapis.com/analytics on July 1, 2024.
- `brex-api-key`: base `https://api.brex.com`. Brex "currently only offers a production API server at https://api.brex.com"; platform.brexapis.com isn't on Brex's pages.
- `gong-oauth`: no shared `api.gong.io` base. Each Gong company has its own base URL, returned as `api_base_url_for_customer`.
- `salesloft`: no base URL; Salesloft's developer pages don't name an API host to source. Set one with `overrides.proxy.base_url`.
- `supabase`: the key goes on `apikey` only. Supabase: "Send publishable and secret keys on the apikey header, not on Authorization: Bearer"; they aren't JWTs, so anything that verifies the Bearer header fails.
- `sentry-mcp`: server URL `https://mcp.sentry.dev/mcp`, the resource Sentry's protected-resource metadata names; Nango's is the bare host.

Smaller changes that keep existing connections working: `notion` keeps `Notion-Version: 2022-06-28` (Notion still supports it) and takes an optional `notion_version`; `klaviyo-oauth` sends `revision: 2026-10-15` because the older revision is retired, and takes an optional `revision`; `github-pat` sends `X-GitHub-Api-Version: 2022-11-28` and takes an optional `version`; `quickbooks` has no `revoke_url`; `sentry`'s `hostname` takes sentry.io, us.sentry.io and de.sentry.io; `posthog` takes the ingestion hosts `us.i` and `eu.i` too; `cloudflare-mcp` stays the generic entry for a Cloudflare Worker's own URL, with Cloudflare's hosted API server under `cloudflare-api-mcp`; `supabase-mcp` and `render-mcp` stay on an access token, with OAuth under `supabase-mcp-oauth` (already in Nango) and `render-mcp-oauth`.

**Fallback only.** Some names stay in Nango's catalog alone: `zendesk-api-key` sends `Authorization: Basic` built from `email/token:key`, a computed header open-connect's templates can't express (use `zendesk` with OAuth, or a `BASIC` override); anything else not listed in providers.md resolves from the fallback when it's on.
- Adding or changing an entry: edit the data, run `pnpm providers-doc`, and the integrity test in `packages/core/test/owned-catalog.test.ts` checks https URLs, the fields each auth mode needs, fillable templates, unique names, a source on every entry and that providers.md is current.

**Nango upgrades.** Bumping the pin is a pull request: run the provider tests and read the changelog. Aliases in Nango's catalog resolve (`google-calendar` → `google`). Overrides for one provider go in config, not in a fork of either catalog.

**Template values.** A catalog parameter that is a number or boolean (`force_verify: false`) is sent as its text; any other non-string is refused rather than sent as `[object Object]`.

## 11. Testing

- **Fake provider:** a local OAuth2 server with authorize, token, refresh and revoke endpoints, and switches for each catalog quirk (scope separators, JSON bodies, basic auth on the token call, alternate token paths, rejected refresh). Every flow is tested against it.
- **Storage conformance suite:** one suite, run against in-memory storage and Postgres.
- **Refusal table:** one table-driven test covering every refusal code.
- **Live checks:** manual, recorded in the pull request. Real consent with Linear and Notion; Slack manifest sync and install; a GitHub App token narrowed and then refused outside its permissions.
