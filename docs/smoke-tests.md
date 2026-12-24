# Live smoke tests

`testing/smoke` runs open-connect against real Google, Linear, Notion, Slack and HubSpot accounts. It is opt-in: it runs only when you set `OPEN_CONNECT_SMOKE=1` and a provider's own variables. Otherwise every suite is skipped and `pnpm smoke` exits 0. The root `pnpm test` never runs it; CI doesn't either, but for one suite that needs no account: `public-mcp` probes, saves and lists the tools of public MCP servers with no sign-in, and offers a made-up key to one that takes keys. That job never fails a pull request, since the servers are other people's.

Every call it makes is a read: a token refresh, then one identity or introspection call per provider. It creates, changes and deletes nothing at the provider. The provider accounts it needs are free (developer accounts, test workspaces, a Google project in Testing).

It never prints a token, refresh token, client secret or connect link. Everything it prints goes through `Redactor` (`testing/smoke/src/redact.ts`), which masks every secret the run has seen and stops the run rather than print a line that still holds one. Assertions compare only booleans, numbers, scope names, type names and ids that aren't secrets (a client id, a Slack team id, a HubSpot hub id); a provider's error text is counted, never compared or printed. `testing/smoke/test/redact.test.ts` and `harness.test.ts` run in normal CI.

## How a run works

For each provider whose variables are set:

1. **Get a credential**, in this order:
   - **Interactive** (`OPEN_CONNECT_SMOKE_INTERACTIVE=1`): the run serves open-connect's own connect routes on `127.0.0.1`, prints `http://localhost:<port>/start`, and waits up to 10 minutes (`FLOW_TTL_MS`) for you to open it and approve. That page mints a fresh single-use link, so no link is printed. It answers only when the request's Host is `localhost:<port>` or `127.0.0.1:<port>`, so a public tunnel or a rebound DNS name can't mint one; open it on the machine running the run. The run ends when the `/done` page finds an active credential saved since the run started, or with the error if the connect failed or `/start` couldn't make a link. This runs the real consent, code exchange and callback.
   - **Stored**: a credential an earlier run left in Postgres (see [Keep credentials between runs](#keep-credentials-between-runs)). It holds the latest rotated refresh token.
   - **From the environment**: the refresh token in `SMOKE_<PROVIDER>_REFRESH_TOKEN`, sealed into storage through open-connect's own encryption, already expired.
2. **Force a refresh.** It marks the credential expired and calls `token()`, so open-connect's own refresh path runs: the catalog's token URL, client authentication and body format, response parsing, the credential lock, and the audit event.
3. **Check what was stored**: the refresh was audited as allowed for this connection and principal during this call, the access token changed, a refresh token is still held, a rotated one was saved where the provider rotates, the expiry, and the scopes recorded from the provider's answer. It prints the scopes before and after. When the answer carries no scope, open-connect keeps the stored scopes; the run tells the two apart (it adds a marker scope before the refresh and removes it after), prints "answer had no scope; kept stored scopes", and skips the scope comparison, which would prove nothing.
4. **Call `token()` for every tool again** (one tool per scope), without a refresh. This is the scope check reading the recorded scopes: a scope string parsed wrong fails here.
5. **Make one read-only call** with the token, using the headers `token()` returned.

## Run it

```sh
# Keep the variables in a file git ignores (.gitignore has .env.*), then load it.
set -a; . ./.env.smoke; set +a

OPEN_CONNECT_SMOKE=1 pnpm smoke           # every provider whose variables are set
OPEN_CONNECT_SMOKE=1 pnpm smoke linear    # one provider (a file-name filter)
```

| Variable | |
|---|---|
| `OPEN_CONNECT_SMOKE` | `1` turns the suites on. Anything else skips them all |
| `OPEN_CONNECT_SMOKE_INTERACTIVE` | `1` connects through the browser first instead of starting from a refresh token |
| `OPEN_CONNECT_SMOKE_PORT` | the local port for interactive mode. Default 8765, an arbitrary free port; the redirect URI must match it |
| `OPEN_CONNECT_SMOKE_BASE_URL` | the public connect URL when a provider won't take `http://localhost` (an https tunnel to the port above). Default `http://localhost:<port>/connect`. Still open `http://localhost:<port>/start` locally: `/start` refuses the tunnel's host |
| `OPEN_CONNECT_TEST_DATABASE_URL` | use Postgres storage instead of memory |
| `OPEN_CONNECT_SMOKE_KEY` | with the database URL: a fixed 32-byte base64 key (`openssl rand -base64 32`). Credentials then persist in schema `open_connect_smoke` |
| `OPEN_CONNECT_SMOKE_RESEED` | `1` replaces a stored credential with the refresh token from the environment |
| `OPEN_CONNECT_NANGO_FALLBACK` | `false` runs with Nango's catalog off (design §10). Each run prints which catalog every connection's provider resolved from (`resolved from the open-connect catalog`) |

Per provider, `SMOKE_<PROVIDER>_CLIENT_ID` and `SMOKE_<PROVIDER>_CLIENT_SECRET` are required, plus `SMOKE_<PROVIDER>_REFRESH_TOKEN` unless you run interactive mode or reuse a stored credential. `SMOKE_<PROVIDER>_SCOPES` (space or comma separated) lists the scopes the grant holds; the run makes one tool per scope. The provider names are `GOOGLE`, `LINEAR`, `NOTION`, `SLACK` and `HUBSPOT`.

The redirect URI to register for interactive mode is `http://localhost:8765/connect/callback` (or `${OPEN_CONNECT_SMOKE_BASE_URL}/callback`). The run prints it too.

### Keep credentials between runs

Linear, Notion and Slack rotate refresh tokens: each refresh returns a new one and the old one stops working. With memory storage (the default) the new one is lost when the run ends, so a refresh token from the environment works for one run only.

Set `OPEN_CONNECT_TEST_DATABASE_URL` and `OPEN_CONNECT_SMOKE_KEY` and the credential, with its latest refresh token, stays sealed in schema `open_connect_smoke`. The next run reuses it. So the easiest path is:

1. Run once with `OPEN_CONNECT_SMOKE_INTERACTIVE=1`, the database URL and the key. Approve in the browser.
2. From then on, run without `OPEN_CONNECT_SMOKE_INTERACTIVE`. Nothing to copy, and you never handle a raw refresh token.

Without the key, a Postgres run uses a throwaway schema and drops it at the end. To start over, drop the schema: `DROP SCHEMA open_connect_smoke CASCADE`.

### Getting a refresh token by hand

Only needed if you don't use interactive mode. Do the provider's authorization-code flow once in your own terminal: open the authorize URL with your client id, the redirect URI you registered and the scopes below, approve, copy the `code` from the address bar, and post it to the token URL with `grant_type=authorization_code`. The provider sections give the URLs. The answer's `refresh_token` is the value for `SMOKE_<PROVIDER>_REFRESH_TOKEN`. Keep it out of shell history and out of the repository.

## Google

**Register.** In Google Cloud, set up the Google Auth Platform (OAuth consent screen) as External, publishing status Testing, and add your own account as a test user. Create an OAuth client of type **Web application** and add the redirect URI. Google exempts localhost redirect URIs from its https rule ("Localhost URIs (including localhost IP address URIs) are exempt", [web-server guide](https://developers.google.com/identity/protocols/oauth2/web-server)). The client id and secret are on the client's page.

**Scopes.** Default `openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile`: non-sensitive, so a Testing app needs no review. open-connect always adds `openid`, `access_type=offline` and `include_granted_scopes=true`.

**Refresh token by hand.** Authorize at `https://accounts.google.com/o/oauth2/v2/auth` with `access_type=offline&prompt=consent`; exchange at `https://oauth2.googleapis.com/token`. In Testing, a refresh token expires in 7 days "unless the only OAuth scopes requested are a subset of name, email address, and user profile" ([OAuth 2.0 overview, "Refresh token expiration"](https://developers.google.com/identity/protocols/oauth2)). The default scopes (`openid`, `userinfo.email`, `userinfo.profile`) are that subset, so the 7-day limit applies only when `SMOKE_GOOGLE_SCOPES` adds another scope; then expect to reconnect weekly.

**Variables.** `SMOKE_GOOGLE_CLIENT_ID`, `SMOKE_GOOGLE_CLIENT_SECRET`, `SMOKE_GOOGLE_REFRESH_TOKEN`, optional `SMOKE_GOOGLE_SCOPES` and `SMOKE_GOOGLE_NARROW_SCOPES` (default `openid https://www.googleapis.com/auth/userinfo.email`).

**Checks.**
- Refresh: audited, new access token, refresh token kept (Google's refresh answer carries none), an expiry, and the recorded scopes contain every scope in `SMOKE_GOOGLE_SCOPES`.
- Every tool gets a token from those scopes.
- `GET https://openidconnect.googleapis.com/v1/userinfo` answers with a `sub`.
- **Exact scope.** `GET https://oauth2.googleapis.com/tokeninfo?access_token=…` ([token types](https://docs.cloud.google.com/docs/authentication/token-types)) for the token handed to the `userinfo.email` tool: `azp` is your client, and it prints the scopes the token actually carries next to the one the tool declared. The token goes in the URL because that is the only form Google documents for an access token: the OpenID Connect reference lists POST for tokeninfo, but only with an `id_token` and without saying where the parameter goes. The URL is never printed, and the token is redacted from every message.
- **Narrowing on refresh (observation).** A second connection on the same client and grant adds `scope=<SMOKE_GOOGLE_NARROW_SCOPES>` to the refresh request through a catalog override (`refresh_params`), without changing open-connect. It prints whether Google refused that, what scope the answer reported, and what tokeninfo says the new token carries. Then it refreshes the main connection again and checks the full grant is intact. This case passes either way; read its output.

### What we know about exact-scope tokens on Google

- Every authorize carries `include_granted_scopes=true`, so "the new access token will also cover any scopes to which the user previously granted the application access" ([web-server guide](https://developers.google.com/identity/protocols/oauth2/web-server)). A tool's `scopes` decide which tools may ask; the token itself can do everything the person granted this client. The tokeninfo case shows that list.
- Google's guide lists four parameters for a refresh (`client_id`, `client_secret`, `grant_type`, `refresh_token`), not `scope`, and its example refresh answer includes a `scope` field.
- Google's own Python library has a downscoping option that sends `scope` on refresh: "Scopes to request. If present, all scopes must be authorized for the refresh token" ([google-auth-library-python PR #309](https://github.com/googleapis/google-auth-library-python/pull/309/files/f13636b371f2389fe3be7c1206adad81d30e9db3)). An outside write-up saw a refresh made by a client library come back without one of the granted scopes, while a plain refresh with the same refresh token still had it ([jmwhite.co.uk](https://www.jmwhite.co.uk/blog/debugging-oauth-the-mysterious-case-of-missing-scopes-on-refresh-tokens)); it doesn't show the request body.
- So: **not confirmed.** Nothing Google documents promises that a `scope` on refresh narrows the access token. The evidence above suggests it does, and that the refresh token keeps the full grant. The narrowing case answers it for your client.
- If Google does narrow, today's refresh path isn't the place to use it: a refresh records the answer's `scope` as the credential's scopes, so a narrowed refresh would shrink the row and every other tool would be refused `missing_scope` until the next full refresh. Narrowing would need a token minted per tool and not stored as the connection's.

## Linear

**Register.** In Linear, create an OAuth application (Settings, API; check the console for the exact place) with the redirect URI. Linear's docs show `http://localhost:3000/oauth/callback` as an example but don't state a rule for localhost or http; check the console. The client id and secret are on the application's page.

**Scopes.** Default `read` (always present). Set `SMOKE_LINEAR_SCOPES="read write"` to check how open-connect parses a multi-scope answer (see below); the run never writes.

**Refresh token by hand.** Authorize at `https://linear.app/oauth/authorize` (`scope` comma-separated); exchange at `https://api.linear.app/oauth/token` (form body). Linear access tokens last 24 hours; "each refresh token expires 30 days after issuance", and each refresh returns a new one ([Linear OAuth](https://linear.app/developers/oauth-2-0-authentication)).

**Variables.** `SMOKE_LINEAR_CLIENT_ID`, `SMOKE_LINEAR_CLIENT_SECRET`, `SMOKE_LINEAR_REFRESH_TOKEN`, optional `SMOKE_LINEAR_SCOPES`.

**Checks.** Refresh audited, new access token, refresh token rotated and saved, an expiry, the recorded scopes contain each granted scope; every tool gets a token; `POST https://api.linear.app/graphql` with `{ viewer { id } }` answers a viewer and no errors (only their count is printed).

**Scope format.** Linear takes `scope` comma-separated in the authorize URL (the catalog's `scope_separator`), but its docs show the token answer's `scope` space-separated (`"read write"`), and "OAuth apps created prior to Dec 1, 2023 will instead return `scope` as an array of strings". open-connect reads an answer's `scope` the way RFC 6749 §3.3 defines it, splitting on whitespace and then on the catalog separator, and also takes a list of strings, so both forms record `read` and `write` (`packages/core/test/catalog.test.ts` pins this against the real catalog entry). Run with `SMOKE_LINEAR_SCOPES="read write"` to confirm against a real Linear app.

## Notion

**Register.** In Notion's developer portal, create a public connection (OAuth) with the redirect URI. The run only reads the connection's own bot user. The client id and secret are in the connection's Configuration tab ([authorization guide](https://developers.notion.com/guides/get-started/authorization)). The docs don't say whether a localhost or http redirect URI is accepted; if Notion refuses it, use an https tunnel and `OPEN_CONNECT_SMOKE_BASE_URL`.

**Scopes.** None: Notion has no OAuth scopes.

**Refresh token by hand.** Authorize at `https://api.notion.com/v1/oauth/authorize` with `owner=user`; exchange at `https://api.notion.com/v1/oauth/token` with a JSON body and the client in a Basic header. "Refreshing an access token will generate a new access token and a new refresh token."

**Variables.** `SMOKE_NOTION_CLIENT_ID`, `SMOKE_NOTION_CLIENT_SECRET`, `SMOKE_NOTION_REFRESH_TOKEN`, optional `SMOKE_NOTION_TOKEN_VERSION`.

**Checks.** Refresh audited, new access token, refresh token rotated and saved, and the expiry printed (Notion's guides don't say whether public access tokens expire; open-connect never refreshes a token with no expiry on its own); the tool gets a token; `GET https://api.notion.com/v1/users/me` answers a `user` (the integration's bot).

**Possible gap.** Notion's [refresh reference](https://developers.notion.com/reference/refresh-a-token) lists a `Notion-Version` header as required on the token endpoint; the catalog sends none there (it sends `2022-06-28`, or a connection's `connectionConfig.notion_version`, on API calls only). If the refresh fails with a 400, rerun with `SMOKE_NOTION_TOKEN_VERSION` set to a version the reference lists: it adds the header through a catalog override (`token_headers`), so you can tell whether that is the cause.

## Slack

**Register.** Create a test app at api.slack.com/apps in a test workspace. Turn on **token rotation** under OAuth & Permissions: Slack says "Token rotation may not be turned off once it's turned on" ([token rotation](https://docs.slack.dev/authentication/using-token-rotation)), so use an app made for this. Add the redirect URL and the scope `users:read` (bot, user, or both). The client id and secret are under the app's credentials (check the console). Slack may refuse an `http://localhost` redirect URL; if it does, use an https tunnel and `OPEN_CONNECT_SMOKE_BASE_URL`.

**Which token.** `SMOKE_SLACK_TOKEN_KIND=bot` (default) tests the bot token, held by `app:app`; `user` tests a person's token. For a user token in interactive mode, install the bot first (a `bot` run) or set `SMOKE_SLACK_TEAM_ID`: open-connect refuses a person's consent before it knows the workspace.

**Refresh token by hand.** With rotation on, the OAuth install answer carries a `refresh_token`. Or exchange an existing long-lived token once with `oauth.v2.exchange`; Slack says "You won't be able to exchange the same access token for a refresh token more than once."

**Variables.** `SMOKE_SLACK_CLIENT_ID`, `SMOKE_SLACK_CLIENT_SECRET`, `SMOKE_SLACK_REFRESH_TOKEN`, optional `SMOKE_SLACK_SCOPES` (default `users:read`), `SMOKE_SLACK_TOKEN_KIND`, `SMOKE_SLACK_TEAM_ID`.

**Checks.** Refresh through `oauth.v2.access` audited, new access token, refresh token rotated and saved (Slack's are single use), an expiry (Slack: always 43,200 seconds), the recorded scopes contain `SMOKE_SLACK_SCOPES`; every tool gets a token; `auth.test` answers `ok`, names a bot for a bot token and none for a user token (so the stored token is the right one of the two), and the team matches `SMOKE_SLACK_TEAM_ID` when set. This is the "shape of the refresh answer for a rotated user token" item in setup.md.

## HubSpot

**Register.** In a HubSpot developer account, create an app (check the console for which kind your account offers) with the redirect URL and the scope `oauth`; install it into a test account. HubSpot's examples use `http://localhost:3000/oauth-callback`, but its docs don't state a rule; check the console. The client id and secret are in the app's auth settings.

**Scopes.** Default `oauth`. Add any read scope your app has to `SMOKE_HUBSPOT_SCOPES` to check it too.

**Refresh token by hand.** Use the install URL from the app's settings; exchange at the catalog's token URL, `https://api.hubapi.com/oauth/2026-09/token`, with a form body ([manage OAuth tokens](https://developers.hubspot.com/docs/api-reference/latest/authentication/manage-oauth-tokens)).

**Variables.** `SMOKE_HUBSPOT_CLIENT_ID`, `SMOKE_HUBSPOT_CLIENT_SECRET`, `SMOKE_HUBSPOT_REFRESH_TOKEN`, optional `SMOKE_HUBSPOT_SCOPES`.

**Checks.** Refresh audited, new access token, refresh token kept, whether it rotated (printed: HubSpot's reference doesn't say), an expiry, the recorded scopes (from HubSpot's `scopes` list) contain `SMOKE_HUBSPOT_SCOPES`; every tool gets a token; `POST {token_url}/introspect` ([token introspection](https://developers.hubspot.com/docs/api-reference/latest/authentication/oauth-tokens/token-introspect)), the URL open-connect uses for the hub id, answers `active`, a `hub_id`, and those scopes. After an interactive connect, `token()`'s `portalId` must equal that `hub_id`; a credential seeded from a refresh token has no `portalId`, because only a connect sets it.

## Not covered

- Connecting with a narrower `scopes` list, a Google top-up with `login_hint`, a partial Google grant, or another Google account on top-up: only a plain interactive connect is exercised.
- `revoke()` and `revoke_url`, and a refresh token the provider has revoked (the `reconsent_required` path).
- The MCP providers (`linear-mcp`, `notion-mcp`), Slack's manifest sync and configuration token, GitHub Apps, Google service accounts, Snowflake, client credentials and API-key providers.
- eve and the service: the suites call the library directly.
- Two processes refreshing at once against a real provider.
- Interactive mode is tested only against the fake provider (`testing/smoke/test/harness.test.ts`), never against a real one.
