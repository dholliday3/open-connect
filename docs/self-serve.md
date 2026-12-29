# Self-serve connectors

Connections, tools and grants written in code (`openConnect({ connections, tools, grants })`, or the service's config file) need a deploy to change. Self-serve connectors are stored in the database instead, so an admin can add an MCP server or a catalog provider while the app runs. This page says what a connector is, who may manage one, what open-connect enforces and what the caller (the eve bridge, a web UI) must enforce itself.

## The model

A connector is one row in `connector_definitions` (migrations 3 and 5). It stands for three things the engine builds when it loads the row:

- **a connection** named by its `slug`: an MCP server (`protocol: "mcp"`) or a catalog provider's sign-in (`protocol: "openapi"`);
- **a tool** with the same name: `{ connection: slug, token: "user" | "app", capability: "connector:<slug>", scopes }`;
- **grants** of `connector:<slug>`: to `group:<name>` for each of `allowedGroups`, or, for a personal connector, to its owner alone.

The `connector:` capabilities belong to connectors alone. A tool in code whose capability starts with `connector:`, or a grant in code of one, is refused at startup (`config_error`): otherwise a person who names a personal connector after it (`linear-admin`) would unlock a tool in code, and a grant in code (`connector:notes: ["group:eng"]`) would widen anyone's connector of that name. To let a group use an org connector, list it in `allowedGroups`.

The tool is the whole connector: open-connect doesn't know an MCP server's tools, so the token it hands out reaches the whole server. `toolFilter` narrows that (below).

| Field | |
|---|---|
| `slug` | `^[a-z0-9][a-z0-9-]{0,62}$`, and not `callback`, `form` or `connections` (the connect routes' paths). It names the connection, the tool and the capability |
| `name`, `description` | shown to people; up to 100 and 1000 characters (our choice) |
| `protocol` | `mcp` or `openapi` |
| `url` | `mcp`: the MCP server URL. Leave it out to use a catalog MCP entry's own (`provider: "linear-mcp"`) |
| `specUrl` | `openapi`: where the spec is. Checked against the URL rules below. open-connect fetches it for `listRemoteTools` (below), and for an eve agent's approvals where the connector has a block list, a `perTool` mode, mode `writes` or `reviewedTools` ([eve.md](eve.md#approval-and-eves-openapi-names)), through the guarded fetch and with no credential |
| `provider` | a catalog provider whose sign-in the connector reuses. `mcp`: a catalog MCP entry (default `mcp-generic`). `openapi`: required; any auth mode a connection in code runs (`OAUTH2`, `OAUTH2_CC`, `API_KEY`, `BASIC`, `JWT`, `TWO_STEP`, `SIGNATURE`, `BILL`, `OAUTH1`, `TBA`, `NONE`, `APP`), with the same limits ([auth modes](#auth-modes)) |
| `mcpAuth` | `mcp` with a `url` only: the server doesn't use OAuth. `{ type: "key", headers? }` or `{ type: "none" }` ([below](#mcp-servers-with-a-key-or-no-sign-in)). Left out, the connector signs in with MCP OAuth |
| `connectionConfig` | values for the catalog's `${connectionConfig.*}` templates (a subdomain, a host name, a region), fixed for the connector. Only the keys the provider's templates use, each checked for where it lands ([below](#connectionconfig)). At most 16 keys (our choice; the pinned catalog's most is 4) of up to 64 characters, values up to 8000 printable ASCII characters (our choice). A secret key ([below](#secret-values)) is sealed and never returned; `null` removes a stored one |
| `privateKey` | `github-app`, `google-service-account` and `snowflake-jwt` only: the RSA private key in PEM form, up to 16 KiB (our choice; an 8192-bit PKCS#8 key is 6392 characters, measured). Sealed like the client secret, with additional data bound to the connector's `id` and slug, and never returned: reads say `hasPrivateKey`. It isn't part of the target: changing it keeps the `id` and the credentials ([below](#changing-a-private-key)) |
| `appId`, `permissions`, `allRepositories` | `github-app` only: the app's numeric id; the installation permissions the tool's tokens are narrowed to (`{ issues: "write" }`, required); and whether a token may reach every repository of the installation without naming them. As a GitHub App tool in code |
| `slackTeamId` | `slack` only: the workspace (`T…`) every consent must come from. Required for a `user` Slack connector |
| `authMode` | `user` (each person's own credential) or `app` (one shared credential, `app:app`) |
| `clientId`, `clientSecret` | an OAuth client registered ahead of time. `OAUTH2` providers need one. For `mcp`, leave both out to use dynamic client registration (not with an [`OAUTH2` MCP entry](#mcp-servers-with-a-key-or-no-sign-in)). The secret is sealed with the encryption keyring and never returned: reads say `hasClientSecret`. It is never copied into a connect flow or a credential: every code exchange and refresh reads the connector's current secret, so rotating or removing it takes effect for every credential at once |
| `authorizationServer` | `mcp` with a `clientSecret`: required, except with an `OAUTH2` MCP entry, which refuses it. The issuer URL the client is registered with. A connect is refused when the MCP server's metadata names another, so the secret only ever goes to this issuer |
| `scopes` | provider scopes the tool needs; asked for at consent |
| `toolFilter` | `{ allow?, block? }`: remote tool names (enforced at token time, below). For OpenAPI, the `operationId` or [eve's name for it](eve.md#approval-and-eves-openapi-names); prefer the `operationId`. Names match exactly and case-sensitively, so a `block` list alone misses a tool the server adds later or names differently (`Delete` beside `delete`): use `allow`, or `reviewedTools` |
| `approval` | `{ default, perTool? }`, each mode `always`, `once`, `writes` or `never` ([below](#when-a-tool-asks)); default `{ default: "always" }`. Stored only; the caller enforces it |
| `reviewedTools` | the remote tools someone has seen and set the rules above for; a settings page sends the `usable` names it listed. Any other tool is new ([below](#tools-nobody-has-reviewed)). Left out, no tool counts as new |
| `newTools` | `ask` (default), `block` or `allow`: what happens to a new tool. Only with `reviewedTools` |
| `dmOnly` | default `true` when `authMode` is `user`. Stored only; the caller enforces it |
| `allowedGroups` | the groups (from your `groups` resolver) granted `connector:<slug>` |
| `ownerScope`, `owner` | `org` (default) or `user` with `owner` a user principal: a personal connector, for its owner only |
| `identity` | `{ emailDomains?, hostedDomains?, matchEmail? }`: which account may connect, checked at the callback before anything is stored. Google OAuth providers only ([below](#identity-check-at-connect-time)) |
| `exactScopes` | `true`: refuse a token that carries scopes the connector doesn't ask for, at the callback and at every refresh. OAuth and MCP providers only ([below](#exact-scopes)) |
| `id`, `createdBy`, `createdAt`, `updatedAt` | set by open-connect |

A save sends the whole connector (no partial updates). A `clientSecret` or `privateKey` left out keeps the stored one while the connector points at the same place; `null` removes it. A secret `connectionConfig` value follows the same rule key by key.

A save that changes where tokens come from or which credentials pass (`protocol`, `provider`, `url`, `specUrl`, `authMode`, `clientId`, `authorizationServer`, `ownerScope`, `owner`, `identity`, `exactScopes`, `connectionConfig` other than its secret values, `appId`, `slackTeamId`, `mcpAuth` other than its labels) gives the connector a new `id` and deletes every credential stored for it, without revoking at the provider (the stored client secret, private key and secret `connectionConfig` values go too unless the save sends them). So a credential connected before an identity rule or `exactScopes` was added, or before the connector was pointed elsewhere, is never used under the new rules; each person connects again. Any change counts, a looser rule too; the same domains in another order don't.

**Still refused for a connector** (each needs a connection in code, or isn't supported at all):

- `overrides`: a row never rewrites a catalog field. Its URLs come from the catalog's own templates, filled only with checked `connectionConfig` values ([below](#connectionconfig)).
- A catalog template that needs a value open-connect never fills (a person's password in a token request, a function such as `base64(...)`): code can replace the field with `overrides`; a connector can't, so it is refused at save rather than failing at use.
- `APP` other than `github-app`, the auth modes open-connect doesn't run at all (`AWS_SIGV4`, `CUSTOM`, `INSTALL_PLUGIN`), and catalog entries whose token request it can't make as declared (an XML body, a SAML assertion, credentials in the API query string, `PLAINTEXT` OAuth 1.0a): the same as for a connection in code ([design.md §4](design.md#credentials-the-catalog-declares-two_step-jwt-signature-bill)).
- An `API_KEY` or `BASIC` entry whose key the catalog puts only in the query string or the request body: 92 and 7 of Nango's entries, such as `google-maps`, `opencage`, `giphy`, `canny`, `tomtom`, `graphhopper`, `mandrill`. open-connect hands a credential out as headers, and doesn't add the key to URLs, because a URL reaches places a key mustn't: the model (an error, a redirect, a `next` link that repeats the request), logs and traces. That is also why an `openapi` connector for one is refused, though eve's OpenAPI client would put the key where the spec's security scheme says. Connections in code are refused at startup the same way, unless `overrides: { proxy: { query: {} } }` (or `body`) says your own code places `token()`. An MCP server's `url` can't carry a key either.
- `connectionConfig` values that differ per person (each person's own subdomain): a connector's values are fixed by the admin. Known limit; one connector per tenant works.
- A secret `connectionConfig` key ([below](#secret-values)) that the catalog also puts in a URL or the authorization parameters, where reads, links or callers would see it (`bullhorn`'s password in its authorization URL).
- A provider whose sign-in needs a value it learns per credential (a key the catalog marks `automated` or reads from the token answer) in its authorization URL, token URL or parameters: `lightspeed-retail`, `sharefile`, `sentry-oauth`, `rippling-shop-app`, `bigcommerce`, `paycor`, `facebook-login-for-business`. An API base or refresh URL learned from the token answer (Salesforce's `instance_url`, Deputy's `endpoint`) is fine: it is filled from each credential at use ([below](#values-learned-per-credential)).
- A provider whose API base or refresh URL needs a value it learns some other way than the token answer (`myob`'s `businessId`, `sage-200`, `sophos-central`): open-connect never learns it, so the connector would never have an API base. A connection in code can set it in `connectionConfig`. (Mailchimp's `dc` is read from a metadata endpoint after sign-in too, but open-connect's own entry falls back to `https://api.mailchimp.com`, so it saves.)
- A Google service account acting as each person (`impersonate`, domain-wide delegation per user): it is a function, which only code can set. A connector's service account acts as itself, or as its `delegatedAccessEmailAddress`.
- Slack's app manifest sync and configuration token (`connect.slack.syncManifest`, `saveConfigToken`): code only, as they read the tools in code and name the app (`slackAppId`); called with a connector's slug they are refused with `config_error`.
- Scopes on a provider whose credential is typed in a form (`API_KEY`, `BASIC`, `TWO_STEP`, `JWT`, `SIGNATURE`, `BILL`, `TBA`) or on `NONE`, and a client on one (except `TBA`, whose client is the consumer pair).

### When a tool asks

| Mode | Asks a person |
|---|---|
| `always` | before every call |
| `once` | before the first call of a session |
| `writes` | before every call to a tool that isn't marked read-only. A tool is read-only when its MCP server says `readOnlyHint: true`, or it is an OpenAPI `GET` or `HEAD`. One the server says nothing about asks |
| `never` | never |

`readOnlyHint` is the server's word, not a guarantee, so use `writes` only for a server you trust to mark its tools truthfully. Where two modes meet, the result asks whenever either would: `once` and `writes` together are `always`.

### Tools nobody has reviewed

`toolFilter` and `approval.perTool` go by name. When a vendor renames `delete_issue` to `DeleteIssue`, a rule for the old name no longer covers it. `reviewedTools` closes that gap: it lists the tools someone has seen, and any tool that isn't on it is new, even if another field names it.

```ts
await connect.admin.saveConnector(
  {
    ...connector, // the whole connector, as you save it
    toolFilter: { block: ["delete_issue"] },
    approval: { default: "never", perTool: { save_issue: "always" } },
    reviewedTools: tools.filter((tool) => tool.usable).map((tool) => tool.name), // from listRemoteTools
    newTools: "ask",
  },
  admin,
);
```

| `newTools` | A new tool |
|---|---|
| `ask` | asks before every call, unless it's marked read-only: then it follows its approval mode, except that `once` becomes `always` |
| `block` | isn't offered, and `token()` refuses a request that names it |
| `allow` | is treated like any other, and `listRemoteTools` still marks it `new` |

- **A save sends the whole connector**, so one that leaves `reviewedTools` out removes the list: teach your settings page the two fields before you use them. `newTools` without a list is refused.
- **Before anyone can list the tools** (a `user` connector nobody has connected), send `reviewedTools: []`: every tool is new.
- **A name open-connect can't use** (`usable: false`: `GET /x`, `bad name`) can't be on the list, so such a tool is always new.
- **`listRemoteTools`** shows a rename: the new names are marked `new`, and the old ones are in `missing`.
- The list doesn't change the connector's `id`: nobody connects again.

`listAvailableConnectors` returns `toolFilter` and `approval` with `newTools` already worked in, so a caller that enforces those two by tool name enforces it too (for OpenAPI by `operationId`, and with rules that name operations so), and `reviewedTools` and `newTools` as they are. `admin.getConnector` returns the admin's own settings.

## Auth modes

Each mode runs the same code as for a connection in code; what differs is where its settings come from.

| Mode | `authMode` | Settings | Notes |
|---|---|---|---|
| `OAUTH2` | `user` or `app` | `clientId`, `clientSecret`, `scopes` | A person connects with a link; an `app` connector's shared credential is connected by an admin as `app:app` |
| `OAUTH2_CC` | `app` only | `clientId`, `clientSecret` (both required) | The client credentials token is the app's (`app:app`), fetched on first use and again when it expires, as in code. Status reads `connected` until the provider refuses |
| `API_KEY`, `BASIC` | `user` or `app` | none | The person (or an admin, for `app`) types the key in open-connect's form. It is [tried before it is stored](#a-typed-key-is-tried-first) |
| `TWO_STEP` (`google-service-account`) | `app` only | `privateKey`, `scopes` (required), `connectionConfig.serviceAccountEmailAddress` (the catalog's own pattern, `…@….iam.gserviceaccount.com`), optional `delegatedAccessEmailAddress` | The token is signed from the key and cached in memory for half its life, per connector. The key is read when the connector loads; an unreadable one makes it ignored with the reason |
| `JWT` (`snowflake-jwt`) | `app` only | `privateKey`, `connectionConfig.subdomain` (the org-account host `myorg-myaccount`, or a legacy locator with the region and cloud Snowflake lists for it, such as `xy12345.us-east-2.aws`; China regions and any other shape refused), `accountIdentifier` (`MYORG-MYACCOUNT`, SQL's `MYORG.MYACCOUNT`, or the same locator form; the JWT uses the locator without its region, [design.md §5](design.md)), `userName` (printable, no spaces); no scopes | The key-pair JWT is signed locally; nothing is fetched |
| `APP` (`github-app`) | `app` only | `appId`, `privateKey`, `permissions`, optional `allRepositories`; no scopes, no client | An admin links an installation with `connect.github.linkInstallation({ connection: slug, principal: APP_PRINCIPAL, installation })` (library only, as for code). The link records the connector's id, so it goes with the connector |
| `OAUTH2` (`slack`) | `user` or `app` | `clientId`, `clientSecret`, `scopes`, `slackTeamId` (required for `user`) | An `app` connector installs the bot (`scope`); a `user` connector asks each person for user scopes (`user_scope`), and every consent must come from `slackTeamId` |
| `TWO_STEP`, `JWT`, `SIGNATURE`, `BILL` (any other catalog entry) | `user` or `app` | `connectionConfig` as the entry asks; no client, no scopes | The person (or an admin, for `app`) types the entry's credential fields in open-connect's form; open-connect makes the token from the catalog's declared request or JWT template and makes it again when it expires ([design.md §4](design.md#credentials-the-catalog-declares-two_step-jwt-signature-bill)) |
| `OAUTH1` | `user` or `app` | `clientId`, `clientSecret` (the consumer key and secret, both required) | A person signs in with a link (OAuth 1.0a). Callers pass `request` to `token()` and get the signed `Authorization` header for that request; the secrets never leave open-connect ([request signing](design.md#request-signing-oauth1-tba)) |
| `TBA` (`netsuite-tba`) | `user` or `app` | `clientId`, `clientSecret` (the integration's consumer pair), `connectionConfig.accountId` | The token id and secret are typed in the form; requests are signed like `OAUTH1` |
| `NONE` | `app` | nothing | No credential: `token()` returns the API base and the catalog's headers |
| `MCP_OAUTH2`, `MCP_OAUTH2_GENERIC` | `user` or `app` | `protocol: "mcp"` | The server's own OAuth, by discovery |
| MCP, `mcpAuth: { type: "key" }` | `user` or `app` | `url`, `mcpAuth.headers`; no client, no scopes | The person (or an admin, for `app`) pastes the key in open-connect's form ([below](#mcp-servers-with-a-key-or-no-sign-in)) |
| MCP, `mcpAuth: { type: "none" }` | `app` | `url` | No credential. The grant check and the audit event stay |

`privateKey` is refused on every other provider, and `appId`, `permissions`, `allRepositories` and `slackTeamId` on every provider but their own.

### MCP servers with a key or no sign-in

Many MCP servers take an API key instead of OAuth, and some take nothing. `mcpAuth` says so:

```ts
// Authorization: Bearer <key>, the default.
await connect.admin.saveConnector(
  { slug: "issues", name: "Issues", protocol: "mcp", url: "https://mcp.example.com/mcp", authMode: "user", mcpAuth: { type: "key" } },
  admin,
);
// The key alone in a header of the server's own, and a second one beside it.
mcpAuth: { type: "key", headers: [{ name: "X-Api-Key" }, { name: "X-App-Key", title: "Application key" }] }
// Another scheme: Authorization: Token <key>.
mcpAuth: { type: "key", headers: [{ name: "Authorization", prefix: "Token " }] }
// A public server.
mcpAuth: { type: "none" }
```

- **Headers.** Up to 5 (our choice). `prefix` goes before the key as written, its space included; a scheme pasted with the key (`Bearer sk_…`) isn't sent twice. Headers that belong to the transport (`host`, `content-type`, `cookie`, `mcp-session-id` and the like) are refused, and so is a key no header can carry.
- **Where the key goes.** To the connector's own `url` and nowhere else. A redirect to another origin isn't followed, and a new `url`, header or prefix gives the connector a new `id`, so stored keys are deleted, never sent to the new place.
- **`token()`** returns the key's `headers` ready to send. `listRemoteTools` and the eve bridge send them too. `listAvailableConnectors` says how a caller must send them, as `sendAs`: `bearer`, `authorization` (another scheme), `headers` or `none`.
- **`none`** hands out an empty token and no headers, after the same grant check, and writes the same audit event.
- **Per person or shared**, as any connector: `authMode: "user"` or `"app"`.
- A catalog entry that is an MCP server with a key (`render-mcp`, `supabase-mcp`) needs no `mcpAuth`: name it as `provider`.
- A catalog MCP entry with `OAUTH2` (Nango's `meta-mcp`, `google-calendar-mcp`, `google-mail-mcp` and `stitch-mcp`) signs in at the provider's own endpoints, not by discovery: name it as `provider` with `clientId`, `clientSecret` and the `scopes` its tools need, required because no server lists them (Meta's client id is a Meta app's id, and `ads_mcp_management` is its minimum scope with `ads_read` or `ads_management`). `url` and `authorizationServer` are refused, so the token goes only to the server the catalog names. Versions before 0.2.2 refuse such a connector, so upgrade every process on a database before saving one. `stitch-mcp` also takes `connectionConfig.project_id`, which `token()` and `listRemoteTools` send as `x-goog-user-project`; eve sends the bearer token alone, so an eve agent's calls go without it.

A process on 0.1.0 doesn't know `mcpAuth` and would try OAuth. Upgrade every process on a database before saving the first such connector.

### A typed key is tried first

A key or login typed in the form (or given to `saveCredentials`) is tried before it is stored:

- **A catalog entry that names a check request** (`proxy.verification`: 18 of open-connect's own entries, 849 of Nango's): that request, with the credential, through the guarded fetch. Entries without one are stored unchecked.
- **An MCP server:** `initialize` and the first page of `tools/list`.
- **Not tried:** a credential that isn't in a header open-connect fills (your own code places it), since the request would go out without it.

The provider's 401 refuses it (`bad_request`): nothing is stored, a working key that was there stays, and the person gets the form again. On a 403 a second request is made with a made-up key: when that one gets a 401 the typed key was known and only lacks a permission, so it is stored; when it gets a 403 too, the typed key is refused. Anything else (no answer within 10 seconds for the whole check, a 404, a 5xx, a redirect to another host) says nothing about the key, so it is stored and reported to `onError`. The answer's body is never read, and the key is in no message.

It proves that the provider knows the key, not that every call will work. A few of Nango's checks are a small search or lookup, which the provider may count against the account's quota. `checkKeys: false` turns it off, for example where the app can't reach the provider.

### Changing a private key

`privateKey` isn't part of the target, like `clientSecret`: a save with a new key keeps the connector's `id`, so credentials and GitHub installation links stay (a link records the connector's `id`, and the installation belongs to the app, which `appId` names). Every connector write reloads the connectors, and a reload drops every signed token minted with a connector's old key (Google service-account and Snowflake tokens are cached in memory per connector), so the next `token()` signs with the new key. A GitHub installation token already handed out, or kept in memory for reuse, stays valid at GitHub until it expires (an hour); a key change doesn't change which installation tokens GitHub accepts, so the cache isn't dropped for it. To cut off the old key at once, revoke it at the provider. A new `appId` moves the connector: its credentials and links go, and the key must be sent again.

## connectionConfig

About a third of the catalogs (about 50 of open-connect's 168 entries, 639 of the 1,802 in the pinned `@nangohq/providers`) build its URLs from `${connectionConfig.*}`: `https://${connectionConfig.subdomain}.zendesk.com/oauth/tokens`. A connector may set those values. The risk is that a database row fills a template that then points a token request, with the client secret in it, somewhere else. So every value is checked for each place it lands before any template is filled, and every filled URL is checked again:

1. **Only keys the provider uses.** The keys the catalog's URL fields (`authorization_url`, `token_url`, `refresh_url`, `revoke_url`, `registration_url`, `mcp_server_url`, `proxy.base_url`) and parameter templates (`authorization_params`, `token_params`, `refresh_params`, `token_headers`, proxy headers) reference, plus the ones a signed provider's code reads. Anything else is refused, naming the keys it does use. A key learned per credential (the catalog marks it `automated`, such as a GitHub installation id, or lists it in `token_response_metadata`) is refused too. A secret key is sealed ([below](#secret-values)), and refused where the catalog also puts it in a URL or the authorization parameters.
2. **Required keys.** Every template the engine fills must have an alternative (` || `) whose keys are all set, as at use. Only the fields used after sign-in may wait for a value learned per credential: `proxy.base_url`, `refresh_url` and `revoke_url` ([below](#values-learned-per-credential)); an authorization, token, registration or MCP server URL that needs one is refused, and so is an API base or refresh URL that needs a value the provider never sends in its token answer. The message names the missing keys and the field, never a value.
3. **Each value, by where it lands.** Printable ASCII always. A key the catalog gives an `enum` takes only a value on that list, wherever it lands (`datadog`'s `us5.datadoghq.com`): the list comes from the package, never from the row. Otherwise, for every place the key is used:
   - **part of a host, with a fixed domain after it** (`https://${…}.zendesk.com`): one DNS label, 1 to 63 of `A-Z a-z 0-9 -` (RFC 1035 §2.3.4, RFC 1123). Dots only where the catalog shows the value as dotted (`format: "hostname"` or `"uri"`, or its `example` is a dotted name, as Zuora's `rest.test`); then a dotted host name of at most 253 characters. The filled host must still end with the fixed domain (rule 4).
   - **the end of a host** (`https://api.${…}/v1`): the value names the domain, so a dotted host name of at most 253 characters and nothing else (no port, path, `@`, `:`, `%`, `/`, `?`, `#`, whitespace or `..`). This is the admin-names-the-host case below.
   - **the whole host** (`https://${…}/oauth/token`): a dotted host name as above, an optional port (1 to 65535) and an optional path of RFC 3986 unreserved characters (`A-Z a-z 0-9 - . _ ~`), no `.` or `..` segment; the same shape the engine allows there for a connection in code (`free.eway-crm.com/31994`, `splunk.example.com:8089`). No scheme, user, `@`, `%`, query, fragment or whitespace.
   - **the start of the URL** (`${…}/oauth/token`): `https://` and then the whole-host shape above.
   - **a path segment**: unreserved characters only, not `.` or `..`. (The template code also percent-encodes it.)
   - **query or text** (a parameter, a header): printable ASCII; the URL filler percent-encodes query values, and control characters (so CR/LF) are refused.
   - The catalog's own rules for the key: `enum`, `pattern` (a pattern JavaScript can't compile refuses the value rather than skipping the check), and `format` `hostname`, `uuid` or `email`.
4. **Each filled URL.** After filling, every URL field above must be https and pass the connector URL rules (no loopback, private, link-local or CGNAT address; `allowHosts` for org connectors only), and its host must end with the fixed part the template puts after the last host placeholder (`.zendesk.com`, `-api.centrastage.net`). A placeholder right after a `:` in the host part is the port, not part of the host: its value must be a number from 1 to 65535, and the suffix is taken from the host placeholder before it (`unipile`'s `https://${subdomain}.unipile.com:${port}` must stay on `.unipile.com`). The fixed part counts only when it holds a registrable domain, two whole labels after the one the value joins (`.zendesk.com`, `-api.centrastage.net`); with less (`https://${domain}.com`, `https://${x}example`) the value names the domain, and the template is treated as a whole-host one (below). Where the catalog lists the provider's domains (`allowed_hosts`: Salesforce, Pipedrive, Zendesk, the Zoho family and a few others), a host taken from a value must also be one of them or under one. With the value rules above the suffix check can't fail; it is the check behind them.
5. **API bases on a named host, against DNS.** The API base (`proxy.base_url`) is handed to callers as `baseUrl`, and the caller fetches it, not open-connect's guarded fetch. So when its host comes from a value, the name is resolved at save and again at every load, and a name that resolves to a loopback, private, link-local or CGNAT address is refused at save and makes the connector ignored at load (`192.168.0.1.nip.io`, `metadata.google.internal`). A name that doesn't resolve is let through: the caller's fetch fails on it, and a passing DNS failure shouldn't switch a connector off until its next write. DNS can change after the check, so callers should still fetch `baseUrl` through their own guard.
6. **At use.** A connector's token, refresh, revoke, introspection and GitHub App calls go through the guarded fetch, like its MCP and OpenAPI calls: https only, the address checked at every DNS answer (pinned, without an injected `fetch`), same-origin redirects only. A host that resolves to an internal address after the save is refused there, before any request reaches it. Connections in code keep the configured fetch: their URLs come from code.

**Where the admin names the host.** When a template's host is all placeholder (`auth0-cc`: `https://${connectionConfig.hostname}/oauth/token`, 426 such uses in the pinned catalog), or a placeholder ends it with no fixed domain after it and no `enum` (`https://api.${connectionConfig.domain}`), there is no fixed suffix to hold the value to: the admin is trusted to name the provider's host, the way they are trusted with a connector's `url`. The value must still be a plain host name, and the URL must pass the address rules at save and at every fetch. An admin who names the wrong host sends that connector's client secret there, as one who pastes the wrong MCP URL would.

**Shared suffixes.** A fixed suffix holds a value to the domain the catalog names, not to one tenant. Some providers' suffixes are shared by every customer of a platform (`.my.site.com` for Salesforce sites, `.amazonaws.com`, `.blob.core.windows.net`): anyone can register a name under them, so "on the provider's domain" there means "on a host any of that platform's customers may run". The admin is trusted to name their own tenant, as with a whole host.

### Secret values

A `connectionConfig` key is a secret when the catalog marks it `secret`; when its name says it is one (password, secret, API key, app key, application key, private key, JWT, or it ends in token); or when the catalog puts it straight into a header or parameter whose name says it carries a credential (`authorization`, a name ending in `-key` or `-token`, or holding `secret`, `auth`, `signature` or `jwt`): Datadog's `applicationKey` goes into `dd-application-key`, Elevio's `jwt` into `authorization: Bearer …`. A credential-named query parameter in a URL counts too.

Secret values are sealed with the keyring as one value per connector, with additional data bound to the connector's `id` and slug and the key id stored with it, as the private key is. They are opened only when the connector loads and filled only where they are used (a header `token()` returns, a token request's parameters). Reads (`listConnectors`, `getConnector`, the save's answer, `listAvailableConnectors`), the audit log and error messages never carry them: reads list `secretConfigKeys`, the names of the secret keys that are set. They aren't part of the target, so a new value keeps the connector's `id`; a target change drops them, like the client secret. `rotate-key` re-seals them. A secret key the catalog also puts in a URL or the authorization parameters is refused: a URL is returned by reads and links, and the authorization URL goes to the browser.

### Values learned per credential

Some providers say where a person's API lives in their token answer: Salesforce's `instance_url`, Pipedrive's `api_domain`, Wrike's `host`, Gong's `api_base_url_for_customer`, Deputy's `endpoint` (which its refresh URL is built from too), the Zoho family's `api_domain`. open-connect stores those `token_response_metadata` values with the credential and fills the API base, the refresh URL and the revoke URL from them at use, for connectors and connections in code alike. The filled URL is checked like one filled from a connector's own values: the value's shape for where it lands, the template's fixed suffix, the catalog's `allowed_hosts`, https, the address rules, and DNS (an internal address is refused). When the credential doesn't hold the value (it was stored before open-connect kept it, or the provider didn't send it), `token()` refuses with `reconsent_required` rather than return a token with no `baseUrl`, and a refresh is refused rather than sent to another URL: `refresh_url` never falls back to `token_url`. A value that fails a check is refused with `provider_error`, naming the key and the rule, never the value. A template with a fixed alternative (Nango's Gong entry, `${connectionConfig.api_base_url_for_customer} || https://api.gong.io`) falls back to it when the credential holds none; open-connect's own Gong entry has none (design §10), so there a credential without the value is refused. A connection in code whose API base or refresh URL needs a value the provider never sends in its token answer, and that its `connectionConfig` doesn't set, is refused at startup.

With these rules, with the Nango fallback on (the default), 1,685 of the 1,822 provider names (open-connect's 168 and Nango's 1,802, 20 of ours not in Nango's) can be added as a connector. The 99 whose key goes only in the query string or the body saved until 0.2.0, and most of their calls went out without the key ([above](#the-model)). Before that rule, and before eight MCP servers were added, it was 1,776: 1,764 of Nango's 1,802 names, 83 more than before the catalog's own token requests ran (`TWO_STEP`, `JWT`, `SIGNATURE`, `BILL`, `OAUTH1`, `TBA`, `NONE`; the previous count was 1,681). With the fallback off, all 168 of open-connect's entries can. Measured by running every name through the save with a value for each key drawn from the catalog's own `enum`, `example` or `pattern` (or a plain value of the shape its position asks for). The other 38: 10 are OAuth entries whose sign-in or token request open-connect doesn't run (`okta-cc`, `zoominfo`, `microsoft-admin`, `microsoft-admin-cert`, `shopline-oauth` and the five `adp` names; design.md §4 says why); 8 use an auth mode or a declared shape open-connect doesn't run (`aws-sigv4`, `github-app-oauth`, `crisp-plugin-install`; `sage-intacct`'s XML body, `sap-success-factors`'s SAML assertion, `shopvox`'s credentials in the query string; `discogs` and `smugmug` sign OAuth 1.0a with `PLAINTEXT`); 14 need a value a connector can't hold or open-connect never learns (listed above: 10 for sign-in, 3 for the API base, and `bullhorn`'s password in its authorization URL); and 6 have a catalog entry that can't work as written (`certn-partner` has no token URL, `blackbaud-basic` and `gerrit` want a scheme inside a host, and `aws`, `bolt-iot` and `telegram` put a value open-connect never fills in their API base). Every one of the 38 resolves from Nango's catalog. As a connection in code (with `connectionConfig` filled the same way and a client where the mode needs one), 1,765 of Nango's names load; the 37 others are the 10 and the 8 above, the 10 sign-in values and 3 API-base values (code can't learn them either), 5 of the 6 broken entries (`certn-partner` loads in code but has no token URL), and `mcp-generic`, which needs its server URL in `overrides`.

Values are fixed per connector: they are part of its identity (a change gives a new `id` and deletes its credentials), and a person can't supply their own at connect time.

## Code wins

A connector whose slug is a connection or tool in code is refused at save, and a row with such a slug (written before the code changed, or straight to the table) is ignored at load and reported through `onError`. The connection in code is used. `open-connect:admin` comes only from grants in code: a connector grants `connector:<slug>` and nothing else, so no row can make anyone an admin. Code never grants or requires a `connector:` capability (above), so neither side can reach into the other.

A row the engine can't use (an unknown provider, a URL the rules refuse, an API base that resolves to an internal address, a client secret, private key or secret value it can't decrypt or read, a personal connector while they are off) is skipped and reported through `onError` as a `config_error`. The rest keep working; the admin list shows it with `active: false` and `problem`. Each connector read also says which catalog its provider resolved from, `providerSource: "open-connect" | "nango"` (design §10); a connector with no provider has none, and with `catalog.nangoFallback` off a Nango-only provider is refused at save.

## How changes reach every process

Each write (save, delete, a key rotation's re-seal) bumps one revision counter (`connector_revision`) in the same transaction, and stamps the row it wrote with that revision as its `version`. Every entry point (`token`, `listTools`, `connectUrl`, the connect routes, `disconnect`, the reads below) first checks it: at most once per `definitionsRefreshMs`, it reads the counter (one small query) and reloads the connectors only when it moved.

- `definitionsRefreshMs` defaults to 5000 (our choice): a change reaches other processes within about five seconds. `0` checks on every call.
- A write through this process's admin API reloads this process at once.
- Until a process has reloaded, which takes up to `definitionsRefreshMs`, it serves the connectors it had. A deleted connector's credentials are gone already (below), so it refuses most calls with `not_connected`; but in that window it can still finish a connect for the deleted connector and use the credential it stores. Once it reloads, such a credential (stamped with an id no connector has) is never used: `token()` deletes it and refuses with `not_connected`, the connection list leaves it out, and a disconnect deletes it without revoking it at a provider. To close the window, lower `definitionsRefreshMs` (`0` checks on every call).

## Security defaults

- **URLs.** A connector's own URLs (`url`, `specUrl`, a catalog MCP entry's server URL) and every catalog URL filled from its `connectionConfig` are checked at save and again at load. The URLs the MCP discovery finds from there (authorization servers, metadata, registration, token endpoints) are checked when they are fetched. Every fetch goes through the guarded fetch: https only, no user name or password in the URL, no loopback, private, link-local or CGNAT address, DNS pinned (design §9). Connectors never get MCP dev mode, which only MCP URLs written in code get, so a stored loopback URL can't turn the guard off. The only exception is the engine's `allowHosts` option (default empty), for tests and self-hosted internal servers, and it applies to org connectors only: a personal connector never gets it, at save, at load or at fetch time, so a person can't point their own connector at an internal host the operator allowed for an org one. For `openapi`, the OAuth endpoints are the catalog's own templates, filled only with checked `connectionConfig` values ([above](#connectionconfig)), and every provider call a connector makes (code exchange, refresh, client credentials, revoke, the Google service-account grant, GitHub App calls) goes through the guarded fetch.
- **Personal connectors are off** unless the engine sets `allowUserConnectors: true`. When on, a person may create, change and delete their own (owner must be themselves, `authMode` must be `user`, `allowedGroups` must be empty) without being an admin, up to `maxUserConnectorsPerOwner` of them (default 20, our choice: room for the services one person uses, while one person can't fill the table every process loads). One more is refused `not_granted`.
- **Writes are checked against what they read.** A save or delete decides who may make it from the row it read, then writes only while the row is still that one: a create only while the slug is still free, a change or delete only while the row's `version` is the one read. Otherwise it is refused with `conflict` and nothing is written, so a person's create can't overwrite an admin's that landed meanwhile, and a stale read never decides which secret is kept.
- **Admins.** Every other write needs the actor to hold `open-connect:admin` through a grant in code.
- **Every write is audited** (`connector_save`, `connector_delete`) with the actor and the service caller, allowed or refused with its code. The client secret, the private key and secret `connectionConfig` values are never in an audit event, an error message, a read or a log line; tests check this.
- **Credentials don't outlive their connector.** Each connector has a random `id`, new whenever it is created or its target changes (protocol, provider, url, authMode, clientId, authorizationServer, owner, connectionConfig other than its secret values, appId, slackTeamId). Credentials and connect links record it, and one recorded for another id is refused: a credential is deleted on use and refused with `not_connected` (the connectors are read again first, so one made for a connector this process hasn't loaded yet is kept, and the call refused `unavailable`), and a link with `flow_error`. Deleting a connector also deletes every principal's credential for it (revoking at the provider first where the catalog names a revoke URL) and its MCP client registrations. Repointing one deletes them too, without revoking: by then the connector names the new target, not the one the tokens came from.

## What open-connect enforces, and what the caller must

open-connect hands out tokens; it never runs a tool and never sees a channel. So:

| Rule | Who enforces it |
|---|---|
| Who may use the connector (`allowedGroups`, owner) | open-connect: the grant check in `token()` |
| Scopes | open-connect: the scope check |
| `toolFilter` | open-connect refuses the token (`not_granted`) when the request's `remoteTool` is blocked or not allowed (or new, with `newTools: "block"`), or when the connector has a filter and the request names no `remoteTool`. A `remoteTool` must be a tool name (1 to 128 letters, digits, `_`, `-` or `.`), and the token's audit event records it. The token still reaches the whole server, so the caller must also keep the model to the tools it asked for. One exception, in the library only: a request with `toolFilterEnforced: true` and no `remoteTool` isn't refused for naming none, since the caller says it gave the filter to its runtime itself. The eve bridge sets it, because eve's token callback is told no tool name; the service and the client never send it |
| `approval`, `newTools: "ask"` | the caller: ask the person before running the tool. Read it with `connectorPolicy` or `listRemoteTools` |
| `dmOnly` | the caller: run the connector only in a direct message. Read it with `connectorPolicy` |
| `identity` | open-connect, at the OAuth callback, before the credential is stored |
| `exactScopes` | open-connect, at the callback and at every refresh |

## Library API

```ts
const connect = openConnect({
  storage: postgresStorage(pool),
  encryptionKeys,
  baseUrl: "https://app.example.com/connect",
  connections: {},
  grants: { "open-connect:admin": ["group:platform"] },
  groups: (principal) => lookUpGroups(principal),
  allowUserConnectors: false, // the default
  maxUserConnectorsPerOwner: 20, // the default
  definitionsRefreshMs: 5000, // the default
});

// Admin. Writes throw Refusal("not_granted") without open-connect:admin, OpenConnectError("bad_request")
// naming the field (never its value), or OpenConnectError("conflict") for a stale expectedRevision or a
// connector another write changed since this one read it.
const { revision, connectors } = await connect.admin.listConnectors();
await connect.admin.getConnector("notes"); // ConnectorInfo | null
await connect.admin.saveConnector(
  { slug: "notes", name: "Notes", protocol: "mcp", url: "https://mcp.notes.example/mcp", authMode: "user", allowedGroups: ["support"] },
  { type: "user", id: "admin-1" },
  { expectedRevision: revision, caller: "web" },
); // { revision, connector }
await connect.admin.deleteConnector("notes", { type: "user", id: "admin-1" }); // { deleted, credentialsDeleted }
await connect.admin.isAdmin({ type: "user", id: "admin-1" });
// What an MCP server's sign-in needs, before saving a connector. Stores nothing.
await connect.admin.probeMcp("https://mcp.notes.example/mcp", { actor: { type: "user", id: "admin-1" } }); // McpProbe

// A person's side.
await connect.listAvailableConnectors({ type: "user", id: "alice" });
// [{ slug, name, description?, protocol, authMode, status: "connected" | "not_connected" | "reconsent_required",
//    canConnect, id, ownerScope, url?, specUrl?, baseUrl?, toolFilter?, approval, reviewedTools?, newTools?, dmOnly,
//    credential?: { scopes, connectedAt, refreshedAt, expiresAt } }]
await connect.listRemoteTools("notes", alice); // { slug, protocol, tools: [{ name, title?, description?, annotations?, eveName?, usable, allowed, approval, new? }], missing, truncated, skipped }
await connect.connectUrl({ connection: "notes", principal: alice }); // the usual connect link; not_granted unless alice may use it
await connect.connections.revoke("notes", alice); // the usual disconnect

// Each tool call.
await connect.token({ connection: "notes", principal: alice, tool: "notes", remoteTool: "search_notes" });
await connect.connectorPolicy("notes", alice, { name: "search_notes", readOnly: true }); // { approval, dmOnly, allowed }
// approval is "always", "once" or "never": mode "writes" is settled by readOnly (the tool is marked read-only). Left out, it may write.
// connectorPolicy refuses not_granted unless alice may use "notes", the same answer as for no such connector.
```

`status` is the principal's own credential for a `user` connector, the shared one for an `app` connector; `reconsent_required` covers a credential that lacks a scope, was revoked, or can't be refreshed. `credential` never holds a token. `canConnect` is false for an `app` connector: an admin connects the shared credential with `connectUrl({ principal: APP_PRINCIPAL })`. The library's settings route (`GET /connect/connections`, with `authenticate`) lists the connectors the signed-in person may use beside the connections in code.

## Probe an MCP server

`connect.admin.probeMcp(url, { actor, ownerScope?, caller? })` tells an admin filling in a connector what the server's sign-in needs, using the same discovery connect uses (`packages/core/src/mcp.ts`), and stores nothing:

1. An unauthenticated MCP `initialize` POST. A 2xx answer alone doesn't mean no auth, since some servers answer the handshake openly and challenge the calls after it: the probe then tries `tools/list` and looks for the metadata of step 2, and says no auth only when the tools were listed and no metadata names a sign-in. A 401's `WWW-Authenticate: Bearer resource_metadata="…"` names the protected-resource metadata (RFC 9728). Connect makes the same request and follows the same hint. RFC 9728 §5 lets the hint name any origin, so open-connect doesn't require the MCP server's: the hinted URL must pass the same rules as every URL discovery fetches (https, a public address or `allowHosts`), and the metadata's `resource` must still cover the MCP server URL.
2. That metadata, else `/.well-known/oauth-protected-resource` with the server's path inserted, else at the root.
3. The first authorization server's metadata: RFC 8414 `/.well-known/oauth-authorization-server` and OpenID `/.well-known/openid-configuration`, with the path-insertion rules the MCP SDK applies. Its issuer must match, as at connect.

The answer (`McpProbe`): `authRequired`, `status`, `resource`, `authorizationServers` (connect uses the first; the probe checks only that one), `issuer`, `dynamicRegistration` (a `registration_endpoint`), `clientIdMetadataDocuments` (`client_id_metadata_document_supported`), `scopesSupported`, `problem` (why discovery stopped, as connect would refuse it; never a URL or a secret) and `suggestion`:

| `suggestion.kind` | Means |
|---|---|
| `dcr` | Leave `clientId`, `clientSecret` and `authorizationServer` out: open-connect registers a client on the first connect |
| `pre_registered` | No registration endpoint: register an OAuth client with the provider (the message gives the callback URL), then set `clientId`, `clientSecret` and `authorizationServer` to the issuer |
| `key` | The server refuses a call with no credential and publishes no OAuth metadata: it probably takes a key. Save it with `mcpAuth: { type: "key" }` and the header its docs name |
| `no_auth` | The server listed its tools without auth: save it with `mcpAuth: { type: "none" }` and `authMode: "app"` |
| `unsupported` | Discovery failed; `problem` says where |

A server that only takes client ID metadata documents gets `pre_registered`: a connector can't set `clientMetadataUrl` (it is for connections in code), so the message says so.

Who may probe: an admin; with `allowUserConnectors`, anyone, under a personal connector's rules (no `allowHosts`). `ownerScope: "user"` makes an admin probe under those rules too. Every fetch goes through the guarded fetch, with the same timeout (`PROVIDER_TIMEOUT_MS`), the same size cap (`MCP_MAX_BYTES`) and same-origin redirects only as discovery at connect. A URL the rules refuse is `bad_request`; a refusal `not_granted`. Each probe is audited as `connector_probe` (actor, caller, decision, and the URL's host once the actor may probe; never the path or query, which could hold something pasted by mistake). There is no rate limit on probes: each one makes a few requests to the URL's host, so an admin UI that exposes it to people (`allowUserConnectors`) should limit how often they can call it.

## List a connector's remote tools

`connect.listRemoteTools(slug, principal, { caller?, refusalLinks? })` lists what the connector's server offers, for anyone who may use the connector (the same grant and scope checks as `token()`, and `not_granted` for one they may not use, the same answer as for no connector of that name). It is audited as `list_remote_tools`.

- **MCP:** open-connect gets the principal's (or, for an `app` connector, the shared) token through the normal token path, then speaks MCP over streamable HTTP itself: `initialize`, `notifications/initialized`, then `tools/list`, following `nextCursor` for at most `MCP_TOOLS_MAX_PAGES` (10, our choice) pages, then a best-effort `DELETE` of the session. Each answer may be JSON or an SSE stream, and is capped at `MCP_TOOLS_MAX_BYTES` (2 MiB after decompression, our choice). `truncated` says the server kept paging; a repeated cursor stops it too. eve 1.9.0 reads up to 100 pages and fails the connection past that, so a listing marked `truncated` may leave out tools eve offers; a filter can still name them. The token never leaves open-connect: an error names an HTTP status or a JSON-RPC error code, never the server's message, which could echo the request.
- **OpenAPI:** open-connect fetches `specUrl` through the guarded fetch with no credential, at most `OPENAPI_MAX_BYTES` (16 MiB, our choice). JSON only: a spec that isn't JSON (YAML, say) is refused with `provider_error`, because open-connect has no YAML parser and won't add one for this. Each operation is listed by `operationId`, else `METHOD /path`, with its `summary`, `method`, `path`, `readOnly` (GET or HEAD) and `eveName`, what eve calls its tool.

Each tool says `usable` (its name is a tool name, so a filter and `token()` can name it; `GET /x` and `bad name` aren't), `allowed` (usable, and the tool filter and `newTools` let it through), `approval` (`always`, `once` or `never`, with `writes` settled by the tool's own marking) and `new: true` (the connector has `reviewedTools` and this isn't on it). These are the answers `connectorPolicy` gives and the eve bridge enforces. Three exceptions. A setting under eve's name for an operation counts in full here and in eve, but `token()` and `connectorPolicy` are told only the `operationId`, so there it can only make things stricter: an `allow` list for them needs the `operationId`. A tool with no usable name is never `allowed` here, but the bridge goes by its settings all the same. For OpenAPI the bridge can be stricter where eve gives one operation another's name, and goes by eve's names alone when the spec isn't JSON ([eve.md](eve.md#approval-and-eves-openapi-names)). They decide only what is reported here: listing shows every tool.

`missing` lists the names in `toolFilter`, `approval.perTool` and `reviewedTools` that the server doesn't list, so a health check or a settings page can show a rename. It is empty when the list is `truncated`, since a tool may be on a page that wasn't read. For OpenAPI, a name eve gives an operation counts as listed too.

MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are the server's hints, not guarantees. Entries open-connect can't list are counted in `skipped`: an MCP tool with no name, an operation that isn't an object, and an OpenAPI path item that is a `$ref` (not followed; eve 1.9.0 doesn't follow it either, so it offers no tool for it).

## Tool sources

A catalog entry says how to sign in to a provider, not what an agent can call there. open-connect keeps an index of the tool sources it knows for each catalog provider, so an admin adding a connector is offered real ones: MCP servers and OpenAPI specs. Nothing is picked or saved for the admin.

### Where the index comes from

`packages/core/src/providers/tool-sources.data.ts` (about 370 KB; 1,037 records for 472 providers) is generated by `pnpm tool-sources` (`scripts/tool-sources.ts`) and committed. It holds URLs and metadata only, never a spec or a server's tools. Its `TOOL_SOURCES_SNAPSHOT` records when it was built and from which inputs:

| Source | What it gives | License |
|---|---|---|
| The catalogs' own MCP entries: `mcp_server_url`, or `proxy.base_url` joined with `mcp_endpoint` as most of Nango's write it, the same URL a connector calls (fixed URLs only) | `source: "catalog"`, with the entry whose sign-in a connector reuses | open-connect's catalog is MIT; Nango's entries are Elastic License 2.0 and are only read, as the catalog already does |
| The official MCP registry, `GET https://registry.modelcontextprotocol.io/v0.1/servers?version=latest`, read page by page in sequence | `source: "mcp-registry"`: registry name, version, URL, transport, required header names | Registry data is dedicated to the public domain under CC0 1.0 ([registry terms of service](https://modelcontextprotocol.io/registry/terms-of-service), §10). The registry's code is Apache-2.0/MIT. Each server is its publisher's own |
| [APIs.guru's openapi-directory](https://github.com/APIs-guru/openapi-directory), its `gh-pages` branch pinned to a commit | `source: "apis-guru"`: a JSON spec URL on `raw.githubusercontent.com` pinned to that commit, the API's name and version, the matched host, the spec's size, its origin, and its own license and terms page where it states them | The directory's `LICENSE` is CC0 1.0, and its README says definitions contributed by their authors are CC0 while those taken from public sources are used under fair use. So each spec stays under its provider's terms: read them before reusing a spec |

Nango's integration templates are not used: they are runtime scripts under the Elastic License, not tool schemas.

The script also reads the [public suffix list](https://github.com/publicsuffix/list) (private section included) at a pinned commit, so that every name under a shared suffix such as `googleapis.com` or `herokuapp.com` counts as its own domain. `TOOL_SOURCES_CACHE=<dir>` keeps the downloads between runs. There is no refresh at runtime: the index changes when someone runs `pnpm tool-sources` and commits the result. The registry's own guidance for aggregators is to read it regularly but not often and keep a copy, which is what the snapshot is.

### Matching rules

The rules are in `packages/core/src/providers/tool-source-match.ts`. They are conservative: a source that isn't clearly the provider's own is left out.

- **Where a provider lives.** The fixed hosts of its `proxy.base_url` (an `mcp_endpoint` is a path on it) and `mcp_server_url`, the registrable domains of those and of its `allowed_hosts`, and, only when the domain is named after the provider, the domains of its authorization and token URLs (`hubspot.com` for HubSpot, whose API is on `hubapi.com`; not `auth0.com` for a provider that signs in through Auth0). A templated subdomain (`${tenant}.zendesk.com`) gives its domain; a host that is all template gives nothing.
- **MCP registry servers.** Only active servers with a fixed `https` streamable-HTTP or SSE remote. Package-only servers (stdio, run from npm or PyPI beside the agent) are skipped, since open-connect connects to remote servers only; so are URLs with `{variables}` and URLs whose query carries a credential (`?api_key=`, `?token=` and the like). A server matches when its URL is on the provider's host or domain and its **publisher is the provider**: a reverse-DNS namespace the registry verified by DNS or HTTP on the provider's domain (`com.notion/...`), or an `io.github.<account>` namespace whose account is named after the provider (`getsentry`, `zoom`). So a server called `notion-mcp` on someone else's host belongs to no provider. A server in the provider's own namespace on another host is kept as `publisher`.
- **Customer subdomains.** The registry verifies a namespace like `com.zendesk.acme` on `acme.zendesk.com`, which a customer controls. So on a domain whose catalog URLs put a tenant in the subdomain (`${subdomain}.zendesk.com`), only the domain's own namespace (`com.zendesk`) counts by domain; a deeper namespace counts only for one of the provider's fixed hosts (`com.zendesk.mcp` on `mcp.zendesk.com`), and an `io.github` account never counts on a customer's subdomain.
- **Shared hosts.** An `io.github` account counts only on a host where every registry publisher is named after the provider. A platform that hosts many publishers' servers on one host (`mcp.apify.com` lists hundreds) gives its servers only to its own reverse-DNS namespace (`com.apify`), never to a GitHub account that merely looks like the brand.
- **OpenAPI specs.** A spec matches by the host its `servers` (or Swagger 2's `host`) name: the provider's API host (`host`), or a host under its domain (`domain`). Only the start of each spec is read to find them.
- **Shared domains.** When providers of different products share a domain (Google's APIs, Atlassian's Jira and Confluence), a source goes only to the products whose name words it has (the Drive spec to `google-drive`). An MCP server that names no product serves the whole brand: the brand's own entry keeps its match, and each product on that API domain gets it as `brand` (Atlassian's server for `jira`). An OpenAPI spec that names no product goes nowhere unless its host serves one API.

Each record says how it matched (`match`: `host`, `domain`, `publisher` or `brand`) and, for MCP, whether its URL is on the provider's own domain (`ownDomain`).

### Ranking and problems

`engine.toolSources(provider)` returns the candidates best first: usable before unusable, then an MCP server on the provider's own domain (a catalog entry before a registry one), one its publisher owns elsewhere, an OpenAPI spec on its API host, then on its domain, then a brand-wide MCP server. A provider whose own entry is an MCP server gets its own URL first and no OpenAPI specs (it signs in to the server, not to an API). A candidate carries `problem` when open-connect can't use it as is:

- an SSE-only server (open-connect speaks streamable HTTP only);
- a server whose registry entry requires headers a connector can't send (a server that only wants a key in headers is usable: its `connector` carries the `mcpAuth` for them);
- a provider whose catalog entry puts its key only in the query string or the body;
- a spec over `OPENAPI_MAX_BYTES` (the Microsoft Graph specs);
- a spec whose host isn't a fixed host of the provider's `proxy.base_url` (Twilio's per-product hosts, GitHub Enterprise specs), since the connector would call the base URL, not the spec's host; a templated base (`${subdomain}.zendesk.com`) is taken as is;
- a spec for a provider with no `proxy.base_url`, or whose auth mode an `openapi` connector can't sign in with (`CUSTOM`, `AWS_SIGV4`, `INSTALL_PLUGIN`, and `APP` outside `github-app`), with the same message a save would give.

Each candidate carries `connector`, the fields it fills in a save (`{ protocol: "mcp", url }`, `{ protocol: "mcp", provider }` for a catalog MCP entry, or `{ protocol: "openapi", provider, specUrl }`), and `license`, a note on whose data it is. A catalog MCP entry the running catalog lacks (Nango's fallback off) is left out, since a save would refuse it.

A registry suggestion's `{ protocol: "mcp", url }` names no catalog provider, so the connector signs in through the server's own OAuth discovery (RFC 9728, bound to that URL) and never carries the catalog provider's token; a save refuses an `mcp` connector whose `provider` isn't a catalog MCP entry. So a wrong match would offer the admin a third party's server to sign in to, not send it an existing token. Show the URL and how it matched before the admin saves it.

### API

| Library | Service route | Client |
|---|---|---|
| `connect.admin.listProviders()`: every catalog provider with `displayName`, `authMode`, `source` and `tools` (`{ mcp, openapi, best? }`: counts, and the best candidate's kind and source) | `GET /v1/providers?actor=` | `providers.list(actor)` |
| `connect.admin.toolSources(provider)`: `{ provider, source, toolSources, snapshot }`, or null for a provider the catalog lacks | `GET /v1/providers/:name/tool-sources?actor=`; 404 `{ error: "provider_not_found" }` | `providers.toolSources(name, actor)` (null for that 404) |

Both routes need `manageConnectors` on the caller and an actor holding `open-connect:admin`, like the other admin reads; a refusal is `403 not_granted` and audited (`provider_list`, `provider_tool_sources`). They read the committed index and fetch nothing.

### How an admin UI uses it

1. Show the provider list with `tools`, so an admin sees which providers have tools and from where.
2. When the admin picks a provider, call `providers.toolSources(name, actor)` and show the candidates in order, each with its URL, how it matched, its `problem` if any, and its license note. Don't pre-select one silently; the first usable candidate can be highlighted as the suggestion.
3. Merge the chosen candidate's `connector` into the connector being saved, with the rest of its fields (slug, auth mode, groups, client).
4. For MCP, call `connectors.probe(url, actor)` before saving, as for a pasted URL. After saving, call `connectors.tools(slug, principal)` to preview the tools and set a filter.

A candidate is checked like any URL an admin types: the save, the probe and the tool listing apply the same URL rules, guarded fetch and size limits. A spec URL on `raw.githubusercontent.com` is a public https host, so it passes them. An `openapi` connector's API base is always the provider's catalog `proxy.base_url`, never the spec's `servers` or `host`, so a spec can't send a token anywhere else: `listAvailableConnectors` returns that `baseUrl`, and the eve bridge refuses an `openapi` connector without one.

### Coverage

From the snapshot of 29 December 2026. A provider is counted under a kind when it has at least one candidate of that kind; "usable" means at least one candidate without a `problem`.

| Provider names | MCP | OpenAPI | Either | Neither | Usable |
|---|---|---|---|---|---|
| Nango's catalog (1,802) | 368 | 134 | 454 | 1,348 | 437 |
| All names the catalog resolves (1,822: Nango's plus 20 only in open-connect's) | 386 | 134 | 472 | 1,350 | 455 |
| open-connect's own catalog (168) | 88 | 50 | 114 | 54 | 113 |

75 of the 168 owned providers have a usable MCP server on their own domain, not counting one for their whole brand.

Owned providers with neither: aircall, ashby, bamboohr, bamboohr-basic, brex-api-key, calendly, clickhouse, clickup, cloudflare-mcp, coda, confluence-basic, discord, freshdesk, front, gong-oauth, google-cloud-storage, google-meet, google-search-console, google-service-account, greenhouse-harvest, growthbook, gusto, harvest, helpscout-mailbox, klaviyo-oauth, lever, lever-basic, linkedin, mailchimp, mcp-generic, mercury-api-key, mixpanel, okta, one-drive-personal, outreach, pipedrive, quickbooks, salesloft, sentry, shopify, shortcut, smartsheet, snowflake, snowflake-jwt, squareup-sandbox, supabase, sybill, tableau, trello, zendesk, zoho, zoho-books, zoho-crm, zoho-desk.

- `cloudflare-mcp`, `mcp-generic`, `google-service-account` and `snowflake-jwt` are sign-in entries with no API of their own to describe.
- Some have an MCP server that the rules can't take as a fixed, official URL. `supabase-mcp`'s URL is templated, as Nango's `braze-mcp` and `docusign-mcp` are. `sentry-mcp` (`mcp.sentry.dev`) is its own provider, not `sentry`'s. An admin can still pick the `*-mcp` catalog entry as the connector's `provider`.
- For most of the others, neither source lists an official remote server or a JSON spec on their API host. Their admins still paste a URL.

## Identity check at connect time

A connector's `identity`, or a connection's in code (`connections.drive.identity`), says which account may be connected:

- `emailDomains: ["acme.com"]`: the account's email must be at one of these domains.
- `hostedDomains: ["acme.com"]`: the account must be in one of these Google Workspace organizations (the ID token's `hd`). This is separate from `emailDomains` on purpose: Google says not to rely on the email's domain to identify Workspace users and to check `hd` instead (https://developers.google.com/identity/openid-connect/openid-connect).
- `matchEmail: true`: the account's email must equal, ignoring case, what the new engine option `emailOf(principal)` returns for the person connecting (a host maps a Slack user to their email, say).

Every list is non-empty and lower case, and at least one rule must be set. Any email rule also needs `email_verified === true`.

How it is checked: at the OAuth callback, after the code exchange and before anything is stored, open-connect reads `email`, `email_verified` and `hd` from the ID token in the token response, which it got straight from Google's token endpoint over TLS (OpenID Connect Core 3.1.3.7 lets a client skip the signature check then). When `identity` is set, connect asks for the `email` scope as well as `openid` (Google sends `email` and `email_verified` only with it); the consent screen shows it.

**Only Google OAuth providers.** Neither catalog names a userinfo endpoint for any provider and no OpenID sign-in for Slack or Microsoft, so open-connect has no identity source for anything else. Setting `identity` on another provider is refused (`config_error` at startup for code, `bad_request` at save for a connector) rather than silently skipped. So are:

- `identity` on a connection whose token URL isn't exactly Google's `https://oauth2.googleapis.com/token` (an `overrides.token_url`, or the two catalog Google entries that name another endpoint): the ID token is trusted only because it came straight from Google.
- `matchEmail` without `emailOf`.
- `matchEmail` on a shared credential: a connector with `authMode: "app"`, or a connection in code that a `bot` or `app` tool uses. No one person's email applies to it; use `emailDomains` or `hostedDomains`.

On a mismatch, an unverified email, no ID token, or `emailOf` returning null: nothing is stored; the just-issued token is revoked where the catalog names a revoke URL (Google's entries don't, and open-connect doesn't add one: revoking a Google token can withdraw the whole grant other connections with the same client rely on); a `connect` event is audited as refused with code `identity_mismatch`; the person sees a plain failure page that says which rule failed but not the email. An `emailOf` that throws refuses with `unavailable`.

**`verifyConnect`** (engine option) runs after the built-in checks with `{ connection, principal, provider, scopes, identity }` (the verified claims: `subject`, `email?`, `emailVerified?`, `hostedDomain?`; never a token). It must return exactly `true` to allow; `{ refuse: "message" }` refuses with that message (up to 500 characters, no control characters, else a generic one) and the code `connect_refused`; a throw refuses with `unavailable`. It runs at OAuth and MCP callbacks, not for API keys entered in the form. The service accepts `emailOf` and `verifyConnect` from a host that embeds it in code.

## Exact scopes

Google's catalog entries send `include_granted_scopes=true`, so a new token also carries every scope the person granted the same OAuth client before. Google: "the new access token will also cover any scopes to which the user previously granted the application access" and "the combined authorization includes all scopes that the user granted to the API project" (https://developers.google.com/identity/protocols/oauth2/web-server). That page doesn't say what a token carries when the parameter is left out.

`exactScopes: true` (on a connector, or a connection in code) does two things:

- **Leaves `include_granted_scopes` out** of Google's authorization URL.
- **Checks what was granted.** At the callback and at every refresh, the token response's `scope` (Google: "the scopes of access granted by the access_token"; the same page says apps must check which scopes were granted) must be a subset of what the connection asked for, plus `openid`, `email`, `profile` and the `userinfo.email` / `userinfo.profile` URLs that sign-in adds. Those two URLs are allowed on the assumption that they are aliases of `email` and `profile`; that is our reading, not something we confirmed in Google's docs. A response with no `scope` counts as the scopes asked for (RFC 6749 §5.1). At the callback an extra scope means nothing is stored, the token is revoked where the catalog names a revoke URL, and `connect` is audited refused with `unexpected_scopes`. At a refresh the credential is marked revoked, the refresh is audited refused with `unexpected_scopes`, and the call is refused with `reconsent_required` and a connect link.

An MCP connector with `exactScopes` must name `scopes`: with none, connect asks for whatever the server lists, so there is nothing of the admin's to compare with, and the save is refused.

What it guarantees: open-connect never stores or hands out a token whose reported scopes go beyond what this connection asked for. What it can't do: stop Google from combining grants, so if another connection or app shares the OAuth client and was granted more, this connection's tokens may come back with those scopes and be refused every time. The fix is a separate OAuth client for this connection. It also trusts the `scope` the provider reports.

## What each UI calls

| Need | Library | Service route | Client |
|---|---|---|---|
| **Admin UI** | | | |
| List, read, save, delete connectors | `admin.listConnectors`, `getConnector`, `saveConnector`, `deleteConnector` | `GET`, `GET /:slug`, `PUT /:slug`, `DELETE /:slug` under `/v1/connectors` | `connectors.list`, `.get`, `.save`, `.delete` |
| Providers, and the tool sources known for each ([above](#tool-sources)) | `admin.listProviders()`, `admin.toolSources(provider)` | `GET /v1/providers`, `GET /v1/providers/:name/tool-sources` | `providers.list(actor)`, `providers.toolSources(name, actor)` |
| Probe an MCP URL before saving | `admin.probeMcp(url, { actor })` | `POST /v1/connectors/probe` | `connectors.probe(url, actor)` |
| Preview a connector's tools to set the filter and `reviewedTools`, and see renames | `listRemoteTools(slug, principal)` (an admin who may use it) | `POST /v1/connectors/:slug/tools` | `connectors.tools(slug, principal)` |
| Connect a shared (`app`) connector | `connectUrl({ connection, principal: APP_PRINCIPAL })` | `POST /v1/connect-url` | `connectUrl` |
| **User settings UI** | | | |
| My connectors, status, policy | `listAvailableConnectors(principal)` | `POST /v1/connectors/available` | `connectors.available(principal)` |
| Connect or reconnect | `connectUrl({ connection: slug, principal })` | `POST /v1/connect-url` | `connectUrl` |
| Disconnect (this person only) | `connections.revoke(slug, principal)` | `DELETE /v1/connections/:slug?principal=` | `connections.revoke(slug, principal)` |
| Make my own connector | `admin.probeMcp` then `admin.saveConnector` with `ownerScope: "user"` | as the admin rows | as the admin rows |
| **eve bridge** | | | |
| Connectors for this caller, as eve connections | `connectors: true` in the eve mount, or `connectorConnections(connect, ctx)` from `@dholliday3/open-connect-eve/runtime` ([eve.md](eve.md#self-serve-connectors)) | in-process only | |
| Policy helpers | `approvalFor`, `allowedIn`, `toolFilterFor`, `connectorConnection` | | |

Connect links are made when asked for, not in the listing, so listing creates no flow rows.

## Service API

| Endpoint | Caller flag | Body or query | Answer |
|---|---|---|---|
| `GET /v1/connectors` | `manageConnectors` | `?actor=user:admin-1` (an admin) | `{ revision, connectors }` |
| `GET /v1/connectors/:slug` | `manageConnectors` | `?actor=` (an admin, or the personal connector's owner) | `{ connector }`; 404 `{ error: "connector_not_found" }` for an admin; 403 for anyone else, whatever the slug |
| `PUT /v1/connectors/:slug` | `manageConnectors` | `{ actor, connector, expectedRevision? }`; `connector.slug` must be the path's | `{ revision, connector }`; 409 `{ error: "conflict" }` for a stale revision |
| `DELETE /v1/connectors/:slug` | `manageConnectors` | `?actor=` | `{ deleted, credentialsDeleted }` |
| `GET /v1/providers` | `manageConnectors` | `?actor=` (an admin) | `{ snapshot, providers }` ([tool sources](#tool-sources)) |
| `GET /v1/providers/:name/tool-sources` | `manageConnectors` | `?actor=` (an admin) | `{ provider, source, toolSources, snapshot }`; 404 `{ error: "provider_not_found" }` |
| `POST /v1/connectors/available` | `connectors` | `{ principal }` | `{ connectors }` |
| `GET /v1/connectors/:slug/policy` | `connectors` | `?principal=user:alice&remoteTool=search&readOnly=true` (`readOnly` only with `remoteTool`; default false) | `{ approval, dmOnly, allowed }`; 403 `not_granted` unless the principal may use the connector, whether or not it exists |
| `POST /v1/connectors/probe` | `manageConnectors` | `{ actor, url, ownerScope? }` | `McpProbe`; 403 `not_granted` unless the actor is an admin, or may make a personal connector |
| `POST /v1/connectors/:slug/tools` | `connectors` | `{ principal }` | `RemoteToolList`; 403 `not_granted` unless the principal may use the connector, whether or not it exists; 409 `not_connected` before they connect, with a connect link only for a `refusalLinks` caller (audited as `connect_url`, as for `/v1/token`) |
| `DELETE /v1/connections/:slug` | `connectors` | `?principal=` | `{ deleted, revokedAtProvider }`: one person's disconnect |
| `POST /v1/token` | | `remoteTool?` added | |

Caller config:

```json
{
  "callers": {
    "web": { "tokenSha256": "…", "connections": [], "connectors": true, "manageConnectors": true },
    "bot": { "tokenSha256": "…", "connections": ["linear"], "connectors": true }
  },
  "grants": { "open-connect:admin": ["group:platform"] },
  "allowUserConnectors": false,
  "maxUserConnectorsPerOwner": 20,
  "definitionsRefreshMs": 5000,
  "allowHosts": []
}
```

- `connectors: true` lets the caller use every connector the way it uses its `connections`: tokens, links, the tool list, the connection list and revokes. `connections` may then be empty.
- `manageConnectors: true` lets the caller call the admin routes. The service has no session for the person, so it trusts the caller to name the actor truthfully; the actor still needs `open-connect:admin` from the config (or owns the personal connector). Give it only to a caller that authenticates its users, like your web UI's backend.
- A refused call is `403 not_granted` and audited with the caller.
- `PUT /v1/connectors/:slug` has its own body bound, the largest connector `CONNECTOR_LIMITS` allows with its actor and a revision: 1,077,705 bytes. Every other `/v1` route keeps the smaller bound (design §7).

The client mirrors these: `client.connectors.list(actor)`, `.get(slug, actor)` (null only for the route's own `connector_not_found` 404: another 404, such as an older server's, is `unavailable`), `.save(connector, actor, { expectedRevision? })`, `.delete(slug, actor)`, `.available(principal)`, `.policy(slug, principal, { name, readOnly? }?)`, `.probe(url, actor, { ownerScope? })`, `.tools(slug, principal)`, `client.providers.list(actor)`, `.toolSources(name, actor)` (null only for the route's own `provider_not_found` 404), and `client.token({ …, remoteTool })`. A 409 conflict comes back as `OpenConnectError("conflict")`.

## Storage

`Storage` gains `listDefinitions`, `getDefinition`, `saveDefinition(row, { expectedRevision?, expectedVersion?, ownerLimit? })` (returns `{ revision }` or `{ refused: "conflict" | "owner_limit" }`), `deleteDefinition(slug, { expectedVersion? })`, `definitionsRevision` and `swapDefinitionSecret`; a storage without the connector tables throws `DefinitionsMissingError` from them. A custom `Storage` must implement them; `@dholliday3/open-connect-storage-conformance` tests them. In Postgres, `connector_definitions` holds the slug, the id, the version, the connector as jsonb, the sealed client secret, private key and secret `connectionConfig` values with their key ids, and the times; `connector_revision` holds one row. Each write is one short transaction that first locks the revision row, so writes run one at a time and each check (revision, version, owner count) sees every write before it; a transaction-mode pooler keeps a transaction on one connection. `migrate` closes both tables like the others. `rotate-key` re-seals client secrets, private keys and secret values too.

**Upgrading:** run `migrate` before starting the new version. Migration 5 (`connector_sealed_fields`) adds a connector's sealed private key and sealed secret values (`private_key_ciphertext`, `private_key_key_id`, `secret_config_ciphertext`, `secret_config_key_id`); until it runs, the engine uses no stored connector, as below, and reports it through `onError`. During a rolling deploy, a process still on the previous version that saves a connector leaves these columns as they were. That can't put a key or a secret value under the wrong connector: both are sealed with additional data bound to the connector's `id`, and repointing a connector gives it a new `id`, so a value left from the old target never opens for the new one (the connector is ignored with a message to save it again with the key). A private key left on a connector whose provider takes none is ignored, and dropped at its next save; secret values an older process's save left behind are ignored, since that save drops their names. Client secrets keep their additional data (the slug only), so rows saved before this version still open. Migration 4 adds two audit columns (`tool_filter_enforced`, `host`); until it runs, those details are left out of the audit log and nothing else changes. Until migration 3 has run, the engine uses no stored connector and reports that once through `onError`; connections in code keep working, and the admin API refuses with `unavailable`. Once `migrate` runs, the next check finds the tables, with no restart. `rotate-key` fails until then.

## What isn't tested

Everything here runs against the fake provider and the fake MCP server in `testing/`, on 127.0.0.1 through `allowHosts`; personal connectors, which never get `allowHosts`, reach it through an injected fetch that shows it at a public address. Nothing has been tried against a real MCP server that needs a credential, or a real provider, as a connector: not the probe, not tool listing, not the identity check against Google's real ID tokens, and not `exactScopes` against what Google really grants. An `openapi` connector on an OAuth provider is tested up to the authorize URL (client id, no secret in it), not through a real token exchange; on an API-key provider it is tested end to end through the connect form. The eve bridge helpers are tested against eve 1.9.0's types and its own definition helpers, approval policies and tool-filter rules, and MCP connectors of every kind (OAuth, a key in each kind of header, no sign-in) run inside a built eve agent in CI (`testing/eve-agent`), with a scripted model and fake servers. The web UIs live in other repositories.
