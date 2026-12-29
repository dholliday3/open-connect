# open-connect's provider catalog

Generated from `packages/core/src/providers/catalog` by `pnpm providers-doc`; don't edit by hand.
Each entry was written from the provider's own docs or discovery metadata, listed in its `source`.
**Verified** means every value in the entry was found in those pages; an unverified entry says what
is missing. **PKCE** is on only where the provider documents it for a client that sends a secret.
See [design.md](design.md#10-the-provider-catalogs).

168 entries: 158 verified, 10 unverified; 16 with a revoke URL; 40 with an MCP server URL.

| Name | Provider | Auth | Verified | PKCE | Revoke | MCP | Note |
|---|---|---|---|---|---|---|---|
| `aircall` | Aircall | OAUTH2 | yes | off |  |  | The client goes in a JSON token request body. Tokens don't expire. API paths are under /v1. |
| `airtable` | Airtable | OAUTH2 | yes | yes |  |  | No revoke_url: Airtable documents none. PKCE S256 is required, which open-connect always sends. API paths are under /v0. |
| `airtable-mcp` | Airtable MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `airtable-pat` | Airtable (personal access token) | API_KEY | yes |  |  |  |  |
| `amplitude` | Amplitude | BASIC | yes |  |  |  | Other Amplitude APIs (HTTP ingestion, cohorts) have their own hosts: override proxy.base_url for them. |
| `amplitude-mcp` | Amplitude MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `asana` | Asana | OAUTH2 | yes | off | yes |  |  |
| `asana-mcp` | Asana MCP | MCP_OAUTH2 | yes |  |  | yes | The page doesn't say whether dynamic client registration works; set clientId if the server refuses to register one. |
| `ashby` | Ashby | BASIC | yes |  |  |  |  |
| `atlassian` | Atlassian | OAUTH2 | yes | off |  |  | No revoke_url: the 3LO pages document none. |
| `atlassian-mcp` | Atlassian MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `attio-mcp` | Attio MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `bamboohr` | BambooHR | OAUTH2 | no | off |  |  | Authorize and token URLs from BambooHR's getting-started page; revocation isn't documented there. The base URL is the gateway form these connections have always used (paths under /v1). BambooHR's docs now write https://{companyDomain}.bamboohr.com/api/v1 and call the gateway legacy, and don't confirm the api.bamboohr.com host, which is per data center: override proxy.base_url to use the newer form. |
| `bamboohr-basic` | BambooHR (API key) | BASIC | no |  |  |  | The key is the Basic username; the password is any string (BambooHR's example uses x). The base URL is the gateway form these connections have always used (paths under /v1). BambooHR's docs now write https://{companyDomain}.bamboohr.com/api/v1 and call the gateway legacy, and don't confirm the api.bamboohr.com host, which is per data center: override proxy.base_url to use the newer form. |
| `bitbucket` | Bitbucket | OAUTH2 | no | off |  |  | Scopes are set on the consumer, not per request. API paths are under /2.0. The OAuth page names no revoke endpoint. |
| `box` | Box | OAUTH2 | yes | off | yes |  | Revoke takes client_id, client_secret and token in a form body. API paths are under /2.0. |
| `box-mcp` | Box MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `brex-api-key` | Brex (user token) | API_KEY | yes |  |  |  | Brex "currently only offers a production API server at https://api.brex.com"; there is no staging host. |
| `buildkite` | Buildkite | API_KEY | yes |  |  |  | REST paths are under /v2. |
| `calendly` | Calendly | OAUTH2 | no | yes |  |  | "Every OAuth app must use Proof Key for Code Exchange (PKCE) with the S256 method." Scopes are picked on the app. The API host is from the token reference's sample owner link (https://api.calendly.com/users/…), not stated in prose. No revoke endpoint on these pages. |
| `campfire-mcp` | Campfire MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `canva` | Canva | OAUTH2 | yes | yes | yes |  | Canva Connect requires PKCE. The API base is the token endpoint's /rest/v1 root. API paths are under /rest/v1. The revoke page lists token, not token_type_hint, which open-connect also sends (RFC 7009 §2.1 lets a server ignore it). |
| `canva-mcp` | Canva MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `circleci` | CircleCI | API_KEY | yes |  |  |  | CircleCI Server: override proxy.base_url with your host. API paths are under /api/v2. |
| `clickhouse` | ClickHouse Cloud | BASIC | yes |  |  |  | Cloud control-plane API; its endpoints are under /v1. Key ID and key secret go as HTTP Basic. |
| `clickup` | ClickUp | OAUTH2 | yes | off |  |  | No scopes (people pick Workspaces) and no refresh token: the access token 'currently does not expire'. API paths are under /api/v2. |
| `close` | Close | OAUTH2 | yes | off | yes |  | Revoke takes client_id, client_secret and token (the refresh token) in the body. API paths are under /v1. |
| `close-mcp` | Close MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `cloudflare` | Cloudflare (API token) | API_KEY | yes |  |  |  | API paths are under /v4. |
| `cloudflare-api-mcp` | Cloudflare API MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `cloudflare-mcp` | Cloudflare Workers MCP (your server) | MCP_OAUTH2_GENERIC | yes |  |  | yes | For Cloudflare's own hosted API server, use cloudflare-api-mcp. |
| `coda` | Coda | API_KEY | yes |  |  |  | Coda's API docs now live under docs.superhuman.com. |
| `confluence` | Confluence | OAUTH2 | yes | off |  |  | No revoke_url: the 3LO pages document none. Calls go to https://api.atlassian.com/ex/confluence/{cloudid}/…; the cloud id comes from accessible-resources after connect. |
| `confluence-basic` | Confluence (API token) | BASIC | yes |  |  |  | The username is the account's email and the password an API token. REST paths are under /wiki/rest/api. |
| `discord` | Discord | OAUTH2 | yes | off | yes |  | API paths are under /api/v10. |
| `docusign` | DocuSign | OAUTH2 | yes | off |  |  | eSignature paths are under /restapi. A production account may live on another host (na2.docusign.net, ca.docusign.net…): its base_uri from /oauth/userinfo; override proxy.base_url for those. No revoke endpoint on the auth pages. |
| `docusign-sandbox` | DocuSign (developer) | OAUTH2 | yes | off |  |  | eSignature paths are under /restapi. A production account may live on another host (na2.docusign.net, ca.docusign.net…): its base_uri from /oauth/userinfo; override proxy.base_url for those. No revoke endpoint on the auth pages. |
| `dropbox` | Dropbox | OAUTH2 | yes | off |  |  | token_access_type=offline asks for a refresh token. No revoke_url: /2/auth/token/revoke authenticates with the token being revoked, not RFC 7009. File content calls go to content.dropboxapi.com. |
| `figma` | Figma | OAUTH2 | yes | yes |  |  | No revoke endpoint documented. Figma for Government uses api.figma-gov.com. |
| `figma-mcp` | Figma MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `freshdesk` | Freshdesk | BASIC | yes |  |  |  | API paths are under /api/v2. |
| `front` | Front | OAUTH2 | yes | off |  |  | No revoke_url: the OAuth page documents none. |
| `github` | GitHub | OAUTH2 | yes | off |  |  | No revoke_url: GitHub revokes through its REST API with Basic client auth, not RFC 7009. |
| `github-app` | GitHub App | APP | yes |  |  |  | open-connect signs the app JWT and mints installation tokens itself (github.ts); the entry only names the API. |
| `github-pat` | GitHub (personal access token) | API_KEY | yes |  |  |  |  |
| `gitlab` | GitLab | OAUTH2 | yes | off | yes |  | The docs write every URL on a placeholder host (gitlab.example.com); gitlab.com is GitLab's own instance. REST paths are under /api/v4. |
| `gitlab-pat` | GitLab (personal access token) | API_KEY | yes |  |  |  | REST paths are under /api/v4. |
| `gong-oauth` | Gong (OAuth) | OAUTH2 | yes | off |  |  | The API base URL is the token response's api_base_url_for_customer, filled per credential; Gong names no shared API host. |
| `google` | Google | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-analytics` | Google Analytics (Data API) | OAUTH2 | yes | yes |  |  | The GA4 Data API. Nango's entry pointed at www.googleapis.com, the Universal Analytics (v3) APIs, which Google says are "no longer available as of July 1, 2024". No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-bigquery` | Google BigQuery | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-calendar` | Google Calendar | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-chat` | Google Chat | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-cloud-storage` | Google Cloud Storage | OAUTH2 | yes | yes |  |  | JSON API paths are under /storage/v1; storage.googleapis.com is Google's preferred host for the same API (override proxy.base_url). No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-contacts` | Google Contacts (People API) | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-docs` | Google Docs | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-drive` | Google Drive | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-forms` | Google Forms | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-mail` | Gmail | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-meet` | Google Meet | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-search-console` | Google Search Console | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-service-account` | Google (service account) | JWT | yes |  |  |  |  |
| `google-sheet` | Google Sheets | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-slides` | Google Slides | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-tasks` | Google Tasks | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `google-workspace-admin` | Google Workspace Admin (Directory API) | OAUTH2 | yes | yes |  |  | No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url. |
| `granola-mcp` | Granola MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `greenhouse-harvest` | Greenhouse Harvest | BASIC | yes |  |  |  | API paths are under /v1. |
| `growthbook` | GrowthBook | API_KEY | yes |  |  |  |  |
| `gusto` | Gusto | OAUTH2 | yes | off |  |  | Production only; development calls go to api.gusto-demo.com. No revoke endpoint on these pages. |
| `harvest` | Harvest | OAUTH2 | yes | off |  |  | Requests also need a Harvest-Account-Id header, which the caller sets per account. Set appDetails to your app's User-Agent; the default is open-connect. API paths are under /v2. |
| `helpscout-mailbox` | Help Scout (Mailbox API) | OAUTH2 | yes | off |  |  | No scopes and no revoke_url on the page. API paths are under /v2. |
| `highlevel-mcp` | HighLevel MCP | MCP_OAUTH2 | yes |  |  | yes | HighLevel's docs give a URL per AI client (/mcp/openai/v2/, /mcp/anthropic/v2) and don't mention this one, which the server's own metadata names. If it refuses to connect, set the documented URL as the connector's url. |
| `honeycomb-mcp` | Honeycomb MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `hubspot` | HubSpot | OAUTH2 | yes | off | yes |  | post_connection_script is open-connect's own hook name: after connect it records hub_id as portalId. |
| `hubspot-mcp` | HubSpot MCP | MCP_OAUTH2 | yes |  |  | yes | The page doesn't say whether dynamic client registration works; HubSpot issues MCP clients from a custom connector, so set clientId. |
| `intercom` | Intercom | OAUTH2 | yes | off |  |  | EU and AU workspaces (set region) authorize at app.eu.intercom.com or app.au.intercom.com and call api.eu.intercom.io or api.au.intercom.io; the OAuth page gives one token URL for every region. Tokens don't expire and there is no refresh token. Scopes are set on the app. |
| `intercom-mcp` | Intercom MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `jira` | Jira | OAUTH2 | yes | off |  |  | No revoke_url: the 3LO pages document none. Calls go to https://api.atlassian.com/ex/jira/{cloudid}/…; the cloud id comes from accessible-resources after connect. |
| `jira-basic` | Jira (API token) | BASIC | yes |  |  |  | The username is the account's email and the password an API token. REST paths are under /rest/api. |
| `justworks-mcp` | Justworks MCP | MCP_OAUTH2 | yes |  |  | yes | The server offers no dynamic client registration: Justworks issues the clientId and clientSecret on request. |
| `klaviyo-oauth` | Klaviyo (OAuth) | OAUTH2 | yes | yes | yes |  | PKCE is required. API calls send revision 2026-10-15, the newest revision on Klaviyo's versioning page, unless connectionConfig.revision names another. |
| `lattice-mcp` | Lattice MCP | MCP_OAUTH2 | yes |  |  | yes | The server offers no dynamic client registration: a Lattice admin creates the client under Admin > Platform > MCP Server, with open-connect's callback URL as its redirect URL. |
| `lever` | Lever | OAUTH2 | yes | off |  |  | No revoke endpoint on this page. API paths are under /v1. |
| `lever-basic` | Lever (API key) | BASIC | yes |  |  |  | API paths are under /v1. |
| `linear` | Linear | OAUTH2 | yes | yes | yes |  |  |
| `linear-mcp` | Linear MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `linkedin` | LinkedIn | OAUTH2 | yes | off |  |  | No revoke endpoint in this article. |
| `mailchimp` | Mailchimp | OAUTH2 | no | off |  |  | Tokens "have no expiry, so there is no refresh_token". API paths are under /3.0, on the account's data-center host once dc is known, else api.mailchimp.com. How an OAuth app learns dc isn't on the pages read. |
| `mcp-generic` | MCP server | MCP_OAUTH2_GENERIC | yes |  |  | yes |  |
| `mercury-api-key` | Mercury (API token) | API_KEY | yes |  |  |  | API paths are under /api/v1 on both hosts. |
| `microsoft` | Microsoft (Graph) | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-entra-id` | Microsoft Entra ID | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-excel` | Microsoft Excel | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-oauth2-cc` | Microsoft (client credentials) | OAUTH2_CC | yes |  |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-planner` | Microsoft Planner | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-powerpoint` | Microsoft PowerPoint | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-teams` | Microsoft Teams | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-tenant-specific` | Microsoft (single tenant) | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-word` | Microsoft Word | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `miro` | Miro | OAUTH2 | yes | off |  |  | API paths are under /v2. No revoke endpoint or scope separator on this page. |
| `miro-mcp` | Miro MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `mixpanel` | Mixpanel (service account) | BASIC | yes |  |  |  | US host from the page's examples; EU residency projects use a regional host: override proxy.base_url. |
| `monday` | monday.com | OAUTH2 | yes | yes | yes |  | OAuth 2.1 flow (expiring tokens, rotating refresh tokens, PKCE S256). The GraphQL API is at /v2. |
| `monday-mcp` | monday.com MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `neon` | Neon | API_KEY | yes |  |  |  | API paths are under /v2. |
| `neon-mcp` | Neon MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `netlify-mcp` | Netlify MCP | MCP_OAUTH2 | yes |  |  | yes | Netlify's docs give https://mcp.netlify.com/mcp for new connections; the older netlify-mcp.netlify.app/mcp still works. |
| `noon-mcp` | Noon MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `notion` | Notion | OAUTH2 | yes | off | yes |  | API calls send Notion-Version 2022-06-28 unless connectionConfig.notion_version names another (Notion's versioning page lists 2026-03-11 as the newest; 2025-09-03 and 2026-03-11 change the database endpoints). No version is sent to the token endpoint. |
| `notion-mcp` | Notion MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `okta` | Okta (org authorization server) | OAUTH2 | no | off |  |  | Org authorization server endpoints, https://{yourOktaDomain}/oauth2/v1/…. Orgs on oktapreview.com, okta-emea.com or a custom domain: override the URLs. Client authentication, PKCE for a client with a secret and the revoke request aren't confirmed on the page read, so there is no revoke_url. |
| `one-drive` | OneDrive | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `one-drive-personal` | OneDrive (personal) | OAUTH2 | yes | yes |  |  | API paths are under /v1.0. To use Microsoft Graph instead, override proxy.base_url with https://graph.microsoft.com. No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `outlook` | Outlook | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `outreach` | Outreach | OAUTH2 | yes | off |  |  | The page shows scopes joined with +, the URL encoding of a space. API paths are under /api/v2. No revoke endpoint on this page. |
| `pagerduty` | PagerDuty | OAUTH2 | yes | yes |  |  | Scoped OAuth apps must use PKCE. No revoke endpoint (revocation is in the app registration UI). |
| `pipedrive` | Pipedrive | OAUTH2 | yes | off | yes |  | Revoking the refresh token marks the app uninstalled for that user. The API base URL is the token response's api_domain plus /api (paths under /v1 or /v2), filled per credential. |
| `posthog` | PostHog | API_KEY | yes |  |  |  | Personal API key. The phx_ prefix is from the secret-scanning list on the API overview page. us.i and eu.i are the public POST-only ingestion hosts (capture, flags), which take a project token, not a personal key. Self-hosted: override proxy.base_url. |
| `posthog-mcp` | PostHog MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `postmark` | Postmark | API_KEY | yes |  |  |  | A server token; account-level endpoints take X-Postmark-Account-Token instead. |
| `productboard` | Productboard | OAUTH2 | yes | off |  |  | No revoke_url: Productboard's revoke puts the client secret and token in the query string, not an RFC 7009 body. |
| `prosperstack-mcp` | ProsperStack MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `quickbooks` | QuickBooks Online | OAUTH2 | yes | off |  |  | Endpoints from Intuit's discovery document; client auth, scopes, the API host and realmId from Intuit's own OAuth client. Sandbox companies use https://sandbox-quickbooks.api.intuit.com (override proxy.base_url). No revoke_url: Intuit's revoke takes a JSON body with Basic auth, a request shape open-connect's revoke doesn't send. |
| `ramp` | Ramp | OAUTH2 | yes | off | yes |  | The guide gives the token URL as {environment-url}/developer/v1/token; the production host is from its revoke example. |
| `ramp-mcp` | Ramp MCP | MCP_OAUTH2 | yes |  |  | yes | Ramp must allowlist a custom client's exact redirect URL before anyone can sign in: ask Ramp to add open-connect's callback URL. |
| `render-mcp` | Render MCP (API key) | API_KEY | yes |  |  | yes | For OAuth sign-in to the same server, use render-mcp-oauth. |
| `render-mcp-oauth` | Render MCP (OAuth) | MCP_OAUTH2 | yes |  |  | yes |  |
| `salesforce` | Salesforce | OAUTH2 | yes | off | yes |  | The API base URL is the token response's instance_url, filled per credential. The token answer states no lifetime, so a token is refreshed after about 7 minutes, half the shortest session timeout. Where yours is longer: set overrides.token_expires_in_ms. |
| `salesforce-sandbox` | Salesforce (sandbox) | OAUTH2 | yes | off | yes |  | The API base URL is the token response's instance_url, filled per credential. The token answer states no lifetime, so a token is refreshed after about 7 minutes, half the shortest session timeout. Where yours is longer: set overrides.token_expires_in_ms. |
| `salesloft` | Salesloft | OAUTH2 | no | off |  |  | Authorize and token URLs confirmed; the client goes in the request body. The API base URL, scope separator and revocation aren't on Salesloft's pages read: set proxy.base_url with overrides. |
| `salesmsg-mcp` | Salesmsg MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `sendgrid` | SendGrid | API_KEY | yes |  |  |  | Web API v3 paths are under /v3. |
| `sentry` | Sentry (auth token) | API_KEY | yes |  |  |  | Paths below the base URL start with /0/ (full path /api/0/…). Sentry's API page names sentry.io, us.sentry.io and de.sentry.io; Nango's eu.sentry.io isn't among them. Self-hosted Sentry: override proxy.base_url. |
| `sentry-mcp` | Sentry MCP | MCP_OAUTH2 | yes |  |  | yes | The server's protected-resource metadata names https://mcp.sentry.dev/mcp as the resource; Nango's entry used the bare host. |
| `sharepoint-online` | SharePoint Online | OAUTH2 | yes | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `shopify` | Shopify | OAUTH2 | yes | off |  |  | Asks for expiring offline tokens (expiring=1), which Shopify requires of apps created from December 1, 2026. Admin API paths are versioned (/admin/api/<version>/graphql.json). No revoke_url: none on this page. |
| `shortcut` | Shortcut | API_KEY | yes |  |  |  |  |
| `slack` | Slack | OAUTH2 | yes | off |  |  | No PKCE: it is optional for Slack, and turning it on marks the app a public client, one way. No revoke_url: Slack revokes with auth.revoke, which takes the token being revoked as its own credential, not RFC 7009. |
| `slack-mcp` | Slack MCP | MCP_OAUTH2 | yes |  |  | yes | Slack doesn't support dynamic client registration: the connection needs a registered Slack app's clientId and clientSecret. |
| `smartsheet` | Smartsheet | OAUTH2 | no | off |  |  | API paths are under /2.0. The OAuth page gives only app.smartsheet.com and api.smartsheet.com; the regional API hosts are from the base-URL page, but the regions' authorization and token hosts aren't documented, so they follow the API host unconfirmed. No revoke endpoint on these pages. |
| `snowflake` | Snowflake (OAuth) | OAUTH2 | yes | off |  |  | Snowflake OAuth for custom clients. The refresh_token scope asks for offline access. No revoke endpoint on these pages. |
| `snowflake-jwt` | Snowflake (key-pair JWT) | JWT | yes |  |  |  | open-connect signs the JWT in code (iss ACCOUNT.USER.SHA256:fingerprint, sub ACCOUNT.USER, at most one hour). |
| `squareup` | Square | OAUTH2 | yes | off |  |  | No revoke_url: Square's RevokeToken takes the access token and an 'Authorization: Client <secret>' header, not RFC 7009. Scopes are space-separated in the authorize URL (shown as + once encoded). API paths are under /v2. |
| `squareup-sandbox` | Square (sandbox) | OAUTH2 | yes | off |  |  | No revoke_url: Square's RevokeToken takes the access token and an 'Authorization: Client <secret>' header, not RFC 7009. Scopes are space-separated in the authorize URL (shown as + once encoded). API paths are under /v2. |
| `stripe` | Stripe (Connect OAuth) | OAUTH2 | yes | off |  |  | Stripe Connect OAuth: the client secret is the platform's secret key. No revoke_url: /oauth/deauthorize disconnects an account by stripe_user_id, not RFC 7009. |
| `stripe-api-key` | Stripe (API key) | BASIC | yes |  |  |  | Stripe documents Basic auth with the key as the username and no password; a Bearer header also works. |
| `stripe-mcp` | Stripe MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `supabase` | Supabase (project API) | API_KEY | yes |  |  |  | The key goes on the apikey header only: Supabase says publishable and secret keys don't go on Authorization: Bearer, which Nango's entry also sent. REST paths are under /rest/v1. For the Management API use supabase-management. |
| `supabase-management` | Supabase (Management API) | API_KEY | yes |  |  |  | API paths are under /v1. |
| `supabase-mcp` | Supabase MCP (access token) | API_KEY | yes |  |  | yes | For OAuth sign-in to the same server, use supabase-mcp-oauth. |
| `supabase-mcp-oauth` | Supabase MCP (OAuth) | MCP_OAUTH2 | yes |  |  | yes | projectRef, when given, limits the server to that project with ?project_ref=, as on supabase-mcp. |
| `sybill` | Sybill | API_KEY | yes |  |  |  |  |
| `tableau` | Tableau (PAT) | TWO_STEP | yes |  |  |  | estimatedTimeToExpiration is the personal access token's (DAYS:HH:MM), not the session's, so the session is capped at Tableau Cloud's 120 minutes. A server whose wgserver.session.idle_limit is lower: set overrides.token_max_age_ms. Sign out (POST …/auth/signout) authenticates with X-Tableau-Auth, not an RFC 7009 body, so there is no revoke_url. |
| `trello` | Trello | API_KEY | yes |  |  |  | API paths are under /1. |
| `twilio` | Twilio | BASIC | yes |  |  |  | Paths are versioned, such as /2010-04-01/Accounts.json. |
| `typeform` | Typeform | OAUTH2 | no | off |  |  | The offline scope returns a refresh token. EU accounts call api.eu.typeform.com or api.typeform.eu; the new EU data center authorizes at api.typeform.eu. The data-center page names no token host, so the token URL follows the authorization host unconfirmed. |
| `vercel` | Vercel (access token) | API_KEY | yes |  |  |  |  |
| `vercel-mcp` | Vercel MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `webflow` | Webflow | OAUTH2 | yes | off |  |  | API paths are under /v2 (or /beta). No revoke_url: /oauth/revoke_authorization takes access_token, not RFC 7009's token. |
| `webflow-mcp` | Webflow MCP | MCP_OAUTH2 | yes |  |  | yes |  |
| `xero` | Xero | OAUTH2 | no | off |  |  | Authorize, token and API host from Xero's own OpenAPI and samples; default scopes from Xero's sample. Revocation and client authentication aren't confirmed: Xero's OAuth guide renders only with JavaScript. |
| `zendesk` | Zendesk | OAUTH2 | yes | yes |  |  | No revoke_url: the page documents none. API paths are under /api/v2. |
| `zoho` | Zoho | OAUTH2 | yes | off |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoho-books` | Zoho Books | OAUTH2 | yes | off |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoho-crm` | Zoho CRM | OAUTH2 | yes | off |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoho-desk` | Zoho Desk | OAUTH2 | yes | off |  |  | API paths are under /v1. Desk has a host per data center (desk.zoho.eu, desk.zoho.in, desk.zoho.com.au, desk.zoho.jp, desk.zohocloud.ca and others): outside the US, override proxy.base_url. No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoom` | Zoom | OAUTH2 | yes | yes | yes |  |  |
