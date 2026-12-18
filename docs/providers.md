# open-connect's provider catalog

Generated from `packages/core/src/providers/catalog` by `pnpm providers-doc`; don't edit by hand.
Each entry was written from the provider's own docs or discovery metadata, listed in its `source`.
**Verified** means every value in the entry was found in those pages; an unverified entry says what
is missing. See [design.md](design.md#10-the-provider-catalogs).

151 entries: 144 verified, 7 unverified; 32 with a revoke URL; 29 with an MCP server URL.

| Name | Provider | Auth | Verified | Revoke | MCP | Note |
|---|---|---|---|---|---|---|
| `aircall` | Aircall | OAUTH2 | no |  |  | Authorize and token URLs confirmed; the API base URL isn't stated on this page. |
| `airtable` | Airtable | OAUTH2 | yes |  |  | No revoke_url: Airtable documents none. PKCE S256 is required, which open-connect always sends. API paths are under /v0. |
| `airtable-mcp` | Airtable MCP | MCP_OAUTH2 | yes |  | yes |  |
| `airtable-pat` | Airtable (personal access token) | API_KEY | yes |  |  |  |
| `amplitude` | Amplitude | BASIC | yes |  |  | US data center host; EU projects use a regional host: override proxy.base_url. |
| `amplitude-mcp` | Amplitude MCP | MCP_OAUTH2 | yes |  | yes |  |
| `asana` | Asana | OAUTH2 | yes | yes |  |  |
| `asana-mcp` | Asana MCP | MCP_OAUTH2 | yes |  | yes | The page doesn't say whether dynamic client registration works; set clientId if the server refuses to register one. |
| `ashby` | Ashby | BASIC | yes |  |  |  |
| `atlassian` | Atlassian | OAUTH2 | yes |  |  | No revoke_url: the 3LO pages document none. |
| `atlassian-mcp` | Atlassian MCP | MCP_OAUTH2 | yes |  | yes |  |
| `attio-mcp` | Attio MCP | MCP_OAUTH2 | yes |  | yes |  |
| `bamboohr` | BambooHR | OAUTH2 | no |  |  | Authorize and token URLs from BambooHR's getting-started page; scope separator and revocation aren't documented there. |
| `bamboohr-basic` | BambooHR (API key) | BASIC | yes |  |  | The key is the Basic username; the password is any string (BambooHR's example uses x). |
| `bitbucket` | Bitbucket | OAUTH2 | no |  |  | Scopes are set on the consumer, not per request. The API base URL isn't on the pages read, so it is left out. |
| `box` | Box | OAUTH2 | yes | yes |  | Revoke takes client_id, client_secret and token in a form body. API paths are under /2.0. |
| `box-mcp` | Box MCP | MCP_OAUTH2 | yes |  | yes |  |
| `brex-api-key` | Brex (user token) | API_KEY | yes |  |  |  |
| `buildkite` | Buildkite | API_KEY | yes |  |  | REST paths are under /v2. |
| `canva` | Canva | OAUTH2 | yes |  |  | Canva Connect requires PKCE. The API base is the token endpoint's /rest/v1 root. Revocation is a separate reference page not read here. API paths are under /rest/v1. |
| `canva-mcp` | Canva MCP | MCP_OAUTH2 | yes |  | yes |  |
| `circleci` | CircleCI | API_KEY | yes |  |  | CircleCI Server: override proxy.base_url with your host. API paths are under /api/v2. |
| `clickhouse` | ClickHouse Cloud | BASIC | yes |  |  | Cloud control-plane API; its endpoints are under /v1. Key ID and key secret go as HTTP Basic. |
| `clickup` | ClickUp | OAUTH2 | yes |  |  | No scopes (people pick Workspaces) and no refresh token: the access token 'currently does not expire'. API paths are under /api/v2. |
| `close` | Close | OAUTH2 | yes | yes |  | Revoke takes client_id, client_secret and token (the refresh token) in the body. API paths are under /v1. |
| `close-mcp` | Close MCP | MCP_OAUTH2 | yes |  | yes |  |
| `cloudflare` | Cloudflare (API token) | API_KEY | yes |  |  | API paths are under /v4. |
| `cloudflare-mcp` | Cloudflare MCP | MCP_OAUTH2 | yes |  | yes |  |
| `coda` | Coda | API_KEY | yes |  |  | Coda's API docs now live under docs.superhuman.com. |
| `confluence` | Confluence | OAUTH2 | yes |  |  | No revoke_url: the 3LO pages document none. Calls go to https://api.atlassian.com/ex/confluence/{cloudid}/…; the cloud id comes from accessible-resources after connect. |
| `discord` | Discord | OAUTH2 | yes | yes |  | API paths are under /api/v10. |
| `docusign` | DocuSign | OAUTH2 | yes |  |  | No proxy base URL: each account's API host is the base_uri that /oauth/userinfo returns. No revoke endpoint on this page. |
| `docusign-sandbox` | DocuSign (developer) | OAUTH2 | yes |  |  | No proxy base URL: each account's API host is the base_uri that /oauth/userinfo returns. No revoke endpoint on this page. |
| `dropbox` | Dropbox | OAUTH2 | yes |  |  | token_access_type=offline asks for a refresh token. No revoke_url: /2/auth/token/revoke authenticates with the token being revoked, not RFC 7009. File content calls go to content.dropboxapi.com. |
| `figma` | Figma | OAUTH2 | yes |  |  | No revoke endpoint documented. Figma for Government uses api.figma-gov.com. |
| `figma-mcp` | Figma MCP | MCP_OAUTH2 | yes |  | yes |  |
| `freshdesk` | Freshdesk | BASIC | yes |  |  | API paths are under /api/v2. |
| `front` | Front | OAUTH2 | yes |  |  | No revoke_url: the OAuth page documents none. |
| `github` | GitHub | OAUTH2 | yes |  |  | No revoke_url: GitHub revokes through its REST API with Basic client auth, not RFC 7009. |
| `github-app` | GitHub App | APP | yes |  |  | open-connect signs the app JWT and mints installation tokens itself (github.ts); the entry only names the API. |
| `github-pat` | GitHub (personal access token) | API_KEY | yes |  |  |  |
| `gitlab` | GitLab | OAUTH2 | yes | yes |  | The docs write every URL on a placeholder host (gitlab.example.com); gitlab.com is GitLab's own instance. REST paths are under /api/v4. |
| `gitlab-pat` | GitLab (personal access token) | API_KEY | yes |  |  | REST paths are under /api/v4. |
| `gong-oauth` | Gong (OAuth) | OAUTH2 | yes |  |  | Each customer's API host is api_base_url_for_customer in the token response (kept as metadata), so there is no fixed proxy base URL. |
| `google` | Google | OAUTH2 | yes | yes |  | No API base URL: the REST reference page names none. |
| `google-analytics` | Google Analytics (Data API) | OAUTH2 | yes | yes |  |  |
| `google-bigquery` | Google BigQuery | OAUTH2 | yes | yes |  | No API base URL: the REST reference page names none. |
| `google-calendar` | Google Calendar | OAUTH2 | yes | yes |  |  |
| `google-chat` | Google Chat | OAUTH2 | yes | yes |  |  |
| `google-cloud-storage` | Google Cloud Storage | OAUTH2 | yes | yes |  |  |
| `google-contacts` | Google Contacts (People API) | OAUTH2 | yes | yes |  |  |
| `google-docs` | Google Docs | OAUTH2 | yes | yes |  |  |
| `google-drive` | Google Drive | OAUTH2 | yes | yes |  |  |
| `google-forms` | Google Forms | OAUTH2 | yes | yes |  |  |
| `google-mail` | Gmail | OAUTH2 | yes | yes |  |  |
| `google-meet` | Google Meet | OAUTH2 | yes | yes |  |  |
| `google-search-console` | Google Search Console | OAUTH2 | yes | yes |  |  |
| `google-service-account` | Google (service account) | JWT | yes |  |  |  |
| `google-sheet` | Google Sheets | OAUTH2 | yes | yes |  |  |
| `google-slides` | Google Slides | OAUTH2 | yes | yes |  |  |
| `google-tasks` | Google Tasks | OAUTH2 | yes | yes |  |  |
| `google-workspace-admin` | Google Workspace Admin (Directory API) | OAUTH2 | yes | yes |  |  |
| `granola-mcp` | Granola MCP | MCP_OAUTH2 | yes |  | yes |  |
| `greenhouse-harvest` | Greenhouse Harvest | BASIC | yes |  |  | API paths are under /v1. |
| `growthbook` | GrowthBook | API_KEY | yes |  |  |  |
| `gusto` | Gusto | OAUTH2 | yes |  |  | Production only; development calls go to api.gusto-demo.com. No revoke endpoint on these pages. |
| `harvest` | Harvest | OAUTH2 | yes |  |  | Requests also need a Harvest-Account-Id header, which the caller sets per account. API paths are under /v2. |
| `helpscout-mailbox` | Help Scout (Mailbox API) | OAUTH2 | yes |  |  | No scopes and no revoke_url on the page. API paths are under /v2. |
| `honeycomb-mcp` | Honeycomb MCP | MCP_OAUTH2 | yes |  | yes |  |
| `hubspot` | HubSpot | OAUTH2 | yes | yes |  | post_connection_script is open-connect's own hook name: after connect it records hub_id as portalId. |
| `hubspot-mcp` | HubSpot MCP | MCP_OAUTH2 | yes |  | yes | The page doesn't say whether dynamic client registration works; HubSpot issues MCP clients from a custom connector, so set clientId. |
| `intercom` | Intercom | OAUTH2 | yes |  |  | EU and AU workspaces authorize at app.eu.intercom.com and app.au.intercom.com (set region); the token and API host is the same for every region. Tokens don't expire and there is no refresh token. Scopes are set on the app. |
| `intercom-mcp` | Intercom MCP | MCP_OAUTH2 | yes |  | yes |  |
| `jira` | Jira | OAUTH2 | yes |  |  | No revoke_url: the 3LO pages document none. Calls go to https://api.atlassian.com/ex/jira/{cloudid}/…; the cloud id comes from accessible-resources after connect. |
| `klaviyo-oauth` | Klaviyo (OAuth) | OAUTH2 | yes | yes |  | PKCE is required. API calls also need a revision header, which the caller sets. |
| `lever` | Lever | OAUTH2 | yes |  |  | No revoke endpoint on this page. API paths are under /v1. |
| `lever-basic` | Lever (API key) | BASIC | yes |  |  | API paths are under /v1. |
| `linear` | Linear | OAUTH2 | yes | yes |  |  |
| `linear-mcp` | Linear MCP | MCP_OAUTH2 | yes |  | yes |  |
| `linkedin` | LinkedIn | OAUTH2 | yes |  |  | No revoke endpoint in this article. |
| `mailchimp` | Mailchimp | OAUTH2 | no |  |  | Authorize and token URLs confirmed. The per-account API host (data center) and token lifetime aren't on this page, so there is no proxy base URL. |
| `mcp-generic` | MCP server | MCP_OAUTH2_GENERIC | yes |  | yes |  |
| `mercury-api-key` | Mercury (API token) | API_KEY | yes |  |  |  |
| `microsoft` | Microsoft (Graph) | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-entra-id` | Microsoft Entra ID | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-excel` | Microsoft Excel | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-oauth2-cc` | Microsoft (client credentials) | OAUTH2_CC | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-planner` | Microsoft Planner | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-powerpoint` | Microsoft PowerPoint | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-teams` | Microsoft Teams | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-tenant-specific` | Microsoft (single tenant) | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `microsoft-word` | Microsoft Word | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `miro` | Miro | OAUTH2 | yes |  |  | API paths are under /v2. No revoke endpoint or scope separator on this page. |
| `miro-mcp` | Miro MCP | MCP_OAUTH2 | yes |  | yes |  |
| `mixpanel` | Mixpanel (service account) | BASIC | yes |  |  | US host from the page's examples; EU residency projects use a regional host: override proxy.base_url. |
| `monday` | monday.com | OAUTH2 | yes | yes |  | OAuth 2.1 flow (expiring tokens, rotating refresh tokens, PKCE S256). The GraphQL API is at /v2. |
| `monday-mcp` | monday.com MCP | MCP_OAUTH2 | yes |  | yes |  |
| `neon` | Neon | API_KEY | yes |  |  | API paths are under /v2. |
| `neon-mcp` | Neon MCP | MCP_OAUTH2 | yes |  | yes |  |
| `netlify-mcp` | Netlify MCP | MCP_OAUTH2 | yes |  | yes |  |
| `notion` | Notion | OAUTH2 | yes | yes |  | Notion's API also needs a Notion-Version header on every call; the caller sets it. |
| `notion-mcp` | Notion MCP | MCP_OAUTH2 | yes |  | yes |  |
| `one-drive` | OneDrive | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `one-drive-personal` | OneDrive (personal) | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `outlook` | Outlook | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `outreach` | Outreach | OAUTH2 | yes |  |  | The page shows scopes joined with +, the URL encoding of a space. API paths are under /api/v2. No revoke endpoint on this page. |
| `pagerduty` | PagerDuty | OAUTH2 | yes |  |  | Scoped OAuth apps must use PKCE. No revoke endpoint (revocation is in the app registration UI). No proxy base URL stated on this page. |
| `pipedrive` | Pipedrive | OAUTH2 | yes |  |  | No revoke_url or fixed API base URL on the page read; calls go to the token response's api_domain. |
| `posthog` | PostHog | API_KEY | yes |  |  | Personal API key. The phx_ prefix is from the secret-scanning list on the API overview page. Self-hosted: override proxy.base_url. |
| `posthog-mcp` | PostHog MCP | MCP_OAUTH2 | yes |  | yes |  |
| `postmark` | Postmark | API_KEY | yes |  |  | A server token; account-level endpoints take X-Postmark-Account-Token instead. |
| `productboard` | Productboard | OAUTH2 | yes |  |  | No revoke_url: Productboard's revoke puts the client secret and token in the query string, not an RFC 7009 body. |
| `quickbooks` | QuickBooks Online | OAUTH2 | no | yes |  | OAuth endpoints from Intuit's discovery document. The API base URL and token-endpoint client authentication aren't confirmed: Intuit's guides render only with JavaScript. Set proxy.base_url yourself. |
| `ramp` | Ramp | OAUTH2 | yes | yes |  | The guide gives the token URL as {environment-url}/developer/v1/token; the production host is from its revoke example. |
| `render-mcp` | Render MCP | MCP_OAUTH2 | yes |  | yes |  |
| `salesforce` | Salesforce | OAUTH2 | yes | yes |  |  |
| `salesforce-sandbox` | Salesforce (sandbox) | OAUTH2 | yes | yes |  |  |
| `salesloft` | Salesloft | OAUTH2 | no |  |  | Authorize and token URLs confirmed; the API base URL, scope separator and revocation aren't on this page. |
| `sendgrid` | SendGrid | API_KEY | yes |  |  | Web API v3 paths are under /v3. |
| `sentry` | Sentry (auth token) | API_KEY | yes |  |  | API paths are under /api/0/. Self-hosted Sentry: override proxy.base_url. API paths are under /0. |
| `sentry-mcp` | Sentry MCP | MCP_OAUTH2 | yes |  | yes |  |
| `sharepoint-online` | SharePoint Online | OAUTH2 | yes |  |  | No revoke_url: Microsoft documents no RFC 7009 endpoint; refresh tokens are revoked by the sign-in service or an admin (learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). |
| `shopify` | Shopify | OAUTH2 | yes |  |  | Admin API paths are versioned (/admin/api/<version>/graphql.json). No revoke_url: none on this page. |
| `shortcut` | Shortcut | API_KEY | yes |  |  |  |
| `slack` | Slack | OAUTH2 | yes |  |  | No revoke_url: Slack revokes with auth.revoke, which takes the token being revoked as its own credential, not RFC 7009. |
| `slack-mcp` | Slack MCP | MCP_OAUTH2 | yes |  | yes | Slack doesn't support dynamic client registration: the connection needs a registered Slack app's clientId and clientSecret. |
| `smartsheet` | Smartsheet | OAUTH2 | yes |  |  | The API base is the token endpoint's /2.0 root. No revoke endpoint on this page. API paths are under /2.0. |
| `snowflake` | Snowflake (OAuth) | OAUTH2 | yes |  |  | Snowflake OAuth for custom clients. The refresh_token scope asks for offline access. No revoke endpoint on these pages. |
| `snowflake-jwt` | Snowflake (key-pair JWT) | JWT | yes |  |  | open-connect signs the JWT in code (iss ACCOUNT.USER.SHA256:fingerprint, sub ACCOUNT.USER, at most one hour). |
| `squareup` | Square | OAUTH2 | yes |  |  | No revoke_url: Square's RevokeToken takes the access token and an 'Authorization: Client <secret>' header, not RFC 7009. Scopes are space-separated in the authorize URL (shown as + once encoded). API paths are under /v2. |
| `squareup-sandbox` | Square (sandbox) | OAUTH2 | yes |  |  | No revoke_url: Square's RevokeToken takes the access token and an 'Authorization: Client <secret>' header, not RFC 7009. Scopes are space-separated in the authorize URL (shown as + once encoded). API paths are under /v2. |
| `stripe` | Stripe (Connect OAuth) | OAUTH2 | yes |  |  | Stripe Connect OAuth: the client secret is the platform's secret key. No revoke_url: /oauth/deauthorize disconnects an account by stripe_user_id, not RFC 7009. |
| `stripe-api-key` | Stripe (API key) | BASIC | yes |  |  | Stripe documents Basic auth with the key as the username and no password; a Bearer header also works. |
| `stripe-mcp` | Stripe MCP | MCP_OAUTH2 | yes |  | yes |  |
| `supabase` | Supabase (Management API) | API_KEY | yes |  |  |  |
| `supabase-mcp` | Supabase MCP | MCP_OAUTH2 | yes |  | yes |  |
| `sybill` | Sybill | API_KEY | yes |  |  |  |
| `trello` | Trello | API_KEY | yes |  |  | API paths are under /1. |
| `twilio` | Twilio | BASIC | yes |  |  | Paths are versioned, such as /2010-04-01/Accounts.json. |
| `typeform` | Typeform | OAUTH2 | yes |  |  | The offline scope returns a refresh token. Accounts in the EU data center use a separate host. |
| `vercel` | Vercel (access token) | API_KEY | yes |  |  |  |
| `vercel-mcp` | Vercel MCP | MCP_OAUTH2 | yes |  | yes |  |
| `webflow` | Webflow | OAUTH2 | yes |  |  | No proxy base URL: not on this page. No revoke_url: /oauth/revoke_authorization takes access_token, not RFC 7009's token. |
| `webflow-mcp` | Webflow MCP | MCP_OAUTH2 | yes |  | yes |  |
| `xero` | Xero | OAUTH2 | no |  |  | Authorize, token and API host from Xero's own OpenAPI and sample. Revocation, client authentication and offline_access aren't confirmed: Xero's OAuth guide renders only with JavaScript. |
| `zendesk` | Zendesk | OAUTH2 | yes |  |  | No revoke_url: the page documents none. API paths are under /api/v2. |
| `zoho` | Zoho | OAUTH2 | yes |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoho-books` | Zoho Books | OAUTH2 | yes |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoho-crm` | Zoho CRM | OAUTH2 | yes |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoho-desk` | Zoho Desk | OAUTH2 | yes |  |  | No revoke_url: the revoke path's exact form couldn't be confirmed from the pages read. |
| `zoom` | Zoom | OAUTH2 | yes | yes |  | API paths are under /v2. |
