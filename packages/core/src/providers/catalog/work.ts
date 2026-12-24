import type { FieldSchema, ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

const ATLASSIAN_JIRA = "https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/";
const ATLASSIAN_CONFLUENCE = "https://developer.atlassian.com/cloud/confluence/oauth-2-3lo-apps/";
// Both pages: audience=api.atlassian.com and prompt=consent on the authorize URL, scopes separated by a
// space, offline_access for a refresh token, rotating refresh tokens, a JSON token request.
const ATLASSIAN_OAUTH: Omit<ProviderSpec, "display_name"> = {
  auth_mode: "OAUTH2",
  authorization_url: "https://auth.atlassian.com/authorize",
  token_url: "https://auth.atlassian.com/oauth/token",
  authorization_params: { audience: "api.atlassian.com", prompt: "consent" },
  scope_separator: " ",
  default_scopes: ["offline_access"],
  body_format: "json",
};
const NO_ATLASSIAN_REVOKE = "No revoke_url: the 3LO pages document none.";
// The site's own host (acme in acme.atlassian.net): basic-auth calls go there, and 3LO apps match it
// against accessible-resources to pick the cloud id.
const ATLASSIAN_SUBDOMAIN: FieldSchema = {
  type: "string",
  title: "Site",
  description: "The acme in acme.atlassian.net.",
  pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$",
};
const ATLASSIAN_SITE: Record<string, FieldSchema> = { subdomain: { ...ATLASSIAN_SUBDOMAIN, optional: true } };

export const WORK: OwnedCatalog = {
  slack: {
    spec: {
      display_name: "Slack",
      auth_mode: "OAUTH2",
      authorization_url: "https://slack.com/oauth/v2/authorize",
      token_url: "https://slack.com/api/oauth.v2.access",
      scope_separator: ",",
      // oauth.v2.access: "supply the Client ID and Client Secret using the HTTP Basic authentication scheme".
      token_request_auth_method: "basic",
      alternate_access_token_response_path: "authed_user",
      token_response_metadata: [
        "team.id",
        "team.name",
        "enterprise.id",
        "bot_user_id",
        "app_id",
        "incoming_webhook.url",
        "incoming_webhook.channel",
        "incoming_webhook.channel_id",
        "incoming_webhook.configuration_url",
      ],
      proxy: { base_url: "https://slack.com/api" },
    },
    source: [
      "https://docs.slack.dev/authentication/installing-with-oauth",
      "https://docs.slack.dev/reference/methods/oauth.v2.access",
      "https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks",
      "https://docs.slack.dev/authentication/using-token-rotation",
      "https://docs.slack.dev/authentication/using-pkce",
    ],
    verified: true,
    note: "No PKCE: it is optional for Slack, and turning it on marks the app a public client, one way. No revoke_url: Slack revokes with auth.revoke, which takes the token being revoked as its own credential, not RFC 7009.",
  },
  "slack-mcp": {
    spec: {
      display_name: "Slack MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.slack.com/mcp",
      client_registration: "static",
    },
    source: ["https://docs.slack.dev/ai/mcp-server"],
    verified: true,
    note: "Slack doesn't support dynamic client registration: the connection needs a registered Slack app's clientId and clientSecret.",
  },
  linear: {
    spec: {
      display_name: "Linear",
      auth_mode: "OAUTH2",
      authorization_url: "https://linear.app/oauth/authorize",
      token_url: "https://api.linear.app/oauth/token",
      revoke_url: "https://api.linear.app/oauth/revoke",
      scope_separator: ",",
      proxy: { base_url: "https://api.linear.app" },
    },
    source: ["https://linear.app/developers/oauth-2-0-authentication.md"],
    verified: true,
  },
  "linear-mcp": {
    spec: {
      display_name: "Linear MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.linear.app/mcp",
    },
    source: ["https://linear.app/docs/mcp"],
    verified: true,
  },
  notion: {
    spec: {
      display_name: "Notion",
      auth_mode: "OAUTH2",
      authorization_url: "https://api.notion.com/v1/oauth/authorize",
      token_url: "https://api.notion.com/v1/oauth/token",
      revoke_url: "https://api.notion.com/v1/oauth/revoke",
      authorization_params: { owner: "user" },
      token_request_auth_method: "basic",
      body_format: "json",
      proxy: {
        base_url: "https://api.notion.com",
        // Every API call needs Notion-Version. 2022-06-28 is the version these connections have always
        // sent; Notion has "no plans to stop supporting older API versions". Set notion_version to move.
        headers: { "notion-version": "${connectionConfig.notion_version} || 2022-06-28" },
      },
      connection_config: {
        notion_version: {
          type: "string",
          title: "Notion API version",
          description:
            "Optional: the Notion-Version sent on API calls, such as 2026-03-11. Default 2022-06-28.",
          pattern: "^\\d{4}-\\d{2}-\\d{2}$",
          optional: true,
        },
      },
    },
    source: [
      "https://developers.notion.com/docs/authorization",
      "https://developers.notion.com/reference/revoke-token.md",
      "https://developers.notion.com/reference/versioning.md",
    ],
    verified: true,
    note: "API calls send Notion-Version 2022-06-28 unless connectionConfig.notion_version names another (Notion's versioning page lists 2026-03-11 as the newest; 2025-09-03 and 2026-03-11 change the database endpoints). No version is sent to the token endpoint.",
  },
  "notion-mcp": {
    spec: {
      display_name: "Notion MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.notion.com/mcp",
    },
    source: ["https://developers.notion.com/guides/mcp/build-mcp-client"],
    verified: true,
  },
  asana: {
    spec: {
      display_name: "Asana",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.asana.com/-/oauth_authorize",
      token_url: "https://app.asana.com/-/oauth_token",
      revoke_url: "https://app.asana.com/-/oauth_revoke",
      scope_separator: " ",
      proxy: { base_url: "https://app.asana.com" },
    },
    source: ["https://developers.asana.com/docs/oauth", "https://developers.asana.com/docs/quick-start"],
    verified: true,
  },
  "asana-mcp": {
    spec: {
      display_name: "Asana MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.asana.com/v2/mcp",
    },
    source: ["https://developers.asana.com/docs/using-asanas-mcp-server"],
    verified: true,
    note: "The page doesn't say whether dynamic client registration works; set clientId if the server refuses to register one.",
  },
  monday: {
    spec: {
      display_name: "monday.com",
      auth_mode: "OAUTH2",
      authorization_url: "https://auth.monday.com/oauth2/authorize",
      token_url: "https://auth.monday.com/oauth_ms/oauth/token",
      revoke_url: "https://auth.monday.com/oauth_ms/oauth/revoke",
      scope_separator: " ",
      proxy: { base_url: "https://api.monday.com" },
    },
    source: [
      "https://auth.monday.com/.well-known/oauth-authorization-server",
      "https://developer.monday.com/apps/docs/oauth-2-1",
      "https://developer.monday.com/api-reference/docs/authentication.md",
    ],
    verified: true,
    note: "OAuth 2.1 flow (expiring tokens, rotating refresh tokens, PKCE S256). The GraphQL API is at /v2.",
  },
  "monday-mcp": {
    spec: {
      display_name: "monday.com MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.monday.com/mcp",
    },
    source: ["https://developer.monday.com/api-reference/docs/mondaycom-mcp.md"],
    verified: true,
  },
  clickup: {
    spec: {
      display_name: "ClickUp",
      auth_mode: "OAUTH2",
      authorization_url: "https://app.clickup.com/api",
      token_url: "https://api.clickup.com/api/v2/oauth/token",
      proxy: { base_url: "https://api.clickup.com" },
    },
    source: [
      "https://developer.clickup.com/docs/authentication",
      "https://developer.clickup.com/reference/getaccesstoken",
    ],
    verified: true,
    note: "No scopes (people pick Workspaces) and no refresh token: the access token 'currently does not expire'. API paths are under /api/v2.",
  },
  trello: {
    spec: {
      display_name: "Trello",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.trello.com",
        headers: {
          authorization: 'OAuth oauth_consumer_key="${apiKey}", oauth_token="${credentials.apiToken}"',
        },
        verification: { endpoints: ["/1/members/me"] },
      },
      credentials: {
        apiKey: { type: "string", title: "API key", secret: false },
        apiToken: { type: "string", title: "Token", secret: true },
      },
    },
    source: ["https://developer.atlassian.com/cloud/trello/guides/rest-api/authorization/"],
    verified: true,
    note: "API paths are under /1.",
  },
  airtable: {
    spec: {
      display_name: "Airtable",
      auth_mode: "OAUTH2",
      authorization_url: "https://airtable.com/oauth2/v1/authorize",
      token_url: "https://airtable.com/oauth2/v1/token",
      scope_separator: " ",
      // "Required if your integration has a client_secret": Basic client_id:client_secret.
      token_request_auth_method: "basic",
      proxy: { base_url: "https://api.airtable.com" },
    },
    source: [
      "https://airtable.com/developers/web/api/oauth-reference",
      "https://airtable.com/developers/web/api/authentication.md",
    ],
    verified: true,
    note: "No revoke_url: Airtable documents none. PKCE S256 is required, which open-connect always sends. API paths are under /v0.",
  },
  "airtable-pat": {
    spec: {
      display_name: "Airtable (personal access token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.airtable.com",
        headers: { authorization: "Bearer ${apiKey}" },
        verification: { endpoints: ["/v0/meta/whoami"] },
      },
      credentials: { apiKey: { type: "string", title: "Personal access token", secret: true } },
    },
    source: [
      "https://airtable.com/developers/web/api/authentication.md",
      "https://airtable.com/developers/web/api/get-user-id-scopes",
    ],
    verified: true,
  },
  "airtable-mcp": {
    spec: {
      display_name: "Airtable MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.airtable.com/mcp",
    },
    source: ["https://support.airtable.com/docs/using-the-airtable-mcp-server.md"],
    verified: true,
  },
  github: {
    spec: {
      display_name: "GitHub",
      auth_mode: "OAUTH2",
      authorization_url: "https://github.com/login/oauth/authorize",
      token_url: "https://github.com/login/oauth/access_token",
      scope_separator: " ",
      proxy: { base_url: "https://api.github.com" },
    },
    source: ["https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps"],
    verified: true,
    note: "No revoke_url: GitHub revokes through its REST API with Basic client auth, not RFC 7009.",
  },
  "github-app": {
    spec: {
      display_name: "GitHub App",
      auth_mode: "APP",
      proxy: { base_url: "https://api.github.com" },
      // Learned at install time: GitHub sends installation_id to the setup URL; appPublicLink is the
      // app's public page (https://github.com/apps/<slug>), where installs start.
      connection_config: {
        appPublicLink: {
          type: "string",
          title: "App public link",
          pattern: "^https://\\S+$",
          automated: true,
        },
        installation_id: { type: "string", title: "Installation id", pattern: "^\\d+$", automated: true },
      },
    },
    source: [
      "https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app",
      "https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-setup-url",
    ],
    verified: true,
    note: "open-connect signs the app JWT and mints installation tokens itself (github.ts); the entry only names the API.",
  },
  "github-pat": {
    spec: {
      display_name: "GitHub (personal access token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://api.github.com",
        headers: {
          authorization: "Bearer ${apiKey}",
          accept: "application/vnd.github+json",
          // 2022-11-28 is GitHub's default version, supported until March 10, 2028.
          "x-github-api-version": "${connectionConfig.version} || 2022-11-28",
        },
        verification: { endpoints: ["/user"] },
      },
      connection_config: {
        version: {
          type: "string",
          title: "REST API version",
          description: "Optional: the X-GitHub-Api-Version to send, such as 2026-03-10. Default 2022-11-28.",
          pattern: "^\\d{4}-\\d{2}-\\d{2}$",
          optional: true,
        },
      },
      credentials: { apiKey: { type: "string", title: "Personal access token", secret: true } },
    },
    source: [
      "https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api",
      "https://docs.github.com/en/rest/about-the-rest-api/api-versions",
      "https://docs.github.com/en/rest/users/users",
      "https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps",
    ],
    verified: true,
  },
  gitlab: {
    spec: {
      display_name: "GitLab",
      auth_mode: "OAUTH2",
      authorization_url:
        "https://${connectionConfig.hostname}/oauth/authorize || https://gitlab.com/oauth/authorize",
      token_url: "https://${connectionConfig.hostname}/oauth/token || https://gitlab.com/oauth/token",
      revoke_url: "https://${connectionConfig.hostname}/oauth/revoke || https://gitlab.com/oauth/revoke",
      scope_separator: " ",
      proxy: { base_url: "https://${connectionConfig.hostname} || https://gitlab.com" },
      connection_config: {
        hostname: {
          type: "string",
          title: "Host",
          description: "Self-managed GitLab only: the instance's host, such as gitlab.example.com.",
          optional: true,
        },
      },
    },
    source: ["https://docs.gitlab.com/api/oauth2/", "https://docs.gitlab.com/api/rest/"],
    verified: true,
    note: "The docs write every URL on a placeholder host (gitlab.example.com); gitlab.com is GitLab's own instance. REST paths are under /api/v4.",
  },
  "gitlab-pat": {
    spec: {
      display_name: "GitLab (personal access token)",
      auth_mode: "API_KEY",
      proxy: {
        base_url: "https://${connectionConfig.hostname} || https://gitlab.com",
        headers: { "private-token": "${apiKey}" },
        verification: { endpoints: ["/api/v4/personal_access_tokens/self"] },
      },
      connection_config: {
        hostname: {
          type: "string",
          title: "Host",
          description: "Self-managed GitLab only: the instance's host, such as gitlab.example.com.",
          optional: true,
        },
      },
      credentials: { apiKey: { type: "string", title: "Personal access token", secret: true } },
    },
    source: ["https://docs.gitlab.com/api/rest/", "https://docs.gitlab.com/api/personal_access_tokens/"],
    verified: true,
    note: "REST paths are under /api/v4.",
  },
  bitbucket: {
    spec: {
      display_name: "Bitbucket",
      auth_mode: "OAUTH2",
      authorization_url: "https://bitbucket.org/site/oauth2/authorize",
      token_url: "https://bitbucket.org/site/oauth2/access_token",
      token_request_auth_method: "basic",
      // "All Bitbucket Cloud requests start with the https://api.bitbucket.org/2.0 prefix".
      proxy: { base_url: "https://api.bitbucket.org" },
    },
    source: [
      "https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/",
      "https://confluence.atlassian.com/bitbucket/use-the-bitbucket-rest-apis-222724129.html",
    ],
    verified: false,
    note: "Scopes are set on the consumer, not per request. API paths are under /2.0. The OAuth page names no revoke endpoint.",
  },
  atlassian: {
    spec: { display_name: "Atlassian", ...ATLASSIAN_OAUTH, proxy: { base_url: "https://api.atlassian.com" } },
    source: [ATLASSIAN_JIRA, ATLASSIAN_CONFLUENCE],
    verified: true,
    note: NO_ATLASSIAN_REVOKE,
  },
  jira: {
    spec: {
      display_name: "Jira",
      ...ATLASSIAN_OAUTH,
      proxy: { base_url: "https://api.atlassian.com" },
      connection_config: ATLASSIAN_SITE,
    },
    source: [ATLASSIAN_JIRA],
    verified: true,
    note: `${NO_ATLASSIAN_REVOKE} Calls go to https://api.atlassian.com/ex/jira/{cloudid}/…; the cloud id comes from accessible-resources after connect.`,
  },
  confluence: {
    spec: {
      display_name: "Confluence",
      ...ATLASSIAN_OAUTH,
      proxy: { base_url: "https://api.atlassian.com" },
      connection_config: ATLASSIAN_SITE,
    },
    source: [ATLASSIAN_CONFLUENCE],
    verified: true,
    note: `${NO_ATLASSIAN_REVOKE} Calls go to https://api.atlassian.com/ex/confluence/{cloudid}/…; the cloud id comes from accessible-resources after connect.`,
  },
  "jira-basic": {
    spec: {
      display_name: "Jira (API token)",
      auth_mode: "BASIC",
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.atlassian.net",
        verification: { endpoints: ["/rest/api/3/myself"] },
      },
      connection_config: {
        subdomain: ATLASSIAN_SUBDOMAIN,
      },
      credentials: {
        username: { type: "string", title: "Atlassian account email", secret: false },
        password: { type: "string", title: "API token", secret: true },
      },
    },
    source: ["https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/"],
    verified: true,
    note: "The username is the account's email and the password an API token. REST paths are under /rest/api.",
  },
  "confluence-basic": {
    spec: {
      display_name: "Confluence (API token)",
      auth_mode: "BASIC",
      proxy: {
        base_url: "https://${connectionConfig.subdomain}.atlassian.net",
        // The page's curl examples send Content-Type: application/json.
        headers: { "content-type": "application/json" },
      },
      connection_config: {
        subdomain: ATLASSIAN_SUBDOMAIN,
      },
      credentials: {
        username: { type: "string", title: "Atlassian account email", secret: false },
        password: { type: "string", title: "API token", secret: true },
      },
    },
    source: ["https://developer.atlassian.com/cloud/confluence/basic-auth-for-rest-apis/"],
    verified: true,
    note: "The username is the account's email and the password an API token. REST paths are under /wiki/rest/api.",
  },
  "atlassian-mcp": {
    spec: {
      display_name: "Atlassian MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.atlassian.com/v2/mcp",
    },
    source: [
      "https://support.atlassian.com/atlassian-rovo-mcp-server/docs/getting-started-with-the-atlassian-remote-mcp-server/",
    ],
    verified: true,
  },
};
