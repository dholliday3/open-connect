import type { FieldSchema } from "../../catalog.js";
import type { OwnedCatalog } from "./types.js";

/** Supabase's MCP server, limited to one project by ?project_ref= when a ref is given. */
const SUPABASE_MCP_URL =
  "https://mcp.supabase.com/mcp?project_ref=${connectionConfig.projectRef} || https://mcp.supabase.com/mcp";
const SUPABASE_PROJECT_REF: Readonly<FieldSchema> = Object.freeze({
  type: "string",
  title: "Project ref",
  description: "Optional: limit the server to one project, by its ref (the id in its supabase.co host).",
  pattern: "^[a-z0-9]+$",
  optional: true,
});

/**
 * Hosted MCP servers that aren't grouped with their vendor's API entry, and the generic entry. Each
 * URL is the `resource` the server's own RFC 9728 protected-resource metadata names; open-connect
 * discovers the authorization server and registers (or uses a static client) at connect time.
 */
export const MCP: OwnedCatalog = {
  "sentry-mcp": {
    spec: {
      display_name: "Sentry MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.sentry.dev/mcp",
    },
    source: ["https://mcp.sentry.dev/.well-known/oauth-protected-resource/mcp"],
    verified: true,
    note: "The server's protected-resource metadata names https://mcp.sentry.dev/mcp as the resource; Nango's entry used the bare host.",
  },
  // Your own MCP server on Cloudflare Workers: any URL, like mcp-generic.
  "cloudflare-mcp": {
    spec: {
      display_name: "Cloudflare Workers MCP (your server)",
      auth_mode: "MCP_OAUTH2_GENERIC",
      mcp_server_url: "${connectionConfig.mcp_server_url}",
      proxy: { base_url: "${connectionConfig.mcp_server_url}" },
      connection_config: {
        mcp_server_url: {
          type: "string",
          title: "MCP server URL",
          description: "Your Worker's MCP endpoint, such as https://my-mcp.example.workers.dev/mcp.",
          pattern: "^https://\\S+$",
        },
      },
    },
    source: ["https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization"],
    verified: true,
    note: "For Cloudflare's own hosted API server, use cloudflare-api-mcp.",
  },
  "cloudflare-api-mcp": {
    spec: {
      display_name: "Cloudflare API MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.cloudflare.com/mcp",
    },
    source: [
      "https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/index.md",
      "https://mcp.cloudflare.com/.well-known/oauth-protected-resource/mcp",
    ],
    verified: true,
  },
  "miro-mcp": {
    spec: { display_name: "Miro MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.miro.com/" },
    source: ["https://mcp.miro.com/.well-known/oauth-protected-resource"],
    verified: true,
  },
  "canva-mcp": {
    spec: { display_name: "Canva MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.canva.com/mcp" },
    source: ["https://mcp.canva.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "attio-mcp": {
    spec: { display_name: "Attio MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.attio.com/mcp" },
    source: ["https://mcp.attio.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "neon-mcp": {
    spec: { display_name: "Neon MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.neon.tech/mcp" },
    source: ["https://mcp.neon.tech/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  // A personal access token, sent as a Bearer; ?project_ref scopes the server to one project.
  "supabase-mcp": {
    spec: {
      display_name: "Supabase MCP (access token)",
      auth_mode: "API_KEY",
      mcp_server_url: SUPABASE_MCP_URL,
      proxy: { base_url: "https://mcp.supabase.com", headers: { authorization: "Bearer ${apiKey}" } },
      connection_config: { projectRef: { ...SUPABASE_PROJECT_REF } },
      credentials: { apiKey: { type: "string", title: "Personal access token", secret: true } },
    },
    source: ["https://supabase.com/docs/guides/ai-tools/mcp.md"],
    verified: true,
    note: "For OAuth sign-in to the same server, use supabase-mcp-oauth.",
  },
  "supabase-mcp-oauth": {
    spec: {
      display_name: "Supabase MCP (OAuth)",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: SUPABASE_MCP_URL,
      connection_config: { projectRef: { ...SUPABASE_PROJECT_REF } },
    },
    source: [
      "https://supabase.com/docs/guides/ai-tools/mcp.md",
      "https://mcp.supabase.com/.well-known/oauth-protected-resource/mcp",
    ],
    verified: true,
    note: "projectRef, when given, limits the server to that project with ?project_ref=, as on supabase-mcp.",
  },
  "amplitude-mcp": {
    spec: {
      display_name: "Amplitude MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.amplitude.com/mcp",
    },
    source: ["https://mcp.amplitude.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "intercom-mcp": {
    spec: {
      display_name: "Intercom MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.intercom.com/mcp",
    },
    source: ["https://mcp.intercom.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "posthog-mcp": {
    spec: {
      display_name: "PostHog MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.posthog.com/mcp",
    },
    source: ["https://mcp.posthog.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "granola-mcp": {
    spec: {
      display_name: "Granola MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.granola.ai/mcp",
    },
    source: ["https://mcp.granola.ai/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "render-mcp": {
    spec: {
      display_name: "Render MCP (API key)",
      auth_mode: "API_KEY",
      mcp_server_url: "https://mcp.render.com/mcp",
      proxy: { base_url: "https://mcp.render.com", headers: { authorization: "Bearer ${apiKey}" } },
      credentials: { apiKey: { type: "string", title: "Render API key", secret: true } },
    },
    source: ["https://render.com/docs/mcp-server"],
    verified: true,
    note: "For OAuth sign-in to the same server, use render-mcp-oauth.",
  },
  "render-mcp-oauth": {
    spec: {
      display_name: "Render MCP (OAuth)",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.render.com/mcp",
    },
    source: [
      "https://render.com/docs/mcp-server",
      "https://mcp.render.com/.well-known/oauth-protected-resource/mcp",
    ],
    verified: true,
  },
  "vercel-mcp": {
    spec: { display_name: "Vercel MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.vercel.com/" },
    source: ["https://mcp.vercel.com/.well-known/oauth-protected-resource"],
    verified: true,
  },
  "stripe-mcp": {
    spec: { display_name: "Stripe MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.stripe.com" },
    source: ["https://mcp.stripe.com/.well-known/oauth-protected-resource"],
    verified: true,
  },
  "figma-mcp": {
    spec: { display_name: "Figma MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.figma.com/mcp" },
    source: ["https://mcp.figma.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "box-mcp": {
    spec: { display_name: "Box MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.box.com" },
    source: ["https://mcp.box.com/.well-known/oauth-protected-resource"],
    verified: true,
  },
  "webflow-mcp": {
    spec: {
      display_name: "Webflow MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.webflow.com/mcp",
    },
    source: ["https://mcp.webflow.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "honeycomb-mcp": {
    spec: {
      display_name: "Honeycomb MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.honeycomb.io/mcp",
    },
    source: ["https://mcp.honeycomb.io/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "close-mcp": {
    spec: { display_name: "Close MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.close.com/mcp" },
    source: ["https://mcp.close.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "netlify-mcp": {
    spec: {
      display_name: "Netlify MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.netlify.com/mcp",
    },
    source: ["https://docs.netlify.com/build/build-with-ai/netlify-mcp-server/"],
    verified: true,
    note: "Netlify's docs give https://mcp.netlify.com/mcp for new connections; the older netlify-mcp.netlify.app/mcp still works.",
  },
  "salesmsg-mcp": {
    spec: {
      display_name: "Salesmsg MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.salesmessage.com",
    },
    source: ["https://mcp.salesmessage.com/.well-known/oauth-protected-resource"],
    verified: true,
  },
  "highlevel-mcp": {
    spec: {
      display_name: "HighLevel MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://services.leadconnectorhq.com/mcp",
    },
    source: ["https://services.leadconnectorhq.com/mcp/.well-known/oauth-protected-resource/mcp"],
    verified: true,
    note: "HighLevel's docs give a URL per AI client (/mcp/openai/v2/, /mcp/anthropic/v2) and don't mention this one, which the server's own metadata names. If it refuses to connect, set the documented URL as the connector's url.",
  },
  "justworks-mcp": {
    spec: {
      display_name: "Justworks MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.justworks.com",
      client_registration: "static",
    },
    source: [
      "https://mcp.justworks.com/.well-known/oauth-protected-resource",
      "https://help.justworks.com/hc/en-us/articles/52048072257819",
    ],
    verified: true,
    note: "The server offers no dynamic client registration: Justworks issues the clientId and clientSecret on request.",
  },
  "lattice-mcp": {
    spec: {
      display_name: "Lattice MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://api.latticehq.com/mcp",
      client_registration: "static",
    },
    source: [
      "https://api.latticehq.com/.well-known/oauth-protected-resource/mcp",
      "https://help.lattice.com/en-us/articles/15810611-set-up-a-custom-lattice-mcp-server",
    ],
    verified: true,
    note: "The server offers no dynamic client registration: a Lattice admin creates the client under Admin > Platform > MCP Server, with open-connect's callback URL as its redirect URL.",
  },
  "noon-mcp": {
    spec: { display_name: "Noon MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://noon.fly.dev/mcp" },
    source: [
      "https://noon.fly.dev/.well-known/oauth-protected-resource",
      "https://www.noon.ai/integrations/claude",
    ],
    verified: true,
  },
  "ramp-mcp": {
    spec: { display_name: "Ramp MCP", auth_mode: "MCP_OAUTH2", mcp_server_url: "https://mcp.ramp.com/mcp" },
    source: [
      "https://mcp.ramp.com/.well-known/oauth-protected-resource/mcp",
      "https://agents.ramp.com/docs/mcp/setup",
    ],
    verified: true,
    note: "Ramp must allowlist a custom client's exact redirect URL before anyone can sign in: ask Ramp to add open-connect's callback URL.",
  },
  "campfire-mcp": {
    spec: {
      display_name: "Campfire MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://api.meetcampfire.com/mcp",
    },
    source: ["https://api.meetcampfire.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
  },
  "prosperstack-mcp": {
    spec: {
      display_name: "ProsperStack MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.prosperstack.com/v1",
    },
    source: ["https://mcp.prosperstack.com/.well-known/oauth-protected-resource/v1"],
    verified: true,
  },
  "mcp-generic": {
    spec: {
      display_name: "MCP server",
      auth_mode: "MCP_OAUTH2_GENERIC",
      mcp_server_url: "${connectionConfig.mcp_server_url}",
      proxy: { base_url: "${connectionConfig.mcp_server_url}" },
      connection_config: {
        mcp_server_url: {
          type: "string",
          title: "MCP server URL",
          description: "The server's streamable HTTP endpoint, such as https://mcp.example.com/mcp.",
        },
      },
    },
    // Not a vendor: open-connect discovers the server's authorization server per the MCP spec.
    source: ["https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization"],
    verified: true,
  },
};
