import type { OwnedCatalog } from "./types.js";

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
  },
  "cloudflare-mcp": {
    spec: {
      display_name: "Cloudflare MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.cloudflare.com/mcp",
    },
    source: ["https://mcp.cloudflare.com/.well-known/oauth-protected-resource/mcp"],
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
  "supabase-mcp": {
    spec: {
      display_name: "Supabase MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.supabase.com/mcp",
    },
    source: ["https://mcp.supabase.com/.well-known/oauth-protected-resource/mcp"],
    verified: true,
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
      display_name: "Render MCP",
      auth_mode: "MCP_OAUTH2",
      mcp_server_url: "https://mcp.render.com/mcp",
    },
    source: ["https://mcp.render.com/.well-known/oauth-protected-resource/mcp"],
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
      mcp_server_url: "https://netlify-mcp.netlify.app/mcp",
    },
    source: ["https://netlify-mcp.netlify.app/.well-known/oauth-protected-resource/mcp"],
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
