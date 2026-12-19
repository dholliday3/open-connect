import connect from "@open-connect/eve";
import { keep } from "../lib/check.ts";

// All an agent writes. `eve build` runs with none of these set; open-connect is built on first use.
export default connect({
  databaseUrl: process.env.OPEN_CONNECT_DATABASE_URL,
  schema: process.env.OPEN_CONNECT_SCHEMA,
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } },
  publicUrl: process.env.AGENT_URL,
  allowBearerLinks: true,
  connections: {
    linear: {
      provider: "linear",
      clientId: process.env.LINEAR_CLIENT_ID,
      clientSecret: process.env.LINEAR_CLIENT_SECRET,
    },
  },
  tools: {
    "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" },
  },
  grants: { "linear.read": ["group:support"] },
  groups: (principal) => (principal.id === "slack:T1:U1" ? ["support"] : []),
  eveConnections: {
    linear: {
      tool: "linear.read",
      url: "https://mcp.linear.app/mcp",
      description: "Linear: issues and projects.",
    },
  },
  // Only for check.mjs: keeps the built instance so its route can ask for a token.
  onReady: keep,
});
