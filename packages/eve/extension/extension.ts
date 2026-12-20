import { defineExtension } from "eve/extension";
import { configSchema } from "./lib/config.js";

/**
 * open-connect as an eve extension. Mount it in `agent/extensions/connect.ts`:
 *
 * ```ts
 * import connect from "@dholliday3/open-connect-eve";
 *
 * export default connect({
 *   databaseUrl: process.env.OPEN_CONNECT_DATABASE_URL,
 *   encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } },
 *   allowBearerLinks: true,
 *   connections: { linear: { provider: "linear", clientId: process.env.LINEAR_CLIENT_ID, clientSecret: process.env.LINEAR_CLIENT_SECRET } },
 *   tools: { "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" } },
 *   grants: { "linear.read": ["group:support"] },
 *   eveConnections: { linear: { tool: "linear.read", url: "https://mcp.linear.app/mcp", description: "Linear issues." } },
 * });
 * ```
 *
 * It serves the connect routes at `/eve/v1/open-connect/:path`, gives the agent one connection per entry in
 * `eveConnections`, creates its tables on first use, and builds nothing until then, so `eve build` needs no secrets.
 */
export default defineExtension({ config: configSchema });
