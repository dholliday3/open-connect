# open-connect

Connections to third-party tools for AI agents, the way Better Auth does sign-in: a TypeScript library you import, with its tables in your own Postgres. It handles OAuth, API keys and app installs, keeps tokens encrypted and fresh, and gives each tool call a token only when the code and the config both allow it.

**Status:** planning. Nothing is built yet. Read [PLAN.md](PLAN.md).

## The idea in one example

```ts
import { openConnect } from "open-connect";
import { postgres } from "open-connect/pg";

export const connect = openConnect({
  storage: postgres(pool),                    // your app's Postgres, in its own schema
  encryptionKey: process.env.OPEN_CONNECT_KEY, // kept outside the database
  connections: { linear: { provider: "linear", clientId, clientSecret } },
  tools: {
    "linear.issue.create": { connection: "linear", scopes: ["write"], capability: "linear.write" },
  },
  grants: { "linear.write": ["group:engineering"] },
});

// In an eve connection:
auth: { getToken: (ctx) => connect.token({ connection: "linear", principal: ctx.user, tool: "linear.issue.create" }) }
```

The same engine also runs as a standalone service with its own Postgres, for callers that can't import TypeScript. `open-connect/client` exposes the same `token()` over HTTP, so switching is one import.
