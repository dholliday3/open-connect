# open-connect

Connections to third-party tools for AI agents, the way Better Auth does sign-in: a TypeScript library you import, with its tables in your own Postgres. It handles OAuth, API keys and app installs, keeps tokens encrypted and fresh, and gives each tool call a token only when the code and the config both allow it.

**Status:** planning. Nothing is built yet.

- [docs/design.md](docs/design.md): what it is, how it works, and why.
- [PLAN.md](PLAN.md): milestones, each with how it's proven.
- [AGENTS.md](AGENTS.md): guiding principles and rules for anyone, person or agent, working on it.

Siblings: [open-inbox](https://github.com/dholliday3/open-inbox) (an always-on inbox and outbox) and [open-memory](https://github.com/dholliday3/open-memory) (agent memory as sourced notes) reads the same groups resolver and grants format, so one access config covers what an agent may do and what it may remember.

## The idea in one example

```ts
import { openConnect } from "open-connect";
import { postgres } from "open-connect/pg";

export const connect = openConnect({
  storage: postgres(pool),                    // your app's Postgres, in its own schema
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY! } }, // kept outside the database
  connections: { linear: { provider: "linear", clientId, clientSecret } },
  tools: {
    "linear.issue.create": { connection: "linear", scopes: ["write"], token: "user", capability: "linear.write" },
  },
  grants: { "linear.write": ["group:engineering"] },
});

// In an eve connection:
auth: { getToken: (ctx) => connect.token({ connection: "linear", principal: ctx.user, tool: "linear.issue.create" }) }
```

The same engine also runs as a standalone service with its own Postgres, for callers that can't import TypeScript. `open-connect/client` exposes the same `token()` over HTTP, so switching is one import.
