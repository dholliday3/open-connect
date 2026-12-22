# @dholliday3/open-connect

Connections to third-party tools for AI agents, the way Better Auth does sign-in: a TypeScript library you import, with its tables in your own Postgres. It handles OAuth, API keys and app installs, keeps tokens encrypted and fresh, and gives each tool call a token only when the code and the config both allow it.

```sh
pnpm add @dholliday3/open-connect pg
OPEN_CONNECT_DATABASE_URL=postgres://… pnpm exec open-connect migrate
```

```ts
import { isRefusal, openConnect } from "@dholliday3/open-connect";
import { postgresStorage } from "@dholliday3/open-connect/postgres";
import pg from "pg";

const pool = new pg.Pool({ connectionString: process.env.OPEN_CONNECT_DATABASE_URL });
// Without a listener, one idle connection dropped by the database ends the process.
pool.on("error", (error) => console.error("Lost an idle database connection:", error.message));

export const connect = openConnect({
  storage: postgresStorage(pool),
  // A base64 32-byte key, kept outside the database: `open-connect generate-key`.
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY! } },
  // Where you mount connect.handler. The provider's callback is `${baseUrl}/callback`.
  baseUrl: "https://app.example.com/connect",
  connections: {
    linear: { provider: "linear", clientId: process.env.LINEAR_CLIENT_ID, clientSecret: process.env.LINEAR_CLIENT_SECRET },
  },
  // Scopes in code...
  tools: { "linear.read": { connection: "linear", scopes: ["read"], token: "user", capability: "linear.read" } },
  // ...permission in config.
  grants: { "linear.read": ["user:alice"] },
  // From your app's own session, so a connect link only works for the person it was made for.
  authenticate: async (request) => ({ type: "user", id: await userIdFrom(request) }),
});

// In a tool: a token for exactly this call, refreshed when it needs to be, or a refusal.
const principal = { type: "user", id: "alice" } as const;
try {
  const { headers } = await connect.token({ connection: "linear", principal, tool: "linear.read" });
} catch (error) {
  if (!isRefusal(error)) throw error;
  // error.code says why, such as not_connected, and error.connectUrl is the link to send that person.
}
```

`connect.handler` is one Web `(Request) => Promise<Response>` with the connect pages, the callback and the disconnect route: `app.all("/connect/*", (c) => connect.handler(c.req.raw))` in Hono, or `GET`, `POST` and `DELETE` of a catch-all route in Next.js.

| Import | What it has |
|---|---|
| `@dholliday3/open-connect` | `openConnect()`, in-memory storage for tests, `Refusal` and the types |
| `@dholliday3/open-connect/postgres` | `postgresStorage()` and `migrate()`; needs `pg` 8 |
| `@dholliday3/open-connect/client` | `createClient()`, for calling [the service](https://github.com/dholliday3/open-connect/tree/main/packages/server) instead |
| `open-connect` (CLI) | `migrate`, `rotate-key`, `generate-key` |

Node 22.18 or later. Any Postgres URL works, transaction-mode poolers included. For an eve agent, use [`@dholliday3/open-connect-eve`](https://github.com/dholliday3/open-connect/tree/main/packages/eve).

Every flow is tested against a local fake provider; none has been run against a real provider's API yet ([what to check first](https://github.com/dholliday3/open-connect/blob/main/docs/setup.md#not-yet-run-against-real-providers)).

- [Set it up, step by step](https://github.com/dholliday3/open-connect/blob/main/docs/setup.md)
- [How it works, and why](https://github.com/dholliday3/open-connect/blob/main/docs/design.md)
- [The provider catalog](https://github.com/dholliday3/open-connect/blob/main/docs/providers.md)

MIT.
