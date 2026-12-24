# @dholliday3/open-connect-server

The open-connect engine as a standalone service: the same token checks, refresh and connect routes as the library, behind HTTP, with its own Postgres. Backends call it with `@dholliday3/open-connect/client` and a service token. The endpoints, status codes and the auth model are in [docs/design.md §7](../../docs/design.md#7-service-api).

## Run it

1. **A config file.** Start from [`open-connect.example.json`](open-connect.example.json): connections, tools, grants, groups, the origins a connect link may return to, and the callers. `{ "$env": "NAME" }` reads a value from the environment, so the file holds no secrets. A JS or TS module whose default export is the config works too, and can give `groups` as a function.
2. **A service token per caller.** `open-connect-server new-token` prints a token and its sha256. Give the token to the caller as a secret; put `"tokenSha256"` in its entry under `callers` (only use a hash that `new-token` printed: the service can't check the length of a token from its hash), with the connections it may use. Or read the token itself from the environment: `"token": { "$env": "TRIAGE_BOT_SERVICE_TOKEN" }`; it must be at least as long as one `new-token` makes (46 characters). Four flags per caller, all off by default:
   - `"refusalLinks": true` puts a connect link in this caller's `not_connected`, `reconsent_required` and `missing_scope` refusals, and audits each one. Leave it off if refusals can reach a model or a shared channel; mint links for the signed-in person with `connectUrl()` instead.
   - `"manageShared": true` lets this caller make links for, and revoke, the shared app credential (`app:app`). Give it only to an admin backend.
   - `"connectors": true` lets this caller use [self-serve connectors](../../docs/self-serve.md) and list the ones a principal may use.
   - `"manageConnectors": true` lets it call the connector admin routes. The principal it names must still hold `open-connect:admin` from the config's grants.
3. **The environment:**

   | Variable | |
   |---|---|
   | `OPEN_CONNECT_CONFIG` | the config file (or `--config <file>`) |
   | `DATABASE_URL` | the service's own Postgres. Use a role only open-connect uses: it owns the schema (design §8) |
   | `OPEN_CONNECT_KEY` | a base64 32-byte key: `openssl rand -base64 32`. Keep it outside the database |
   | `OPEN_CONNECT_ENCRYPTION_KEYS` | instead of `OPEN_CONNECT_KEY` while rotating: `{"current":"k2","keys":{"k1":"…","k2":"…"}}` |
   | `PUBLIC_URL` | the origin people and providers reach the service at, with no path |
   | `PORT` | default 3000 |
   | `OPEN_CONNECT_SCHEMA` | default `open_connect` |
   | `DATABASE_CONNECT_TIMEOUT_MS` | how long to wait for a new Postgres connection. Unset: pg waits forever. Set it from your network |
   | `OPEN_CONNECT_NANGO_FALLBACK` | `false` looks providers up in open-connect's own catalog only. Default `true` |

4. **The provider's callback URL** is `${PUBLIC_URL}/connect/callback`. Register it in each OAuth app.

`serve` (the default command) checks the config and every connection's provider, applies pending migrations, then listens. On SIGTERM it takes no new calls, finishes the ones in flight and exits. One of those may be a token refresh, where a provider has already replaced the stored refresh token, so give it more than the 30 seconds a provider call may take before it is killed: Docker waits only 10 by default (`docker stop -t 60`, or `stop_grace_period: 60s` in Compose).

### With Node (22.18 or later)

```sh
pnpm install && pnpm build
OPEN_CONNECT_CONFIG=./open-connect.json node packages/server/dist/main.js
```

`node packages/server/src/main.ts` runs the source directly once the workspace is built.

### With Docker

```sh
docker build -f packages/server/Dockerfile -t open-connect-server .   # from the repository root
docker run -p 3000:3000 \
  -v "$PWD/open-connect.json:/config/open-connect.json:ro" -e OPEN_CONNECT_CONFIG=/config/open-connect.json \
  -e DATABASE_URL -e OPEN_CONNECT_KEY -e PUBLIC_URL -e LINEAR_CLIENT_ID -e LINEAR_CLIENT_SECRET -e TRIAGE_BOT_SERVICE_TOKEN \
  open-connect-server
```

The image runs as the `node` user, has a health check on `/healthz`, and its entrypoint takes the same commands: `docker run … open-connect-server rotate-key`.

### As one binary, with Bun

```sh
pnpm build && pnpm --filter @dholliday3/open-connect-server build:binary   # needs Bun; writes packages/server/bin/open-connect-server
OPEN_CONNECT_CONFIG=./open-connect.json packages/server/bin/open-connect-server
```

The binary embeds the provider catalog.

## Call it

```ts
import { createClient } from "@dholliday3/open-connect/client";

const connect = createClient({ url: "https://connect.internal.example.com", token: process.env.OPEN_CONNECT_SERVICE_TOKEN! });

const { headers } = await connect.token(
  { connection: "linear", principal: { type: "user", id: "alice" }, tool: "linear.read" },
  { signal: request.signal }, // cancel when your own request is cancelled
);
// Throws a Refusal, the same class as the library's. not_connected carries no link unless the caller has refusalLinks.
```

A connect link from `connect.connectUrl(...)` (or a refusal, with `refusalLinks`) is a bearer link: whoever opens it within 10 minutes connects their account to the principal it names. Send it only to that person, in a private message.

The client never follows redirects, and a cancelled call, a timeout (`timeoutMs` in the client options, or a per-call `signal`) or a redirect is an `unavailable` refusal. The default timeout is 2 minutes, and `0` turns it off; see design §7.

## Commands

| Command | Does |
|---|---|
| `serve` | the default: migrate, then serve |
| `migrate` | apply pending migrations and exit |
| `prune-audit` | delete audit events older than `--days`, or the config's `audit.retentionDays`; the service never does it by itself, so run this from a cron |
| `rotate-key` | re-encrypt every credential with the current key from `OPEN_CONNECT_ENCRYPTION_KEYS`; exits 1 while a row still uses an old key (design §9) |
| `new-token` | print a new service token and its sha256 |

## What it doesn't do

- **Sign-in for people.** The connect routes run without `authenticate`, so the library's `/connect/connections` routes are off; use `/v1/connections` from a backend.
- **Rate limits.** Only callers with a service token reach `/v1`; put the service behind your own gateway if it faces the internet. Request bodies are capped at the largest legitimate request, derived from the config (design §7, "Request size limits"), and a larger one gets 413.
- **TLS.** Terminate it in front of the service; `PUBLIC_URL` should be `https://` in production, which also gives the browser cookie its `__Host-` prefix.
