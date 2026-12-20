# Operating rules

open-connect gives AI agents and apps connections to third-party tools. It is a library in the app's own Postgres, like Better Auth, and the same engine also runs as a service.

## Goal: drop into an agent

open-connect installs into an eve agent the way Better Auth installs into an app: add one package, mount it in one file with config, set env vars, deploy. Judge every change against that.

- **One install, one mount.** `pnpm add @dholliday3/open-connect-eve`, then `agent/extensions/connect.ts` with config. The eve extension brings the connect routes and one connection per configured tool, works out eve's sign-in callback origin itself, and creates its tables on first use where the database role allows it. An adopter writes no channel, connection or origin code.
- **Both eve hosts, both tested.** Self-hosted eve (one long-running Node process: Dokku, a VM, a container) and eve on Vercel (functions freeze after the response, many warm instances, transaction-mode poolers). Credential locks stay lease rows, nothing runs on a background timer, and pools stay small.
- **Builds without secrets.** `eve build` and `next build` load the mount with no env vars set. The engine is built when first used, and a missing key or URL is a `config_error` at that point, not a crash at load.
- **Published, with one copy of eve.** Packages install from npm by name, with eve and `pg` as peers.
- **Other agents through adapters.** `core` is a Web `Request → Response` handler plus `token()`, so any framework can host it (Hono and Next examples). eve is first; another framework gets its own small adapter package, never a change to `core`.
- **Also a service.** The same engine runs as `@dholliday3/open-connect-server` for apps that don't want it in-process. Both stay one engine.
- **Glue lives here.** When an adopter needs code to wire it in, that code belongs in this repo as an option or an adapter, and the adopter's part stays a config object.

## Read first

1. `docs/design.md`: what it is and how it works.
2. `PLAN.md`: what to build next, and how each milestone is proven.

The design doc is the source of truth for behaviour, and the plan for order. If they disagree, follow the design doc and fix the plan in the same pull request.

## Guiding principles

1. **Your data, your database.** The library keeps everything in the app's Postgres, in its own schema. It never calls home and never needs a second service. The service is the same engine with its own Postgres, never a different one.
2. **Scopes in code, permission in config.**
   - Every tool declares the provider scopes it needs, whose token it uses, and the capability it requires.
   - The config decides which tools are on and who holds each capability.
   - Code that isn't enabled and granted can't get a token.
3. **Fail closed.** If a check can't decide (a missing grant, a missing scope, an unknown principal, storage down), the answer is a refusal with a reason, never a token.
4. **The catalog is data.** Provider settings come from open-connect's own catalog (`packages/core/src/providers/catalog/`, every value from the provider's docs, with `source`), then the pinned `@nangohq/providers` as an optional fallback. Read Nango's; don't copy it. A provider gets custom code only when the catalog points to a hook we need, and only for a provider we support.
5. **One engine.** Auth flows, refresh, encryption and the two checks exist once, in `core`. The library, the service, the client and the eve adapter call it. They never reimplement it.
6. **Small footprint.** Postgres is the only infrastructure: no Redis, no queue, no second process for the library. Credential locks are lease rows in Postgres, so they work behind any pooler. A new dependency must earn its place in the pull request that adds it.
7. **Simple first.** Build the smallest thing that meets the milestone's "Done when". No option nothing uses, no abstraction with one caller, no framework where a function will do.
8. **No made-up numbers.** A timeout, buffer or limit comes from the provider (the catalog or its docs), a measurement, or the design doc, and the code says which.

## The loop

1. Take the next milestone in `PLAN.md`, or the task you were given.
2. Branch from `main`.
3. Build it. Every "Done when" item gets a named test. While you iterate, run only the checks for the packages you touch.
4. Tidy the files you touched, their callers and their tests.
5. Run the full checks: type-check, lint, tests, and the build.
6. Do the manual checks the milestone names, and record what you saw in the pull request.
7. Open a pull request with what changed, what was proven, and what remains. Never merge it yourself; Daniel merges.

## Security rules

These apply everywhere, at the strictest level.

- **Never log, print, commit or return to a model** a token, refresh token, API key, private key, client secret, authorization code or PKCE verifier. Error paths get redaction tests.
- **Every credential lookup includes the principal.** One principal can never read another's credential, and there's a test for it.
- **Encryption:** credentials are encrypted at rest with a key from outside the database. Each row stores its key id.
- **Schema access:** the schema is closed to every database role but open-connect's own.
- **OAuth state:** random, used once, short-lived, and checked against the principal that started it. PKCE whenever the provider allows it.
- **Redirects:** a `return_to` must be on an origin the config allows.
- **The service:** service tokens are scoped to named connections, and every token request is audited with the caller.
- **Refusal tests come first:** each refusal gets its test before a happy path gets a second one.

## Code rules

- **TypeScript, strict.** No `any` in public types.
- **`core` stays small.**
  - Runtime dependencies: Node built-ins, the catalog, the MCP SDK's client auth, and undici for the pinned guarded fetch.
  - Routes are Web `Request → Response` handlers, so any framework can mount them.
- **Errors:** a refusal is a typed `Refusal` with a `code`, a plain `message` that says what to do, and a `connectUrl` when that helps. Unexpected provider errors become `provider_error` with the provider's status, never its secrets.
- **Comments:** code explains itself. Add a comment only when it's truly needed, and keep it to one line.
- **Pins:** exact versions for `@nangohq/providers`, the MCP SDK and undici. eve's dev pin is the oldest release we support (1.0.0), since the published extension needs an agent on that eve or newer; raise it only when a feature needs it, and say so in the pull request. The extension takes eve as a peer `*`, as eve's extension docs ask. CI runs on the oldest, a recent and the newest eve. Commit the lockfile.

## Tests: high signal only

A test earns its place only if it:
- can fail because of a real defect someone would care about;
- catches something nothing else catches;
- checks behaviour, not implementation.

**Write:**
- One test per "Done when" item.
- One per refusal.
- One regression test per bug fixed.
- One storage conformance suite, run against every storage.

**Don't write:**
- Tests that restate the implementation or assert a constant.
- Snapshots of large outputs.
- A second happy path through the same branch.

**Test setup:**
- Tests run against `testing/fake-provider`, never a real provider.
- Real providers are manual checks, recorded in the pull request.

## Writing

Docs, errors, commit messages and pull requests: lead with the result, use plain words and short sentences, and prefer a name or a number to an adjective. An error message says what failed and what to do next.

## Don't

- Copy Nango's code or catalog into this repo.
- Add syncs, unified APIs, or wrappers for vendor APIs. Vendors' MCP servers cover those.
- Add Redis, a queue or a second process to the library.
- Push to `main`, merge a pull request, or publish to npm without Daniel's word.
