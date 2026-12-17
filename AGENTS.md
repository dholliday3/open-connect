# Operating rules

Read `PLAN.md` first. It is the source of truth for scope and order.

- **Smallest thing that meets the milestone's "Done when."** No option nothing uses, no abstraction for one caller, no framework where a function will do.
- **Fail closed.** Every refusal (outside the grant, missing scope, another principal's connection, expired or revoked credential, bad state) gets a named test before a happy path gets a second one.
- **Secrets.** Never log, print or commit a token, key or client secret. Tests use the fake provider and generated keys.
- **The catalog is data.** Read `@nangohq/providers` at runtime; don't copy it into this repo. Provider-specific code exists only where the catalog needs a hook, and only for providers we support.
- **Tests earn their place.** Each one catches a defect someone would care about and that nothing else catches. No tests that restate the implementation.
- **Comments.** Code explains itself. Add a comment only when it is truly needed, and keep it to one line.
- **Writing.** Plain and short. Lead with the result. Error messages say what failed and what to do next.
