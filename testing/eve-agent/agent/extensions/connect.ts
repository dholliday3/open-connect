import { appendFileSync } from "node:fs";
import connect from "@dholliday3/open-connect-eve";

export default connect({
  databaseUrl: process.env.OPEN_CONNECT_DATABASE_URL,
  schema: process.env.OPEN_CONNECT_SCHEMA,
  encryptionKeys: { current: "k1", keys: { k1: process.env.OPEN_CONNECT_KEY } },
  publicUrl: process.env.AGENT_URL,
  allowBearerLinks: true,
  allowHosts: ["127.0.0.1"],
  definitionsRefreshMs: 0,
  connections: {},
  groups: { team: ["ada", "bob"] },

  // The agent has a notes__list tool of its own, and from eve 1.26 a connection called `notes` would claim it.
  connectors: {
    connectionName: ({ slug }) => (slug === "notes" ? "notes-app" : slug),
    // A rule that reads the call's input, for one connector.
    approval: ({ slug }, base) =>
      slug !== "ruled"
        ? undefined
        : (ctx) => {
            const { q } = ctx.toolInput as { q?: string };
            if (q === "theirs") return { type: "denied", reason: "Only its own comments." };
            if (q === "broken") throw new Error("the rule broke");
            return base(ctx);
          },
    allowJoinedTurns: ({ slug }) => slug === "shared-key",
    onUnavailable: (problem) => appendFileSync(process.env.UNAVAILABLE_LOG!, `${JSON.stringify(problem)}\n`),
  },
  audit: { retentionDays: 90 },
});
