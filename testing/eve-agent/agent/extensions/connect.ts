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
  connectors: { connectionName: ({ slug }) => (slug === "notes" ? "notes-app" : slug) },
  audit: { retentionDays: 90 },
});
