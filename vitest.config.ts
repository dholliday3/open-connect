import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Workspace packages resolve to their sources. An alias, not the "source" export condition: that
// condition would also apply to dependencies, and eve's (through the AI SDK) reach eventsource-parser,
// whose "source" export is raw .ts that Node won't strip under node_modules.
const source = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const workspace = {
  "@dholliday3/open-connect": source("./packages/open-connect/src/index.ts"),
  "@dholliday3/open-connect/client": source("./packages/open-connect/src/client.ts"),
  "@dholliday3/open-connect/postgres": source("./packages/open-connect/src/postgres.ts"),
  "@dholliday3/open-connect-client": source("./packages/client/src/index.ts"),
  "@dholliday3/open-connect-core": source("./packages/core/src/index.ts"),
  "@dholliday3/open-connect-eve": source("./packages/eve/extension/lib/runtime.ts"),
  "@dholliday3/open-connect-postgres": source("./packages/postgres/src/index.ts"),
  "@dholliday3/open-connect-postgres/cli": source("./packages/postgres/src/cli.ts"),
  "@dholliday3/open-connect-server": source("./packages/server/src/index.ts"),
  "@dholliday3/open-connect-fake-provider": source("./testing/fake-provider/src/index.ts"),
  "@dholliday3/open-connect-storage-conformance": source("./testing/storage-conformance/src/index.ts"),
};

export default defineConfig({
  resolve: {
    alias: Object.entries(workspace).map(([find, replacement]) => ({
      find: new RegExp(`^${find}$`),
      replacement,
    })),
  },
  test: {
    include: ["packages/*/test/**/*.test.ts", "testing/*/test/**/*.test.ts", "examples/*/test/**/*.test.ts"],
    testTimeout: 20_000,
  },
});
