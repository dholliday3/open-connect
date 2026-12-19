import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Workspace packages resolve to their sources. An alias, not the "source" export condition: that
// condition would also apply to dependencies, and eve's (through the AI SDK) reach eventsource-parser,
// whose "source" export is raw .ts that Node won't strip under node_modules.
const source = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const workspace = {
  "@open-connect/client": source("./packages/client/src/index.ts"),
  "@open-connect/core": source("./packages/core/src/index.ts"),
  "@open-connect/eve": source("./packages/eve/extension/lib/runtime.ts"),
  "@open-connect/postgres": source("./packages/postgres/src/index.ts"),
  "@open-connect/server": source("./packages/server/src/index.ts"),
  "@open-connect/fake-provider": source("./testing/fake-provider/src/index.ts"),
  "@open-connect/storage-conformance": source("./testing/storage-conformance/src/index.ts"),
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
