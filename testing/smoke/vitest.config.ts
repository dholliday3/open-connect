import { defineConfig } from "vitest/config";

// Live smoke tests against real providers. The root config never includes suites/; run them with
// `pnpm smoke`. Each suite skips unless OPEN_CONNECT_SMOKE=1 and its provider's variables are set.
export default defineConfig({
  root: import.meta.dirname,
  resolve: { conditions: ["open-connect-source"] },
  ssr: { resolve: { conditions: ["open-connect-source"] } },
  test: {
    include: ["suites/**/*.smoke.ts"],
    // One provider at a time: interactive connects share one local port, and logs stay readable.
    fileParallelism: false,
  },
});
