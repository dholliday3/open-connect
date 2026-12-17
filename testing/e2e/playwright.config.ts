import { defineConfig, devices } from "@playwright/test";

const FAKE = "http://127.0.0.1:4400";
const HONO = "http://localhost:4301";
const NEXT = "http://localhost:4302";

// Each example runs as a real server against the fake provider in its own process. Build the
// workspace first (`pnpm build` and `pnpm --filter @open-connect/example-next build`).
export default defineConfig({
  testDir: "tests",
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: { ...devices["Desktop Chrome"], trace: "retain-on-failure" },
  projects: [
    { name: "hono", use: { baseURL: HONO } },
    { name: "next", use: { baseURL: NEXT } },
  ],
  webServer: [
    {
      command: "node fake-server.ts",
      url: `${FAKE}/api/me`,
      // /api/me answers 401 without a token, which still means the server is up.
      reuseExistingServer: false,
      env: { FAKE_PORT: "4400" },
    },
    {
      command: "node src/server.ts",
      cwd: "../../examples/hono",
      url: HONO,
      reuseExistingServer: false,
      env: { PUBLIC_URL: HONO, OPEN_CONNECT_FAKE_PROVIDER_URL: FAKE },
    },
    {
      command: "pnpm exec next start -p 4302",
      cwd: "../../examples/next",
      url: NEXT,
      reuseExistingServer: false,
      env: { PUBLIC_URL: NEXT, OPEN_CONNECT_FAKE_PROVIDER_URL: FAKE, NEXT_TELEMETRY_DISABLED: "1" },
    },
  ],
});
