import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

const FAKE = "http://127.0.0.1:4400";
const HONO = "http://localhost:4301";
const NEXT = "http://localhost:4302";
const SERVICE_APP = "http://localhost:4303";
const SERVICE = "http://localhost:4304";

// The service keeps credentials in its own Postgres, so its project needs one.
const DATABASE_URL = process.env.OPEN_CONNECT_TEST_DATABASE_URL;
if (process.env.CI && !DATABASE_URL)
  throw new Error("Set OPEN_CONNECT_TEST_DATABASE_URL for the service project.");
const SERVICE_TOKEN = `oc_${randomBytes(32).toString("base64url")}`;

// Each example runs as a real server against the fake provider in its own process, and so does the
// service with a tiny app that reaches it only through @dholliday3/open-connect-client. Build the workspace
// first (`pnpm build` and `pnpm --filter @dholliday3/open-connect-example-next build`).
export default defineConfig({
  testDir: "tests",
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: { ...devices["Desktop Chrome"], trace: "retain-on-failure" },
  projects: [
    { name: "hono", use: { baseURL: HONO } },
    { name: "next", use: { baseURL: NEXT } },
    ...(DATABASE_URL ? [{ name: "service", use: { baseURL: SERVICE_APP } }] : []),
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
    ...(DATABASE_URL
      ? [
          {
            command: "node src/main.ts",
            cwd: "../../packages/server",
            url: `${SERVICE}/healthz`,
            reuseExistingServer: false,
            env: {
              OPEN_CONNECT_CONFIG: fileURLToPath(new URL("service.config.ts", import.meta.url)),
              DATABASE_URL,
              OPEN_CONNECT_SCHEMA: "open_connect_e2e",
              OPEN_CONNECT_KEY: randomBytes(32).toString("base64"),
              PUBLIC_URL: SERVICE,
              PORT: "4304",
              OPEN_CONNECT_FAKE_PROVIDER_URL: FAKE,
              E2E_APP_URL: SERVICE_APP,
              E2E_SERVICE_TOKEN: SERVICE_TOKEN,
            },
          },
          {
            command: "node service-app.ts",
            url: SERVICE_APP,
            reuseExistingServer: false,
            env: { PUBLIC_URL: SERVICE_APP, SERVICE_URL: SERVICE, SERVICE_TOKEN },
          },
        ]
      : []),
  ],
});
