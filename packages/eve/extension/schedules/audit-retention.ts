import { defineSchedule } from "eve/schedules";
import extension from "../extension.js";
import type { ConnectExtensionConfig } from "../lib/config.js";
import { ready } from "../lib/connect.js";

/** Our choice: well inside a serverless function's time limit. What's left goes in the next run. */
const MAX_MS = 60_000;

/**
 * Deletes audit events older than the mount's `audit.retentionDays`, once a day. Without that setting it
 * returns before it opens a database connection. eve reads the cron at build, so it can't come from the
 * mount: to run at another time, put your own `schedules/audit-retention.ts` in the mount directory.
 */
export default defineSchedule({
  cron: "17 3 * * *",
  async run() {
    const { audit } = extension.config as ConnectExtensionConfig;
    if (audit?.retentionDays === undefined) return;
    await (await ready()).audit.prune({ maxMs: MAX_MS });
  },
});
