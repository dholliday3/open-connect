import { OpenConnectError } from "./errors.js";
import type { Storage } from "./storage.js";

/** Rows deleted per statement. Our choice: each delete holds its locks for milliseconds, not minutes. */
export const AUDIT_PRUNE_BATCH = 1_000;
const DAY_MS = 24 * 60 * 60 * 1_000;
/** About a hundred years. A larger number is a unit mistake (milliseconds, say), so it's refused. */
const MAX_RETENTION_DAYS = 36_500;

/** What to keep in `audit_events`. */
export interface AuditOptions {
  /**
   * How many days of audit events `audit.prune()` keeps. Unset, it deletes nothing. Setting it doesn't
   * delete anything by itself either: something has to call prune (docs/setup.md, "Audit retention").
   */
  retentionDays?: number | undefined;
}

export interface PruneAuditResult {
  /** Rows this run deleted. */
  deleted: number;
  /** False when the run stopped at `maxMs` with older rows left; the next run goes on from there. */
  done: boolean;
}

function configError(message: string): OpenConnectError {
  return new OpenConnectError("config_error", message);
}

export function checkRetentionDays(days: unknown, name = "audit.retentionDays"): number {
  if (!Number.isInteger(days) || (days as number) < 1 || (days as number) > MAX_RETENTION_DAYS) {
    throw configError(`${name} must be a whole number of days from 1 to ${MAX_RETENTION_DAYS}.`);
  }
  return days as number;
}

/** Checks the `audit` option. An unknown key is refused: a typo would otherwise keep rows for ever. */
export function checkAuditOptions(audit: unknown, storage: Storage): void {
  if (audit === undefined) return;
  if (typeof audit !== "object" || audit === null || Array.isArray(audit)) {
    throw configError("audit must be an object, like { retentionDays: 90 }.");
  }
  const unknown = Object.keys(audit).find((key) => key !== "retentionDays");
  if (unknown) throw configError(`audit has no option "${unknown}". It takes retentionDays.`);
  const { retentionDays } = audit as AuditOptions;
  if (retentionDays === undefined) return;
  checkRetentionDays(retentionDays);
  if (!storage.pruneAudit) {
    throw configError("audit.retentionDays needs a storage with pruneAudit, and this one has none.");
  }
}

/**
 * Deletes audit events older than `retentionDays`, oldest first, in batches of one statement each.
 * Any number of processes may run it at once: a batch skips rows another one is deleting.
 */
export async function pruneAudit(options: {
  storage: Storage;
  retentionDays: number;
  /** Stop starting new batches after this long. Default: run until no older row is left. */
  maxMs?: number | undefined;
  /** Clock, for tests. */
  now?: (() => Date) | undefined;
}): Promise<PruneAuditResult> {
  const { storage, maxMs } = options;
  if (maxMs !== undefined && !(maxMs >= 0))
    throw configError("maxMs must be a number of milliseconds, 0 or more.");
  const days = checkRetentionDays(options.retentionDays, "retentionDays");
  if (!storage.pruneAudit) throw configError("This storage has no pruneAudit.");
  const before = (options.now?.() ?? new Date()).getTime() - days * DAY_MS;
  const started = performance.now();
  let deleted = 0;
  for (;;) {
    const count = await storage.pruneAudit({ before, limit: AUDIT_PRUNE_BATCH });
    deleted += count;
    if (count < AUDIT_PRUNE_BATCH) return { deleted, done: true };
    if (maxMs !== undefined && performance.now() - started >= maxMs) return { deleted, done: false };
  }
}
