import { describe, expect, it } from "vitest";
import { AUDIT_PRUNE_BATCH, pruneAudit } from "../src/audit.js";
import { openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { OpenConnectOptions } from "../src/types.js";
import { key } from "./helpers.js";

const NOW = Date.parse("2026-12-24T00:00:00Z");
const DAY = 24 * 60 * 60 * 1_000;

function app(audit: OpenConnectOptions["audit"], storage: Storage = memoryStorage()) {
  const connect = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {},
    now: () => new Date(NOW),
    ...(audit === undefined ? {} : { audit }),
  });
  return { connect, storage };
}
const old = (storage: Storage, days: number) =>
  storage.appendAudit({ at: NOW - days * DAY, action: "token", decision: "allowed" });

describe("audit retention", () => {
  it("deletes nothing unless retentionDays is set", async () => {
    for (const audit of [undefined, {}]) {
      const { connect, storage } = app(audit);
      await old(storage, 5_000);
      expect(await connect.audit.prune()).toEqual({ deleted: 0, done: true });
      expect(await storage.listAudit()).toHaveLength(1);
    }
  });

  it("keeps the days asked for, counted back from now", async () => {
    const { connect, storage } = app({ retentionDays: 90 });
    for (const days of [0, 89, 90, 91, 400]) await old(storage, days);
    expect(await connect.audit.prune()).toEqual({ deleted: 2, done: true });
    expect((await storage.listAudit()).map((event) => (NOW - event.at) / DAY).sort((a, b) => a - b)).toEqual([
      0, 89, 90,
    ]);
  });

  it("goes on until no old row is left, and stops early at maxMs with the rest for the next run", async () => {
    const { connect, storage } = app({ retentionDays: 1 });
    for (let i = 0; i < AUDIT_PRUNE_BATCH * 2 + 5; i++) await old(storage, 2);
    await expect(connect.audit.prune({ maxMs: Number.NaN })).rejects.toThrow(/maxMs must be a number/);
    expect(await connect.audit.prune({ maxMs: 0 })).toEqual({ deleted: AUDIT_PRUNE_BATCH, done: false });
    expect(await connect.audit.prune()).toEqual({ deleted: AUDIT_PRUNE_BATCH + 5, done: true });
  });

  it("refuses a setting that would keep the wrong rows, at startup", () => {
    for (const retentionDays of [0, -1, 1.5, Number.NaN, "90", null, 7_776_000_000]) {
      expect(() => app({ retentionDays: retentionDays as number })).toThrow(/whole number of days/);
    }
    expect(() => app({ retentionDay: 90 } as never)).toThrow(/no option "retentionDay"/);
    expect(() => app([] as never)).toThrow(/must be an object/);
    const { pruneAudit: _, ...without } = memoryStorage();
    expect(() => app({ retentionDays: 90 }, without)).toThrow(/needs a storage with pruneAudit/);
    expect(() => app({}, without)).not.toThrow();
  });

  it("the standalone function checks its days too", async () => {
    await expect(pruneAudit({ storage: memoryStorage(), retentionDays: 0 })).rejects.toThrow(/retentionDays/);
  });
});
