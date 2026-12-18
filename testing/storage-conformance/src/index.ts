import type { AuditEvent, CredentialRow, FlowRow, Principal, Storage } from "@open-connect/core";
import { afterAll, beforeEach, describe, expect, it } from "vitest";

const alice: Principal = { type: "user", id: "alice" };
const bob: Principal = { type: "user", id: "bob" };
const agentAlice: Principal = { type: "agent", id: "alice" };
const T = Date.parse("2026-12-17T00:00:00.123Z");

function credential(
  connection: string,
  principal: Principal,
  overrides: Partial<CredentialRow> = {},
): CredentialRow {
  return {
    id: `${connection}-${principal.type}-${principal.id}`,
    connection,
    principal,
    provider: "linear",
    status: "active",
    scopes: ["read", "write"],
    metadata: { team: "eng", nested: { n: 1 } },
    secret: { ciphertext: `v1.${principal.id}`, keyId: "k1" },
    expiresAt: T + 3_600_000,
    createdAt: T,
    updatedAt: T,
    refreshedAt: null,
    ...overrides,
  };
}

function flow(id: string, overrides: Partial<FlowRow> = {}): FlowRow {
  return {
    id,
    kind: "oauth_state",
    connection: "linear",
    principal: alice,
    expiresAt: T + 600_000,
    data: { verifier: { ciphertext: "v1.x", keyId: "k1" }, returnTo: "https://app.example.com" },
    ...overrides,
  };
}

/**
 * The behaviour every Storage must have. `open` returns a fresh, empty storage for each test.
 * Each implementation's test file calls this once.
 */
export function storageConformance(
  name: string,
  open: () => Promise<Storage>,
  close: () => Promise<void> = async () => {},
): void {
  describe(`storage conformance: ${name}`, () => {
    let s: Storage;
    beforeEach(async () => {
      s = await open();
    });
    afterAll(close);

    it("keys credentials by connection and the whole principal", async () => {
      await s.saveCredential(credential("linear", alice));
      await s.saveCredential(credential("linear", bob));
      await s.saveCredential(credential("linear", agentAlice));
      await s.saveCredential(credential("github", alice));
      expect((await s.getCredential("linear", alice))?.secret.ciphertext).toBe("v1.alice");
      expect((await s.getCredential("linear", agentAlice))?.principal).toEqual(agentAlice);
      expect(await s.getCredential("linear", { type: "user", id: "carol" })).toBeNull();
      expect(await s.getCredential("notion", alice)).toBeNull();
    });

    it("round-trips every field", async () => {
      const row = credential("linear", alice, { refreshedAt: T + 5, status: "revoked" });
      await s.saveCredential(row);
      expect(await s.getCredential("linear", alice)).toEqual(row);
      const forever = credential("linear", bob, { expiresAt: null, scopes: [], metadata: {} });
      await s.saveCredential(forever);
      expect(await s.getCredential("linear", bob)).toEqual(forever);
    });

    it("replaces the row on save, and returns copies callers can't mutate", async () => {
      await s.saveCredential(credential("linear", alice));
      await s.saveCredential(
        credential("linear", alice, { scopes: ["read"], secret: { ciphertext: "v1.new", keyId: "k2" } }),
      );
      const row = (await s.getCredential("linear", alice))!;
      expect(row.scopes).toEqual(["read"]);
      expect(row.secret).toEqual({ ciphertext: "v1.new", keyId: "k2" });
      row.scopes.push("admin");
      expect((await s.getCredential("linear", alice))!.scopes).toEqual(["read"]);
      expect(await s.listCredentials({})).toHaveLength(1);
    });

    it("deletes one principal's row only, and says whether it deleted", async () => {
      await s.saveCredential(credential("linear", alice));
      await s.saveCredential(credential("linear", bob));
      expect(await s.deleteCredential("linear", alice)).toBe(true);
      expect(await s.deleteCredential("linear", alice)).toBe(false);
      expect(await s.getCredential("linear", bob)).not.toBeNull();
    });

    it("filters the list by principal and by connection", async () => {
      await s.saveCredential(credential("linear", alice));
      await s.saveCredential(credential("github", alice));
      await s.saveCredential(credential("linear", bob));
      await s.saveCredential(credential("linear", agentAlice));
      const ids = (rows: CredentialRow[]) => rows.map((r) => r.id).sort();
      expect(ids(await s.listCredentials({ principal: alice }))).toEqual([
        "github-user-alice",
        "linear-user-alice",
      ]);
      expect(ids(await s.listCredentials({ connection: "linear" }))).toEqual([
        "linear-agent-alice",
        "linear-user-alice",
        "linear-user-bob",
      ]);
      expect(ids(await s.listCredentials({ connection: "github", principal: bob }))).toEqual([]);
      expect(await s.listCredentials({})).toHaveLength(4);
    });

    it("hands a flow out once, only for its kind", async () => {
      await s.saveFlow(flow("f1"));
      expect(await s.takeFlow("f1", "connect_session")).toBeNull();
      expect(await s.takeFlow("f1", "oauth_state")).toEqual(flow("f1"));
      expect(await s.takeFlow("f1", "oauth_state")).toBeNull();
    });

    it("lets only one of two concurrent takes win", async () => {
      await s.saveFlow(flow("race"));
      const results = await Promise.all([
        s.takeFlow("race", "oauth_state"),
        s.takeFlow("race", "oauth_state"),
      ]);
      expect(results.filter(Boolean)).toHaveLength(1);
    });

    it("deletes expired flows and keeps the rest", async () => {
      await s.saveFlow(flow("old", { expiresAt: T }));
      await s.saveFlow(flow("new", { expiresAt: T + 1 }));
      await s.deleteExpiredFlows(T);
      expect(await s.takeFlow("old", "oauth_state")).toBeNull();
      expect(await s.takeFlow("new", "oauth_state")).not.toBeNull();
    });

    it("lists audit events newest first, with a limit, keeping only the fields given", async () => {
      const events: AuditEvent[] = [
        {
          at: T,
          action: "token",
          decision: "allowed",
          connection: "linear",
          principal: alice,
          tool: "t",
          caller: "svc",
        },
        { at: T + 1, action: "token", decision: "refused", code: "not_granted", principal: bob },
        { at: T + 2, action: "connect", decision: "allowed" },
      ];
      for (const event of events) await s.appendAudit(event);
      expect(await s.listAudit({})).toEqual([...events].reverse());
      expect(await s.listAudit({ limit: 1 })).toEqual([events[2]]);
    });

    it("upserts registrations per connection and issuer", async () => {
      await s.saveRegistration({
        connection: "notion",
        issuer: "https://a",
        clientId: "c1",
        secret: null,
        createdAt: T,
      });
      await s.saveRegistration({
        connection: "notion",
        issuer: "https://a",
        clientId: "c2",
        secret: { ciphertext: "v1.s", keyId: "k1" },
        createdAt: T + 1,
      });
      await s.saveRegistration({
        connection: "notion",
        issuer: "https://b",
        clientId: "c3",
        secret: null,
        createdAt: T,
      });
      expect(await s.getRegistration("notion", "https://a")).toEqual({
        connection: "notion",
        issuer: "https://a",
        clientId: "c2",
        secret: { ciphertext: "v1.s", keyId: "k1" },
        createdAt: T + 1,
      });
      expect(await s.getRegistration("linear", "https://a")).toBeNull();
      expect((await s.listRegistrations()).map((r) => r.clientId).sort()).toEqual(["c2", "c3"]);
    });

    it("swaps a registration's secret only while it still holds the expected one", async () => {
      const first = { ciphertext: "v1.first", keyId: "k1" };
      await s.saveRegistration({
        connection: "mcp",
        issuer: "https://a",
        clientId: "c1",
        secret: first,
        createdAt: T,
      });
      const next = { ciphertext: "v1.next", keyId: "k2" };
      expect(await s.swapRegistrationSecret("mcp", "https://a", first, next)).toBe(true);
      expect((await s.getRegistration("mcp", "https://a"))!.secret).toEqual(next);
      // A second swap from the old secret finds it gone and changes nothing.
      expect(
        await s.swapRegistrationSecret("mcp", "https://a", first, { ciphertext: "v1.x", keyId: "k3" }),
      ).toBe(false);
      expect((await s.getRegistration("mcp", "https://a"))!.secret).toEqual(next);
      expect(await s.swapRegistrationSecret("mcp", "https://none", first, next)).toBe(false);
    });

    it("deletes a registration only while it still names the client", async () => {
      const row = { connection: "mcp", issuer: "https://a", clientId: "c1", secret: null, createdAt: T };
      await s.saveRegistration(row);
      await s.saveRegistration({ ...row, issuer: "https://b" });
      expect(await s.deleteRegistration("mcp", "https://a", "c0")).toBe(false);
      expect(await s.getRegistration("mcp", "https://a")).not.toBeNull();
      expect(await s.deleteRegistration("mcp", "https://a", "c1")).toBe(true);
      expect(await s.deleteRegistration("mcp", "https://a", "c1")).toBe(false);
      expect(await s.getRegistration("mcp", "https://a")).toBeNull();
      expect(await s.getRegistration("mcp", "https://b")).not.toBeNull();
    });

    it("runs locked work for one credential one at a time, and releases on error", async () => {
      const order: string[] = [];
      const work = (label: string) => async () => {
        order.push(`${label} start`);
        await new Promise((resolve) => setTimeout(resolve, 30));
        order.push(`${label} end`);
        return label;
      };
      const results = await Promise.all([
        s.withCredentialLock("linear", alice, work("a")),
        s.withCredentialLock("linear", alice, work("b")),
      ]);
      expect(results.sort()).toEqual(["a", "b"]);
      expect(order[1]).toMatch(/end$/);
      expect(order[3]).toMatch(/end$/);

      await expect(
        s.withCredentialLock("linear", alice, async () => {
          throw new Error("boom");
        }),
      ).rejects.toThrow("boom");
      expect(await s.withCredentialLock("linear", alice, async () => "after")).toBe("after");
    });

    it("doesn't make different credentials wait on each other", async () => {
      let release: () => void = () => {};
      const blocker = new Promise<void>((resolve) => {
        release = resolve;
      });
      const held = s.withCredentialLock("linear", alice, () => blocker);
      const other = await s.withCredentialLock("linear", bob, async () => "bob went");
      expect(other).toBe("bob went");
      release();
      await held;
    });

    it("reads and writes inside a lock", async () => {
      await s.saveCredential(credential("linear", alice));
      const scopes = await s.withCredentialLock("linear", alice, async () => {
        const row = (await s.getCredential("linear", alice))!;
        await s.saveCredential({ ...row, scopes: ["read"] });
        await s.appendAudit({ at: T, action: "refresh", decision: "allowed" });
        return (await s.getCredential("linear", alice))!.scopes;
      });
      expect(scopes).toEqual(["read"]);
    });

    it("counts a write started inside a lock and not awaited as inside it", async () => {
      const writes: Promise<unknown>[] = [];
      for (let round = 0; round < 20; round++) {
        await s.withCredentialLock("linear", alice, async () => {
          const row = credential("linear", alice, { secret: { ciphertext: `r${round}`, keyId: "k1" } });
          writes.push(
            s.saveCredential(row).then(
              () => "saved",
              (e: unknown) => e,
            ),
          );
        });
      }
      expect(await Promise.all(writes)).toEqual(Array(20).fill("saved"));
      expect((await s.getCredential("linear", alice))?.secret.ciphertext).toBe("r19");
    });

    it("refuses a lock taken inside another, and releases the outer one", async () => {
      for (const principal of [alice, bob]) {
        const nested = await s
          .withCredentialLock("linear", alice, () =>
            s.withCredentialLock("linear", principal, async () => "never"),
          )
          .catch((e: unknown) => e);
        expect(nested).toMatchObject({ name: "OpenConnectError", code: "config_error" });
      }
      expect(await s.withCredentialLock("linear", alice, async () => "after")).toBe("after");
    });
  });
}
