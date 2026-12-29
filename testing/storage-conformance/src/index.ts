import type {
  AuditEvent,
  ConnectorDefinition,
  CredentialRow,
  FlowRow,
  Principal,
  Storage,
} from "@dholliday3/open-connect-core";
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

type ConnectorRow = Omit<ConnectorDefinition, "version">;

function connector(slug: string, overrides: Partial<ConnectorRow> = {}): ConnectorRow {
  return {
    slug,
    id: `id-${slug}`,
    name: `Connector ${slug}`,
    description: "Notes, with ünïcode",
    protocol: "mcp",
    url: "https://mcp.example.com/mcp",
    authMode: "user",
    clientId: "client-1",
    scopes: ["read", "write"],
    toolFilter: { allow: ["search"], block: ["delete"] },
    approval: { default: "always", perTool: { search: "never" } },
    reviewedTools: ["search", "delete"],
    newTools: "block",
    dmOnly: true,
    allowedGroups: ["support"],
    ownerScope: "org",
    identity: { emailDomains: ["example.com"], matchEmail: true },
    clientSecret: { ciphertext: `v1.${slug}`, keyId: "k1" },
    createdBy: alice,
    createdAt: T,
    updatedAt: T + 1,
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

    it("prunes audit events older than a time, oldest first, up to a limit", async () => {
      const at = (minutes: number) => T + minutes * 60_000;
      // Written out of order: the oldest go first whatever order they arrived in.
      for (const minutes of [3, 1, 2, 5, 4]) {
        await s.appendAudit({ at: at(minutes), action: "token", decision: "allowed" });
      }
      const left = async () => (await s.listAudit()).map((event) => event.at).sort((a, b) => a - b);
      expect(await s.pruneAudit!({ before: at(1), limit: 10 })).toBe(0);
      expect(await s.pruneAudit!({ before: at(4), limit: 2 })).toBe(2);
      expect(await left()).toEqual([at(3), at(4), at(5)]);
      expect(await s.pruneAudit!({ before: at(4), limit: 2 })).toBe(1);
      expect(await s.pruneAudit!({ before: at(4), limit: 2 })).toBe(0);
      expect(await left()).toEqual([at(4), at(5)]);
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
          remoteTool: "search_notes",
          toolFilterEnforced: true,
          caller: "svc",
        },
        { at: T + 1, action: "token", decision: "refused", code: "not_granted", principal: bob },
        { at: T + 2, action: "connect", decision: "allowed" },
        { at: T + 3, action: "connector_probe", decision: "allowed", host: "mcp.example.com" },
      ];
      for (const event of events) await s.appendAudit(event);
      expect(await s.listAudit({})).toEqual([...events].reverse());
      expect(await s.listAudit({ limit: 1 })).toEqual([events[3]]);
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

    it("round-trips connectors, lists them by slug and bumps the revision on each write", async () => {
      expect(await s.definitionsRevision()).toBe(0);
      expect(await s.listDefinitions()).toEqual([]);
      expect(await s.getDefinition("notes")).toBeNull();
      const notes = connector("notes");
      expect(await s.saveDefinition(notes)).toEqual({ revision: 1 });
      const personal = connector("a-mine", {
        ownerScope: "user",
        owner: bob,
        allowedGroups: [],
        clientSecret: null,
        protocol: "openapi",
        url: undefined,
        specUrl: "https://api.example.com/openapi.json",
        provider: "linear",
      });
      delete personal.url;
      expect(await s.saveDefinition(personal)).toEqual({ revision: 2 });
      expect(await s.getDefinition("notes")).toEqual({ ...notes, version: 1 });
      expect(await s.getDefinition("a-mine")).toEqual({ ...personal, version: 2 });
      expect((await s.listDefinitions()).map((row) => row.slug)).toEqual(["a-mine", "notes"]);
      expect(await s.definitionsRevision()).toBe(2);
    });

    it("replaces a connector on save, and returns copies callers can't mutate", async () => {
      await s.saveDefinition(connector("notes"));
      await s.saveDefinition(connector("notes", { name: "Renamed", id: "id-2", clientSecret: null }));
      const read = await s.getDefinition("notes");
      expect(read).toMatchObject({ name: "Renamed", id: "id-2", clientSecret: null, version: 2 });
      read!.scopes.push("admin");
      read!.allowedGroups.push("everyone");
      expect((await s.getDefinition("notes"))!.scopes).toEqual(["read", "write"]);
      expect((await s.listDefinitions())[0]!.allowedGroups).toEqual(["support"]);
      expect(await s.definitionsRevision()).toBe(2);
    });

    it("saves a connector only while the revision is the expected one", async () => {
      expect(await s.saveDefinition(connector("notes"), { expectedRevision: 0 })).toEqual({ revision: 1 });
      expect(await s.saveDefinition(connector("notes", { name: "Stale" }), { expectedRevision: 0 })).toEqual({
        refused: "conflict",
      });
      expect((await s.getDefinition("notes"))!.name).toBe("Connector notes");
      expect(await s.definitionsRevision()).toBe(1);
      expect(await s.saveDefinition(connector("notes", { name: "Fresh" }), { expectedRevision: 1 })).toEqual({
        revision: 2,
      });
      expect((await s.getDefinition("notes"))!.name).toBe("Fresh");
    });

    it("lets only one of two concurrent saves at one revision win", async () => {
      const results = await Promise.all([
        s.saveDefinition(connector("one"), { expectedRevision: 0 }),
        s.saveDefinition(connector("two"), { expectedRevision: 0 }),
      ]);
      expect(results).toContainEqual({ revision: 1 });
      expect(results).toContainEqual({ refused: "conflict" });
      expect(await s.listDefinitions()).toHaveLength(1);
      expect(await s.definitionsRevision()).toBe(1);
    });

    it("creates a connector only while there is none, and replaces one only at the version read", async () => {
      // Two creates of one slug, each having read that it was free: the second must not overwrite.
      const creates = await Promise.all([
        s.saveDefinition(connector("notes", { name: "First" }), { expectedVersion: null }),
        s.saveDefinition(connector("notes", { name: "Second" }), { expectedVersion: null }),
      ]);
      expect(creates).toContainEqual({ revision: 1 });
      expect(creates).toContainEqual({ refused: "conflict" });
      const stored = await s.getDefinition("notes");
      expect(stored!.version).toBe(1);
      await s.saveDefinition(connector("other"));
      expect(await s.saveDefinition(connector("notes", { name: "Stale" }), { expectedVersion: 0 })).toEqual({
        refused: "conflict",
      });
      expect(await s.getDefinition("notes")).toEqual(stored);
      expect(await s.saveDefinition(connector("notes", { name: "Fresh" }), { expectedVersion: 1 })).toEqual({
        revision: 3,
      });
      expect(await s.getDefinition("notes")).toMatchObject({ name: "Fresh", version: 3 });
      expect(await s.definitionsRevision()).toBe(3);
    });

    it("refuses a personal connector past its owner's limit, counting only that owner's others", async () => {
      const mine = (slug: string, owner = bob) =>
        connector(slug, { ownerScope: "user", owner, allowedGroups: [], clientSecret: null });
      expect(await s.saveDefinition(mine("b-one"), { ownerLimit: 2 })).toEqual({ revision: 1 });
      expect(await s.saveDefinition(mine("b-two"), { ownerLimit: 2 })).toEqual({ revision: 2 });
      await s.saveDefinition(connector("org"));
      expect(await s.saveDefinition(mine("a-alice", alice), { ownerLimit: 2 })).toEqual({ revision: 4 });
      expect(await s.saveDefinition(mine("b-three"), { ownerLimit: 2 })).toEqual({ refused: "owner_limit" });
      expect(await s.getDefinition("b-three")).toBeNull();
      // Replacing one of the owner's own isn't one more.
      expect(await s.saveDefinition(mine("b-two"), { ownerLimit: 2 })).toEqual({ revision: 5 });
      expect(await s.definitionsRevision()).toBe(5);
    });

    it("refuses a slug that isn't one", async () => {
      for (const slug of ["", "Notes", "-notes", "notes_1", "a".repeat(64), "no tes", "notes/x"]) {
        await expect(s.saveDefinition(connector(slug))).rejects.toThrow(/slug/);
      }
      expect(await s.definitionsRevision()).toBe(0);
      expect(await s.saveDefinition(connector("a".repeat(63)))).toEqual({ revision: 1 });
    });

    it("deletes a connector, only at the version read when given, bumping the revision when it deleted", async () => {
      await s.saveDefinition(connector("notes"));
      expect(await s.deleteDefinition("notes", { expectedVersion: 0 })).toBe(false);
      expect(await s.getDefinition("notes")).not.toBeNull();
      expect(await s.definitionsRevision()).toBe(1);
      expect(await s.deleteDefinition("notes", { expectedVersion: 1 })).toBe(true);
      expect(await s.definitionsRevision()).toBe(2);
      expect(await s.deleteDefinition("notes")).toBe(false);
      expect(await s.definitionsRevision()).toBe(2);
      expect(await s.getDefinition("notes")).toBeNull();
      await s.saveDefinition(connector("notes"));
      expect(await s.deleteDefinition("notes")).toBe(true);
    });

    it("swaps a connector's secret only while it still holds the expected one", async () => {
      await s.saveDefinition(connector("notes"));
      const to = { ciphertext: "v2.notes", keyId: "k2" };
      expect(await s.swapDefinitionSecret("notes", { ciphertext: "v1.other", keyId: "k1" }, to)).toBe(false);
      expect(await s.definitionsRevision()).toBe(1);
      expect(await s.swapDefinitionSecret("notes", { ciphertext: "v1.notes", keyId: "k1" }, to)).toBe(true);
      expect(await s.getDefinition("notes")).toMatchObject({ clientSecret: to, version: 2 });
      expect(await s.definitionsRevision()).toBe(2);
      await s.saveDefinition(connector("public", { clientSecret: null }));
      expect(await s.swapDefinitionSecret("public", { ciphertext: "v1.public", keyId: "k1" }, to)).toBe(
        false,
      );
    });

    it("keeps a connector's private key apart from its client secret, and reads back no key as none", async () => {
      const app = connector("gh", {
        provider: "github-app",
        protocol: "openapi",
        url: undefined,
        specUrl: "https://api.example.com/openapi.json",
        authMode: "app",
        clientSecret: null,
        privateKey: { ciphertext: "pk1.gh", keyId: "k1" },
        appId: "123456",
        permissions: { issues: "write" },
        allRepositories: true,
        connectionConfig: { subdomain: "acme" },
      });
      delete app.url;
      await s.saveDefinition(app);
      expect(await s.getDefinition("gh")).toEqual({ ...app, version: 1 });
      // Swapping one sealed field never touches the other.
      const to = { ciphertext: "pk2.gh", keyId: "k2" };
      expect(await s.swapDefinitionSecret("gh", { ciphertext: "pk1.gh", keyId: "k1" }, to)).toBe(false);
      expect(
        await s.swapDefinitionSecret("gh", { ciphertext: "pk1.gh", keyId: "k1" }, to, "privateKey"),
      ).toBe(true);
      expect(await s.getDefinition("gh")).toMatchObject({ privateKey: to, clientSecret: null, version: 2 });
      expect(await s.definitionsRevision()).toBe(2);
      await s.saveDefinition(connector("notes"));
      expect(
        await s.swapDefinitionSecret("notes", { ciphertext: "v1.notes", keyId: "k1" }, to, "privateKey"),
      ).toBe(false);
      // A save without the key removes it; the row then reads back with no privateKey field.
      const { privateKey: _removed, ...withoutKey } = app;
      await s.saveDefinition(withoutKey);
      const read = await s.getDefinition("gh");
      expect(read?.privateKey ?? null).toBeNull();
      expect(read).not.toHaveProperty("privateKey");
    });

    it("keeps a connector's sealed secret config and its key names, and swaps it on its own", async () => {
      const dd = connector("dd", {
        connectionConfig: { siteParameter: "datadoghq.com" },
        secretConfig: { ciphertext: "sc1.dd", keyId: "k1" },
        secretConfigKeys: ["applicationKey"],
      });
      await s.saveDefinition(dd);
      expect(await s.getDefinition("dd")).toEqual({ ...dd, version: 1 });
      const to = { ciphertext: "sc2.dd", keyId: "k2" };
      // Neither the client secret's nor the private key's swap touches it.
      expect(await s.swapDefinitionSecret("dd", { ciphertext: "sc1.dd", keyId: "k1" }, to)).toBe(false);
      expect(
        await s.swapDefinitionSecret("dd", { ciphertext: "sc1.dd", keyId: "k1" }, to, "privateKey"),
      ).toBe(false);
      expect(
        await s.swapDefinitionSecret("dd", { ciphertext: "sc1.dd", keyId: "k1" }, to, "secretConfig"),
      ).toBe(true);
      expect(await s.getDefinition("dd")).toMatchObject({
        secretConfig: to,
        secretConfigKeys: ["applicationKey"],
        clientSecret: { ciphertext: "v1.dd", keyId: "k1" },
        version: 2,
      });
      // A save without it removes the sealed value and the key names with it.
      const { secretConfig: _sealed, secretConfigKeys: _keys, ...without } = dd;
      await s.saveDefinition(without);
      const read = await s.getDefinition("dd");
      expect(read).not.toHaveProperty("secretConfig");
      expect(read).not.toHaveProperty("secretConfigKeys");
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
