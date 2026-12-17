import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  type CredentialRow,
  credentialAad,
  Keyring,
  memoryStorage,
  type Principal,
  registrationAad,
  rotateKeys,
  type Storage,
} from "../src/index.js";

const key = () => randomBytes(32).toString("base64");
const k1 = key();
const k2 = key();
const old = new Keyring({ current: "k1", keys: { k1 } });
const both = { current: "k2", keys: { k1, k2 } };
const user = (id: string): Principal => ({ type: "user", id });

function credential(connection: string, principal: Principal, keyring = old): CredentialRow {
  return {
    id: `${connection}-${principal.id}`,
    connection,
    principal,
    provider: "linear",
    status: "active",
    scopes: [],
    metadata: {},
    secret: keyring.seal(`secret for ${principal.id}`, credentialAad(connection, principal)),
    expiresAt: null,
    createdAt: 0,
    updatedAt: 0,
    refreshedAt: null,
  };
}

describe("rotateKeys", () => {
  it("re-encrypts every credential and registration, and leaves none on the old key", async () => {
    const storage = memoryStorage();
    for (const id of ["a", "b", "c"]) await storage.saveCredential(credential("linear", user(id)));
    await storage.saveRegistration({
      connection: "mcp",
      issuer: "https://as.example.com",
      clientId: "c1",
      secret: old.seal("client secret", registrationAad("mcp", "https://as.example.com")),
      createdAt: 0,
    });
    expect(await rotateKeys({ storage, encryptionKeys: both })).toEqual({
      credentials: 3,
      registrations: 1,
      failed: 0,
      remaining: 0,
    });
    const now = new Keyring({ current: "k2", keys: { k2 } });
    for (const row of await storage.listCredentials({})) {
      expect(now.open(row.secret, credentialAad(row.connection, row.principal))).toBe(
        `secret for ${row.principal.id}`,
      );
    }
    const [registration] = await storage.listRegistrations();
    expect(now.open(registration!.secret!, registrationAad("mcp", "https://as.example.com"))).toBe(
      "client secret",
    );
  });

  it("counts a row an old process writes during the run as remaining", async () => {
    const inner = memoryStorage();
    for (const id of ["a", "b"]) await inner.saveCredential(credential("linear", user(id)));
    let raced = false;
    // A process still configured with current = k1 saves a new credential mid-run.
    const storage: Storage = {
      ...inner,
      async saveCredential(row) {
        await inner.saveCredential(row);
        if (!raced) {
          raced = true;
          await inner.saveCredential(credential("linear", user("late")));
        }
      },
    };
    const result = await rotateKeys({ storage, encryptionKeys: both });
    expect(result.remaining).toBe(1);
    // Running again once every process uses k2 finishes the job.
    expect(await rotateKeys({ storage: inner, encryptionKeys: both })).toMatchObject({ remaining: 0 });
  });

  it("keeps going past a row it can't open, and counts it", async () => {
    const storage = memoryStorage();
    const lost = new Keyring({ current: "k0", keys: { k0: key() } });
    await storage.saveCredential(credential("linear", user("a"), lost));
    await storage.saveCredential(credential("linear", user("b")));
    expect(await rotateKeys({ storage, encryptionKeys: both })).toEqual({
      credentials: 1,
      registrations: 0,
      failed: 1,
      remaining: 1,
    });
  });

  it("doesn't overwrite a registration saved while the run was going", async () => {
    const inner = memoryStorage();
    const issuer = "https://as.example.com";
    await inner.saveRegistration({
      connection: "mcp",
      issuer,
      clientId: "c1",
      secret: old.seal("first", registrationAad("mcp", issuer)),
      createdAt: 0,
    });
    const fresh = new Keyring({ current: "k2", keys: { k2 } }).seal("second", registrationAad("mcp", issuer));
    const storage: Storage = {
      ...inner,
      async swapRegistrationSecret(connection, iss, from, to) {
        // The registration is replaced between the listing and the swap.
        await inner.saveRegistration({
          connection: "mcp",
          issuer,
          clientId: "c2",
          secret: fresh,
          createdAt: 1,
        });
        return inner.swapRegistrationSecret(connection, iss, from, to);
      },
    };
    const result = await rotateKeys({ storage, encryptionKeys: both });
    expect(result).toMatchObject({ registrations: 0, remaining: 0 });
    expect((await inner.getRegistration("mcp", issuer))!.clientId).toBe("c2");
  });
});
