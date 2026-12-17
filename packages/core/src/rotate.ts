import { credentialAad, Keyring, registrationAad } from "./crypto.js";
import type { Storage } from "./storage.js";
import type { EncryptionKeys } from "./types.js";

export interface RotateResult {
  /** Credentials re-encrypted with the current key. */
  credentials: number;
  /** MCP client registrations re-encrypted with the current key. */
  registrations: number;
}

/**
 * Re-encrypts every stored credential and registration with `encryptionKeys.current`.
 * Afterwards the old keys can be dropped from config. OAuth states in flight are sealed with the
 * key that was current when they started, so keep the old key until FLOW_TTL_MS (10 minutes) has
 * passed after the switch, or those connects fail.
 */
export async function rotateKeys(options: {
  storage: Storage;
  encryptionKeys: EncryptionKeys;
}): Promise<RotateResult> {
  const { storage } = options;
  const keyring = new Keyring(options.encryptionKeys);
  const result: RotateResult = { credentials: 0, registrations: 0 };

  for (const listed of await storage.listCredentials({})) {
    if (listed.secret.keyId === keyring.currentId) continue;
    await storage.withCredentialLock(listed.connection, listed.principal, async () => {
      // Re-read under the lock: a refresh may have re-encrypted it already.
      const row = await storage.getCredential(listed.connection, listed.principal);
      if (!row || row.secret.keyId === keyring.currentId) return;
      const aad = credentialAad(row.connection, row.principal);
      await storage.saveCredential({ ...row, secret: keyring.seal(keyring.open(row.secret, aad), aad) });
      result.credentials += 1;
    });
  }

  for (const row of await storage.listRegistrations()) {
    if (!row.secret || row.secret.keyId === keyring.currentId) continue;
    const aad = registrationAad(row.connection, row.issuer);
    await storage.saveRegistration({ ...row, secret: keyring.seal(keyring.open(row.secret, aad), aad) });
    result.registrations += 1;
  }
  return result;
}
