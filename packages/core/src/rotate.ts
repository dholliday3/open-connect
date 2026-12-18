import {
  connectorAad,
  connectorConfigAad,
  connectorKeyAad,
  credentialAad,
  Keyring,
  registrationAad,
} from "./crypto.js";
import type { Storage } from "./storage.js";
import type { EncryptionKeys } from "./types.js";

export interface RotateResult {
  /** Credentials re-encrypted with the current key in this run. */
  credentials: number;
  /** MCP client registrations re-encrypted with the current key in this run. */
  registrations: number;
  /** Self-serve connectors' sealed fields (client secrets and private keys) re-encrypted with the current key in this run. */
  definitions: number;
  /** Rows that couldn't be re-encrypted, for example because their key isn't in `encryptionKeys`. */
  failed: number;
  /**
   * Rows still on an old key when the run finished: the failed ones, plus any that a process still
   * configured with the old `current` key wrote during the run. Drop an old key only at 0.
   */
  remaining: number;
}

/**
 * Re-encrypts every stored credential, registration and connector client secret with `encryptionKeys.current`.
 *
 * Order: set the new key as `current` in every process first, then rotate, and drop the old key
 * from config only when `remaining` is 0 and FLOW_TTL_MS (10 minutes) has passed since the switch.
 * OAuth states in flight are sealed with the key that was current when they started.
 * One bad row doesn't stop the run; it's counted in `failed` and `remaining`.
 */
export async function rotateKeys(options: {
  storage: Storage;
  encryptionKeys: EncryptionKeys;
}): Promise<RotateResult> {
  const { storage } = options;
  const keyring = new Keyring(options.encryptionKeys);
  const result: RotateResult = {
    credentials: 0,
    registrations: 0,
    definitions: 0,
    failed: 0,
    remaining: 0,
  };

  for (const listed of await storage.listCredentials({})) {
    if (listed.secret.keyId === keyring.currentId) continue;
    try {
      await storage.withCredentialLock(listed.connection, listed.principal, async () => {
        // Re-read under the lock: a refresh may have re-encrypted it already.
        const row = await storage.getCredential(listed.connection, listed.principal);
        if (!row || row.secret.keyId === keyring.currentId) return;
        const aad = credentialAad(row.connection, row.principal);
        await storage.saveCredential({ ...row, secret: keyring.seal(keyring.open(row.secret, aad), aad) });
        result.credentials += 1;
      });
    } catch {
      result.failed += 1;
    }
  }

  for (const listed of await storage.listRegistrations()) {
    if (!listed.secret || listed.secret.keyId === keyring.currentId) continue;
    try {
      // Registrations have no lock. The swap only happens if the row still holds the secret that
      // was listed, so a registration saved meanwhile is never overwritten.
      const aad = registrationAad(listed.connection, listed.issuer);
      const resealed = keyring.seal(keyring.open(listed.secret, aad), aad);
      if (await storage.swapRegistrationSecret(listed.connection, listed.issuer, listed.secret, resealed)) {
        result.registrations += 1;
      }
    } catch {
      result.failed += 1;
    }
  }

  for (const listed of await storage.listDefinitions()) {
    for (const [field, aad] of [
      ["clientSecret", connectorAad(listed.slug)],
      ["privateKey", connectorKeyAad(listed.id, listed.slug)],
      ["secretConfig", connectorConfigAad(listed.id, listed.slug)],
    ] as const) {
      const sealed = listed[field];
      if (!sealed || sealed.keyId === keyring.currentId) continue;
      try {
        // Same as registrations: swapped only if the connector still holds the secret that was listed.
        const resealed = keyring.seal(keyring.open(sealed, aad), aad);
        if (await storage.swapDefinitionSecret(listed.slug, sealed, resealed, field)) {
          result.definitions += 1;
        }
      } catch {
        result.failed += 1;
      }
    }
  }

  // Count what is still on an old key now, after the pass, so rows written meanwhile show up.
  for (const row of await storage.listCredentials({})) {
    if (row.secret.keyId !== keyring.currentId) result.remaining += 1;
  }
  for (const row of await storage.listRegistrations()) {
    if (row.secret && row.secret.keyId !== keyring.currentId) result.remaining += 1;
  }
  for (const row of await storage.listDefinitions()) {
    if (row.clientSecret && row.clientSecret.keyId !== keyring.currentId) result.remaining += 1;
    if (row.privateKey && row.privateKey.keyId !== keyring.currentId) result.remaining += 1;
    if (row.secretConfig && row.secretConfig.keyId !== keyring.currentId) result.remaining += 1;
  }
  return result;
}
