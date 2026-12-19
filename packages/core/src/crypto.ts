import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { OpenConnectError } from "./errors.js";
import { type EncryptionKeys, type KeyMaterial, type Principal, principalKey } from "./types.js";

const VERSION = "v1";
const IV_BYTES = 12;
const TAG_BYTES = 16;

export interface Sealed {
  ciphertext: string;
  keyId: string;
}

function toKey(id: string, material: KeyMaterial | undefined): Buffer {
  if (typeof material !== "string" && !(material instanceof Uint8Array)) {
    throw new OpenConnectError(
      "config_error",
      `Encryption key "${id}" isn't set. Set it to base64 of 32 random bytes (\`openssl rand -base64 32\`).`,
    );
  }
  const key = typeof material === "string" ? Buffer.from(material, "base64") : Buffer.from(material);
  if (key.length !== 32) {
    throw new OpenConnectError(
      "config_error",
      `Encryption key "${id}" must be 32 bytes (base64 of 32 random bytes); it is ${key.length}. Make one with \`openssl rand -base64 32\`.`,
    );
  }
  return key;
}

/** AES-256-GCM with key ids. The associated data binds each ciphertext to the row it belongs to. */
export class Keyring {
  readonly currentId: string;
  private readonly keys: Map<string, Buffer>;

  constructor(config: EncryptionKeys) {
    if (typeof config?.keys !== "object" || config.keys === null) {
      throw new OpenConnectError(
        "config_error",
        "encryptionKeys is required: { current, keys: { [id]: key } }.",
      );
    }
    this.keys = new Map(Object.entries(config.keys).map(([id, material]) => [id, toKey(id, material)]));
    if (!this.keys.has(config.current)) {
      throw new OpenConnectError(
        "config_error",
        `encryptionKeys.current is "${config.current}", which isn't in keys.`,
      );
    }
    this.currentId = config.current;
  }

  seal(plaintext: string, associatedData: string): Sealed {
    const key = this.keys.get(this.currentId)!;
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from(associatedData, "utf8"));
    const body = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const packed = Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url");
    return { ciphertext: `${VERSION}.${packed}`, keyId: this.currentId };
  }

  open(sealed: Sealed, associatedData: string): string {
    const key = this.keys.get(sealed.keyId);
    if (!key) {
      throw new OpenConnectError(
        "config_error",
        `A credential is encrypted with key "${sealed.keyId}", which isn't configured. Add it to encryptionKeys.keys or run rotate-key.`,
      );
    }
    const [version, packed] = sealed.ciphertext.split(".");
    if (version !== VERSION || !packed)
      throw new OpenConnectError("config_error", "Unknown ciphertext format.");
    const raw = Buffer.from(packed, "base64url");
    const decipher = createDecipheriv("aes-256-gcm", key, raw.subarray(0, IV_BYTES));
    decipher.setAAD(Buffer.from(associatedData, "utf8"));
    decipher.setAuthTag(raw.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));
    try {
      return Buffer.concat([decipher.update(raw.subarray(IV_BYTES + TAG_BYTES)), decipher.final()]).toString(
        "utf8",
      );
    } catch {
      throw new OpenConnectError(
        "config_error",
        "A credential failed to decrypt: wrong key or a tampered row.",
      );
    }
  }
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function sha256(value: string): string {
  return createHash("sha256").update(value).digest("base64url");
}

export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

/** Associated data that ties a credential's ciphertext to its row, so a copied row fails to decrypt. */
export function credentialAad(connection: string, principal: Principal): string {
  return `credential\u0000${connection}\u0000${principalKey(principal)}`;
}

/** Associated data for an MCP client registration's ciphertext. */
export function registrationAad(connection: string, issuer: string): string {
  return `registration\u0000${connection}\u0000${issuer}`;
}

/** Associated data for a self-serve connector's sealed client secret. */
export function connectorAad(slug: string): string {
  return `connector\u0000${slug}`;
}

/**
 * The additional data a connector's private key (GitHub App or signed provider) is sealed with: the
 * connector's id and slug, so a key sealed for one target never opens for another (the id changes
 * whenever the connector is pointed elsewhere).
 */
export function connectorKeyAad(id: string, slug: string): string {
  return `connector-private-key\u0000${id}\u0000${slug}`;
}

/** The additional data a connector's secret connectionConfig values are sealed with, bound like its private key. */
export function connectorConfigAad(id: string, slug: string): string {
  return `connector-config\u0000${id}\u0000${slug}`;
}
