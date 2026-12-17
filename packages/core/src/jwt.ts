import { createHash, createPrivateKey, createPublicKey, type KeyObject, sign } from "node:crypto";
import { OpenConnectError } from "./errors.js";

function base64url(value: string | Buffer): string {
  return Buffer.from(value).toString("base64url");
}

/** Reads an RSA private key (PEM). The error never repeats the key. */
export function loadRsaKey(pem: unknown, where: string): KeyObject {
  let key: KeyObject;
  try {
    if (typeof pem !== "string" || pem === "") throw new Error("missing");
    // Keys pasted from JSON or an env var often carry literal "\n".
    key = createPrivateKey(pem.includes("\\n") ? pem.replaceAll("\\n", "\n") : pem);
  } catch {
    throw new OpenConnectError(
      "config_error",
      `${where}: privateKey isn't a readable PEM private key. Set it from the key file or an env var.`,
    );
  }
  if (key.asymmetricKeyType !== "rsa") {
    throw new OpenConnectError("config_error", `${where}: privateKey must be an RSA key.`);
  }
  return key;
}

/** Signs a JWT with RS256 (RFC 7518 §3.3). */
export function signRs256(
  key: KeyObject,
  payload: Record<string, unknown>,
  header: Record<string, string> = {},
): string {
  const head = base64url(JSON.stringify({ alg: "RS256", typ: "JWT", ...header }));
  const body = base64url(JSON.stringify(payload));
  const signature = sign("sha256", Buffer.from(`${head}.${body}`), key);
  return `${head}.${body}.${base64url(signature)}`;
}

/** SHA-256 of the DER public key (SubjectPublicKeyInfo), base64: Snowflake's key fingerprint. */
export function publicKeyFingerprint(key: KeyObject): string {
  const der = createPublicKey(key).export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("base64");
}
