import { createHash, createPublicKey, type KeyObject, verify } from "node:crypto";

export interface VerifiedJwt {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

/** Verifies an RS256 JWT's signature; returns null for anything else. */
export function verifyRs256(token: string, publicKey: KeyObject): VerifiedJwt | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [head = "", body = "", signature = ""] = parts;
  try {
    const header = JSON.parse(Buffer.from(head, "base64url").toString("utf8")) as Record<string, unknown>;
    if (header.alg !== "RS256") return null;
    const ok = verify(
      "sha256",
      Buffer.from(`${head}.${body}`),
      publicKey,
      Buffer.from(signature, "base64url"),
    );
    if (!ok) return null;
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Record<string, unknown>;
    return { header, payload };
  } catch {
    return null;
  }
}

/**
 * What Snowflake checks in a key-pair JWT, per docs.snowflake.com/en/developer-guide/sql-api/authenticating:
 * iss `ACCOUNT.USER.SHA256:<fingerprint>`, sub `ACCOUNT.USER`, uppercase, at most one hour from iat.
 * The fingerprint is worked out here from the public key, independently of open-connect.
 * Returns the reason a JWT fails, or null when it passes.
 */
export function snowflakeJwtProblem(
  token: string,
  expected: { account: string; user: string; publicKeyPem: string; nowSeconds: number },
): string | null {
  const publicKey = createPublicKey(expected.publicKeyPem);
  const verified = verifyRs256(token, publicKey);
  if (!verified) return "bad signature";
  const { iss, sub, iat, exp } = verified.payload;
  const der = publicKey.export({ type: "spki", format: "der" });
  const fingerprint = createHash("sha256").update(der).digest("base64");
  const qualified = `${expected.account}.${expected.user}`;
  if (sub !== qualified) return "wrong sub";
  if (iss !== `${qualified}.SHA256:${fingerprint}`) return "wrong iss";
  if (typeof iat !== "number" || typeof exp !== "number") return "no iat or exp";
  if (exp - iat > 3600) return "lifetime over one hour";
  if (exp <= expected.nowSeconds) return "expired";
  return null;
}
