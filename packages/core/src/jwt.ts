import {
  constants,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
  sign,
} from "node:crypto";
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
    key = createPrivateKey(pem.replaceAll("\\r\\n", "\n").replaceAll("\\n", "\n"));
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

/** The JWS algorithms (RFC 7518 §3.1) signJwt makes, with the digest and key type each uses. */
const JWS: Record<
  string,
  { digest: string; key: "hmac" | "rsa" | "rsa-pss" | "ec"; size?: number; curve?: string }
> = {
  HS256: { digest: "sha256", key: "hmac" },
  HS384: { digest: "sha384", key: "hmac" },
  HS512: { digest: "sha512", key: "hmac" },
  RS256: { digest: "sha256", key: "rsa" },
  RS384: { digest: "sha384", key: "rsa" },
  RS512: { digest: "sha512", key: "rsa" },
  PS256: { digest: "sha256", key: "rsa-pss", size: 32 },
  PS384: { digest: "sha384", key: "rsa-pss", size: 48 },
  PS512: { digest: "sha512", key: "rsa-pss", size: 64 },
  // RFC 7518 §3.4: each ES algorithm names its curve.
  ES256: { digest: "sha256", key: "ec", curve: "prime256v1" },
  ES384: { digest: "sha384", key: "ec", curve: "secp384r1" },
  ES512: { digest: "sha512", key: "ec", curve: "secp521r1" },
};

export const JWS_ALGORITHMS: readonly string[] = Object.keys(JWS);

/** Puts a PEM pasted on one line, or with literal "\n", back into lines. Never repeats the key in errors. */
function pemOf(text: string): string {
  const unescaped = text.replaceAll("\\r\\n", "\n").replaceAll("\\n", "\n").trim();
  const match = /^-----BEGIN ([A-Z0-9 ]+)-----\s*([\s\S]*?)\s*-----END \1-----$/.exec(unescaped);
  if (!match) return unescaped;
  const body = match[2]!.replace(/\s+/g, "");
  const lines = body.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${match[1]}-----\n${lines.join("\n")}\n-----END ${match[1]}-----\n`;
}

/**
 * Signs a JWT with any algorithm in JWS_ALGORITHMS. An HMAC key is the secret's bytes; any other is a
 * PEM private key of the algorithm's type. Errors name the algorithm or `where`, never the key.
 */
export function signJwt(
  alg: string,
  secret: string | Buffer,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  where: string,
): string {
  const spec = Object.hasOwn(JWS, alg) ? JWS[alg] : undefined;
  if (!spec) {
    throw new OpenConnectError(
      "config_error",
      `${where}: JWT algorithm ${alg.slice(0, 16)} isn't one open-connect signs (${JWS_ALGORITHMS.join(", ")}).`,
    );
  }
  const head = base64url(JSON.stringify({ ...header, alg, typ: header.typ ?? "JWT" }));
  const input = Buffer.from(`${head}.${base64url(JSON.stringify(payload))}`);
  if (spec.key === "hmac") {
    if (secret.length === 0)
      throw new OpenConnectError("config_error", `${where}: the signing key is empty.`);
    return `${input.toString()}.${base64url(createHmac(spec.digest, secret).update(input).digest())}`;
  }
  let key: KeyObject;
  try {
    key = createPrivateKey(typeof secret === "string" ? pemOf(secret) : secret);
  } catch {
    throw new OpenConnectError("config_error", `${where}: the signing key isn't a readable PEM private key.`);
  }
  const type = key.asymmetricKeyType;
  const fits =
    (spec.key === "rsa-pss" ? type === "rsa" || type === "rsa-pss" : type === spec.key) &&
    (spec.curve === undefined || key.asymmetricKeyDetails?.namedCurve === spec.curve);
  if (!fits) {
    throw new OpenConnectError(
      "config_error",
      `${where}: ${alg} needs ${spec.key === "ec" ? `an EC (${spec.curve})` : "an RSA"} private key.`,
    );
  }
  const signature = sign(spec.digest, input, {
    key,
    ...(spec.key === "ec" ? { dsaEncoding: "ieee-p1363" as const } : {}),
    // RFC 7518 §3.5: the salt is as long as the hash.
    ...(spec.key === "rsa-pss" ? { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: spec.size } : {}),
  });
  return `${input.toString()}.${base64url(signature)}`;
}

/** A JWT's `exp` claim in milliseconds, read without checking the signature; undefined when it has none. */
export function jwtExpiry(token: string): number | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as unknown;
    const exp = payload && typeof payload === "object" ? (payload as Record<string, unknown>).exp : undefined;
    return typeof exp === "number" && Number.isFinite(exp) ? exp * 1000 : undefined;
  } catch {
    return undefined;
  }
}
