import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { OpenConnectError } from "@open-connect/core";
import type { CallerConfig } from "./config.ts";

/** A caller the service recognised from its service token. */
export interface Caller {
  name: string;
  connections: ReadonlySet<string>;
}

/** The sha256 of a service token, as hex: what the config stores. */
export function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

/** A new service token: 32 random bytes, base64url. */
export function newToken(): string {
  return `oc_${randomBytes(32).toString("base64url")}`;
}

const SHA256_HEX = /^[0-9a-f]{64}$/i;

/**
 * Checks the callers at startup and returns a lookup from an Authorization header to its caller.
 * Only hashes are kept. Every lookup compares against every caller in constant time.
 */
export function callerTable(
  callers: Record<string, CallerConfig>,
  connections: Record<string, unknown>,
): (authorization: string | null | undefined) => Caller | null {
  const entries: { caller: Caller; hash: Buffer }[] = [];
  for (const [name, config] of Object.entries(callers)) {
    const hasToken = typeof config.token === "string" && config.token !== "";
    const hasHash = typeof config.tokenSha256 === "string";
    if (hasToken === hasHash) {
      throw new OpenConnectError(
        "config_error",
        `Caller "${name}" needs exactly one of "token" or "tokenSha256".`,
      );
    }
    if (hasHash && !SHA256_HEX.test(config.tokenSha256!)) {
      throw new OpenConnectError(
        "config_error",
        `Caller "${name}" has a tokenSha256 that isn't 64 hex digits.`,
      );
    }
    for (const connection of config.connections) {
      if (!Object.hasOwn(connections, connection)) {
        throw new OpenConnectError(
          "config_error",
          `Caller "${name}" names connection "${connection}", which isn't defined.`,
        );
      }
    }
    const hash = Buffer.from(hasHash ? config.tokenSha256!.toLowerCase() : hashToken(config.token!), "hex");
    if (entries.some((entry) => entry.hash.equals(hash))) {
      throw new OpenConnectError("config_error", `Caller "${name}" has the same token as another caller.`);
    }
    entries.push({ caller: { name, connections: new Set(config.connections) }, hash });
  }

  return (authorization) => {
    const match = /^Bearer\s+(\S+)\s*$/i.exec(authorization ?? "");
    if (!match) return null;
    const presented = createHash("sha256").update(match[1]!, "utf8").digest();
    let found: Caller | null = null;
    for (const entry of entries) {
      if (timingSafeEqual(entry.hash, presented)) found = entry.caller;
    }
    return found;
  };
}
