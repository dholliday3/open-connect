import { OpenConnectError } from "@dholliday3/open-connect-core";

export const DEFAULT_SCHEMA = "open_connect";

/** Returns the schema name quoted for SQL, after checking it is a plain identifier. */
export function quoteSchema(schema: string): string {
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(schema)) {
    throw new OpenConnectError(
      "config_error",
      `Schema "${schema}" must be lowercase letters, digits and underscores, starting with a letter, at most 63 characters.`,
    );
  }
  return `"${schema}"`;
}
