import { OpenConnectError } from "../errors.js";

/**
 * Snowflake's SQL API key-pair JWT (docs.snowflake.com/en/developer-guide/sql-api/authenticating):
 * "The JWT is valid for at most one hour after the token is issued".
 */
export const SNOWFLAKE_JWT_MAX_S = 3600;

/**
 * The account identifier as the iss and sub claims need it. The same page: the identifier and user
 * "must use all uppercase characters", "exclude any region information from the account locator", and
 * periods must become hyphens. A period is ambiguous (`org.account` or `locator.region`), so it is refused.
 */
export function snowflakeAccount(value: unknown, where: string): string {
  const raw = typeof value === "string" ? value.trim() : "";
  const account = raw
    .replace(/^https:\/\//i, "")
    .replace(/\.snowflakecomputing\.com\/?$/i, "")
    .toUpperCase();
  if (account.includes(".")) {
    throw new OpenConnectError(
      "config_error",
      `${where}: connectionConfig.accountIdentifier has a period. Use the org-account form (MYORG-MYACCOUNT), or the account locator without its region.`,
    );
  }
  if (!/^[A-Z0-9_-]+$/.test(account)) {
    throw new OpenConnectError(
      "config_error",
      `${where}: set connectionConfig.accountIdentifier, such as MYORG-MYACCOUNT.`,
    );
  }
  return account;
}

export function snowflakeUser(value: unknown, where: string): string {
  const user = typeof value === "string" ? value.trim().toUpperCase() : "";
  if (user === "" || /\s/.test(user)) {
    throw new OpenConnectError(
      "config_error",
      `${where}: set connectionConfig.userName, the Snowflake user.`,
    );
  }
  return user;
}
