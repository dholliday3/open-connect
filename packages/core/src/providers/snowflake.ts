import { OpenConnectError } from "../errors.js";

/**
 * Snowflake's SQL API key-pair JWT (docs.snowflake.com/en/developer-guide/sql-api/authenticating):
 * "The JWT is valid for at most one hour after the token is issued".
 */
export const SNOWFLAKE_JWT_MAX_S = 3600;

/**
 * The account locator forms docs.snowflake.com/en/user-guide/admin-account-identifier lists:
 * `locator`, `locator.region` for the five regions where "Cloud region ID is the only additional
 * segment required", and `locator.region.cloud` or `locator.fhplus|dod.region.cloud` elsewhere.
 * China's regions use snowflakecomputing.cn, which the catalog's base URL doesn't, so they're left out.
 */
const REGION_ONLY = "us-east-1|eu-west-1|eu-central-1|ap-southeast-1|ap-southeast-2";
const LOCATOR = "[A-Za-z0-9]+";
const WITH_REGION = `${LOCATOR}\\.(?:${REGION_ONLY})|${LOCATOR}(?:\\.(?:fhplus|dod))?\\.(?!cn-)[a-z0-9]+(?:-[a-z0-9]+)*\\.(?:aws|gcp|azure)`;

/**
 * The account host's part before `.snowflakecomputing.com`: the org-account form (`myorg-my_account`,
 * underscores or hyphens) or a locator with its region and cloud segments. The catalog's pattern.
 */
export const SNOWFLAKE_HOST_PATTERN = `^(?:[A-Za-z0-9_-]+|${WITH_REGION})$`;

const ORG_ACCOUNT = /^[A-Z0-9_-]+$/;
const LOCATOR_WITH_REGION = new RegExp(`^(?:${WITH_REGION})$`, "i");
/** The account identifiers snowflakeAccount takes, in any case: the check connectionConfig runs. */
export const SNOWFLAKE_ACCOUNT = new RegExp(`^(?:[A-Za-z0-9_-]+|${WITH_REGION})$`, "i");

/**
 * The account identifier as the iss and sub claims need it. The same page: the identifier and user
 * "must use all uppercase characters" and "exclude any region information from the account locator".
 * So a locator with its region and cloud segments becomes the locator alone. Any other period (an
 * `org.account` or a form the page doesn't list) is refused rather than guessed.
 */
export function snowflakeAccount(value: unknown, where: string): string {
  const raw = (typeof value === "string" ? value.trim() : "")
    .replace(/^https:\/\//i, "")
    .replace(/\.snowflakecomputing\.com\/?$/i, "");
  if (LOCATOR_WITH_REGION.test(raw)) return raw.slice(0, raw.indexOf(".")).toUpperCase();
  const account = raw.toUpperCase();
  if (account.includes(".")) {
    throw new OpenConnectError(
      "config_error",
      `${where}: connectionConfig.accountIdentifier has a period but isn't an account locator with its region (XY12345.US-EAST-2.AWS). Use the org-account form (MYORG-MYACCOUNT) or the locator.`,
    );
  }
  if (!ORG_ACCOUNT.test(account)) {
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
