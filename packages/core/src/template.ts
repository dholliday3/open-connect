import { OpenConnectError } from "./errors.js";

const PLACEHOLDER = /\$\{([A-Za-z0-9_.]+)\}/g;

export type TemplateVars = Record<string, unknown>;

function lookup(vars: TemplateVars, path: string): string | undefined {
  let value: unknown = vars;
  for (const part of path.split(".")) {
    if (value === null || typeof value !== "object") return undefined;
    value = (value as Record<string, unknown>)[part];
  }
  if (typeof value === "string" && value !== "") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

export function templateVariables(template: string): string[] {
  return [...template.matchAll(PLACEHOLDER)].map((m) => m[1]!);
}

/** Fills `${path}` placeholders. Only paths under the given roots are filled; others stay as written. */
export function fillTemplate(template: string, vars: TemplateVars, where: string): string {
  const roots = Object.keys(vars);
  const alternatives = template.split(" || ");
  let firstMissing: string | undefined;
  for (const alternative of alternatives) {
    let missing: string | undefined;
    const filled = alternative.replace(PLACEHOLDER, (whole, path: string) => {
      if (!roots.includes(path.split(".")[0]!)) return whole;
      const value = lookup(vars, path);
      if (value === undefined) {
        missing ??= path;
        return whole;
      }
      return value;
    });
    if (missing === undefined) return filled;
    firstMissing ??= missing;
  }
  throw new OpenConnectError(
    "config_error",
    `${where} needs \`${firstMissing}\`. Set it in the connection's connectionConfig or credentials.`,
  );
}

export function fillRecord(
  record: Record<string, string> | undefined,
  vars: TemplateVars,
  where: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(record ?? {}))
    out[key] = fillTemplate(value, vars, `${where}.${key}`);
  return out;
}
