import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

/** eve's own OpenAPI naming (not exported), which decides `ctx.toolName` for an OpenAPI tool. */
interface EveOperations {
  operationName(operation: { operationId?: string }, method: string, path: string): string;
  uniqueName(name: string, taken: Set<string>): string;
}
/** Where eve keeps that module: 1.9 and 1.16 differ. */
const EVE_OPERATIONS_PATHS = [
  "runtime/connections/openapi-operations.js",
  "connections/runtime/openapi-operations.js",
];
const eveRoot = dirname(createRequire(import.meta.url).resolve("eve"));
const eveOperationsPath = EVE_OPERATIONS_PATHS.map((p) => join(eveRoot, p)).find((p) => existsSync(p));
if (!eveOperationsPath) throw new Error("eve's openapi-operations module moved; add its path here");
export const eveOperations = (await import(pathToFileURL(eveOperationsPath).href)) as EveOperations;

/** Each listed operation's name and what eve calls it, as one spec would name them. */
export function namedByEve(tools: { name: string; method?: string; path?: string }[]): [string, string][] {
  const taken = new Set<string>();
  return tools.map(({ name, method = "", path = "" }) => {
    const operation = name === `${method} ${path}` ? {} : { operationId: name };
    const own = eveOperations.operationName(operation, method.toLowerCase(), path);
    return [name, eveOperations.uniqueName(own, taken)];
  });
}
