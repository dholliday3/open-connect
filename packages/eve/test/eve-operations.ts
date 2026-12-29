import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

/** eve's own OpenAPI naming (not exported), which decides `ctx.toolName` for an OpenAPI tool. */
interface EveOperations {
  HTTP_METHODS: readonly string[];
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

export type Paths = Record<string, Record<string, { operationId?: string }>>;

/** The tools eve makes of a spec: its name for each, and the operationId its filter goes by too. */
export function eveTools(paths: Paths): { name: string; id?: string; method: string; path: string }[] {
  const taken = new Set<string>();
  return Object.entries(paths).flatMap(([path, item]) =>
    eveOperations.HTTP_METHODS.flatMap((method) => {
      const operation = item[method];
      if (!operation) return [];
      const name = eveOperations.uniqueName(eveOperations.operationName(operation, method, path), taken);
      return [
        {
          name,
          method: method.toUpperCase(),
          path,
          ...(operation.operationId ? { id: operation.operationId } : {}),
        },
      ];
    }),
  );
}
