import { APPS } from "./apps.js";
import { CRM } from "./crm.js";
import { DATA } from "./data.js";
import { DEV, MORE } from "./dev.js";
import { FINANCE } from "./finance.js";
import { GOOGLE } from "./google.js";
import { MCP } from "./mcp.js";
import { MICROSOFT } from "./microsoft.js";
import { SALES } from "./sales.js";
import { TOOLS } from "./tools.js";
import type { OwnedCatalog } from "./types.js";
import { WORK } from "./work.js";

export type { OwnedCatalog, OwnedProvider } from "./types.js";

export const GROUPS: OwnedCatalog[] = [
  GOOGLE,
  MICROSOFT,
  WORK,
  CRM,
  FINANCE,
  APPS,
  DATA,
  DEV,
  MORE,
  SALES,
  TOOLS,
  MCP,
];

function merge(groups: OwnedCatalog[]): OwnedCatalog {
  const all: OwnedCatalog = Object.create(null);
  for (const group of groups) {
    for (const [slug, entry] of Object.entries(group)) {
      if (Object.hasOwn(all, slug)) throw new Error(`open-connect catalog: "${slug}" is defined twice.`);
      all[slug] = entry;
    }
  }
  return Object.freeze(all);
}

/**
 * open-connect's own provider catalog: each entry written from the provider's developer docs or
 * discovery metadata, with the pages read in `source`. See docs/providers.md.
 */
export const OWNED_PROVIDERS: Readonly<OwnedCatalog> = merge(GROUPS);
