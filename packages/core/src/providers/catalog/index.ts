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
import type { OwnedCatalog, OwnedProvider } from "./types.js";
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

/**
 * OAUTH2 entries whose provider documents PKCE working for a web app that also sends its client
 * secret, or requires PKCE. Google and Microsoft entries are confirmed by their discovery documents
 * and auth-code guides. Every other OAUTH2 entry gets disable_pkce: some providers turn an app into a
 * public client once it uses PKCE (Slack: "Enabling PKCE marks your app as a public client"), and
 * others haven't said what a code_verifier does to a confidential client.
 */
export const PKCE_CONFIRMED: Readonly<Record<string, string>> = Object.freeze({
  linear: "linear.app/developers/oauth-2-0-authentication: PKCE is supported alongside the client secret.",
  figma: "developers.figma.com/docs/rest-api/oauth-apps: PKCE (S256) is supported.",
  monday: "auth.monday.com/.well-known/oauth-authorization-server: OAuth 2.1 with PKCE S256.",
  airtable: "airtable.com/developers/web/api/oauth-reference: PKCE S256 is required.",
  "klaviyo-oauth": "developers.klaviyo.com/en/docs/set_up_oauth: PKCE is required.",
  canva: "canva.dev/docs/connect/authentication: Canva Connect requires PKCE.",
  pagerduty: "docs.pagerduty.com/developer/oauth-functionality: scoped OAuth apps must use PKCE.",
  zoom: "zoom.us/.well-known/oauth-authorization-server: code_challenge_methods_supported S256, client_secret_basic.",
  zendesk: "Zendesk's OAuth article: confidential clients can use PKCE, a client secret, or both.",
  calendly: "developer.calendly.com/creating-an-oauth-app: every OAuth app must use PKCE with S256.",
});

function pkcePolicy(group: OwnedCatalog, slug: string, entry: OwnedProvider): OwnedProvider {
  if (entry.spec.auth_mode !== "OAUTH2" || entry.spec.disable_pkce !== undefined) return entry;
  if (group === GOOGLE || group === MICROSOFT || Object.hasOwn(PKCE_CONFIRMED, slug)) return entry;
  return { ...entry, spec: { ...entry.spec, disable_pkce: true } };
}

function merge(groups: OwnedCatalog[]): OwnedCatalog {
  const all: OwnedCatalog = Object.create(null);
  for (const group of groups) {
    for (const [slug, entry] of Object.entries(group)) {
      if (Object.hasOwn(all, slug)) throw new Error(`open-connect catalog: "${slug}" is defined twice.`);
      all[slug] = Object.freeze(pkcePolicy(group, slug, entry));
    }
  }
  return Object.freeze(all);
}

/**
 * open-connect's own provider catalog: each entry written from the provider's developer docs or
 * discovery metadata, with the pages read in `source`. See docs/providers.md.
 */
export const OWNED_PROVIDERS: Readonly<OwnedCatalog> = merge(GROUPS);
