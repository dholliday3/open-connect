import type { OwnedCatalog } from "./types.js";

/** One table cell: no line breaks, and a pipe can't end the cell early. */
function cell(text: string): string {
  return text.replace(/\s+/g, " ").replace(/\|/g, "\\|").trim();
}

/** docs/providers.md, generated from the owned catalog by `pnpm providers-doc`. */
export function providersMarkdown(catalog: Readonly<OwnedCatalog>): string {
  const entries = Object.entries(catalog).sort(([a], [b]) => a.localeCompare(b));
  const verified = entries.filter(([, entry]) => entry.verified).length;
  const revoke = entries.filter(([, entry]) => entry.spec.revoke_url).length;
  const mcp = entries.filter(([, entry]) => entry.spec.mcp_server_url).length;
  const pkce = (spec: (typeof entries)[number][1]["spec"]) =>
    spec.auth_mode === "OAUTH2" ? (spec.disable_pkce ? "off" : "yes") : "";
  const lines = [
    "# open-connect's provider catalog",
    "",
    "Generated from `packages/core/src/providers/catalog` by `pnpm providers-doc`; don't edit by hand.",
    "Each entry was written from the provider's own docs or discovery metadata, listed in its `source`.",
    "**Verified** means every value in the entry was found in those pages; an unverified entry says what",
    "is missing. **PKCE** is on only where the provider documents it for a client that sends a secret.",
    "See [design.md](design.md#10-the-provider-catalogs).",
    "",
    `${entries.length} entries: ${verified} verified, ${entries.length - verified} unverified; ${revoke} with a revoke URL; ${mcp} with an MCP server URL.`,
    "",
    "| Name | Provider | Auth | Verified | PKCE | Revoke | MCP | Note |",
    "|---|---|---|---|---|---|---|---|",
  ];
  for (const [slug, { spec, verified: ok, note }] of entries) {
    lines.push(
      `| \`${slug}\` | ${cell(spec.display_name)} | ${spec.auth_mode} | ${ok ? "yes" : "no"} | ${pkce(spec)} | ${spec.revoke_url ? "yes" : ""} | ${spec.mcp_server_url ? "yes" : ""} | ${cell(note ?? "")} |`,
    );
  }
  return `${lines.join("\n")}\n`;
}
