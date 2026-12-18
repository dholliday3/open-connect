// Writes docs/providers.md from open-connect's own catalog. Run `pnpm providers-doc` (it builds first).
import { writeFileSync } from "node:fs";
import { providersMarkdown } from "../packages/core/dist/providers/catalog/doc.js";
import { OWNED_PROVIDERS } from "../packages/core/dist/providers/catalog/index.js";

writeFileSync(new URL("../docs/providers.md", import.meta.url), providersMarkdown(OWNED_PROVIDERS));
