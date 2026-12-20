// Entry for the Bun single binary (`pnpm --filter @dholliday3/open-connect-server build:binary`).
// @nangohq/providers reads providers.yaml from beside its own files, which a compiled binary
// doesn't have. Embed the file, let the package's own loader read it once, and hand the result
// to its cache, so the catalog is still read by the package and never copied here.
import fs from "node:fs";
import { loadProvidersYaml, updateProviderCache } from "@nangohq/providers";
import embedded from "@nangohq/providers/providers.yaml" with { type: "file" };

const readFileSync = fs.readFileSync;
fs.readFileSync = ((path: fs.PathOrFileDescriptor, options?: unknown) =>
  readFileSync(
    String(path).endsWith("/providers.yaml") ? embedded : path,
    options as fs.ObjectEncodingOptions,
  )) as typeof fs.readFileSync;
let catalog: ReturnType<typeof loadProvidersYaml>;
try {
  catalog = loadProvidersYaml();
} finally {
  fs.readFileSync = readFileSync;
}
if (!catalog) throw new Error("The embedded provider catalog couldn't be read.");
updateProviderCache(catalog);

await import("../src/main.ts");
