// Packs the three published packages into dist-pack/ (gitignored). Run `pnpm pack:all` (it builds first).
// pnpm pack turns each `workspace:*` dependency into the exact version of the workspace package.
import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const out = fileURLToPath(new URL("../dist-pack/", import.meta.url));
const PACKAGES = [
  "@dholliday3/open-connect",
  "@dholliday3/open-connect-server",
  "@dholliday3/open-connect-eve",
];

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
for (const name of PACKAGES) {
  execFileSync("pnpm", ["--filter", name, "pack", "--pack-destination", out], {
    cwd: root,
    stdio: ["ignore", "ignore", "inherit"],
  });
}
for (const file of readdirSync(out).sort()) console.log(`dist-pack/${file}`);
