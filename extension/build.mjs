// Builds extension/dist/<browser>/ (background.js, content.js, passkey-relay.js, passkey-page.js, popup.js, popup.html,
// popup.css, icons/*.png, manifest.json) for each browser.
// Usage: node build.mjs [firefox|chrome|edge|safari ...]   (no argument: all four)
// Safari takes its folder from inside Aegis.app: tools/package-macos.sh --safari puts it there.

import { build } from "esbuild";
import { copyFile, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const ALL = ["firefox", "chrome", "edge", "safari"];
const requested = process.argv.slice(2);
const browsers = requested.length > 0 ? requested : ALL;
for (const b of browsers) {
  if (!ALL.includes(b)) throw new Error(`unknown browser ${b}; expected one of ${ALL.join(", ")}`);
}

const readJson = async (path) => JSON.parse(await readFile(join(root, path), "utf8"));
const { version } = await readJson("package.json");
const base = await readJson("manifest/base.json");

for (const browser of browsers) {
  const out = join(root, "dist", browser);
  await rm(out, { recursive: true, force: true });
  await mkdir(out, { recursive: true });
  await build({
    entryPoints: {
      background: join(root, "src/background.ts"),
      content: join(root, "src/content.ts"),
      popup: join(root, "src/popup/main.ts"),
      // Passkeys (step 7.3): the relay in the isolated world, the page script in the main world (top frame only).
      "passkey-relay": join(root, "src/passkey-relay.ts"),
      "passkey-page": join(root, "src/passkey-page.ts"),
    },
    outdir: out,
    bundle: true,
    format: "iife",
    target: "es2022",
    platform: "browser",
    minify: true,
    legalComments: "none",
    define: { __AEGIS_BROWSER__: JSON.stringify(browser), __AEGIS_VERSION__: JSON.stringify(version) },
    logLevel: "warning",
  });
  for (const file of ["popup.html", "popup.css"]) await copyFile(join(root, "src/popup", file), join(out, file));
  // The icon (step 8.2): the PNGs the manifest names, no more.
  await mkdir(join(out, "icons"), { recursive: true });
  for (const file of (await readdir(join(root, "icons"))).filter((f) => f.endsWith(".png"))) await copyFile(join(root, "icons", file), join(out, "icons", file));
  const manifest = { ...base, ...(await readJson(`manifest/${browser}.json`)), version };
  await writeFile(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  console.log(`built dist/${browser}`);
}
