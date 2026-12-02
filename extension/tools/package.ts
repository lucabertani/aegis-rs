// The package for loading the extension by hand in Chrome and Edge (step 8.2).
//
//   npm run package            (Chrome and Edge)
//   npm run package -- chrome  (one browser)
//
// Builds dist/<browser>/ and writes dist/package/aegis-<browser>-<version>.zip. The folder dist/<browser>/ is
// what "Load unpacked" takes; the zip is the same files, for keeping or moving to another machine (unzip it,
// then "Load unpacked"). The manifest carries the public `key`, so the id is always
// ljjmblabdfpibdlpgpkpekhpckaceede (step 5.6, D103). The private key is never here: it lives outside the repository.
// Firefox is not packaged: it needs the signature of the user's own account (step 8.2, D108/615).

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { createZip, readZip, type ZipEntry } from "./zip.ts";

export const EXTENSION_ID = "ljjmblabdfpibdlpgpkpekhpckaceede";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** The id Chrome derives from a public key (base64 of the DER): 16 bytes of its SHA-256, each nibble as a letter a-p. */
export function idFromKey(key: string): string {
  const digest = createHash("sha256").update(Buffer.from(key, "base64")).digest().subarray(0, 16);
  return [...digest].map((b) => String.fromCharCode(97 + (b >> 4)) + String.fromCharCode(97 + (b & 15))).join("");
}

function files(dir: string): string[] {
  return readdirSync(dir)
    .sort()
    .flatMap((name) => {
      const path = join(dir, name);
      return statSync(path).isDirectory() ? files(path) : [path];
    });
}

/** Checks a built folder and returns its files, manifest first. Throws when something is off. */
export function collect(dir: string): ZipEntry[] {
  const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { key?: unknown; version?: unknown };
  if (typeof manifest.key !== "string") throw new Error("the manifest has no key: the id would change");
  if (idFromKey(manifest.key) !== EXTENSION_ID) throw new Error(`the key gives id ${idFromKey(manifest.key)}, expected ${EXTENSION_ID}`);
  const all = files(dir).map((path) => ({ name: relative(dir, path).split("\\").join("/"), data: readFileSync(path) }));
  all.sort((a, b) => (a.name === "manifest.json" ? -1 : b.name === "manifest.json" ? 1 : a.name < b.name ? -1 : 1));
  for (const { name, data } of all) {
    if (/PRIVATE KEY/.test(data.toString("latin1")) || /\.(pem|key)$/i.test(name)) throw new Error(`a private key must never be packaged: ${name}`);
  }
  return all;
}

function main(): void {
  const requested = process.argv.slice(2);
  const browsers = requested.length > 0 ? requested : ["chrome", "edge"];
  for (const b of browsers) if (b !== "chrome" && b !== "edge") throw new Error(`only chrome and edge are packaged, not ${b}`);
  const built = spawnSync(process.execPath, ["build.mjs", ...browsers], { cwd: root, stdio: "inherit" });
  if (built.status !== 0) throw new Error("the build failed");
  const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { version: string };
  const out = join(root, "dist", "package");
  mkdirSync(out, { recursive: true });
  for (const browser of browsers) {
    const entries = collect(join(root, "dist", browser));
    const zip = createZip(entries);
    if (readZip(zip).length !== entries.length) throw new Error("the zip does not read back");
    const path = join(out, `aegis-${browser}-${version}.zip`);
    writeFileSync(path, zip);
    console.log(`${relative(root, path)}: ${entries.length} files, id ${EXTENSION_ID}`);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
