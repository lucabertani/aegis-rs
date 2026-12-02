// Step 8.2: the icon (SVG source and PNGs in the sizes the browsers ask for) and the package for local loading.

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { inflateSync } from "node:zlib";

import { SIZES, png, render, svg } from "../tools/icons.ts";
import { EXTENSION_ID, collect, idFromKey } from "../tools/package.ts";
import { createZip, readZip } from "../tools/zip.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(join(root, "manifest", "base.json"), "utf8")) as { icons: Record<string, string>; action: { default_icon: Record<string, string> } };
const chromeKey = (JSON.parse(readFileSync(join(root, "manifest", "chrome.json"), "utf8")) as { key: string }).key;

/** Width, height and RGBA pixels of a PNG written by tools/icons.ts. */
function decode(file: Buffer): { width: number; height: number; rgba: Buffer } {
  assert.deepEqual([...file.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
  const width = file.readUInt32BE(16);
  const height = file.readUInt32BE(20);
  assert.deepEqual([...file.subarray(24, 29)], [8, 6, 0, 0, 0]);
  const idatAt = file.indexOf("IDAT");
  const raw = inflateSync(file.subarray(idatAt + 4, idatAt + 4 + file.readUInt32BE(idatAt - 4)));
  const rgba = Buffer.alloc(width * height * 4);
  for (let y = 0; y < height; y++) {
    assert.equal(raw[y * (width * 4 + 1)], 0);
    raw.copy(rgba, y * width * 4, y * (width * 4 + 1) + 1, (y + 1) * (width * 4 + 1));
  }
  return { width, height, rgba };
}

test("icon: every size the manifest names exists, is square, and shows what render() draws", () => {
  const named = new Set([...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon)]);
  assert.deepEqual(Object.keys(manifest.icons).map(Number), [...SIZES]);
  for (const [size, path] of Object.entries(manifest.icons)) {
    const image = decode(readFileSync(join(root, path)));
    assert.equal(image.width, Number(size), path);
    assert.equal(image.height, Number(size), path);
    assert.deepEqual([...image.rgba], [...render(Number(size))], `${path} is out of date: run npm run icons`);
    assert.ok(named.has(path));
  }
  for (const [size, path] of Object.entries(manifest.action.default_icon)) assert.equal(decode(readFileSync(join(root, path))).width, Number(size));
});

test("icon: transparent corners, an opaque shield, a keyhole in the middle; the SVG is the committed one", () => {
  const { width, rgba } = decode(Buffer.from(png(128, render(128))));
  const px = (x: number, y: number) => [...rgba.subarray((y * width + x) * 4, (y * width + x) * 4 + 4)];
  assert.equal(px(0, 0)[3], 0);
  assert.equal(px(127, 127)[3], 0);
  assert.deepEqual(px(40, 40), [29, 78, 216, 255]);
  assert.deepEqual(px(64, 50), [255, 255, 255, 255]);
  // a Windows checkout may turn the line ends into CRLF (core.autocrlf)
  assert.equal(readFileSync(join(root, "icons", "icon.svg"), "utf8").replace(/\r\n/g, "\n"), svg());
  assert.match(svg(), /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 128 128"/);
  assert.doesNotMatch(svg(), /<script|href=|<image/);
});

test("package: the key in the manifest gives the fixed id of step 5.6", () => {
  assert.equal(idFromKey(chromeKey), EXTENSION_ID);
  assert.equal(EXTENSION_ID, "ljjmblabdfpibdlpgpkpekhpckaceede");
});

test("zip: entries read back identically, and the same files always give the same bytes", () => {
  const entries = [
    { name: "manifest.json", data: Buffer.from('{"a":1}') },
    { name: "icons/icon-16.png", data: Buffer.from(png(16, render(16))) },
    { name: "empty.txt", data: Buffer.alloc(0) },
  ];
  const zip = createZip(entries);
  assert.deepEqual(createZip(entries), zip);
  const back = readZip(zip);
  assert.deepEqual(back.map((e) => e.name), entries.map((e) => e.name));
  for (const [i, e] of back.entries()) assert.deepEqual([...e.data], [...entries[i]!.data]);
  assert.throws(() => createZip([{ name: "../x", data: Buffer.alloc(1) }]));
  const broken = Buffer.from(zip);
  broken[44] = broken[44]! ^ 0xff; // inside the first entry's data
  assert.throws(() => readZip(broken));
});

function folder(manifestJson: object, extra: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "aegis-pkg-"));
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifestJson));
  mkdirSync(join(dir, "icons"));
  writeFileSync(join(dir, "icons", "icon-16.png"), "x");
  writeFileSync(join(dir, "background.js"), "//");
  for (const [name, text] of Object.entries(extra)) writeFileSync(join(dir, name), text);
  return dir;
}

test("package: collect puts the manifest first and refuses a missing or wrong key and any private key", () => {
  const ok = collect(folder({ key: chromeKey }));
  assert.deepEqual(ok.map((e) => e.name), ["manifest.json", "background.js", "icons/icon-16.png"]);
  assert.throws(() => collect(folder({})), /no key/);
  assert.throws(() => collect(folder({ key: "AAAA" })), /expected ljjmblabdfpibdlpgpkpekhpckaceede/);
  assert.throws(() => collect(folder({ key: chromeKey }, { "extension.pem": "x" })), /private key/);
  assert.throws(() => collect(folder({ key: chromeKey }, { "notes.txt": "-----BEGIN PRIVATE KEY-----" })), /private key/);
});
