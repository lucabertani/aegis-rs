// Same pages through the detector in jsdom (what `npm test` uses): how many icons the overlay should get
// (one per login field and per first box of a code group), to compare with the real browser's count.
// Needs Node's TypeScript support (>= 22.18): `node browser-check/parity.mjs`.

import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

import { JSDOM } from "jsdom";

import { FieldDetector } from "../src/detect/detector.ts";
import { pagesDir } from "./lib.mjs";

export async function jsdomCounts() {
  const out = {};
  for (const f of (await readdir(pagesDir)).filter((x) => x.endsWith(".html"))) {
    const dom = new JSDOM(await readFile(join(pagesDir, f), "utf8"), { url: "http://localhost/" + f, pretendToBeVisual: true, runScripts: "dangerously" });
    await new Promise((r) => setTimeout(r, 30));
    const d = new FieldDetector(dom.window.document);
    d.start();
    d.scanNow();
    let n = 0;
    for (const g of d.groups()) n += (g.username ? 1 : 0) + (g.password ? 1 : 0);
    n += d.otpGroups().length;
    out[f.replace(/\.html$/, "")] = n;
    dom.window.close();
  }
  return out;
}

if (import.meta.url === `file:///${process.argv[1].replaceAll("\\", "/")}`) console.log(await jsdomCounts());
