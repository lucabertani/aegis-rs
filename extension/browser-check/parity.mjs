// Same pages through the detector in jsdom (what `npm test` uses): how many icons the overlay should get
// (one per login field, first box of a code group, and new-password / confirmation field of D151), to compare
// with the real browser's count.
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
    const fields = new Set();
    for (const g of d.groups()) {
      if (g.username) fields.add(g.username);
      if (g.password) fields.add(g.password);
    }
    for (const g of d.otpGroups()) if (g.fields[0]) fields.add(g.fields[0]);
    for (const form of d.forms()) {
      fields.add(form.fresh);
      if (form.confirm) fields.add(form.confirm);
    }
    out[f.replace(/\.html$/, "")] = fields.size;
    dom.window.close();
  }
  return out;
}

if (import.meta.url === `file:///${process.argv[1].replaceAll("\\", "/")}`) console.log(await jsdomCounts());
