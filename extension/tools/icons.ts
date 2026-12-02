// The extension's icon, drawn from scratch for Aegis (D101/526, constraint V7: nothing taken from another
// product's artwork). A shield (the name) with a keyhole cut into it. The shapes are defined once, below, as
// numbers on a 128 x 128 grid; this script writes both the SVG source and the PNGs from them, so the two
// never drift apart. No dependency: the PNGs come from a small anti-aliased rasteriser and node:zlib.
//
//   node tools/icons.ts        (writes icons/icon.svg and icons/icon-<size>.png)

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { crc32, deflateSync } from "node:zlib";
import { fileURLToPath } from "node:url";

/** The sizes the three browsers ask for: toolbar 16 / 32 (1x, 2x), extension pages 48, 128, Firefox add-on pages 96. */
export const SIZES = [16, 32, 48, 96, 128] as const;
const GRID = 128;

type Point = readonly [number, number];
type Cubic = readonly [Point, Point, Point, Point];

/** The shield: a point at the top, straight shoulders, curved sides that meet in the point at the bottom. */
const SHIELD_TOP: Point = [64, 6];
const SHIELD: { start: Point; lines: readonly Point[]; curves: readonly [Point, Point, Point][] } = {
  start: SHIELD_TOP,
  lines: [[112, 22]],
  curves: [
    [[112, 72], [94, 104], [64, 122]],
    [[34, 104], [16, 72], [16, 22]],
  ],
};
/** The keyhole: a circle and a tapering stem. */
const HOLE_CIRCLE = { cx: 64, cy: 50, r: 12 };
const HOLE_STEM: readonly Point[] = [[57, 58], [71, 58], [76, 90], [52, 90]];

const BLUE = [29, 78, 216] as const; // #1d4ed8, the accent of the popup
const WHITE = [255, 255, 255] as const;

const hex = (c: readonly number[]) => "#" + c.map((v) => v.toString(16).padStart(2, "0")).join("");

/** The SVG source. */
export function svg(): string {
  const p = (pt: Point) => `${pt[0]} ${pt[1]}`;
  const d = [`M${p(SHIELD.start)}`, ...SHIELD.lines.map((l) => `L${p(l)}`), ...SHIELD.curves.map(([a, b, c]) => `C${p(a)} ${p(b)} ${p(c)}`), "Z"].join(" ");
  const stem = HOLE_STEM.map(p).join(" ");
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${GRID} ${GRID}" width="${GRID}" height="${GRID}">`,
    `  <title>Aegis</title>`,
    `  <path d="${d}" fill="${hex(BLUE)}"/>`,
    `  <circle cx="${HOLE_CIRCLE.cx}" cy="${HOLE_CIRCLE.cy}" r="${HOLE_CIRCLE.r}" fill="${hex(WHITE)}"/>`,
    `  <polygon points="${stem}" fill="${hex(WHITE)}"/>`,
    `</svg>`,
    "",
  ].join("\n");
}

function flatten(): Point[] {
  const out: Point[] = [SHIELD.start, ...SHIELD.lines];
  let from: Point = SHIELD.lines.at(-1) ?? SHIELD.start;
  for (const [a, b, c] of SHIELD.curves) {
    const cubic: Cubic = [from, a, b, c];
    for (let i = 1; i <= 48; i++) out.push(at(cubic, i / 48));
    from = c;
  }
  return out;
}

function at([p0, p1, p2, p3]: Cubic, t: number): Point {
  const u = 1 - t;
  const f = (i: 0 | 1) => u * u * u * p0[i] + 3 * u * u * t * p1[i] + 3 * u * t * t * p2[i] + t * t * t * p3[i];
  return [f(0), f(1)];
}

function circle(): Point[] {
  const { cx, cy, r } = HOLE_CIRCLE;
  return Array.from({ length: 96 }, (_, i): Point => [cx + r * Math.cos((i / 96) * 2 * Math.PI), cy + r * Math.sin((i / 96) * 2 * Math.PI)]);
}

function inside(poly: readonly Point[], x: number, y: number): boolean {
  let in_ = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i]!;
    const [xj, yj] = poly[j]!;
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) in_ = !in_;
  }
  return in_;
}

/** The picture at `size` x `size`, as straight (not premultiplied) RGBA, anti-aliased by supersampling. */
export function render(size: number): Uint8Array {
  const shield = flatten();
  const hole = [circle(), [...HOLE_STEM]];
  const n = size <= 48 ? 8 : 4;
  const scale = GRID / size;
  const out = new Uint8Array(size * size * 4);
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let covered = 0;
      let white = 0;
      for (let sy = 0; sy < n; sy++) {
        for (let sx = 0; sx < n; sx++) {
          const x = (px + (sx + 0.5) / n) * scale;
          const y = (py + (sy + 0.5) / n) * scale;
          if (!inside(shield, x, y)) continue;
          covered++;
          if (hole.some((h) => inside(h, x, y))) white++;
        }
      }
      const total = n * n;
      const o = (py * size + px) * 4;
      if (covered === 0) continue;
      const blue = covered - white;
      for (let c = 0; c < 3; c++) out[o + c] = Math.round((BLUE[c]! * blue + WHITE[c]! * white) / covered);
      out[o + 3] = Math.round((covered * 255) / total);
    }
  }
  return out;
}

/** A PNG of 8-bit RGBA. */
export function png(size: number, rgba: Uint8Array): Uint8Array {
  const chunk = (type: string, data: Uint8Array): Buffer => {
    const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
    const out = Buffer.alloc(body.length + 8);
    out.writeUInt32BE(data.length, 0);
    body.copy(out, 4);
    out.writeUInt32BE(crc32(body), body.length + 4);
    return out;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr.set([8, 6, 0, 0, 0], 8); // 8 bits, RGBA, deflate, no filter method, no interlace
  const rows = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) {
    rows[y * (size * 4 + 1)] = 0; // filter: none
    rows.set(rgba.subarray(y * size * 4, (y + 1) * size * 4), y * (size * 4 + 1) + 1);
  }
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(rows, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "icon.svg"), svg());
  for (const size of SIZES) writeFileSync(join(dir, `icon-${size}.png`), png(size, render(size)));
  console.log(`wrote icons/icon.svg and icons/icon-{${SIZES.join(",")}}.png`);
}
