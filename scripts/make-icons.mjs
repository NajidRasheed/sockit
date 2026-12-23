// Render the CIA-triad logo to PNG app icons (192, 512 and a 180 Apple touch icon) with no dependencies.
// Usage: node scripts/make-icons.mjs   -> assets/icons/*.png  (run again only if the logo changes)

import { mkdirSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";

const hex = (s) => [1, 3, 5].map((i) => parseInt(s.slice(i, i + 2), 16));
const NAVY = hex("#1d2b4f");
const CREAM = hex("#fff4c2");
const BG = hex("#fbfaf6");
const DOTS = [hex("#ff7a59"), hex("#9b7bff"), hex("#4b9bff")];

// Logo in a 100x100 box, kept inside the central 80% so it survives "maskable" cropping.
const A = [50, 20], B = [21, 72], C = [79, 72];
const R = 8.5, STROKE = 3.2;

const side = (p, a, b) => (b[0] - a[0]) * (p[1] - a[1]) - (b[1] - a[1]) * (p[0] - a[0]);
function distToSeg(p, a, b) {
  const dx = b[0] - a[0], dy = b[1] - a[1];
  const t = Math.max(0, Math.min(1, ((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(p[0] - a[0] - t * dx, p[1] - a[1] - t * dy);
}
function colourAt(x, y) {
  const p = [x, y];
  for (const [i, v] of [A, B, C].entries()) {
    const d = Math.hypot(x - v[0], y - v[1]);
    if (d <= R - STROKE / 2) return DOTS[i];
    if (d <= R + STROKE / 2) return NAVY;
  }
  const edge = Math.min(distToSeg(p, A, B), distToSeg(p, B, C), distToSeg(p, C, A));
  if (edge <= STROKE) return NAVY;
  const s1 = side(p, A, B), s2 = side(p, B, C), s3 = side(p, C, A);
  if ((s1 < 0 && s2 < 0 && s3 < 0) || (s1 > 0 && s2 > 0 && s3 > 0)) return CREAM;
  return BG;
}

function png(size) {
  const SS = 4;
  const raw = Buffer.alloc(size * (size * 3 + 1));
  for (let y = 0; y < size; y++) {
    raw[y * (size * 3 + 1)] = 0;
    for (let x = 0; x < size; x++) {
      const acc = [0, 0, 0];
      for (let sy = 0; sy < SS; sy++)
        for (let sx = 0; sx < SS; sx++) {
          const c = colourAt(((x + (sx + 0.5) / SS) / size) * 100, ((y + (sy + 0.5) / SS) / size) * 100);
          acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2];
        }
      const o = y * (size * 3 + 1) + 1 + x * 3;
      for (let k = 0; k < 3; k++) raw[o + k] = Math.round(acc[k] / (SS * SS));
    }
  }
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (buf) => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const c = Buffer.alloc(4); c.writeUInt32BE(crc(td));
    return Buffer.concat([len, td, c]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 2; // 8-bit RGB
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}

mkdirSync("assets/icons", { recursive: true });
for (const s of [180, 192, 512]) writeFileSync(`assets/icons/icon-${s}.png`, png(s));
console.log("Wrote assets/icons/icon-{180,192,512}.png");
