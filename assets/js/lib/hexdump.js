// Classic hex dump formatting and byte-sequence search.

export const PAGE_SIZE = 4096;

const hex2 = (b) => b.toString(16).padStart(2, "0");

/**
 * Format bytes[start, start+length) as hexdump -C style lines:
 * "00000010  48 65 6c 6c 6f 20 77 6f  72 6c 64 0a 00 01 02 03  |Hello world.....|"
 */
export function hexdump(bytes, start = 0, length = bytes.length - start) {
  const end = Math.min(bytes.length, start + Math.max(0, length));
  const lines = [];
  for (let off = start; off < end; off += 16) {
    const row = bytes.subarray(off, Math.min(off + 16, end));
    let hex = "";
    let ascii = "";
    for (let i = 0; i < 16; i++) {
      hex += i < row.length ? hex2(row[i]) + " " : "   ";
      if (i === 7) hex += " ";
      if (i < row.length) ascii += row[i] >= 0x20 && row[i] < 0x7f ? String.fromCharCode(row[i]) : ".";
    }
    lines.push(`${off.toString(16).padStart(8, "0")}  ${hex} |${ascii}|`);
  }
  return lines;
}

/** Offsets of every occurrence of needle in bytes (overlapping matches included), up to `limit`. */
export function findAll(bytes, needle, limit = 1000) {
  const out = [];
  if (!needle.length || needle.length > bytes.length) return out;
  const first = needle[0];
  const last = bytes.length - needle.length;
  let i = bytes.indexOf(first);
  while (i !== -1 && i <= last && out.length < limit) {
    let ok = true;
    for (let j = 1; j < needle.length; j++) if (bytes[i + j] !== needle[j]) { ok = false; break; }
    if (ok) out.push(i);
    i = bytes.indexOf(first, i + 1);
  }
  return out;
}

/** Search term to bytes: mode "hex" ("4d 5a", "0x4d5a", "\\x4d\\x5a") or "text" (UTF-8). */
export function needleBytes(term, mode = "text") {
  if (mode === "text") return new TextEncoder().encode(term);
  const clean = String(term).replace(/0x|\\x|[\s,:-]/gi, "");
  if (!clean || /[^0-9a-f]/i.test(clean) || clean.length % 2) throw new Error("Enter hex bytes, e.g. 4d 5a 90 00");
  return Uint8Array.from(clean.match(/../g), (p) => parseInt(p, 16));
}

/** "4096", "0x1000", "1000h" -> 4096. Returns NaN when not a valid non-negative offset. */
export function parseOffset(text) {
  const s = String(text).trim().toLowerCase();
  if (/^0x[0-9a-f]+$/.test(s)) return parseInt(s.slice(2), 16);
  if (/^[0-9a-f]+h$/.test(s)) return parseInt(s.slice(0, -1), 16);
  if (/^\d+$/.test(s)) return Number(s);
  return NaN;
}

export function pageOf(offset, pageSize = PAGE_SIZE) {
  return Math.floor(offset / pageSize);
}
