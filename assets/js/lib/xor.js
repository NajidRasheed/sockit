// XOR helpers: parse input bytes, apply keys, and brute-force single-byte keys with a plaintext score.

const enc = new TextEncoder();

/** Parse user input as "text" (UTF-8), "hex" or "base64" into bytes. Throws on malformed input. */
export function parseBytes(input, format = "text") {
  if (format === "text") return enc.encode(input);
  if (format === "hex") return hexToBytes(input);
  if (format === "base64") return base64ToBytes(input);
  throw new Error(`Unknown format: ${format}`);
}

export function hexToBytes(input) {
  const clean = String(input).replace(/0x|\\x|[\s,:;-]/gi, "");
  if (!clean) return new Uint8Array(0);
  if (/[^0-9a-f]/i.test(clean)) throw new Error("Hex input contains characters other than 0-9 and a-f.");
  if (clean.length % 2) throw new Error("Hex input has an odd number of digits.");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function base64ToBytes(input) {
  let s = String(input).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (/[^A-Za-z0-9+/=]/.test(s)) throw new Error("Base64 input contains invalid characters.");
  s = s.replace(/=+$/, "");
  if (s.length % 4 === 1) throw new Error("Base64 input has an invalid length.");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes, sep = "") {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(sep);
}

/** Bytes as text: valid UTF-8 if possible, otherwise Latin-1. */
export function bytesToText(bytes) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  }
}

/** Printable preview: non-printable bytes become "·". */
export function preview(bytes, max = 120) {
  let s = "";
  for (let i = 0; i < Math.min(bytes.length, max); i++) {
    const b = bytes[i];
    s += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : b === 0x0a || b === 0x0d || b === 0x09 ? " " : "·";
  }
  return bytes.length > max ? s + "…" : s;
}

/** XOR data with a repeating key (Uint8Array or number). */
export function xorBytes(data, key) {
  const k = typeof key === "number" ? Uint8Array.of(key & 0xff) : key;
  if (!k.length) throw new Error("The key is empty.");
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = data[i] ^ k[i % k.length];
  return out;
}

// Relative English letter frequencies (percent), lowercase.
const FREQ = { e: 12.7, t: 9.1, a: 8.2, o: 7.5, i: 7.0, n: 6.7, s: 6.3, h: 6.1, r: 6.0, d: 4.3, l: 4.0, c: 2.8, u: 2.8, m: 2.4, w: 2.4, f: 2.2, g: 2.0, y: 2.0, p: 1.9, b: 1.5, v: 1.0, k: 0.8, j: 0.2, x: 0.2, q: 0.1, z: 0.1 };

/** Strings that strongly suggest a correct decryption of a malware payload or config. */
export const MARKERS = ["http://", "https://", "http", "MZ", "This program", "<script", "powershell", "PowerShell", ".exe", ".dll", "cmd", "kernel32", "<html", "User-Agent", "Mozilla/", "GET /", "POST /", "HKEY_", "\\Windows\\"];

const latin1 = (bytes) => Array.from(bytes.subarray(0, 65536), (b) => String.fromCharCode(b)).join("");

/** Score how much bytes look like plaintext. Higher is better. Returns { score, printable, markers }. */
export function scorePlaintext(bytes) {
  if (!bytes.length) return { score: 0, printable: 0, markers: [] };
  const sample = bytes.subarray(0, 65536);
  // NUL bytes are neutral: binaries and UTF-16 text are full of them, so ratios are taken over non-NUL bytes.
  let nonNull = 0;
  let printable = 0;
  let freq = 0;
  let spaces = 0;
  for (const b of sample) {
    if (b === 0) continue;
    nonNull++;
    if ((b >= 0x20 && b < 0x7f) || b === 0x09 || b === 0x0a || b === 0x0d) printable++;
    if (b === 0x20) spaces++;
    else if (b >= 0x61 && b <= 0x7a) freq += FREQ[String.fromCharCode(b)];
    else if (b >= 0x41 && b <= 0x5a) freq += FREQ[String.fromCharCode(b + 32)] / 3;
    else if (b >= 0x30 && b <= 0x39) freq += 1;
  }
  if (nonNull < Math.min(4, sample.length)) return { score: 0, printable: 0, markers: [] };
  // Real text is roughly 15-20% spaces; a page of spaces usually means padding XORed with 0x20.
  freq += Math.min(spaces, nonNull * 0.2) * 13;
  freq /= nonNull;
  const ratio = printable / nonNull;
  const text = latin1(sample);
  const markers = MARKERS.filter((m) => text.includes(m));
  // MZ only counts at the very start of the data.
  const realMarkers = markers.filter((m) => m !== "MZ" || text.startsWith("MZ"));
  const score = ratio * 60 + freq * 4 + Math.min(realMarkers.length, 4) * 15;
  return { score: Math.round(score * 10) / 10, printable: ratio, markers: realMarkers };
}

/** Try all 256 single-byte keys and return the best `top`, sorted by score. */
export function bruteforceSingleByte(data, top = 10) {
  const results = [];
  for (let key = 0; key < 256; key++) {
    const out = xorBytes(data, key);
    results.push({ key, keyHex: "0x" + key.toString(16).padStart(2, "0"), bytes: out, ...scorePlaintext(out) });
  }
  results.sort((a, b) => b.score - a.score || a.key - b.key);
  return results.slice(0, top);
}
