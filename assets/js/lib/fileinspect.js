// Identify a file by its magic bytes, compare with its extension, measure entropy and pull out strings.

const SIGNATURES = [
  { type: "Windows executable (PE)", exts: ["exe", "dll", "sys", "scr", "cpl", "ocx", "drv", "efi", "mui"], test: (b) => b[0] === 0x4d && b[1] === 0x5a, risky: true },
  { type: "ELF executable (Linux)", exts: ["", "so", "elf", "bin", "o"], test: (b) => hex(b, 0, 4) === "7f454c46", risky: true },
  { type: "Mach-O executable (macOS)", exts: ["", "dylib", "bundle"], test: (b) => ["feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe"].includes(hex(b, 0, 4)), risky: true },
  { type: "PDF document", exts: ["pdf"], test: (b) => ascii(b, 0, 1024).includes("%PDF-") },
  { type: "ZIP archive / Office Open XML / JAR / APK", exts: ["zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "odt", "ods", "vsix", "nupkg", "xpi", "epub"], test: (b) => hex(b, 0, 4) === "504b0304" || hex(b, 0, 4) === "504b0506" },
  { type: "OLE2 compound file (legacy Office / MSI)", exts: ["doc", "xls", "ppt", "msi", "msg", "pub", "vsd"], test: (b) => hex(b, 0, 8) === "d0cf11e0a1b11ae1" },
  { type: "RTF document", exts: ["rtf", "doc"], test: (b) => ascii(b, 0, 5) === "{\\rtf" },
  { type: "Windows shortcut (LNK)", exts: ["lnk"], test: (b) => hex(b, 0, 8) === "4c00000001140200", risky: true },
  { type: "RAR archive", exts: ["rar"], test: (b) => ascii(b, 0, 4) === "Rar!" },
  { type: "7-Zip archive", exts: ["7z"], test: (b) => hex(b, 0, 6) === "377abcaf271c" },
  { type: "GZIP archive", exts: ["gz", "tgz"], test: (b) => b[0] === 0x1f && b[1] === 0x8b },
  { type: "ISO disk image", exts: ["iso", "img"], test: (b) => ascii(b, 0x8001, 5) === "CD001" },
  { type: "Windows Event Log (EVTX)", exts: ["evtx"], test: (b) => ascii(b, 0, 7) === "ElfFile" },
  { type: "PCAP capture", exts: ["pcap", "cap"], test: (b) => ["d4c3b2a1", "a1b2c3d4"].includes(hex(b, 0, 4)) },
  { type: "PCAPNG capture", exts: ["pcapng"], test: (b) => hex(b, 0, 4) === "0a0d0d0a" },
  { type: "PNG image", exts: ["png"], test: (b) => hex(b, 0, 8) === "89504e470d0a1a0a" },
  { type: "JPEG image", exts: ["jpg", "jpeg", "jfif"], test: (b) => hex(b, 0, 3) === "ffd8ff" },
  { type: "GIF image", exts: ["gif"], test: (b) => ascii(b, 0, 4) === "GIF8" },
  { type: "SQLite database", exts: ["db", "sqlite", "sqlite3"], test: (b) => ascii(b, 0, 15) === "SQLite format 3" },
  { type: "Shell / interpreter script", exts: ["sh", "py", "pl", "rb", ""], test: (b) => ascii(b, 0, 2) === "#!", risky: true },
  { type: "HTML document", exts: ["html", "htm", "hta", "svg"], test: (b) => /^\s*(<!doctype html|<html|<head|<script)/i.test(ascii(b, 0, 256)) },
];
const RISKY_EXTS = new Set("exe dll scr com pif cpl hta js jse vbs vbe wsf wsh ps1 bat cmd lnk iso img msi jar docm xlsm pptm reg chm".split(" "));

function hex(b, start, len) {
  return Array.from(b.slice(start, start + len), (x) => x.toString(16).padStart(2, "0")).join("");
}
function ascii(b, start, len) {
  return String.fromCharCode(...b.slice(start, start + len));
}

/** Shannon entropy in bits per byte (0–8). Above ~7.2 usually means compressed or encrypted data. */
export function entropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of bytes) counts[b]++;
  let h = 0;
  for (const c of counts) if (c) { const p = c / bytes.length; h -= p * Math.log2(p); }
  return h;
}

/** Printable ASCII and UTF-16LE strings of at least `min` characters. */
export function extractStrings(bytes, min = 6, limit = 5000) {
  const out = [];
  let cur = "";
  for (const b of bytes) {
    if (b >= 0x20 && b < 0x7f) cur += String.fromCharCode(b);
    else { if (cur.length >= min) out.push(cur); cur = ""; if (out.length >= limit) return out; }
  }
  if (cur.length >= min) out.push(cur);
  cur = "";
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    if (bytes[i + 1] === 0 && bytes[i] >= 0x20 && bytes[i] < 0x7f) cur += String.fromCharCode(bytes[i]);
    else { if (cur.length >= min) out.push(cur); cur = ""; if (out.length >= limit) break; }
  }
  if (cur.length >= min) out.push(cur);
  return [...new Set(out)].slice(0, limit);
}

/** Basic PE header facts: architecture, DLL or EXE, and the compile timestamp. */
export function peInfo(b) {
  if (b.length < 0x40 || b[0] !== 0x4d || b[1] !== 0x5a) return null;
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const off = view.getUint32(0x3c, true);
  if (off + 24 > b.length || ascii(b, off, 4) !== "PE\0\0") return null;
  const machine = view.getUint16(off + 4, true);
  const sections = view.getUint16(off + 6, true);
  const timestamp = view.getUint32(off + 8, true);
  const characteristics = view.getUint16(off + 22, true);
  const MACHINES = { 0x14c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xaa64: "ARM64", 0x1c0: "ARM" };
  return {
    architecture: MACHINES[machine] ?? `0x${machine.toString(16)}`,
    kind: characteristics & 0x2000 ? "DLL" : "Executable",
    sections,
    compiled: new Date(timestamp * 1000),
  };
}

/** Full inspection of a file's bytes plus its name. */
export function inspectFile(bytes, name = "") {
  const lower = name.toLowerCase();
  const parts = lower.split(".");
  const ext = parts.length > 1 ? parts.pop() : "";
  const sig = SIGNATURES.find((s) => s.test(bytes));
  const flags = [];
  const add = (severity, message, attack) => flags.push(attack ? { severity, message, attack } : { severity, message });

  if (sig && !sig.exts.includes(ext)) {
    add(sig.risky ? "high" : "medium", `Content is a ${sig.type}, but the extension is ${ext ? "." + ext : "missing"}`, "T1036.008");
  }
  if (parts.length > 1 && RISKY_EXTS.has(ext) && /^(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip|mp4|mp3)$/.test(parts[parts.length - 1])) {
    add("high", `Double extension: "${parts[parts.length - 1]}.${ext}" disguises a .${ext} file`, "T1036.007");
  }
  if (/[\u202e\u202d\u200f]/.test(name)) add("high", "File name contains a right-to-left override character used to fake the extension", "T1036.002");
  if (sig?.risky || RISKY_EXTS.has(ext)) add("medium", "Executable or script content: do not open outside a sandbox");
  const ent = entropy(bytes.length > 4_000_000 ? bytes.subarray(0, 4_000_000) : bytes);
  if (ent > 7.2 && !/ZIP|GZIP|RAR|7-Zip|PNG|JPEG|GIF|ISO/.test(sig?.type ?? "")) {
    add("medium", `High entropy (${ent.toFixed(2)} bits/byte): packed, compressed or encrypted content`, "T1027.002");
  }
  if (!flags.length) add("info", "Content matches the extension");
  return { type: sig?.type ?? "Unknown / plain data", ext, entropy: ent, pe: peInfo(bytes), flags, headHex: hex(bytes, 0, 64) };
}
