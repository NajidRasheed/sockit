// Chainable text transforms (a small, offline CyberChef).

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });

function bytesToBinaryString(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return s;
}

function b64decode(text, url = false) {
  let t = text.replace(/\s+/g, "");
  if (url) t = t.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error("Input is not valid Base64");
  const bin = atob(t + "===".slice((t.length + 3) % 4));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  let zeros = 0;
  for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) zeros++;
  // PowerShell and many Windows tools encode UTF-16LE
  return new TextDecoder(bytes.length > 1 && zeros >= bytes.length / 3 ? "utf-16le" : "utf-8").decode(bytes);
}

function b64encode(text, url = false) {
  const out = btoa(bytesToBinaryString(enc.encode(text)));
  return url ? out.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : out;
}

const HTML_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };

export const OPERATIONS = {
  "base64-decode": { label: "From Base64", run: (t) => b64decode(t) },
  "base64-encode": { label: "To Base64", run: (t) => b64encode(t) },
  "base64url-decode": { label: "From Base64URL", run: (t) => b64decode(t, true) },
  "hex-decode": {
    label: "From Hex",
    run: (t) => {
      const clean = t.replace(/0x|\\x|[\s,:]/gi, "");
      if (!/^([0-9a-f]{2})*$/i.test(clean)) throw new Error("Input is not valid hex");
      return dec.decode(Uint8Array.from(clean.match(/../g) ?? [], (h) => parseInt(h, 16)));
    },
  },
  "hex-encode": { label: "To Hex", run: (t) => Array.from(enc.encode(t), (b) => b.toString(16).padStart(2, "0")).join(" ") },
  "url-decode": {
    label: "URL decode",
    run: (t) => {
      try {
        return decodeURIComponent(t.replace(/\+/g, " "));
      } catch {
        throw new Error("Malformed percent-encoding");
      }
    },
  },
  "url-encode": { label: "URL encode", run: (t) => encodeURIComponent(t) },
  "html-decode": {
    label: "HTML entity decode",
    run: (t) =>
      t.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
        if (e[0] === "#") return String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1)));
        return HTML_ENTITIES[e.toLowerCase()] ?? m;
      }),
  },
  "unicode-unescape": {
    label: "Unescape \\u / \\x",
    run: (t) => t.replace(/\\u\{([0-9a-f]+)\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_m, a, b, c) => String.fromCodePoint(parseInt(a || b || c, 16))),
  },
  "charcode-decode": {
    label: "From char codes",
    run: (t) => {
      const nums = t.match(/\d+/g);
      if (!nums) throw new Error("No numbers found");
      return String.fromCharCode(...nums.map(Number));
    },
  },
  rot13: { label: "ROT13", run: (t) => t.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) - (c <= "Z" ? 65 : 97) + 13) % 26) + (c <= "Z" ? 65 : 97))) },
  reverse: { label: "Reverse", run: (t) => [...t].reverse().join("") },
  "strip-nulls": { label: "Remove null bytes", run: (t) => t.replace(/\u0000/g, "") },
  "remove-whitespace": { label: "Remove whitespace", run: (t) => t.replace(/\s+/g, "") },
  "remove-ps-obfuscation": {
    label: "Clean PowerShell ticks & concat",
    run: (t) => t.replace(/`(?=[a-z0-9])/gi, "").replace(/['"]\s*\+\s*['"]/g, ""),
  },
};

/** Apply operations in order. Returns { output, steps: [{ op, output }|{ op, error }] }; stops at the first error. */
export function runRecipe(ops, input) {
  let current = String(input);
  const steps = [];
  for (const op of ops) {
    const def = OPERATIONS[op];
    if (!def) {
      steps.push({ op, error: "Unknown operation" });
      break;
    }
    try {
      current = def.run(current);
      steps.push({ op, output: current });
    } catch (err) {
      steps.push({ op, error: err.message });
      break;
    }
  }
  return { output: current, steps };
}

/** Guess which decoding the input most likely needs (best guess first). */
export function suggest(text) {
  const t = String(text).trim();
  const out = [];
  if (!t) return out;
  if (/%[0-9a-f]{2}/i.test(t)) out.push("url-decode");
  if (/&(#x?[0-9a-f]+|[a-z]+);/i.test(t)) out.push("html-decode");
  if (/\\u[0-9a-f]{4}|\\x[0-9a-f]{2}/i.test(t)) out.push("unicode-unescape");
  if (/^(?:(?:0x|\\x)?[0-9a-f]{2}[\s,:]*){4,}$/i.test(t)) out.push("hex-decode");
  if (/^[A-Za-z0-9+/]{8,}={0,2}$/.test(t.replace(/\s+/g, "")) && t.replace(/\s+/g, "").length % 4 === 0) out.push("base64-decode");
  if (/^[A-Za-z0-9_-]{8,}$/.test(t) && /[-_]/.test(t)) out.push("base64url-decode");
  if (/^(?:\d{2,3}\s*[, ]\s*){3,}\d{2,3}$/.test(t)) out.push("charcode-decode");
  if (/`[a-z]|['"]\s*\+\s*['"]/i.test(t)) out.push("remove-ps-obfuscation");
  return out;
}
