// Look-alike domain generation (typosquatting) and punycode / homoglyph analysis.

// ---------------------------------------------------------------------------
// Punycode decoding (RFC 3492). Encoding uses the URL parser's built-in IDNA.
// ---------------------------------------------------------------------------
const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;

function adapt(delta, numPoints, first) {
  delta = first ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  let k = 0;
  while (delta > ((BASE - TMIN) * TMAX) >> 1) { delta = Math.floor(delta / (BASE - TMIN)); k += BASE; }
  return k + Math.floor(((BASE - TMIN + 1) * delta) / (delta + SKEW));
}

function digit(cp) {
  if (cp >= 48 && cp <= 57) return cp - 22;
  if (cp >= 65 && cp <= 90) return cp - 65;
  if (cp >= 97 && cp <= 122) return cp - 97;
  throw new Error("Invalid punycode");
}

export function punycodeDecode(input) {
  const out = [];
  const basic = input.lastIndexOf("-");
  for (let j = 0; j < Math.max(basic, 0); j++) out.push(input.charCodeAt(j));
  let n = INITIAL_N, bias = INITIAL_BIAS, i = 0;
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length; ) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (idx >= input.length) throw new Error("Invalid punycode");
      const d = digit(input.charCodeAt(idx++));
      i += d * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (d < t) break;
      w *= BASE - t;
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

export function toUnicode(domain) {
  return domain.split(".").map((l) => (/^xn--/i.test(l) ? punycodeDecode(l.slice(4).toLowerCase()) : l)).join(".");
}

export function toAscii(domain) {
  try {
    return new URL(`http://${domain}/`).hostname;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Script detection and confusable "skeleton"
// ---------------------------------------------------------------------------
export const CONFUSABLES = {
  // Cyrillic
  "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "п": "n",
  "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v", "ԝ": "w", "х": "x", "у": "y", "з": "3",
  // Greek
  "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
  // Latin look-alikes and accents
  "ı": "i", "ɑ": "a", "ɡ": "g", "ⅼ": "l", "ℓ": "l", "à": "a", "á": "a", "â": "a", "ä": "a", "å": "a", "ã": "a", "è": "e", "é": "e",
  "ê": "e", "ë": "e", "ì": "i", "í": "i", "î": "i", "ï": "i", "ò": "o", "ó": "o", "ô": "o", "ö": "o", "õ": "o", "ø": "o", "ù": "u",
  "ú": "u", "û": "u", "ü": "u", "ý": "y", "ÿ": "y", "ñ": "n", "ç": "c", "ş": "s", "ğ": "g", "ż": "z", "ł": "l",
};

export function scriptOf(ch) {
  const cp = ch.codePointAt(0);
  if (cp < 0x80) return /[a-z]/i.test(ch) ? "Latin" : "Common";
  if (cp <= 0x024f || (cp >= 0x1e00 && cp <= 0x1eff)) return "Latin";
  if (cp >= 0x0370 && cp <= 0x03ff) return "Greek";
  if (cp >= 0x0400 && cp <= 0x052f) return "Cyrillic";
  if (cp >= 0x0530 && cp <= 0x058f) return "Armenian";
  if (cp >= 0x0590 && cp <= 0x05ff) return "Hebrew";
  if (cp >= 0x0600 && cp <= 0x06ff) return "Arabic";
  if (cp >= 0x0e00 && cp <= 0x0e7f) return "Thai";
  if (cp >= 0x3040 && cp <= 0x30ff) return "Japanese";
  if (cp >= 0x4e00 && cp <= 0x9fff) return "Han";
  if (cp >= 0xac00 && cp <= 0xd7af) return "Hangul";
  return "Other";
}

/** Analyse a domain typed in Unicode or punycode. */
export function analyzeDomain(input) {
  const raw = String(input).trim().replace(/^https?:\/\//i, "").split(/[/?#]/)[0].toLowerCase();
  const unicode = toUnicode(raw);
  const ascii = toAscii(unicode) ?? raw;
  const chars = [...unicode.replace(/\./g, "")].map((ch) => ({
    ch,
    code: "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0"),
    script: scriptOf(ch),
    looksLike: CONFUSABLES[ch] ?? null,
  }));
  const scripts = [...new Set(chars.map((c) => c.script).filter((s) => s !== "Common"))];
  const skeleton = [...unicode].map((ch) => CONFUSABLES[ch] ?? ch).join("");
  const flags = [];
  if (scripts.length > 1) flags.push({ severity: "high", message: `Mixes scripts (${scripts.join(" + ")}): a strong sign of a homograph attack`, attack: "T1583.001" });
  const confusable = chars.filter((c) => c.looksLike);
  if (confusable.length) flags.push({ severity: scripts.length > 1 || scripts[0] !== "Latin" ? "high" : "medium", message: `${confusable.length} character(s) imitate Latin letters`, attack: "T1583.001" });
  if (skeleton !== unicode && /^[\x00-\x7f]+$/.test(skeleton)) flags.push({ severity: "high", message: `Visually reads as "${skeleton}"`, attack: "T1583.001" });
  if (ascii.includes("xn--") && !flags.length) flags.push({ severity: "low", message: "Internationalised domain: normal for non-English sites, but check who it belongs to" });
  if (!flags.length) flags.push({ severity: "info", message: "Plain ASCII domain: no homoglyphs" });
  return { unicode, ascii, skeleton, scripts, chars, flags };
}

// ---------------------------------------------------------------------------
// Typosquat / look-alike permutations
// ---------------------------------------------------------------------------
const KEYBOARD = {
  q: "wa", w: "qesa", e: "wrds", r: "etfd", t: "rygf", y: "tuhg", u: "yijh", i: "uokj", o: "iplk", p: "ol",
  a: "qwsz", s: "awedxz", d: "serfcx", f: "drtgvc", g: "ftyhbv", h: "gyujnb", j: "huikmn", k: "jiolm", l: "kop",
  z: "asx", x: "zsdc", c: "xdfv", v: "cfgb", b: "vghn", n: "bhjm", m: "njk",
  1: "2q", 2: "13w", 3: "24e", 4: "35r", 5: "46t", 6: "57y", 7: "68u", 8: "79i", 9: "80o", 0: "9p",
};
const HOMOGLYPHS = { o: ["0"], 0: ["o"], l: ["1", "i"], i: ["1", "l"], 1: ["l", "i"], e: ["3"], a: ["4"], s: ["5"], b: ["8"], g: ["9", "q"], q: ["g"], m: ["rn", "nn"], w: ["vv"], d: ["cl"], u: ["v"], v: ["u"], n: ["m"], c: ["e"] };
const TLD_SWAPS = ["com", "net", "org", "co", "io", "info", "biz", "online", "site", "xyz", "app", "co.uk", "cm", "om", "support", "live"];

function splitDomain(domain) {
  const labels = domain.toLowerCase().split(".");
  const twoLevel = labels.length >= 3 && /^(co|com|org|net|gov|ac)$/.test(labels[labels.length - 2]) && labels[labels.length - 1].length === 2;
  const tldParts = twoLevel ? 2 : 1;
  return { name: labels[labels.length - tldParts - 1], tld: labels.slice(-tldParts).join("."), prefix: labels.slice(0, labels.length - tldParts - 1).join(".") };
}

/** Generate look-alike domains: [{ domain, kind }] without duplicates or the original. */
export function lookalikes(domain) {
  const { name, tld, prefix } = splitDomain(domain);
  if (!name) return [];
  const out = new Map();
  const add = (n, kind, t = tld) => {
    if (!n || n === name && t === tld) return;
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(n)) return;
    const d = `${prefix ? prefix + "." : ""}${n}.${t}`;
    if (!out.has(d)) out.set(d, kind);
  };
  for (let i = 0; i < name.length; i++) {
    add(name.slice(0, i) + name.slice(i + 1), "Omission");
    add(name.slice(0, i + 1) + name[i] + name.slice(i + 1), "Repetition");
    if (i < name.length - 1) add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2), "Transposition");
    for (const k of KEYBOARD[name[i]] ?? "") add(name.slice(0, i) + k + name.slice(i + 1), "Keyboard typo");
    for (const g of HOMOGLYPHS[name[i]] ?? []) add(name.slice(0, i) + g + name.slice(i + 1), "Homoglyph");
    if (i > 0) add(name.slice(0, i) + "-" + name.slice(i), "Hyphenation");
  }
  for (const pair of ["rn", "vv", "cl", "nn"]) {
    const back = { rn: "m", vv: "w", cl: "d", nn: "m" }[pair];
    let at = name.indexOf(pair);
    while (at !== -1) { add(name.slice(0, at) + back + name.slice(at + 2), "Homoglyph"); at = name.indexOf(pair, at + 1); }
  }
  for (const w of ["login", "secure", "account", "support", "verify", "auth", "mail", "portal"]) {
    add(`${name}-${w}`, "Keyword added");
    add(`${w}-${name}`, "Keyword added");
  }
  for (const t of TLD_SWAPS) add(name, "TLD swap", t);
  return [...out].map(([d, kind]) => ({ domain: d, kind }));
}
