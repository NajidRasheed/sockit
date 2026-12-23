// Invisible, bidirectional and look-alike character detection. Pure logic, no DOM.

import { CONFUSABLES, scriptOf } from "./domains.js";

const NAMES = {
  0x00ad: "SOFT HYPHEN",
  0x00a0: "NO-BREAK SPACE",
  0x034f: "COMBINING GRAPHEME JOINER",
  0x061c: "ARABIC LETTER MARK",
  0x115f: "HANGUL CHOSEONG FILLER",
  0x1160: "HANGUL JUNGSEONG FILLER",
  0x1680: "OGHAM SPACE MARK",
  0x180e: "MONGOLIAN VOWEL SEPARATOR",
  0x2000: "EN QUAD", 0x2001: "EM QUAD", 0x2002: "EN SPACE", 0x2003: "EM SPACE", 0x2004: "THREE-PER-EM SPACE", 0x2005: "FOUR-PER-EM SPACE",
  0x2006: "SIX-PER-EM SPACE", 0x2007: "FIGURE SPACE", 0x2008: "PUNCTUATION SPACE", 0x2009: "THIN SPACE", 0x200a: "HAIR SPACE",
  0x200b: "ZERO WIDTH SPACE", 0x200c: "ZERO WIDTH NON-JOINER", 0x200d: "ZERO WIDTH JOINER",
  0x200e: "LEFT-TO-RIGHT MARK", 0x200f: "RIGHT-TO-LEFT MARK",
  0x2028: "LINE SEPARATOR", 0x2029: "PARAGRAPH SEPARATOR",
  0x202a: "LEFT-TO-RIGHT EMBEDDING", 0x202b: "RIGHT-TO-LEFT EMBEDDING", 0x202c: "POP DIRECTIONAL FORMATTING",
  0x202d: "LEFT-TO-RIGHT OVERRIDE", 0x202e: "RIGHT-TO-LEFT OVERRIDE", 0x202f: "NARROW NO-BREAK SPACE",
  0x205f: "MEDIUM MATHEMATICAL SPACE", 0x2060: "WORD JOINER", 0x2061: "FUNCTION APPLICATION", 0x2062: "INVISIBLE TIMES",
  0x2063: "INVISIBLE SEPARATOR", 0x2064: "INVISIBLE PLUS",
  0x2066: "LEFT-TO-RIGHT ISOLATE", 0x2067: "RIGHT-TO-LEFT ISOLATE", 0x2068: "FIRST STRONG ISOLATE", 0x2069: "POP DIRECTIONAL ISOLATE",
  0x3000: "IDEOGRAPHIC SPACE", 0x3164: "HANGUL FILLER", 0xfeff: "ZERO WIDTH NO-BREAK SPACE (BOM)", 0xffa0: "HALFWIDTH HANGUL FILLER",
  0x7f: "DELETE",
};

const C0 = ["NULL", "START OF HEADING", "START OF TEXT", "END OF TEXT", "END OF TRANSMISSION", "ENQUIRY", "ACKNOWLEDGE", "BELL", "BACKSPACE", "TAB", "LINE FEED", "VERTICAL TAB", "FORM FEED", "CARRIAGE RETURN", "SHIFT OUT", "SHIFT IN", "DATA LINK ESCAPE", "DEVICE CONTROL ONE", "DEVICE CONTROL TWO", "DEVICE CONTROL THREE", "DEVICE CONTROL FOUR", "NEGATIVE ACKNOWLEDGE", "SYNCHRONOUS IDLE", "END OF TRANSMISSION BLOCK", "CANCEL", "END OF MEDIUM", "SUBSTITUTE", "ESCAPE", "FILE SEPARATOR", "GROUP SEPARATOR", "RECORD SEPARATOR", "UNIT SEPARATOR"];

export const hex = (cp) => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;

export function charName(cp) {
  if (NAMES[cp]) return NAMES[cp];
  if (cp < 0x20) return C0[cp];
  if (cp >= 0x80 && cp <= 0x9f) return "C1 CONTROL";
  if (cp >= 0xfe00 && cp <= 0xfe0f) return `VARIATION SELECTOR-${cp - 0xfe00 + 1}`;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return `VARIATION SELECTOR-${cp - 0xe0100 + 17}`;
  if (cp === 0xe0001) return "LANGUAGE TAG";
  if (cp === 0xe007f) return "CANCEL TAG";
  if (cp >= 0xe0020 && cp <= 0xe007e) return `TAG ${JSON.stringify(String.fromCharCode(cp - 0xe0000))}`;
  if (cp >= 0xe0000 && cp <= 0xe007f) return "TAG (unassigned)";
  return null;
}

const isEmoji = (cp) => cp != null && ((cp >= 0x1f000 && cp <= 0x1faff) || (cp >= 0x2600 && cp <= 0x27bf) || (cp >= 0x2300 && cp <= 0x23ff) || cp === 0x2764 || (cp >= 0x2b00 && cp <= 0x2bff));
const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f;

/** Classify one code point. Returns { category, severity, note, replace } or null for ordinary characters. */
function classify(cp, prev, next, index) {
  if (cp === 0x09 || cp === 0x0a || cp === 0x0d) return null;
  if ([0x200b, 0x200c, 0x2060].includes(cp)) return { category: "Zero-width", severity: "medium", note: "Invisible. Used to break up keywords so filters miss them, or to fingerprint copied text.", replace: "" };
  if (cp === 0x200d) {
    if (isEmoji(prev) && isEmoji(next)) return { category: "Zero-width", severity: "info", note: "Joins two emoji into one glyph (normal emoji sequence).", replace: null };
    return { category: "Zero-width", severity: "medium", note: "Invisible joiner outside an emoji sequence.", replace: "" };
  }
  if (cp === 0xfeff) return index === 0 ? { category: "Zero-width", severity: "info", note: "Byte order mark at the start of the text. Usually harmless.", replace: "" } : { category: "Zero-width", severity: "medium", note: "BOM in the middle of text is invisible and breaks string matching.", replace: "" };
  if (cp === 0x202e) return { category: "Bidi control", severity: "high", attack: "T1036.002", note: "Right-to-left override reverses the text after it. Classic trick to disguise file extensions (invoice_fdp.exe shown as invoice_exe.pdf) and to hide code (Trojan Source).", replace: "" };
  if ([0x202a, 0x202b, 0x202c, 0x202d, 0x2066, 0x2067, 0x2068, 0x2069].includes(cp)) return { category: "Bidi control", severity: "medium", note: "Changes the display order of text, so what you see is not the order the computer reads.", replace: "" };
  if ([0x200e, 0x200f, 0x061c].includes(cp)) return { category: "Bidi mark", severity: "low", note: "Invisible direction mark. Normal in right-to-left languages, suspicious in English text, URLs or code.", replace: "" };
  if (cp === 0x00ad) return { category: "Soft hyphen", severity: "low", note: "Invisible unless a line breaks there. Can split keywords (pass\u00adword) to dodge filters.", replace: "" };
  if (cp === 0x00a0 || cp === 0x202f) return { category: "Unusual space", severity: "info", note: "Non-breaking space. Common in word-processor text, but it does not match a normal space in searches or scripts.", replace: " " };
  if ((cp >= 0x2000 && cp <= 0x200a) || cp === 0x205f || cp === 0x3000 || cp === 0x1680) return { category: "Unusual space", severity: "low", note: "Looks like a normal space but is a different character, so searches and parsers treat it differently.", replace: " " };
  if (cp === 0x2028 || cp === 0x2029) return { category: "Unusual line break", severity: "low", note: "Unicode line/paragraph separator. Breaks some parsers and JavaScript strings.", replace: "\n" };
  if ([0x034f, 0x115f, 0x1160, 0x180e, 0x2061, 0x2062, 0x2063, 0x2064, 0x3164, 0xffa0].includes(cp)) return { category: "Invisible filler", severity: "medium", note: "Renders as nothing or blank space. Used to make invisible usernames, file names or padding.", replace: "" };
  if (isTag(cp)) return { category: "Tag character", severity: "high", note: "Invisible Unicode tag. Each tag mirrors an ASCII character, so a hidden message can ride along with normal text (\"ASCII smuggling\", used in prompt-injection attacks on AI assistants).", replace: "" };
  if (cp >= 0xfe00 && cp <= 0xfe0f) {
    if (isEmoji(prev) || (prev != null && prev < 0x80 && (cp === 0xfe0f || cp === 0xfe0e))) return { category: "Variation selector", severity: "info", note: "Selects emoji or text presentation of the previous character (normal).", replace: null };
    return { category: "Variation selector", severity: "low", note: "Variation selector that does not follow an emoji. Invisible.", replace: "" };
  }
  if (cp >= 0xe0100 && cp <= 0xe01ef) return { category: "Variation selector", severity: "medium", note: "Supplementary variation selector. Rare in real text; runs of them can encode hidden bytes.", replace: "" };
  if (cp < 0x20 || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) return { category: "Control character", severity: "medium", note: cp === 0x1b ? "Escape: starts terminal escape sequences that can rewrite what a terminal shows." : "Non-printing control character. Unexpected in normal text.", replace: "" };
  return null;
}

/** Decode a run of tag characters to ASCII. */
export function decodeTags(cps) {
  return cps.filter((c) => c >= 0xe0020 && c <= 0xe007e).map((c) => String.fromCharCode(c - 0xe0000)).join("");
}

/**
 * Scan text. Returns { findings, tagRuns, confusables, counts, chars }.
 * findings: [{ index (code-point position), line, col, cp, code, name, category, severity, note }]
 */
export function scanText(text) {
  const cps = [...String(text)].map((c) => c.codePointAt(0));
  const findings = [];
  const tagRuns = [];
  let line = 1;
  let col = 1;
  const pos = [];
  for (let i = 0; i < cps.length; i++) {
    pos.push({ line, col });
    if (cps[i] === 0x0a) { line++; col = 1; } else col++;
  }
  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i];
    const c = classify(cp, cps[i - 1], cps[i + 1], i);
    if (!c) continue;
    findings.push({ index: i, ...pos[i], cp, code: hex(cp), name: charName(cp) ?? "", ...c });
  }
  // Group consecutive tag characters into runs and decode them.
  for (let i = 0; i < cps.length; i++) {
    if (!isTag(cps[i])) continue;
    let j = i;
    while (j < cps.length && isTag(cps[j])) j++;
    const run = cps.slice(i, j);
    const flag = cps[i - 1] === 0x1f3f4 && run[run.length - 1] === 0xe007f; // subdivision flag emoji, e.g. England
    tagRuns.push({ index: i, ...pos[i], length: run.length, decoded: decodeTags(run), emojiFlag: flag });
    if (flag) for (const f of findings) if (f.index >= i && f.index < j) { f.severity = "info"; f.note = "Part of a regional flag emoji sequence (normal)."; }
    i = j;
  }
  // Look-alike letters: non-Latin letters that mimic Latin ones.
  const confusables = [];
  const chars = [...String(text)];
  const words = String(text).matchAll(/[\p{L}\p{M}\p{N}_-]+/gu);
  for (const w of words) {
    const wchars = [...w[0]];
    const scripts = new Set(wchars.map(scriptOf).filter((s) => s !== "Common"));
    const start = [...String(text).slice(0, w.index)].length;
    const mixed = scripts.has("Latin") && (scripts.has("Cyrillic") || scripts.has("Greek"));
    const allConfusable = !scripts.has("Latin") && wchars.length > 1 && wchars.every((ch) => CONFUSABLES[ch] || scriptOf(ch) === "Common");
    if (!mixed && !allConfusable) continue;
    wchars.forEach((ch, k) => {
      const sc = scriptOf(ch);
      if ((sc === "Cyrillic" || sc === "Greek") && CONFUSABLES[ch]) {
        const cp = ch.codePointAt(0);
        const f = { index: start + k, ...pos[start + k], cp, code: hex(cp), name: `${sc} letter that looks like "${CONFUSABLES[ch]}"`, category: "Look-alike letter", severity: mixed ? "high" : "medium", note: mixed ? `Mixed-script word "${w[0]}": Latin and ${sc} letters together are a phishing and filter-evasion trick.` : `Word "${w[0]}" is written entirely in ${sc} letters that look Latin.`, replace: CONFUSABLES[ch], word: w[0] };
        confusables.push(f);
        findings.push(f);
      }
    });
  }
  findings.sort((a, b) => a.index - b.index);
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return { findings, tagRuns, confusables, counts, length: chars.length };
}

/** Text with every flagged character shown as ⟦U+XXXX⟧. Returns segments [{ text, marker?, severity? }] and a flat string. */
export function visualize(text, scan = scanText(text)) {
  const chars = [...String(text)];
  const byIndex = new Map(scan.findings.map((f) => [f.index, f]));
  const segments = [];
  let buf = "";
  chars.forEach((ch, i) => {
    const f = byIndex.get(i);
    if (!f || f.category === "Look-alike letter") {
      if (f) {
        if (buf) segments.push({ text: buf });
        buf = "";
        segments.push({ text: `${ch}⟦${f.code}⟧`, marker: true, severity: f.severity, title: f.name });
      } else buf += ch;
      return;
    }
    if (buf) segments.push({ text: buf });
    buf = "";
    const label = f.category === "Tag character" && f.cp >= 0xe0020 && f.cp <= 0xe007e ? `⟦${f.code} '${String.fromCharCode(f.cp - 0xe0000)}'⟧` : `⟦${f.code}⟧`;
    segments.push({ text: label, marker: true, severity: f.severity, title: f.name });
    if (ch === "\n") segments.push({ text: "\n" });
  });
  if (buf) segments.push({ text: buf });
  return { segments, text: segments.map((s) => s.text).join("") };
}

/** Remove invisible characters, normalise odd spaces and (optionally) map look-alike letters to Latin. */
export function cleanText(text, { replaceConfusables = true, keepEmojiSequences = true } = {}, scan = scanText(text)) {
  const chars = [...String(text)];
  const byIndex = new Map(scan.findings.map((f) => [f.index, f]));
  return chars
    .map((ch, i) => {
      const f = byIndex.get(i);
      if (!f) return ch;
      if (f.category === "Look-alike letter") return replaceConfusables ? f.replace : ch;
      if (f.replace === null || (keepEmojiSequences && f.severity === "info" && f.category !== "Zero-width" && f.category !== "Unusual space")) return ch;
      return f.replace;
    })
    .join("");
}
