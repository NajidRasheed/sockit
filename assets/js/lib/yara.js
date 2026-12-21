// YARA rule builder: escapes text strings, validates hex strings and assembles a rule.

export const MODIFIERS = {
  text: ["ascii", "wide", "nocase", "fullword", "xor", "base64"],
  hex: [],
  regex: ["ascii", "wide", "nocase", "fullword"],
};

const KEYWORDS = new Set(
  ("all and any ascii at base64 base64wide condition contains endswith entrypoint false filesize fullword for global " +
    "icontains iendswith iequals import in include int16 int16be int32 int32be int8 int8be istartswith matches meta nocase " +
    "none not of or private rule startswith strings them true uint16 uint16be uint32 uint32be uint8 uint8be wide xor defined")
    .split(" "),
);

/** Make a valid YARA identifier: letters, digits and underscores, not starting with a digit, not a keyword. */
export function sanitizeIdentifier(name, fallback = "new_rule") {
  let id = String(name ?? "").trim().replace(/[^A-Za-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 128);
  if (!id) return fallback;
  if (/^\d/.test(id)) id = `_${id}`;
  if (KEYWORDS.has(id)) id = `${id}_`;
  return id;
}

/** Escape a text string for a YARA "..." literal. Non-printable and non-ASCII bytes become \xNN (UTF-8). */
export function escapeText(value) {
  let out = "";
  for (const byte of new TextEncoder().encode(String(value))) {
    if (byte === 0x5c) out += "\\\\";
    else if (byte === 0x22) out += '\\"';
    else if (byte === 0x0a) out += "\\n";
    else if (byte === 0x09) out += "\\t";
    else if (byte < 0x20 || byte >= 0x7f) out += `\\x${byte.toString(16).toUpperCase().padStart(2, "0")}`;
    else out += String.fromCharCode(byte);
  }
  return out;
}

/**
 * Validate a hex string body (with or without the surrounding braces).
 * Accepts byte pairs (4D), wildcards (??, 4?, ?D), negation (~4D), jumps ([4], [2-8], [4-], [-]) and alternatives ( 4D | 5A ).
 * Returns { ok, text (normalised, with braces), errors: [message] }.
 */
export function validateHex(value) {
  const src = String(value ?? "").trim().replace(/^\{/, "").replace(/\}$/, "");
  const errors = [];
  const tokens = [];
  const s = src.replace(/\s+/g, "");
  let i = 0;
  let depth = 0;
  while (i < s.length) {
    const rest = s.slice(i);
    let m;
    if ((m = rest.match(/^~?[0-9A-Fa-f?]{2}/))) {
      tokens.push({ t: "byte", v: m[0].toUpperCase() });
    } else if ((m = rest.match(/^\[(\d*)(?:(-)(\d*))?\]/))) {
      const [, lo, dash, hi] = m;
      if (!dash && lo === "") errors.push("Empty jump []: use [n], [n-m], [n-] or [-].");
      else if (lo !== "" && hi && Number(lo) > Number(hi)) errors.push(`Jump ${m[0]}: the lower bound is greater than the upper bound.`);
      tokens.push({ t: "jump", v: m[0] });
    } else if (rest[0] === "(") {
      depth++;
      tokens.push({ t: "(", v: "(" });
      m = ["("];
    } else if (rest[0] === ")") {
      if (--depth < 0) { errors.push("Unbalanced ')'."); depth = 0; }
      tokens.push({ t: ")", v: ")" });
      m = [")"];
    } else if (rest[0] === "|") {
      if (depth === 0) errors.push("'|' is only allowed inside an alternative ( a | b ).");
      tokens.push({ t: "|", v: "|" });
      m = ["|"];
    } else if (/^[0-9A-Fa-f?]$/.test(rest[0]) && (rest.length === 1 || !/[0-9A-Fa-f?]/.test(rest[1]))) {
      errors.push(`Odd number of hex digits near "${rest.slice(0, 6)}": bytes are written as pairs.`);
      m = [rest[0]];
    } else {
      errors.push(`Invalid character "${rest[0]}".`);
      m = [rest[0]];
    }
    i += m[0].length;
  }
  if (depth > 0) errors.push("Unbalanced '(': missing ')'.");
  for (let k = 0; k < tokens.length; k++) {
    const a = tokens[k], b = tokens[k + 1];
    if (a.t === "(" && (b?.t === ")" || b?.t === "|")) errors.push("Empty alternative.");
    if (a.t === "|" && (b?.t === ")" || b?.t === "|")) errors.push("Empty alternative.");
  }
  const bytes = tokens.filter((x) => x.t === "byte");
  if (!bytes.length) errors.push("A hex string needs at least one byte.");
  else if (bytes.every((x) => x.v === "??")) errors.push("A hex string cannot be only wildcards.");
  const top = tokens.filter((x) => x.t !== "|");
  if (top[0]?.t === "jump" || top[top.length - 1]?.t === "jump") errors.push("A hex string cannot start or end with a jump.");
  const text = `{ ${tokens.map((x) => x.v).join(" ")} }`;
  return { ok: errors.length === 0, text, errors: [...new Set(errors)] };
}

/** Escape unescaped forward slashes in a regex body; strips surrounding /.../ if the user pasted them. */
export function escapeRegex(value) {
  let v = String(value ?? "");
  const wrapped = v.match(/^\/(.*)\/([is]*)$/s);
  if (wrapped) v = wrapped[1];
  return v.replace(/(^|[^\\])((?:\\\\)*)\//g, "$1$2\\/").replace(/(^|[^\\])((?:\\\\)*)\//g, "$1$2\\/");
}

function modifierErrors(type, mods) {
  const errors = [];
  const allowed = MODIFIERS[type];
  for (const m of mods) if (!allowed.includes(m)) errors.push(type === "hex" ? "Hex strings take no modifiers." : `"${m}" is not valid for ${type} strings.`);
  if (mods.includes("base64") && mods.some((m) => ["nocase", "xor", "fullword"].includes(m))) errors.push("base64 cannot be combined with nocase, xor or fullword.");
  if (mods.includes("xor") && mods.includes("nocase")) errors.push("xor cannot be combined with nocase.");
  return [...new Set(errors)];
}

const today = () => new Date().toISOString().slice(0, 10);

/**
 * spec: { name, tags (string|array), meta: { author, description, reference, date, hash },
 *   strings: [{ value, type: "text"|"hex"|"regex", modifiers: [] }],
 *   condition: { preset: "any"|"all"|"n"|"custom", n, custom }, peOnly, filesize ("2MB", "500KB", "1024") }
 * Returns { text, errors: [{ row?: index, field?, message }] }.
 */
export function buildYara(spec = {}) {
  const errors = [];
  const name = sanitizeIdentifier(spec.name);
  const tagList = (Array.isArray(spec.tags) ? spec.tags : String(spec.tags ?? "").split(/[\s,]+/)).filter((t) => String(t).trim());
  const tags = [...new Set(tagList.map((t) => sanitizeIdentifier(t, "")).filter(Boolean))];

  const meta = { ...(spec.meta ?? {}) };
  if (!meta.date) meta.date = today();
  const metaLines = ["author", "description", "reference", "date", "hash"]
    .filter((k) => String(meta[k] ?? "").trim())
    .map((k) => `${k} = "${escapeText(String(meta[k]).trim())}"`);

  const counters = { text: 0, hex: 0, regex: 0 };
  const prefix = { text: "s", hex: "h", regex: "r" };
  const stringLines = [];
  (spec.strings ?? []).forEach((row, index) => {
    const type = MODIFIERS[row?.type] ? row.type : "text";
    const value = String(row?.value ?? "");
    if (!value.trim()) return; // blank rows are ignored
    const mods = [...new Set(row.modifiers ?? [])];
    for (const message of modifierErrors(type, mods)) errors.push({ row: index, message });
    const id = `$${prefix[type]}${++counters[type]}`;
    let literal;
    if (type === "hex") {
      const r = validateHex(value);
      for (const message of r.errors) errors.push({ row: index, message });
      literal = r.text;
    } else if (type === "regex") {
      literal = `/${escapeRegex(value)}/`;
    } else {
      literal = `"${escapeText(value)}"`;
    }
    const valid = mods.filter((m) => MODIFIERS[type].includes(m));
    stringLines.push([id, "=", literal, ...valid].join(" "));
  });

  const count = stringLines.length;
  const parts = [];
  if (spec.peOnly) parts.push("uint16(0) == 0x5A4D");
  const fs = String(spec.filesize ?? "").trim();
  if (fs) {
    const m = fs.match(/^<?\s*(\d+)\s*(KB|MB)?$/i);
    if (m) parts.push(`filesize < ${m[1]}${(m[2] ?? "").toUpperCase()}`);
    else errors.push({ field: "filesize", message: `Filesize limit "${fs}" must be a number, optionally followed by KB or MB.` });
  }
  const c = spec.condition ?? { preset: "any" };
  const preset = c.preset ?? "any";
  if (preset === "custom") {
    const custom = String(c.custom ?? "").trim();
    if (!custom) errors.push({ field: "condition", message: "The custom condition is empty." });
    else parts.push(parts.length && /\bor\b/i.test(custom) ? `(${custom})` : custom);
  } else if (!count) {
    if (!parts.length) errors.push({ field: "condition", message: "Add at least one string, or write a custom condition." });
  } else if (preset === "all") {
    parts.push("all of them");
  } else if (preset === "n") {
    const n = Number(c.n);
    if (!Number.isInteger(n) || n < 1) errors.push({ field: "condition", message: "N must be a whole number of at least 1." });
    else if (n > count) errors.push({ field: "condition", message: `N is ${n} but the rule has only ${count} string${count > 1 ? "s" : ""}.` });
    parts.push(`${Number.isInteger(n) && n > 0 ? n : 1} of them`);
  } else {
    parts.push("any of them");
  }

  const out = [`rule ${name}${tags.length ? ` : ${tags.join(" ")}` : ""}`, "{"];
  if (metaLines.length) out.push("    meta:", ...metaLines.map((l) => `        ${l}`));
  if (stringLines.length) out.push("", "    strings:", ...stringLines.map((l) => `        ${l}`));
  out.push("", "    condition:", `        ${parts.join(" and ") || "false"}`, "}");
  if (!metaLines.length && out[2] === "") out.splice(2, 1);
  return { text: out.join("\n") + "\n", errors };
}
