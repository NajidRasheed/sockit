// Sigma rule converter: Sigma YAML -> Microsoft Defender XDR / Sentinel KQL, Splunk SPL and Elastic (Lucene, ECS).
// Pure and dependency-free (runs in the browser and in Node tests).
//
// Supported subset (modelled on DetectLab's detectlab/sigma.py and splunk.py):
//   YAML     maps, lists, "- key: value" list items, block scalars (| and >, with - / + chomping),
//            single/double-quoted strings, flow lists [a, b], comments. Anchors, aliases, tags, flow maps
//            and multiple documents fail with a line-numbered error.
//   Values   Sigma wildcards * and ? (escape with \* \? \\), null, numbers, booleans, lists (OR).
//   Modifiers contains startswith endswith all re (+ i m s flags) cidr gt gte lt lte exists cased windash
//            base64 base64offset utf16le utf16be utf16 wide. Anything else is an error, never silently dropped.
//   Detection named selections (map = AND, list of maps = OR, list of scalars = keywords),
//            condition with and / or / not / ( ) / 1 of x* / all of x* / 1 of them / all of them,
//            optional "| count(Field) by Group > N" aggregation with timeframe.

export class SigmaError extends Error {
  constructor(message, line = null) {
    super(line ? `Line ${line}: ${message}` : message);
    this.name = "SigmaError";
    this.line = line;
  }
}

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const clip = (s, n = 60) => (s.length > n ? `${s.slice(0, n)}…` : s);

// --------------------------------------------------------------------------
// YAML subset
// --------------------------------------------------------------------------

/** Index just past the closing quote of the quoted scalar starting at `start`, or -1. */
function quotedEnd(s, start) {
  const q = s[start];
  for (let k = start + 1; k < s.length; k++) {
    if (q === '"' && s[k] === "\\") k++;
    else if (s[k] === q) {
      if (q === "'" && s[k + 1] === "'") k++;
      else return k + 1;
    }
  }
  return -1;
}

const DQ_ESCAPES = { "\\": "\\", '"': '"', "/": "/", n: "\n", t: "\t", r: "\r", 0: "\0", " ": " ", b: "\b", e: "\x1b", a: "\x07", f: "\f", v: "\v" };

function parseQuoted(tok, line) {
  const body = tok.slice(1, -1);
  if (tok[0] === "'") return body.replace(/''/g, "'");
  let out = "";
  for (let k = 0; k < body.length; k++) {
    const c = body[k];
    if (c !== "\\") {
      out += c;
      continue;
    }
    const e = body[++k];
    if (e !== undefined && hasOwn(DQ_ESCAPES, e)) out += DQ_ESCAPES[e];
    else if (e === "x" || e === "u" || e === "U") {
      const n = { x: 2, u: 4, U: 8 }[e];
      const hex = body.slice(k + 1, k + 1 + n);
      if (!new RegExp(`^[0-9a-fA-F]{${n}}$`).test(hex)) throw new SigmaError(`bad \\${e} escape in double-quoted string`, line);
      out += String.fromCodePoint(parseInt(hex, 16));
      k += n;
    } else {
      throw new SigmaError(`unknown escape "\\${e ?? ""}" in a double-quoted string; use single quotes for Windows paths ('C:\\Windows\\…')`, line);
    }
  }
  return out;
}

function plainScalar(s) {
  if (/^(null|Null|NULL|~)$/.test(s)) return null;
  if (/^(true|True|TRUE)$/.test(s)) return true;
  if (/^(false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?(0|[1-9]\d*)$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
  }
  if (/^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$/.test(s)) return Number(s);
  return s; // hex such as 0x1410, dates and versions stay strings
}

function splitFlow(inner, line) {
  const items = [];
  let cur = "";
  for (let k = 0; k < inner.length; k++) {
    const c = inner[k];
    if ((c === '"' || c === "'") && cur.trim() === "") {
      const end = quotedEnd(inner, k);
      if (end < 0) throw new SigmaError("unterminated quoted string in a flow list", line);
      cur += inner.slice(k, end);
      k = end - 1;
    } else if (c === ",") {
      items.push(cur);
      cur = "";
    } else if (c === "[" || c === "{") {
      throw new SigmaError("nested flow collections are not supported; use an indented list", line);
    } else cur += c;
  }
  if (cur.trim() !== "") items.push(cur);
  return items;
}

function parseScalar(raw, line) {
  const s = raw.trim();
  if (s === "") return null;
  const c = s[0];
  if (c === '"' || c === "'") {
    const end = quotedEnd(s, 0);
    if (end < 0) throw new SigmaError("unterminated quoted string (multi-line quoted strings are not supported)", line);
    if (end !== s.length) throw new SigmaError(`unexpected text after the closing quote: ${clip(s.slice(end))}`, line);
    return parseQuoted(s, line);
  }
  if (c === "[") {
    if (!s.endsWith("]")) throw new SigmaError("flow list must end with ] on the same line", line);
    return splitFlow(s.slice(1, -1), line).map((x) => parseScalar(x, line));
  }
  if (c === "{") {
    if (/^\{\s*\}$/.test(s)) return {};
    throw new SigmaError("flow maps ({a: b}) are not supported; use an indented block map", line);
  }
  if (c === "&" || c === "*") throw new SigmaError(`YAML anchors and aliases are not supported; quote values that start with "${c}" (e.g. '${clip(s, 20)}')`, line);
  if (c === "!") throw new SigmaError("YAML tags (!tag) are not supported", line);
  if (c === "@" || c === "`") throw new SigmaError(`a plain value cannot start with "${c}"; quote it`, line);
  if (c === "|" || c === ">") throw new SigmaError(`block scalar indicator "${c}" must be the whole value`, line);
  return plainScalar(s);
}

/** Parse the YAML subset Sigma rules use. Throws SigmaError with a line number. */
export function parseYaml(text) {
  const lines = String(text ?? "").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
  let i = 0;
  let started = false;
  const fail = (msg, at = i) => {
    throw new SigmaError(msg, at + 1);
  };

  function indentOf(at) {
    const lead = /^[ \t]*/.exec(lines[at])[0];
    if (lead.includes("\t")) fail("tab characters are not allowed in YAML indentation; use spaces", at);
    return lead.length;
  }

  function stripComment(s) {
    let q = null;
    for (let k = 0; k < s.length; k++) {
      const c = s[k];
      if (q) {
        if (q === '"' && c === "\\") k++;
        else if (c === q) {
          if (q === "'" && s[k + 1] === "'") k++;
          else q = null;
        }
        continue;
      }
      if ((c === '"' || c === "'") && (k === 0 || /[\s[,{]/.test(s[k - 1]))) q = c;
      else if (c === "#" && (k === 0 || /\s/.test(s[k - 1]))) return s.slice(0, k).trimEnd();
    }
    return s.trimEnd();
  }

  function skip() {
    while (i < lines.length) {
      const s = lines[i];
      if (/^\s*(#.*)?$/.test(s)) i++;
      else if (/^---\s*(#.*)?$/.test(s)) {
        if (started) fail("more than one YAML document; paste one rule at a time");
        i++;
      } else if (/^\.\.\.\s*(#.*)?$/.test(s)) i = lines.length;
      else if (/^%/.test(s)) fail("YAML directives (%YAML, %TAG) are not supported");
      else break;
    }
  }

  const isSeqLine = (c) => c === "-" || c.startsWith("- ");

  function splitKey(c) {
    if (c[0] === '"' || c[0] === "'") {
      const end = quotedEnd(c, 0);
      if (end < 0) return null;
      const m = /^\s*:(?:\s+|$)/.exec(c.slice(end));
      if (!m) return null;
      return [parseQuoted(c.slice(0, end), i + 1), c.slice(end + m[0].length).trim()];
    }
    if (/^[[{&*!|>@`?-]/.test(c) && !/^-[^\s]/.test(c)) return null;
    for (let k = 0; k < c.length; k++) {
      if (c[k] === ":" && (k + 1 === c.length || c[k + 1] === " " || c[k + 1] === "\t")) {
        const key = c.slice(0, k).trim();
        return key ? [key, c.slice(k + 1).trim()] : null;
      }
    }
    return null;
  }

  function parseNode(ind) {
    const content = stripComment(lines[i].slice(ind));
    if (isSeqLine(content)) return parseSeq(ind);
    if (splitKey(content)) return parseMap(ind);
    const at = i++;
    return scalarValue(content, ind, at);
  }

  function parseMap(ind) {
    const obj = {};
    for (;;) {
      skip();
      if (i >= lines.length) break;
      const li = indentOf(i);
      if (li < ind) break;
      if (li > ind) fail("unexpected indentation (check that keys at the same level line up)");
      const content = stripComment(lines[i].slice(ind));
      if (isSeqLine(content)) fail("a list item cannot appear here; check the indentation");
      const kv = splitKey(content);
      if (!kv) fail(`expected "key: value", got "${clip(content)}"`);
      const [key, rest] = kv;
      if (key === "__proto__") fail('the key "__proto__" is not allowed');
      if (hasOwn(obj, key)) fail(`duplicate key "${key}"`);
      const at = i++;
      obj[key] = parseValue(rest, ind, at, true);
    }
    return obj;
  }

  function parseSeq(ind) {
    const arr = [];
    for (;;) {
      skip();
      if (i >= lines.length) break;
      const li = indentOf(i);
      if (li < ind) break;
      if (li > ind) fail("unexpected indentation in a list");
      const content = stripComment(lines[i].slice(ind));
      if (!isSeqLine(content)) break;
      if (content === "-") {
        const at = i++;
        arr.push(parseValue("", ind, at, false));
        continue;
      }
      // "- item": blank out the dash so the item parses as a node at its own column.
      const pad = /^-( +)/.exec(lines[i].slice(ind))[1].length;
      lines[i] = " ".repeat(ind + 1 + pad) + lines[i].slice(ind + 1 + pad);
      arr.push(parseNode(ind + 1 + pad));
    }
    return arr;
  }

  function parseValue(rest, ownerInd, at, inMap) {
    if (rest === "") {
      skip();
      if (i >= lines.length) return null;
      const li = indentOf(i);
      if (li > ownerInd) return parseNode(li);
      if (inMap && li === ownerInd && isSeqLine(stripComment(lines[i].slice(li)))) return parseSeq(li);
      return null;
    }
    if (rest[0] === "|" || rest[0] === ">") {
      const m = /^([|>])([-+]?)$/.exec(rest);
      if (!m) fail(`unsupported block scalar header "${rest}" (use |, |-, |+, >, >- or >+)`, at);
      return blockScalar(m[1], m[2], ownerInd);
    }
    return scalarValue(rest, ownerInd, at);
  }

  function scalarValue(rest, ownerInd, at) {
    const value = parseScalar(rest, at + 1);
    if (typeof value !== "string" || /^['"[{]/.test(rest)) return value;
    // plain scalars may continue on more-indented lines
    let text = rest.trim();
    for (;;) {
      const save = i;
      skip();
      if (i >= lines.length || indentOf(i) <= ownerInd) {
        i = Math.max(save, i);
        break;
      }
      const c = stripComment(lines[i].trim());
      if (isSeqLine(c) || splitKey(c)) fail("unexpected indented line after a value (is a key or list item mis-indented?)");
      text += ` ${c}`;
      i++;
    }
    return plainScalar(text);
  }

  function blockScalar(style, chomp, ownerInd) {
    const body = [];
    let contentInd = null;
    while (i < lines.length) {
      const s = lines[i];
      if (/^\s*$/.test(s)) {
        body.push("");
        i++;
        continue;
      }
      const li = /^ */.exec(s)[0].length;
      if (contentInd === null) {
        if (li <= ownerInd) break;
        contentInd = li;
      }
      if (li < contentInd) break;
      body.push(s.slice(contentInd));
      i++;
    }
    let trailing = 0;
    while (body.length && body[body.length - 1] === "") {
      body.pop();
      trailing++;
    }
    if (!body.length) return "";
    let text;
    if (style === "|") text = body.join("\n");
    else {
      text = body[0];
      for (let k = 1; k < body.length; k++) {
        const l = body[k];
        const prev = body[k - 1];
        if (l === "") text += "\n";
        else if (prev === "") text += l;
        else if (/^\s/.test(l) || /^\s/.test(prev)) text += `\n${l}`;
        else text += ` ${l}`;
      }
    }
    if (chomp === "-") return text;
    if (chomp === "+") return text + "\n".repeat(trailing + 1);
    return `${text}\n`;
  }

  skip();
  if (i >= lines.length) return null;
  started = true;
  const doc = parseNode(indentOf(i));
  skip();
  if (i < lines.length) fail("unexpected content (check the indentation)");
  return doc;
}

// --------------------------------------------------------------------------
// Sigma values and modifiers
// --------------------------------------------------------------------------

const ANY = Object.freeze({ t: "any" });
const ONE = Object.freeze({ t: "one" });

function normalizeParts(parts) {
  const out = [];
  for (const p of parts) {
    const last = out[out.length - 1];
    if (p.t === "lit" && !p.v) continue;
    if (p.t === "lit" && last?.t === "lit") out[out.length - 1] = { t: "lit", v: last.v + p.v };
    else if (p.t === "any" && last?.t === "any") continue;
    else out.push(p);
  }
  return out;
}

/** Sigma string -> parts: {t:"lit",v} | {t:"any"} (*) | {t:"one"} (?). \* \? \\ are escapes; any other \ is literal. */
export function sigmaPattern(str) {
  const parts = [];
  let buf = "";
  for (let k = 0; k < str.length; k++) {
    const c = str[k];
    if (c === "\\" && (str[k + 1] === "*" || str[k + 1] === "?" || str[k + 1] === "\\")) buf += str[++k];
    else if (c === "*" || c === "?") {
      parts.push({ t: "lit", v: buf }, c === "*" ? ANY : ONE);
      buf = "";
    } else buf += c;
  }
  parts.push({ t: "lit", v: buf });
  return normalizeParts(parts);
}

/** Classify a pattern: eq / contains / startswith / endswith / any (non-empty) / wild (anything else). */
export function patternShape(parts) {
  const lit = (p) => p?.t === "lit";
  const n = parts.length;
  if (n === 0) return { op: "eq", v: "" };
  if (n === 1 && lit(parts[0])) return { op: "eq", v: parts[0].v };
  if (n === 1 && parts[0].t === "any") return { op: "any" };
  if (n === 2 && parts[0].t === "any" && lit(parts[1])) return { op: "endswith", v: parts[1].v };
  if (n === 2 && lit(parts[0]) && parts[1].t === "any") return { op: "startswith", v: parts[0].v };
  if (n === 3 && parts[0].t === "any" && lit(parts[1]) && parts[2].t === "any") return { op: "contains", v: parts[1].v };
  return { op: "wild" };
}

const DASHES = ["-", "/", "\u2013", "\u2014", "\u2015"];
/** windash: every "-" or "/" that starts a word, replaced by each Windows-accepted dash character. */
export function windash(s) {
  if (!/(^|\s)[-/]/.test(s)) return [s];
  return [...new Set(DASHES.map((d) => s.replace(/(^|\s)[-/]/g, (_, pre) => pre + d)))];
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function base64(bytes) {
  let out = "";
  for (let k = 0; k < bytes.length; k += 3) {
    const [a, b, c] = [bytes[k], bytes[k + 1], bytes[k + 2]];
    const n = (a << 16) | ((b ?? 0) << 8) | (c ?? 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (b === undefined ? "=" : B64[(n >> 6) & 63]) + (c === undefined ? "=" : B64[n & 63]);
  }
  return out;
}

/** The three base64 strings that appear inside any base64 text containing `bytes` (pySigma's base64offset). */
export function base64Offsets(bytes) {
  const start = [0, 2, 3];
  const end = [undefined, -3, -2];
  return [0, 1, 2].map((k) => base64([...Array(k).fill(0x20), ...bytes]).slice(start[k], end[(bytes.length + k) % 3]));
}

function encodeBytes(s, mods) {
  const has = (m) => mods.includes(m);
  const out = [];
  if (has("utf16le") || has("wide") || has("utf16")) {
    if (has("utf16")) out.push(0xff, 0xfe);
    for (let k = 0; k < s.length; k++) out.push(s.charCodeAt(k) & 255, s.charCodeAt(k) >> 8);
    return out;
  }
  if (has("utf16be")) {
    for (let k = 0; k < s.length; k++) out.push(s.charCodeAt(k) >> 8, s.charCodeAt(k) & 255);
    return out;
  }
  return [...new TextEncoder().encode(s)];
}

const STRING_MODS = ["contains", "startswith", "endswith"];
const CMP_MODS = { gt: ">", gte: ">=", lt: "<", lte: "<=" };
const UTF16_MODS = ["utf16le", "utf16be", "utf16", "wide"];
const KNOWN_MODS = new Set([...STRING_MODS, ...Object.keys(CMP_MODS), ...UTF16_MODS, "all", "re", "i", "m", "s", "cidr", "exists", "cased", "windash", "base64", "base64offset"]);
const UNSUPPORTED_MODS = {
  expand: "placeholders (|expand) need values from your environment",
  fieldref: "field-to-field comparison (|fieldref) is not supported",
  minute: "time-part modifiers are not supported",
  hour: "time-part modifiers are not supported",
  day: "time-part modifiers are not supported",
  week: "time-part modifiers are not supported",
  month: "time-part modifiers are not supported",
  year: "time-part modifiers are not supported",
};

function checkMods(mods, where) {
  const err = (m) => {
    throw new SigmaError(`${where}: ${m}`);
  };
  for (const m of mods) {
    if (hasOwn(UNSUPPORTED_MODS, m)) err(`modifier "${m}" is not supported: ${UNSUPPORTED_MODS[m]}`);
    if (!KNOWN_MODS.has(m)) err(`unknown modifier "${m}"`);
  }
  const has = (m) => mods.includes(m);
  const others = (allowed) => mods.filter((m) => !allowed.includes(m));
  if (STRING_MODS.filter(has).length > 1) err("use only one of contains, startswith, endswith");
  if (has("re") && others(["re", "i", "m", "s", "all"]).length) err(`"re" cannot be combined with ${others(["re", "i", "m", "s", "all"]).join(", ")}`);
  if (["i", "m", "s"].some(has) && !has("re")) err('the i, m and s flags only apply to "re"');
  for (const solo of ["cidr", "exists", ...Object.keys(CMP_MODS)]) {
    if (has(solo) && others([solo, "all"]).length) err(`"${solo}" cannot be combined with ${others([solo, "all"]).join(", ")}`);
  }
  if (has("base64") && has("base64offset")) err("use base64 or base64offset, not both");
  if (has("base64offset") && !has("contains")) err("base64offset needs contains (base64offset|contains)");
  if (UTF16_MODS.filter(has).length > 1) err("use only one of utf16le, utf16be, utf16, wide");
  if (UTF16_MODS.some(has) && !has("base64") && !has("base64offset")) err("utf16le / utf16be / utf16 / wide are only supported before base64 or base64offset");
}

function isCidr(v) {
  const m = /^([^/]+)\/(\d{1,3})$/.exec(v);
  if (!m) return false;
  const bits = Number(m[2]);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(m[1])) return m[1].split(".").every((o) => Number(o) <= 255) && bits <= 32;
  return /^[0-9a-fA-F:]+$/.test(m[1]) && m[1].includes(":") && bits <= 128;
}

function valueLeaves(field, raw, mods, where, warnings) {
  const has = (m) => mods.includes(m);
  const err = (m) => {
    throw new SigmaError(`${where}: ${m}`);
  };
  const leaf = (o) => ({ t: "match", field, ...o });
  if (Array.isArray(raw) || isMap(raw)) err("nested lists or maps are not valid field values");
  if (raw === null) return [leaf({ kind: "null" })];
  if (has("exists")) {
    if (typeof raw !== "boolean") err("exists needs true or false");
    return [leaf({ kind: "exists", b: raw })];
  }
  const cmp = Object.keys(CMP_MODS).find(has);
  if (cmp) {
    const n = typeof raw === "boolean" || String(raw).trim() === "" ? NaN : Number(raw);
    if (!Number.isFinite(n)) err(`${cmp} needs a number, got "${raw}"`);
    return [leaf({ kind: "num", op: CMP_MODS[cmp], n })];
  }
  if (has("cidr")) {
    const v = String(raw).trim();
    if (!isCidr(v)) err(`"${v}" is not a CIDR range such as 192.0.2.0/24`);
    return [leaf({ kind: "cidr", v })];
  }
  if (has("re")) {
    const pattern = String(raw);
    try {
      new RegExp(pattern.replace(/^\(\?[imsx]+\)/, ""));
    } catch (e) {
      warnings.push(`${where}: the regex may be invalid (${e.message.replace(/^Invalid regular expression: /, "")})`);
    }
    return [leaf({ kind: "re", pattern, flags: ["i", "m", "s"].filter(has).join("") })];
  }
  const encoded = has("base64") || has("base64offset");
  const stringy = STRING_MODS.some(has) || encoded || has("windash") || has("cased");
  if (typeof raw === "boolean" && !stringy) return [leaf({ kind: "bool", b: raw })];
  if (typeof raw === "number" && !stringy) return [leaf({ kind: "num", op: "=", n: raw })];

  let strs = [String(raw)];
  if (/(^|[^\\])\\[*?]/.test(strs[0])) warnings.push(`${where}: "${clip(strs[0], 40)}" contains \\* or \\?, which Sigma reads as a literal * or ?. Write \\\\* for a backslash followed by a wildcard.`);
  if (has("windash")) strs = strs.flatMap(windash);
  let pats;
  if (encoded) {
    pats = strs.flatMap((s) => {
      const parts = sigmaPattern(s);
      if (parts.some((p) => p.t !== "lit")) err("wildcards cannot be base64-encoded");
      const bytes = encodeBytes(parts[0]?.v ?? "", mods);
      return (has("base64offset") ? base64Offsets(bytes) : [base64(bytes)]).map((v) => [{ t: "lit", v }]);
    });
  } else pats = strs.map(sigmaPattern);
  pats = pats.map((p) => normalizeParts(has("contains") ? [ANY, ...p, ANY] : has("startswith") ? [...p, ANY] : has("endswith") ? [ANY, ...p] : p));
  const seen = new Set();
  return pats
    .filter((p) => {
      const key = JSON.stringify(p);
      return !seen.has(key) && seen.add(key);
    })
    .map((parts) => leaf({ kind: "str", parts, cased: has("cased") }));
}

// IR node helpers. Nodes: {t:"and"|"or", items} {t:"not", item} {t:"match", field, kind, ...} {t:"kw", parts}
function andNode(items) {
  const flat = items.flatMap((x) => (x.t === "and" ? x.items : [x]));
  return flat.length === 1 ? flat[0] : { t: "and", items: flat };
}
function orNode(items) {
  const flat = items.flatMap((x) => (x.t === "or" ? x.items : [x]));
  return flat.length === 1 ? flat[0] : { t: "or", items: flat };
}
function notNode(item) {
  return item.t === "not" ? item.item : { t: "not", item };
}

function fieldIR(key, value, where, warnings) {
  const [name, ...rawMods] = key.split("|");
  const field = name.trim();
  const mods = rawMods.map((m) => m.trim().toLowerCase()).filter(Boolean);
  const at = `${where}, field "${key}"`;
  if (!field) throw new SigmaError(`${at}: modifiers on keywords (no field name) are not supported`);
  checkMods(mods, at);
  const values = Array.isArray(value) ? value : [value];
  if (!values.length) throw new SigmaError(`${at}: empty value list`);
  const groups = values.map((v) => orNode(valueLeaves(field, v, mods, at, warnings)));
  return mods.includes("all") ? andNode(groups) : orNode(groups);
}

function mapIR(map, where, warnings) {
  const entries = Object.entries(map);
  if (!entries.length) throw new SigmaError(`${where}: empty map`);
  return andNode(entries.map(([k, v]) => fieldIR(k, v, where, warnings)));
}

function selectionIR(name, sel, warnings) {
  const where = `selection "${name}"`;
  if (isMap(sel)) return mapIR(sel, where, warnings);
  if (Array.isArray(sel)) {
    if (!sel.length) throw new SigmaError(`${where}: empty list`);
    if (sel.every(isMap)) return orNode(sel.map((m) => mapIR(m, where, warnings)));
    if (sel.every((x) => typeof x === "string" || typeof x === "number")) return orNode(sel.map((k) => ({ t: "kw", parts: sigmaPattern(String(k)) })));
    throw new SigmaError(`${where}: a list must hold only maps (OR of field sets) or only strings (keywords)`);
  }
  if (typeof sel === "string" || typeof sel === "number") return { t: "kw", parts: sigmaPattern(String(sel)) };
  throw new SigmaError(`${where}: must be a map, a list of maps or a list of keywords`);
}

// --------------------------------------------------------------------------
// Condition grammar
// --------------------------------------------------------------------------
// {t:"sel", name} | {t:"not", item} | {t:"and"|"or", items} | {t:"of", q:"any"|"all", pattern}

export function parseCondition(text) {
  const s = String(text);
  const tokens = [];
  for (let pos = 0; pos < s.length; ) {
    if (/\s/.test(s[pos])) pos++;
    else if (s[pos] === "(" || s[pos] === ")") tokens.push({ v: s[pos++] });
    else {
      const m = /^[A-Za-z0-9_*.-]+/.exec(s.slice(pos));
      if (!m) throw new SigmaError(`condition: unexpected character "${s[pos]}" at column ${pos + 1}`);
      tokens.push({ v: m[0] });
      pos += m[0].length;
    }
  }
  let k = 0;
  const peek = () => tokens[k]?.v.toLowerCase();
  const take = () => {
    if (k >= tokens.length) throw new SigmaError("condition: ended unexpectedly");
    return tokens[k++].v;
  };
  const parseOr = () => {
    const items = [parseAnd()];
    while (peek() === "or") {
      k++;
      items.push(parseAnd());
    }
    return items.length === 1 ? items[0] : { t: "or", items };
  };
  const parseAnd = () => {
    const items = [parseNot()];
    while (peek() === "and") {
      k++;
      items.push(parseNot());
    }
    return items.length === 1 ? items[0] : { t: "and", items };
  };
  const parseNot = () => {
    if (peek() === "not") {
      k++;
      return { t: "not", item: parseNot() };
    }
    return parsePrimary();
  };
  const parsePrimary = () => {
    const tok = take();
    const low = tok.toLowerCase();
    if (tok === "(") {
      const node = parseOr();
      if (tokens[k]?.v !== ")") throw new SigmaError("condition: missing )");
      k++;
      return node;
    }
    if (tokens[k]?.v.toLowerCase() === "of") {
      if (!["1", "any", "all"].includes(low)) throw new SigmaError(`condition: only "1 of" and "all of" are supported, not "${tok} of"`);
      k++;
      const pattern = take();
      if (["(", ")", "and", "or", "not"].includes(pattern.toLowerCase())) throw new SigmaError(`condition: "${tok} of" needs a selection name, a pattern such as selection_* or "them"`);
      return { t: "of", q: low === "all" ? "all" : "any", pattern };
    }
    if (["and", "or", "not", "of", ")"].includes(low)) throw new SigmaError(`condition: unexpected "${tok}"`);
    return { t: "sel", name: tok };
  };
  if (!tokens.length) throw new SigmaError("condition is empty");
  const node = parseOr();
  if (k < tokens.length) throw new SigmaError(`condition: unexpected "${tokens[k].v}"`);
  return node;
}

/** Selection names an "of" covers ("them" skips names starting with _). */
export function expandOf(pattern, names) {
  if (pattern.toLowerCase() === "them") return names.filter((n) => !n.startsWith("_"));
  const re = new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`);
  return names.filter((n) => re.test(n));
}

const AGG_RE = /^count\(\s*([\w.]*)\s*\)\s*(?:by\s+([\w.]+)\s*)?(>=|<=|==|>|<|=)\s*(\d+)$/i;

function parseAggregation(text) {
  const m = AGG_RE.exec(text.trim());
  if (!m) throw new SigmaError(`unsupported aggregation "${text.trim()}"; only "count(Field) by Group > N" is supported`);
  return { field: m[1] || null, groupBy: m[2] || null, op: m[3] === "==" ? "=" : m[3], value: Number(m[4]) };
}

function parseTimeframe(v) {
  const m = /^(\d+)([smhd])$/.exec(String(v).trim());
  if (!m) throw new SigmaError(`timeframe "${v}" must look like 30s, 5m, 1h or 1d`);
  return `${Number(m[1])}${m[2]}`;
}

// --------------------------------------------------------------------------
// Rule
// --------------------------------------------------------------------------

export const LEVELS = ["informational", "low", "medium", "high", "critical"];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const asList = (v) => (v == null ? [] : (Array.isArray(v) ? v : [v]).map((x) => String(x)));

/** Parse a Sigma rule. Throws SigmaError for anything it cannot represent faithfully. */
export function parseSigma(text) {
  if (!String(text ?? "").trim()) throw new SigmaError("Paste a Sigma rule (YAML).");
  const doc = parseYaml(text);
  if (!isMap(doc)) throw new SigmaError("A Sigma rule must be a YAML map with title, logsource and detection.");
  const warnings = [];

  const det = doc.detection;
  if (det === undefined) throw new SigmaError("missing detection section");
  if (!isMap(det)) throw new SigmaError("detection must be a map of selections plus a condition");
  const selections = {};
  let condRaw;
  let timeframeRaw = doc.timeframe;
  for (const [k, v] of Object.entries(det)) {
    if (k === "condition") condRaw = v;
    else if (k === "timeframe") timeframeRaw = v;
    else selections[k] = v;
  }
  if (condRaw == null) throw new SigmaError("detection.condition is missing");
  let condText;
  if (Array.isArray(condRaw)) {
    if (!condRaw.length || !condRaw.every((c) => typeof c === "string")) throw new SigmaError("detection.condition must be a string");
    condText = condRaw.length === 1 ? condRaw[0] : condRaw.map((c) => `(${c})`).join(" or ");
    if (condRaw.length > 1) warnings.push("The condition is a list; its entries are combined with OR.");
  } else if (typeof condRaw === "string") condText = condRaw;
  else throw new SigmaError("detection.condition must be a string");
  if (!Object.keys(selections).length) throw new SigmaError("detection has no selections");

  const pipe = condText.split("|");
  if (pipe.length > 2) throw new SigmaError("condition: only one | aggregation is supported");
  const ast = parseCondition(pipe[0]);
  const aggregation = pipe.length === 2 ? parseAggregation(pipe[1]) : null;
  const timeframe = timeframeRaw != null ? parseTimeframe(timeframeRaw) : null;
  if (timeframe && !aggregation) warnings.push(`timeframe ${timeframe} is set but the condition has no aggregation; it is ignored.`);

  const names = Object.keys(selections);
  const used = new Set();
  const selIR = {};
  for (const n of names) selIR[n] = selectionIR(n, selections[n], warnings);
  const toIR = (node) => {
    switch (node.t) {
      case "sel":
        if (!hasOwn(selIR, node.name)) throw new SigmaError(`condition references unknown selection "${node.name}"`);
        used.add(node.name);
        return selIR[node.name];
      case "not":
        return notNode(toIR(node.item));
      case "and":
        return andNode(node.items.map(toIR));
      case "or":
        return orNode(node.items.map(toIR));
      default: {
        const hit = expandOf(node.pattern, names);
        if (!hit.length) throw new SigmaError(`condition: "${node.q === "all" ? "all" : "1"} of ${node.pattern}" matches no selection`);
        hit.forEach((n) => used.add(n));
        const items = hit.map((n) => selIR[n]);
        return node.q === "all" ? andNode(items) : orNode(items);
      }
    }
  };
  const ir = toIR(ast);
  for (const n of names) if (!used.has(n)) warnings.push(`Selection "${n}" is defined but not used in the condition.`);

  const title = doc.title == null ? "" : String(doc.title).trim();
  if (!title) warnings.push("The rule has no title.");
  const id = doc.id == null ? "" : String(doc.id);
  if (!id) warnings.push("The rule has no id.");
  else if (!UUID_RE.test(id)) warnings.push(`id "${clip(id, 40)}" is not a UUID.`);
  const level = doc.level == null ? "" : String(doc.level).toLowerCase();
  if (!level) warnings.push("The rule has no level.");
  else if (!LEVELS.includes(level)) warnings.push(`level "${level}" is not one of ${LEVELS.join(", ")}.`);
  const status = doc.status == null ? "" : String(doc.status);
  if (["deprecated", "unsupported"].includes(status.toLowerCase())) warnings.push(`The rule status is "${status}".`);

  const logsource = {};
  if (isMap(doc.logsource)) for (const [k, v] of Object.entries(doc.logsource)) logsource[k] = v == null ? "" : String(v);
  else warnings.push("The rule has no logsource map; field names cannot be mapped.");
  const key = logsourceKey(logsource);
  if (key.assumed) warnings.push(`logsource has no product; assuming "windows" for category ${logsource.category}.`);

  const tags = asList(doc.tags).map((t) => t.toLowerCase());
  const techniques = tags.filter((t) => /^attack\.t\d{4}(\.\d{3})?$/.test(t)).map((t) => t.slice(7).toUpperCase());
  const tactics = tags.filter((t) => t.startsWith("attack.") && !/^attack\.[gst]\d{4}(\.\d{3})?$/.test(t)).map((t) => t.slice(7));
  const otherTags = tags.filter((t) => !t.startsWith("attack."));

  return {
    title,
    id,
    status,
    level,
    description: doc.description == null ? "" : String(doc.description).trim(),
    author: doc.author == null ? "" : String(doc.author),
    date: doc.date == null ? "" : String(doc.date),
    references: asList(doc.references),
    falsepositives: asList(doc.falsepositives),
    tags,
    techniques,
    tactics,
    otherTags,
    logsource,
    logsourceKey: key.key,
    selections,
    condition: condText.trim(),
    ast,
    ir,
    aggregation,
    timeframe,
    warnings,
  };
}

function logsourceKey(ls) {
  const category = (ls.category || "").toLowerCase();
  const service = (ls.service || "").toLowerCase();
  let product = (ls.product || "").toLowerCase();
  let assumed = false;
  if (!product && WINDOWS_CATEGORIES.includes(category)) {
    product = "windows";
    assumed = true;
  }
  const kind = category || service;
  return { key: product && kind ? `${product}/${kind}` : "", assumed };
}

// --------------------------------------------------------------------------
// Logsource and field mapping (kept small on purpose; see the page's mapping table)
// --------------------------------------------------------------------------

const SYSMON = 'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"';
const WINDOWS_CATEGORIES = ["process_creation", "process_access", "network_connection", "file_event"];

/** Per logsource: Defender XDR / Sentinel table + fields, Splunk base search, Elastic base filter + ECS fields.
 *  A field mapped to null has no equivalent column (kept as-is with a warning). A missing backend entry means
 *  that backend has no table for the logsource; `unavailable` says why. */
export const LOGSOURCES = {
  "windows/process_creation": {
    label: "Windows process creation (Sysmon 1, Security 4688)",
    defender: {
      table: "DeviceProcessEvents",
      fields: {
        Image: "FolderPath",
        CommandLine: "ProcessCommandLine",
        OriginalFileName: "ProcessVersionInfoOriginalFileName",
        ParentImage: "InitiatingProcessFolderPath",
        ParentCommandLine: "InitiatingProcessCommandLine",
        User: "AccountName",
        ProcessId: "ProcessId",
        ParentProcessId: "InitiatingProcessId",
        IntegrityLevel: "ProcessIntegrityLevel",
        Product: "ProcessVersionInfoProductName",
        Company: "ProcessVersionInfoCompanyName",
        Description: "ProcessVersionInfoFileDescription",
        CurrentDirectory: null,
        Hashes: null,
      },
    },
    sentinel: {
      table: "SecurityEvent",
      filter: "EventID == 4688",
      note: "SecurityEvent 4688 only has a command line when process command-line auditing is enabled.",
      fields: {
        Image: "NewProcessName",
        CommandLine: "CommandLine",
        ParentImage: "ParentProcessName",
        User: "SubjectUserName",
        ParentCommandLine: null,
        OriginalFileName: null,
        CurrentDirectory: null,
        Hashes: null,
        Product: null,
        Company: null,
        Description: null,
      },
    },
    splunk: { base: `index=sysmon ${SYSMON} EventCode=1` },
    elastic: {
      base: "event.category:process AND event.type:start",
      prefix: "winlog.event_data.",
      fields: {
        Image: "process.executable",
        CommandLine: "process.command_line",
        OriginalFileName: "process.pe.original_file_name",
        ParentImage: "process.parent.executable",
        ParentCommandLine: "process.parent.command_line",
        User: "user.name",
        ProcessId: "process.pid",
        ParentProcessId: "process.parent.pid",
        CurrentDirectory: "process.working_directory",
        Product: "process.pe.product",
        Company: "process.pe.company",
        Description: "process.pe.description",
      },
    },
  },
  "windows/process_access": {
    label: "Windows process access (Sysmon 10)",
    defender: {
      table: "DeviceEvents",
      filter: 'ActionType == "OpenProcessApiCall"',
      note: "Defender records OpenProcessApiCall for a sample of handle opens; the access mask is in AdditionalFields.DesiredAccess as a decimal number.",
      fields: {
        SourceImage: "InitiatingProcessFolderPath",
        TargetImage: "FolderPath",
        SourceUser: "InitiatingProcessAccountName",
        SourceProcessId: "InitiatingProcessId",
        GrantedAccess: null,
        CallTrace: null,
      },
    },
    splunk: { base: `index=sysmon ${SYSMON} EventCode=10` },
    elastic: {
      base: 'event.provider:"Microsoft-Windows-Sysmon" AND event.code:10',
      prefix: "winlog.event_data.",
      fields: { SourceImage: "process.executable", SourceProcessId: "process.pid", GrantedAccess: "winlog.event_data.GrantedAccess", TargetImage: "winlog.event_data.TargetImage", CallTrace: "winlog.event_data.CallTrace" },
    },
    unavailable: { sentinel: "Sentinel has no built-in table with Sysmon event 10 columns; use the Defender XDR query or your own Sysmon parser function." },
  },
  "windows/network_connection": {
    label: "Windows network connection (Sysmon 3)",
    defender: {
      table: "DeviceNetworkEvents",
      fields: {
        Image: "InitiatingProcessFolderPath",
        User: "InitiatingProcessAccountName",
        DestinationIp: "RemoteIP",
        DestinationPort: "RemotePort",
        DestinationHostname: "RemoteUrl",
        SourceIp: "LocalIP",
        SourcePort: "LocalPort",
        Protocol: "Protocol",
        Initiated: null,
      },
    },
    splunk: { base: `index=sysmon ${SYSMON} EventCode=3` },
    elastic: {
      base: "event.category:network",
      prefix: "winlog.event_data.",
      fields: { Image: "process.executable", User: "user.name", DestinationIp: "destination.ip", DestinationPort: "destination.port", DestinationHostname: "destination.domain", SourceIp: "source.ip", SourcePort: "source.port", Protocol: "network.transport" },
    },
    unavailable: { sentinel: "Sentinel has no built-in table with Sysmon event 3 columns; use the Defender XDR query." },
  },
  "windows/file_event": {
    label: "Windows file created (Sysmon 11)",
    defender: { table: "DeviceFileEvents", fields: { TargetFilename: "FolderPath", Image: "InitiatingProcessFolderPath", User: "InitiatingProcessAccountName" } },
    splunk: { base: `index=sysmon ${SYSMON} EventCode=11` },
    elastic: { base: "event.category:file", prefix: "winlog.event_data.", fields: { TargetFilename: "file.path", Image: "process.executable", User: "user.name" } },
    unavailable: { sentinel: "Sentinel has no built-in table with Sysmon event 11 columns; use the Defender XDR query." },
  },
  "windows/security": {
    label: "Windows Security event log",
    sentinel: { table: "SecurityEvent", passthrough: true, fields: {} },
    splunk: { base: 'index=wineventlog source="WinEventLog:Security"' },
    elastic: { base: 'event.provider:"Microsoft-Windows-Security-Auditing"', prefix: "winlog.event_data.", fields: { EventID: "event.code", IpAddress: "source.ip", WorkstationName: "source.domain" } },
    unavailable: { defender: "Defender XDR advanced hunting has no Security event log table; use the Sentinel (SecurityEvent) query." },
  },
  "azure/signinlogs": {
    label: "Entra ID (Azure AD) sign-in logs",
    sentinel: { table: "SigninLogs", passthrough: true, fields: {} },
    splunk: { base: 'index=azure sourcetype="azure:aad:signin"' },
    elastic: {
      base: 'event.dataset:"azure.signinlogs"',
      fields: {
        ResultType: "azure.signinlogs.properties.status.error_code",
        AppDisplayName: "azure.signinlogs.properties.app_display_name",
        UserPrincipalName: "azure.signinlogs.properties.user_principal_name",
        AuthenticationRequirement: "azure.signinlogs.properties.authentication_requirement",
        IPAddress: "source.ip",
      },
    },
    unavailable: { defender: "Defender XDR's AADSignInEventsBeta uses different columns; use the Sentinel SigninLogs query." },
  },
};

/** Splunk keeps Sigma field names except these, per product (as in DetectLab's splunk.py). */
const SPLUNK_FIELDS = { windows: { EventID: "EventCode" } };

export const BACKENDS = [
  { id: "defender", label: "Microsoft Defender XDR (KQL)", language: "KQL" },
  { id: "sentinel", label: "Microsoft Sentinel (KQL)", language: "KQL" },
  { id: "splunk", label: "Splunk (SPL)", language: "SPL" },
  { id: "elastic", label: "Elastic (Lucene, ECS)", language: "Lucene" },
];

/** Rows for a documentation table: one per logsource and Sigma field. */
export function mappingRows() {
  const rows = [];
  for (const [key, ls] of Object.entries(LOGSOURCES)) {
    const fields = new Set([...Object.keys(ls.defender?.fields ?? {}), ...Object.keys(ls.sentinel?.fields ?? {}), ...Object.keys(ls.elastic?.fields ?? {})]);
    const product = key.split("/")[0];
    const cell = (b, f) => {
      const m = ls[b];
      if (!m) return "—";
      if (hasOwn(m.fields, f)) return m.fields[f] ?? "(no column)";
      if (m.passthrough) return f;
      return m.prefix ? `${m.prefix}${f}` : `${f} (unmapped)`;
    };
    for (const f of fields) rows.push({ logsource: key, label: ls.label, field: f, defender: cell("defender", f), sentinel: cell("sentinel", f), splunk: SPLUNK_FIELDS[product]?.[f] ?? f, elastic: cell("elastic", f) });
  }
  return rows;
}

function fieldMapper(rule, backend, warn) {
  const ls = LOGSOURCES[rule.logsourceKey];
  const m = ls?.[backend];
  const product = rule.logsourceKey.split("/")[0];
  return (name) => {
    if (backend === "splunk") return SPLUNK_FIELDS[product]?.[name] ?? name;
    if (!m) return name; // unknown logsource: one warning about the logsource covers the fields
    const where = backend === "elastic" ? "ECS" : m.table;
    if (hasOwn(m.fields, name)) {
      if (m.fields[name] === null) {
        warn(`Field ${name} has no equivalent in ${where}; it is kept as "${name}" and the query will fail or match nothing until you adapt it.`);
        return name;
      }
      return m.fields[name];
    }
    if (m.passthrough) return name;
    if (m.prefix) {
      warn(`Field ${name} is not in the ECS mapping; it is mapped to the raw Winlogbeat field ${m.prefix}${name}.`);
      return `${m.prefix}${name}`;
    }
    warn(`Field ${name} is not in the ${where} mapping; it is kept as-is. Check the column name.`);
    return name;
  };
}

function describeLogsource(rule) {
  const ls = rule.logsource;
  return ["product", "category", "service"].filter((k) => ls[k]).map((k) => `${k}: ${ls[k]}`).join(", ") || "(none)";
}

// --------------------------------------------------------------------------
// Shared rendering helpers
// --------------------------------------------------------------------------

const reEsc = (s) => s.replace(/[\\^$.|?*+()[\]{}]/g, "\\$&");

/** Pattern parts -> regex. Leading/trailing * become unanchored ends. */
export function partsRegex(parts) {
  let ps = parts;
  let pre = "^";
  let post = "$";
  if (ps[0]?.t === "any") {
    ps = ps.slice(1);
    pre = "";
  }
  if (ps[ps.length - 1]?.t === "any") {
    ps = ps.slice(0, -1);
    post = "";
  }
  return pre + ps.map((p) => (p.t === "lit" ? reEsc(p.v) : p.t === "any" ? ".*" : ".")).join("") + post;
}

const reFlags = (flags) => (flags ? `(?${flags})` : "");
const composite = (n) => n.t === "and" || n.t === "or";
const leaves = (n) => (composite(n) ? n.items.flatMap(leaves) : n.t === "not" ? leaves(n.item) : [n]);

/** Split OR items into runs: consecutive matches on the same field with the same group key become one
 *  array (rendered as an IN-list); everything else stays a single node. */
function orRuns(items, key) {
  const out = [];
  for (const x of items) {
    const k = x.t === "match" ? key(x) : null;
    const last = out[out.length - 1];
    if (k && last?.k === k && last.items[0].field === x.field) last.items.push(x);
    else out.push({ k, items: [x] });
  }
  return out.map((r) => (r.k && r.items.length > 1 ? r.items : r.items[0]));
}

/** The whole OR collapses into one IN-list group: return that group, else null. */
function wholeGroup(node, key) {
  if (node.t !== "or") return null;
  const runs = orRuns(node.items, key);
  return runs.length === 1 && Array.isArray(runs[0]) ? runs[0] : null;
}

function makeWarn() {
  const list = [];
  return { list, warn: (m) => list.includes(m) || list.push(m) };
}

const header = (rule) => (rule.title || "Sigma rule").replace(/\s+/g, " ") + (rule.id ? ` (${rule.id})` : "");

function unavailable(backend, reason, rule) {
  return { backend: backend.id, label: backend.label, language: backend.language, available: false, query: "", warnings: [reason], notes: [], rule };
}

// --------------------------------------------------------------------------
// KQL (Microsoft Defender XDR / Sentinel)
// --------------------------------------------------------------------------

/** KQL string literal: verbatim @"..." when the value has backslashes, so Windows paths stay readable. */
export function kqlString(s) {
  if (/[\x00-\x1f]/.test(s)) {
    return `"${s.replace(/[\\"]/g, "\\$&").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t").replace(/[\x00-\x1f]/g, "")}"`;
  }
  if (s.includes("\\")) return `@"${s.replace(/"/g, '""')}"`;
  return `"${s.replace(/"/g, '\\"')}"`;
}

const kqlCol = (name) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ? name : `['${name.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}']`);

function kqlLeaf(n, f, warn) {
  if (n.t === "kw") {
    const lits = n.parts.filter((p) => p.t === "lit").map((p) => p.v);
    if (lits.length !== n.parts.length) warn("Keywords with wildcards are approximated in KQL: each literal piece must appear (* has).");
    if (!lits.length) return "true";
    warn('Keyword searches use "* has" (whole-term match across all columns), which can be slow and differs from substring matching.');
    return lits.map((l) => `* has ${kqlString(l)}`).join(" and ");
  }
  const col = kqlCol(f(n.field));
  switch (n.kind) {
    case "null":
      return `isempty(${col})`;
    case "exists":
      return n.b ? `isnotempty(${col})` : `isempty(${col})`;
    case "num":
      return `${col} ${n.op === "=" ? "==" : n.op} ${n.n}`;
    case "bool":
      return `${col} == ${n.b}`;
    case "cidr":
      return `${n.v.includes(":") ? "ipv6_is_in_range" : "ipv4_is_in_range"}(${col}, ${kqlString(n.v)})`;
    case "re":
      return `${col} matches regex ${kqlString(reFlags(n.flags) + n.pattern)}`;
    default: {
      const sh = patternShape(n.parts);
      const cs = n.cased ? "_cs" : "";
      if (sh.op === "eq") return `${col} ${n.cased ? "==" : "=~"} ${kqlString(sh.v)}`;
      if (sh.op === "any") return `isnotempty(${col})`;
      if (sh.op === "wild") return `${col} matches regex ${kqlString((n.cased ? "" : "(?i)") + partsRegex(n.parts))}`;
      return `${col} ${sh.op}${cs} ${kqlString(sh.v)}`;
    }
  }
}

const kqlKey = (x) => (x.kind === "str" && patternShape(x.parts).op === "eq" ? `s${x.cased}` : x.kind === "num" && x.op === "=" ? "n" : null);

function kqlGroup(node, f) {
  const g = Array.isArray(node) ? node : wholeGroup(node, kqlKey);
  if (!g) return null;
  const col = kqlCol(f(g[0].field));
  if (g[0].kind === "num") return `${col} in (${g.map((x) => x.n).join(", ")})`;
  return `${col} ${g[0].cased ? "in" : "in~"} (${g.map((x) => kqlString(patternShape(x.parts).v)).join(", ")})`;
}

function kqlRender(node, f, warn) {
  const wrap = (c, parent) => {
    const s = kqlRender(c, f, warn);
    return composite(c) && c.t !== parent && !(c.t === "or" && kqlGroup(c, f)) ? `(${s})` : s;
  };
  switch (node.t) {
    case "and":
      return node.items.map((c) => wrap(c, "and")).join(" and ");
    case "or":
      return kqlOrParts(node, f, warn).join(" or ");
    case "not":
      return `not(${kqlRender(node.item, f, warn)})`;
    default:
      return kqlLeaf(node, f, warn);
  }
}

function kqlOrParts(node, f, warn) {
  return orRuns(node.items, kqlKey).map((r) => (Array.isArray(r) ? kqlGroup(r, f) : composite(r) ? `(${kqlRender(r, f, warn)})` : kqlRender(r, f, warn)));
}

function toKqlFlavor(rule, flavor) {
  const backend = BACKENDS.find((b) => b.id === flavor);
  const ls = LOGSOURCES[rule.logsourceKey];
  const m = ls?.[flavor];
  if (ls && !m) return unavailable(backend, ls.unavailable?.[flavor] ?? `No ${backend.label} table for ${rule.logsourceKey}.`, rule);
  const { list, warn } = makeWarn();
  const notes = [];
  if (!ls) {
    if (flavor === "defender") return unavailable(backend, `No Defender XDR table mapping for logsource ${describeLogsource(rule)}; see the Sentinel query, which searches all tables.`, rule);
    warn(`No table mapping for logsource ${describeLogsource(rule)}: the query uses "union *" (slow) and keeps Sigma field names. Replace it with the right table.`);
  }
  if (m?.note) notes.push(m.note);
  const f = fieldMapper(rule, flavor, warn);
  const lines = [`// ${header(rule)}`, m?.table ?? "union *"];
  if (m?.filter) lines.push(`| where ${m.filter}`);
  const conj = rule.ir.t === "and" ? rule.ir.items : [rule.ir];
  for (const c of conj) {
    const parts = c.t === "or" ? kqlOrParts(c, f, warn) : null;
    if (parts && parts.length >= 3) lines.push(`| where ${parts.join("\n    or ")}`);
    else lines.push(`| where ${kqlRender(c, f, warn)}`);
  }
  const agg = rule.aggregation;
  if (agg) {
    const time = flavor === "defender" ? "Timestamp" : "TimeGenerated";
    const by = [rule.timeframe ? `bin(${time}, ${rule.timeframe})` : null, agg.groupBy ? kqlCol(f(agg.groupBy)) : null].filter(Boolean);
    lines.push(`| summarize hits = ${agg.field ? `dcount(${kqlCol(f(agg.field))})` : "count()"}${by.length ? ` by ${by.join(", ")}` : ""}`);
    lines.push(`| where hits ${agg.op === "=" ? "==" : agg.op} ${agg.value}`);
  }
  if (leaves(rule.ir).some((l) => l.kind === "re")) notes.push("KQL regexes use RE2: lookarounds and backreferences are not supported.");
  return { backend: flavor, label: backend.label, language: "KQL", available: true, query: lines.join("\n"), warnings: list, notes, rule };
}

export const toKql = (rule, flavor = "defender") => toKqlFlavor(asRule(rule), flavor);

// --------------------------------------------------------------------------
// Splunk SPL
// --------------------------------------------------------------------------

/** Quoted SPL string (search terms and eval strings): backslash and double quote are escaped. */
export function splString(s) {
  return `"${s.replace(/[\\"]/g, "\\$&")}"`;
}

const splEvalField = (name) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ? name : `'${name.replace(/'/g, "\\'")}'`);

function splSearchable(node) {
  return leaves(node).every((l) => {
    if (l.t === "kw" || l.kind === "str") return !l.cased && l.parts.every((p) => p.t === "any" || (p.t === "lit" && !p.v.includes("*")));
    return l.kind !== "re" && l.kind !== "cidr";
  });
}

const splSearchValue = (parts) => splString(parts.map((p) => (p.t === "lit" ? p.v : "*")).join("")).replace(/^"|"$/g, "");

function splSearchLeaf(n, f) {
  if (n.t === "kw") return `"${splSearchValue(n.parts)}"`;
  const fld = f(n.field);
  switch (n.kind) {
    case "null":
      return `NOT ${fld}=*`;
    case "exists":
      return n.b ? `${fld}=*` : `NOT ${fld}=*`;
    case "num":
      return `${fld}${n.op}${n.n}`;
    case "bool":
      return `${fld}="${n.b}"`;
    default:
      return `${fld}="${splSearchValue(n.parts)}"`;
  }
}

const splKey = (x) => (x.kind === "str" || (x.kind === "num" && x.op === "=") ? "v" : null);

function splSearchGroup(node, f) {
  const g = Array.isArray(node) ? node : wholeGroup(node, splKey);
  if (!g) return null;
  return `${f(g[0].field)} IN (${g.map((x) => (x.kind === "num" ? x.n : `"${splSearchValue(x.parts)}"`)).join(", ")})`;
}

function splSearch(node, f) {
  const wrap = (c, parent) => {
    const s = splSearch(c, f);
    return composite(c) && c.t !== parent && !(c.t === "or" && splSearchGroup(c, f)) ? `(${s})` : s;
  };
  switch (node.t) {
    case "and":
      return node.items.map((c) => wrap(c, "and")).join(" AND ");
    case "or":
      return orRuns(node.items, splKey).map((r) => (Array.isArray(r) ? splSearchGroup(r, f) : wrap(r, "or"))).join(" OR ");
    case "not":
      return `NOT ${composite(node.item) && !(node.item.t === "or" && splSearchGroup(node.item, f)) ? `(${splSearch(node.item, f)})` : splSearch(node.item, f)}`;
    default:
      return splSearchLeaf(node, f);
  }
}

function splWhereLeaf(n, f) {
  if (n.t === "kw") return `match(_raw, ${splString(`(?i)${partsRegex([ANY, ...n.parts, ANY])}`)})`;
  const fld = splEvalField(f(n.field));
  const val = `coalesce(${fld}, "")`;
  switch (n.kind) {
    case "null":
      return `(isnull(${fld}) OR ${fld}="")`;
    case "exists":
      return n.b ? `isnotnull(${fld})` : `isnull(${fld})`;
    case "num":
      return `(isnotnull(${fld}) AND tonumber(${fld})${n.op === "=" ? "==" : n.op}${n.n})`;
    case "bool":
      return `match(${val}, ${splString(`(?i)^${n.b}$`)})`;
    case "cidr":
      return `cidrmatch(${splString(n.v)}, ${val})`;
    case "re":
      return `match(${val}, ${splString(reFlags(n.flags) + n.pattern)})`;
    default: {
      if (patternShape(n.parts).op === "any") return `(isnotnull(${fld}) AND ${fld}!="")`;
      return `match(${val}, ${splString((n.cased ? "" : "(?i)") + partsRegex(n.parts))})`;
    }
  }
}

function splWhere(node, f) {
  const wrap = (c, parent) => (composite(c) && c.t !== parent ? `(${splWhere(c, f)})` : splWhere(c, f));
  switch (node.t) {
    case "and":
      return node.items.map((c) => wrap(c, "and")).join(" AND ");
    case "or":
      return node.items.map((c) => wrap(c, "or")).join(" OR ");
    case "not":
      return `NOT ${composite(node.item) ? `(${splWhere(node.item, f)})` : splWhere(node.item, f)}`;
    default:
      return splWhereLeaf(node, f);
  }
}

function toSplRule(rule) {
  const backend = BACKENDS.find((b) => b.id === "splunk");
  const { list, warn } = makeWarn();
  const notes = ["Index and source names differ between Splunk environments: adjust the base search to yours."];
  const ls = LOGSOURCES[rule.logsourceKey]?.splunk;
  if (!ls) warn(`No Splunk base search for logsource ${describeLogsource(rule)}; using index=*. Add your index and sourcetype.`);
  const f = fieldMapper(rule, "splunk", warn);
  const conj = rule.ir.t === "and" ? rule.ir.items : [rule.ir];
  const search = conj.filter(splSearchable);
  const where = conj.filter((c) => !splSearchable(c));
  let q = ls?.base ?? "index=*";
  if (search.length) {
    const node = andNode(search);
    const s = splSearch(node, f);
    q += ` ${node.t === "or" && !splSearchGroup(node, f) ? `(${s})` : s}`;
  }
  if (where.length) {
    q += `\n| where ${splWhere(andNode(where), f)}`;
    notes.push("Conditions plain search cannot express (regex, CIDR, ? wildcards, literal *, case-sensitive matches) are in a | where clause using match() and cidrmatch().");
  }
  const agg = rule.aggregation;
  if (agg) {
    const by = [rule.timeframe ? "_time" : null, agg.groupBy ? f(agg.groupBy) : null].filter(Boolean);
    if (rule.timeframe) q += `\n| bin _time span=${rule.timeframe}`;
    q += `\n| stats ${agg.field ? `dc(${f(agg.field)})` : "count"} AS hits${by.length ? ` by ${by.join(" ")}` : ""}`;
    q += `\n| where hits ${agg.op} ${agg.value}`;
  }
  return { backend: "splunk", label: backend.label, language: "SPL", available: true, query: q, warnings: list, notes, rule };
}

export const toSpl = (rule) => toSplRule(asRule(rule));

// --------------------------------------------------------------------------
// Elastic (Lucene query string, ECS fields)
// --------------------------------------------------------------------------

/** Escape a Lucene query-string term (unquoted). Wildcards must be added by the caller. */
export function luceneEscape(s) {
  return s.replace(/[+\-=&|><!(){}[\]^"~*?:\\/\s]/g, "\\$&");
}
const luceneQuote = (s) => `"${s.replace(/[\\"]/g, "\\$&")}"`;
const luceneField = (name) => name.replace(/[+\-=&|><!(){}[\]^"~*?:\\/\s]/g, "\\$&");

function luceneValue(parts) {
  const sh = patternShape(parts);
  if (sh.op === "eq") return luceneQuote(sh.v);
  return parts.map((p) => (p.t === "lit" ? luceneEscape(p.v) : p.t === "any" ? "*" : "?")).join("");
}

/** Sigma regexes search anywhere; Lucene regexes must match the whole value, so pad with .* unless anchored. */
export function luceneRegex(pattern) {
  let core = pattern;
  const start = core.startsWith("^");
  if (start) core = core.slice(1);
  const end = /(^|[^\\])(\\\\)*\$$/.test(core);
  if (end) core = core.slice(0, -1);
  let out = "";
  for (let k = 0; k < core.length; k++) {
    if (core[k] === "\\") out += core[k] + (core[++k] ?? "");
    else out += core[k] === "/" ? "\\/" : core[k];
  }
  return `${start ? "" : ".*"}(${out})${end ? "" : ".*"}`;
}

function esLeaf(n, f, warn) {
  if (n.t === "kw") return luceneValue(n.parts);
  const fld = luceneField(f(n.field));
  switch (n.kind) {
    case "null":
      return `NOT _exists_:${fld}`;
    case "exists":
      return n.b ? `_exists_:${fld}` : `NOT _exists_:${fld}`;
    case "num":
      return n.op === "=" ? `${fld}:${n.n}` : `${fld}:${n.op}${n.n}`;
    case "bool":
      return `${fld}:${n.b}`;
    case "cidr":
      return `${fld}:${luceneQuote(n.v)}`;
    case "re":
      warn("Elastic regexes are anchored and use Lucene syntax (no \\d, \\w, \\s, lookarounds or inline flags): check the converted pattern.");
      if (n.flags.includes("i") || /^\(\?[a-z]*i/.test(n.pattern)) warn("Lucene regexes cannot be case-insensitive; the i flag is dropped.");
      return `${fld}:/${luceneRegex(n.pattern.replace(/^\(\?[imsx]+\)/, ""))}/`;
    default:
      if (patternShape(n.parts).op === "any") return `_exists_:${fld}`;
      return `${fld}:${luceneValue(n.parts)}`;
  }
}

const esKey = (x) => ((x.kind === "str" && patternShape(x.parts).op !== "any") || (x.kind === "num" && x.op === "=") ? "v" : null);

function esGroup(node, f) {
  const g = Array.isArray(node) ? node : wholeGroup(node, esKey);
  if (!g) return null;
  return `${luceneField(f(g[0].field))}:(${g.map((x) => (x.kind === "num" ? x.n : luceneValue(x.parts))).join(" OR ")})`;
}

function esRender(node, f, warn) {
  const wrap = (c, parent) => {
    const s = esRender(c, f, warn);
    return composite(c) && c.t !== parent && !(c.t === "or" && esGroup(c, f)) ? `(${s})` : s;
  };
  switch (node.t) {
    case "and":
      return node.items.map((c) => wrap(c, "and")).join(" AND ");
    case "or":
      return orRuns(node.items, esKey).map((r) => (Array.isArray(r) ? esGroup(r, f) : wrap(r, "or"))).join(" OR ");
    case "not":
      return `NOT ${composite(node.item) && !(node.item.t === "or" && esGroup(node.item, f)) ? `(${esRender(node.item, f, warn)})` : esRender(node.item, f, warn)}`;
    default:
      return esLeaf(node, f, warn);
  }
}

function toElasticRule(rule) {
  const backend = BACKENDS.find((b) => b.id === "elastic");
  const { list, warn } = makeWarn();
  const notes = ["Paste into Kibana with the query language switched to Lucene, or use it as a Lucene custom query rule."];
  const ls = LOGSOURCES[rule.logsourceKey]?.elastic;
  if (!ls) warn(`No ECS mapping for logsource ${describeLogsource(rule)}: no event filter is added and Sigma field names are kept.`);
  const f = fieldMapper(rule, "elastic", warn);
  const body = esRender(rule.ir, f, warn);
  const ir = rule.ir;
  const needsParens = ir.t === "or" && !esGroup(ir, f);
  const q = ls?.base ? `${ls.base} AND ${needsParens ? `(${body})` : body}` : body;
  if (leaves(ir).some((l) => (l.t === "kw" || l.kind === "str") && !l.cased && l.parts.some((p) => p.t === "lit" && /[a-z]/i.test(p.v)))) {
    notes.push("Elastic keyword fields match case-sensitively, while Sigma matching is case-insensitive: values are used exactly as written in the rule.");
  }
  const agg = rule.aggregation;
  if (agg) {
    warn(`Lucene cannot aggregate: this query returns the matching events. Use an Elastic threshold rule${agg.groupBy ? ` grouped by ${f(agg.groupBy)}` : ""} with ${agg.field ? `cardinality of ${f(agg.field)}` : "count"} ${agg.op} ${agg.value}${rule.timeframe ? ` over ${rule.timeframe}` : ""}.`);
  }
  return { backend: "elastic", label: backend.label, language: "Lucene", available: true, query: q, warnings: list, notes, rule };
}

export const toElastic = (rule) => toElasticRule(asRule(rule));

// --------------------------------------------------------------------------
// Public entry points
// --------------------------------------------------------------------------

function asRule(rule) {
  return typeof rule === "string" ? parseSigma(rule) : rule;
}

/** Convert a parsed rule (or Sigma YAML text) for one backend: defender | sentinel | splunk | elastic. */
export function convert(rule, backend) {
  const r = asRule(rule);
  switch (backend) {
    case "defender":
    case "sentinel":
      return toKqlFlavor(r, backend);
    case "kql":
      return toKqlFlavor(r, "defender");
    case "splunk":
    case "spl":
      return toSplRule(r);
    case "elastic":
      return toElasticRule(r);
    default:
      throw new SigmaError(`unknown backend "${backend}"`);
  }
}

export function convertAll(rule) {
  const r = asRule(rule);
  return BACKENDS.map((b) => convert(r, b.id));
}

/** Plain-text block of every available query, for copying or a ticket. */
export function allQueriesText(results) {
  return results
    .filter((x) => x.available)
    .map((x) => `${x.label}\n${x.query}${x.warnings.length ? `\nWarnings:\n${x.warnings.map((w) => `- ${w}`).join("\n")}` : ""}`)
    .join("\n\n");
}

// --------------------------------------------------------------------------
// Samples (fictional rules: made-up ids, hosts and paths)
// --------------------------------------------------------------------------

export const SAMPLES = {
  powershell: String.raw`title: PowerShell Launched With an Encoded Command
id: 5b0d3c2e-8f41-4c6a-9d27-1e6f0a4b7c19
status: experimental
description: |
  powershell.exe or pwsh.exe started with -EncodedCommand (or a short form).
  Base64 hides the real command from casual review and simple string matching.
  Fictional sample rule for SOCkit.
author: SOCkit sample
date: 2026-12-23
references:
  - https://wiki.corp.example/detections/ps-encoded
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_cli:
    CommandLine|windash|contains:
      - ' -enc '
      - ' -ec '
      - ' -encodedcommand '
  filter_main_sccm:
    ParentImage|endswith: '\CCM\CcmExec.exe'
  filter_optional_agent:
    ParentImage: 'C:\Program Files\Example Agent\agent.exe'
    User: 'svc_example_agent'
  condition: all of selection_* and not 1 of filter_*
falsepositives:
  - Management agents that wrap scripts in -EncodedCommand (tune by ParentImage)
level: high
tags:
  - attack.execution
  - attack.defense_evasion
  - attack.t1059.001
  - attack.t1027
`,
  certutil: String.raw`title: Certutil Used to Download a File
id: 9e4a71d2-3c58-4b0f-a6e3-72d18c5f0b4e
status: test
description: >
  certutil.exe run with -urlcache or -verifyctl and a URL on the command line,
  a common way to fetch a payload with a signed Windows binary.
  Fictional sample rule for SOCkit.
author: SOCkit sample
date: 2026-12-23
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_cli_urlcache:
    CommandLine|contains|all:
      - 'urlcache'
      - ' -f '
  selection_cli_verifyctl:
    CommandLine|contains|all:
      - 'verifyctl'
      - ' -split '
  selection_url:
    CommandLine|re|i: 'https?://'
  filter_internal_pki:
    CommandLine|contains: 'http://pki.corp.example/'  # internal CRL fetches
  condition: selection_img and 1 of selection_cli_* and selection_url and not filter_internal_pki
falsepositives:
  - Administrators fetching CRLs or certificates from the internal PKI
level: high
tags:
  - attack.command_and_control
  - attack.t1105
  - attack.defense_evasion
  - attack.t1218
`,
  lsass: String.raw`title: LSASS Opened With Credential-Dumping Access Rights
id: 2f6c9a18-d4e7-4b35-8a1c-0e9b57d3f612
status: experimental
description: |
  A process opened lsass.exe with access masks typical of credential dumpers,
  or with a call trace through the debug help libraries (Sysmon event 10).
  Fictional sample rule for SOCkit.
author: SOCkit sample
date: 2026-12-23
logsource:
  product: windows
  category: process_access
detection:
  selection_target:
    TargetImage|endswith: '\lsass.exe'
  selection_access:
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1fffff'
  selection_calltrace:
    CallTrace|contains:
      - 'dbghelp.dll'
      - 'dbgcore.dll'
  filter_main_system:
    SourceImage|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Program Files\Windows Defender\'
  filter_optional_empty:
    SourceImage: null
  condition: selection_target and (selection_access or selection_calltrace) and not 1 of filter_*
falsepositives:
  - Backup, EDR and AV products not covered by the filters (verify the signer first)
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001
`,
};
