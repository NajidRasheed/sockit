// JSON <-> CSV conversion. RFC 4180 output, a proper quoted-field CSV parser, dotted flattening of nested data.

/** Parse a JSON array, a single JSON value, or NDJSON (one JSON value per line) into an array of records. */
export function parseJsonRecords(text) {
  const src = String(text).replace(/^\uFEFF/, "").trim();
  if (!src) return [];
  try {
    const v = JSON.parse(src);
    return Array.isArray(v) ? v : [v];
  } catch (whole) {
    const lines = src.split(/\r?\n/);
    if (lines.filter((l) => l.trim()).length < 2) throw new Error(`Invalid JSON: ${whole.message}`);
    const out = [];
    lines.forEach((line, i) => {
      if (!line.trim()) return;
      try {
        out.push(JSON.parse(line));
      } catch (e) {
        throw new Error(`Not a JSON document, and line ${i + 1} is not valid NDJSON: ${e.message}`);
      }
    });
    return out;
  }
}

/** Flatten nested objects/arrays into [[dotted.key, value]] pairs. Primitive leaves keep their type. */
export function flattenRecord(obj, prefix = "", out = []) {
  if (obj !== null && typeof obj === "object") {
    const entries = Array.isArray(obj) ? obj.map((v, i) => [String(i), v]) : Object.entries(obj);
    if (!entries.length) {
      if (prefix) out.push([prefix, Array.isArray(obj) ? "[]" : "{}"]);
    }
    for (const [k, v] of entries) flattenRecord(v, prefix ? `${prefix}.${k}` : k, out);
  } else {
    out.push([prefix || "value", obj]);
  }
  return out;
}

/** Quote one CSV field per RFC 4180 when it contains a comma, quote, CR or LF (or leading/trailing space). */
export function csvField(value, delimiter = ",") {
  const s = value == null ? "" : String(value);
  if (s.includes('"') || s.includes(delimiter) || /[\r\n]/.test(s) || /^\s|\s$/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

/** Convert records to CSV. Header = union of flattened keys in first-seen order. */
export function recordsToCsv(records, { delimiter = ",", eol = "\r\n" } = {}) {
  const columns = [];
  const seen = new Set();
  const rows = records.map((r) => {
    const map = new Map(flattenRecord(r));
    for (const k of map.keys()) if (!seen.has(k)) { seen.add(k); columns.push(k); }
    return map;
  });
  const lines = [columns.map((c) => csvField(c, delimiter)).join(delimiter)];
  for (const m of rows) lines.push(columns.map((c) => csvField(m.has(c) ? m.get(c) : "", delimiter)).join(delimiter));
  return { csv: columns.length ? lines.join(eol) + eol : "", columns, rowCount: rows.length };
}

export function jsonToCsv(text, opts) {
  return recordsToCsv(parseJsonRecords(text), opts);
}

/** Parse CSV text into rows of fields. Handles quotes, doubled quotes, CRLF and newlines inside quotes. */
export function parseCsv(text, delimiter = ",") {
  const s = String(text).replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let i = 0;
  let quoted = false;
  let fieldStarted = false;
  while (i < s.length) {
    const c = s[i];
    if (quoted) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i += 2; continue; }
        quoted = false; i++; continue;
      }
      field += c; i++; continue;
    }
    if (c === '"' && !fieldStarted) { quoted = true; fieldStarted = true; i++; continue; }
    if (c === delimiter) { row.push(field); field = ""; fieldStarted = false; i++; continue; }
    if (c === "\r" || c === "\n") {
      row.push(field); rows.push(row); row = []; field = ""; fieldStarted = false;
      i += c === "\r" && s[i + 1] === "\n" ? 2 : 1;
      continue;
    }
    field += c; fieldStarted = true; i++;
  }
  if (quoted) throw new Error("Unterminated quoted field at the end of the input.");
  if (fieldStarted || field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

/** "42" -> 42, "true" -> true, "null" -> null; anything ambiguous (leading zeros, unsafe integers) stays a string. */
export function convertValue(v) {
  if (v === "true") return true;
  if (v === "false") return false;
  if (v === "null") return null;
  if (/^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/.test(v)) {
    const n = Number(v);
    if (Number.isFinite(n) && (!/^-?\d+$/.test(v) || Number.isSafeInteger(n))) return n;
  }
  return v;
}

/** CSV text -> array of objects. First row is the header. */
export function csvToRecords(text, { types = false, delimiter = "," } = {}) {
  const rows = parseCsv(text, delimiter).filter((r) => !(r.length === 1 && r[0] === ""));
  if (!rows.length) return [];
  const used = new Map();
  const header = rows[0].map((h, i) => {
    let name = h.trim() || `column_${i + 1}`;
    const n = used.get(name) ?? 0;
    used.set(name, n + 1);
    if (n) name = `${name}_${n + 1}`;
    return name;
  });
  return rows.slice(1).map((r) => {
    const o = {};
    const width = Math.max(header.length, r.length);
    for (let i = 0; i < width; i++) {
      const key = header[i] ?? `column_${i + 1}`;
      const raw = r[i] ?? "";
      o[key] = types ? convertValue(raw) : raw;
    }
    return o;
  });
}
