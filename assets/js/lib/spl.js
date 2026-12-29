// A small Splunk-style search engine (an SPL subset) over in-memory events, for the "log search" pane of the
// shift simulator. Pure functions, no DOM. Every problem comes back as { kind: "error", message } with a
// beginner-friendly message; runQuery never throws.
//
// Events: { _time: ISO string, index, sourcetype, host, source?, ...fields (string|number), _raw }.
//
// SEARCH (text before the first "|", or "| search ..." later in the pipeline):
//   failed              bare word: case-insensitive substring of _raw; "*" is a wildcard (fail*)
//   "Logon Type: 10"    quoted phrase: substring of _raw (\" escapes a quote inside it)
//   user=a.h*           field equality, case-insensitive, wildcards; field NAMES are case-insensitive too
//   user!=bob           field present and not equal       user=*   field present
//   bytes>1000          numeric compare: > < >= <= (non-numeric values never match)
//   a b                 implicit AND      a OR b      NOT a      ( ... ) grouping      AND keyword is optional
//   Precedence (as in Splunk): NOT binds tightest, then OR, then the implicit AND.
//   So `x user=a OR user=b` means `x AND (user=a OR user=b)`.
//
// COMMANDS (case-insensitive; work on events or on table rows, e.g. after stats):
//   stats count, count(f), dc(f)|distinct_count(f), values(f), sum(f), avg(f), min(f), max(f),
//         earliest(f), latest(f) [as name] ... [by f1, f2]
//   top|rare [limit=N] f [by g]     sort [N] -f1, +f2     head [N]     tail [N]
//   table f1 f2 | fields f1, f2 (wildcards ok)     dedup f1 f2     rename a as b, c as d
//   where f op value (op: = == != > < >= <=; value: number, "string" or another field) | where like(f, "a%")
//   timechart [span=30s|5m|1h|1d] count [by f]
// Not supported: eval, rex, lookup, earliest=/latest= time modifiers, `fields - f`, AND/OR inside where.

export const SPL_COMMANDS = ["search", "stats", "top", "rare", "sort", "head", "tail", "table", "fields", "dedup", "where", "rename", "timechart"];

export const SPL_HELP = [
  { q: "failed password", does: "Events whose raw text contains both words" },
  { q: "EventCode=4625 user=a*", does: "Field equals a value; * is a wildcard" },
  { q: "(action=blocked OR action=denied) NOT src_ip=10.*", does: "Group with ( ), combine with OR and NOT" },
  { q: "bytes>100000", does: "Numeric comparison on a field" },
  { q: "EventCode=4625 | stats count by user, src_ip", does: "Count events per user and source IP" },
  { q: "| stats dc(user) as users, values(action) by src_ip", does: "Distinct count and list of values per group" },
  { q: "| top limit=5 src_ip", does: "Most common values with count and percent" },
  { q: "| stats count by user | where count > 5 | sort -count", does: "Filter and sort a stats table" },
  { q: "| table _time host user action", does: "Show only these columns" },
  { q: "| dedup user | head 5", does: "First event per user, then the first five" },
  { q: "| timechart span=5m count by action", does: "Events over time, one column per action" },
  { q: "| rename src_ip as source", does: "Rename a field or column" },
];

class SplError extends Error {}
const fail = (message) => { throw new SplError(message); };

// ---------- value helpers ----------
const isMissing = (v) => v === undefined || v === null || v === "";
const round2 = (n) => Math.round(n * 100) / 100;
const isoSec = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const timeOf = (row) => Date.parse(row._time ?? "");

/** Field lookup with a case-insensitive fallback (EventCode == eventcode). */
function getField(row, name) {
  if (name in row) return row[name];
  const low = name.toLowerCase();
  for (const k of Object.keys(row)) if (k.toLowerCase() === low) return row[k];
  return undefined;
}

function toNum(v) {
  if (typeof v === "number") return v;
  if (typeof v === "string" && /^\s*-?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?\s*$/i.test(v)) return Number(v);
  return NaN;
}

/** Numeric when both sides are numbers, otherwise a locale string compare. */
function compareVals(a, b) {
  const x = toNum(a), y = toNum(b);
  if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
  return String(a).localeCompare(String(b));
}

/** "fail*" -> /fail.*\/i. Anchored for field values, unanchored for raw-text search. */
function wildRe(pattern, anchored) {
  const body = String(pattern).split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(anchored ? `^${body}$` : body, "i");
}

/** Remove quotes, keeping only \" and \\ as escapes (so Windows paths like C:\Windows survive). */
const unquote = (s) => s.replace(/\\(["\\])|"/g, (_, e) => e ?? "");

const rawText = (row) => (typeof row._raw === "string" ? row._raw : Object.values(row).join(" "));

// ---------- tokenizing ----------
/** Split the query on "|" outside quotes. */
function splitPipes(q) {
  const parts = [];
  let cur = "", inQ = false;
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (inQ && c === "\\" && i + 1 < q.length) { cur += c + q[++i]; continue; }
    if (c === '"') inQ = !inQ;
    if (c === "|" && !inQ) { parts.push(cur); cur = ""; continue; }
    cur += c;
  }
  if (inQ) fail('Unbalanced quote: a " is missing its closing partner.');
  parts.push(cur);
  return parts;
}

/** Search-language tokens: "(", ")" and words (raw text, quotes kept so values can be unquoted later). */
function lexSearch(s) {
  const toks = [];
  let cur = "", inQ = false;
  const push = () => { if (cur) toks.push({ t: "w", raw: cur }); cur = ""; };
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === "\\" && i + 1 < s.length) { cur += c + s[++i]; continue; }
      if (c === '"') inQ = false;
      cur += c;
    } else if (c === '"') { inQ = true; cur += c; }
    else if (/\s/.test(c)) push();
    else if (c === "(" || c === ")") { push(); toks.push({ t: c }); }
    else cur += c;
  }
  push();
  return toks;
}

/** Command arguments: split on whitespace and commas outside quotes. { v: unquoted text, q: was quoted }. */
function lexArgs(s) {
  const toks = [];
  let cur = "", inQ = false, quoted = false;
  const push = () => { if (cur || quoted) toks.push({ v: unquote(cur), q: quoted }); cur = ""; quoted = false; };
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ && c === "\\" && i + 1 < s.length) { cur += c + s[++i]; continue; }
    if (c === '"') { inQ = !inQ; quoted = true; cur += c; continue; }
    if (!inQ && (/\s/.test(c) || c === ",")) { push(); continue; }
    cur += c;
  }
  push();
  return toks;
}

// ---------- search expressions ----------
const FIELD_RE = /^([A-Za-z_][\w.:-]*)(!=|>=|<=|=|>|<)([\s\S]*)$/;

function makeTerm(raw) {
  if (raw.startsWith('"')) {
    const re = wildRe(unquote(raw), false);
    return (row) => re.test(rawText(row));
  }
  const m = raw.match(FIELD_RE);
  if (!m) {
    if (raw === "*") return () => true;
    const re = wildRe(raw, false);
    return (row) => re.test(rawText(row));
  }
  const [, field, op, rv] = m;
  if (rv === "") fail(`Missing value after "${field}${op}"`);
  const val = unquote(rv);
  if (op === "=" || op === "!=") {
    const re = wildRe(val, true);
    return (row) => {
      const v = getField(row, field);
      if (isMissing(v)) return false;
      return op === "=" ? val === "*" || re.test(String(v)) : !re.test(String(v));
    };
  }
  const n = toNum(val);
  if (Number.isNaN(n)) fail(`"${field}${op}${val}" needs a number after "${op}".`);
  const cmp = { ">": (a) => a > n, "<": (a) => a < n, ">=": (a) => a >= n, "<=": (a) => a <= n }[op];
  return (row) => { const v = toNum(getField(row, field)); return !Number.isNaN(v) && cmp(v); };
}

/** Recursive-descent parser: and := or*, or := not ("OR" not)*, not := "NOT" not | primary. */
function parseSearch(str) {
  const toks = lexSearch(str);
  let i = 0;
  const isKw = (k) => toks[i]?.t === "w" && toks[i].raw === k;
  const atEnd = () => i >= toks.length || toks[i].t === ")";
  function parseAnd() {
    const parts = [];
    while (!atEnd()) { if (isKw("AND")) { i++; continue; } parts.push(parseOr()); }
    return (row) => parts.every((p) => p(row));
  }
  function parseOr() {
    const parts = [parseNot()];
    while (isKw("OR")) {
      i++;
      if (atEnd()) fail('"OR" needs a search term on both sides, e.g. user=a OR user=b');
      parts.push(parseNot());
    }
    return parts.length === 1 ? parts[0] : (row) => parts.some((p) => p(row));
  }
  function parseNot() {
    if (!isKw("NOT")) return parsePrimary();
    i++;
    if (atEnd()) fail('"NOT" needs a search term after it, e.g. NOT action=allowed');
    const p = parseNot();
    return (row) => !p(row);
  }
  function parsePrimary() {
    const t = toks[i++];
    if (t.t === "(") {
      const p = parseAnd();
      if (toks[i]?.t !== ")") fail('Unbalanced parentheses: a "(" is missing its closing ")".');
      i++;
      return p;
    }
    if (t.raw === "OR" || t.raw === "AND") fail(`"${t.raw}" needs a search term on both sides, e.g. user=a ${t.raw} user=b`);
    return makeTerm(t.raw);
  }
  const pred = parseAnd();
  if (i < toks.length) fail('Unbalanced parentheses: found a ")" without a matching "(".');
  return pred;
}

// ---------- commands ----------
// State: { rows: [objects], cols: null for events | [column names] for a table }.

const AGGS = {
  count: (rows, f) => (f ? rows.filter((r) => !isMissing(getField(r, f))).length : rows.length),
  dc: (rows, f) => new Set(vals(rows, f).map(String)).size,
  values: (rows, f) => [...new Set(vals(rows, f).map(String))].sort(compareVals).join(", "),
  sum: (rows, f) => { const n = nums(rows, f); return n.length ? round2(n.reduce((a, b) => a + b, 0)) : ""; },
  avg: (rows, f) => { const n = nums(rows, f); return n.length ? round2(n.reduce((a, b) => a + b, 0) / n.length) : ""; },
  min: (rows, f) => { const v = vals(rows, f).sort(compareVals); return v.length ? v[0] : ""; },
  max: (rows, f) => { const v = vals(rows, f).sort(compareVals); return v.length ? v[v.length - 1] : ""; },
  earliest: (rows, f) => byTime(rows, f, 1),
  latest: (rows, f) => byTime(rows, f, -1),
};
AGGS.distinct_count = AGGS.dc;
const vals = (rows, f) => rows.map((r) => getField(r, f)).filter((v) => !isMissing(v));
const nums = (rows, f) => vals(rows, f).map(toNum).filter((n) => !Number.isNaN(n));
function byTime(rows, f, dir) {
  const have = rows.filter((r) => !isMissing(getField(r, f)));
  if (!have.length) return "";
  const sorted = have.map((r, i) => [r, i]).sort((a, b) => dir * ((timeOf(a[0]) - timeOf(b[0])) || (a[1] - b[1])));
  return getField(sorted[0][0], f);
}

function parseAggs(toks, cmd) {
  const aggs = [];
  for (let i = 0; i < toks.length; i++) {
    const m = toks[i].v.match(/^(\w+)(?:\((.*)\))?$/);
    if (!m) fail(`Can't understand "${toks[i].v}" in ${cmd}. Try count, dc(user) or avg(bytes).`);
    const fn = m[1].toLowerCase(), field = m[2]?.trim() || null;
    if (!AGGS[fn]) fail(`Unknown function "${m[1]}" in ${cmd}. Supported: count, dc, values, sum, avg, min, max, earliest, latest.`);
    if (fn !== "count" && !field) fail(`${fn}() needs a field inside the brackets, e.g. ${fn}(user)`);
    let name = field ? `${m[1]}(${field})` : m[1];
    if (toks[i + 1]?.v.toLowerCase() === "as") {
      if (!toks[i + 2]) fail(`Missing name after "as" in ${cmd}.`);
      name = toks[i + 2].v;
      i += 2;
    }
    aggs.push({ fn, field, name });
  }
  if (!aggs.length) fail(`${cmd} needs a function, e.g. "${cmd} count by host".`);
  return aggs;
}

/** Split tokens at "by": returns [before, byFields]. */
function splitBy(toks, cmd) {
  const at = toks.findIndex((t) => !t.q && t.v.toLowerCase() === "by");
  if (at < 0) return [toks, []];
  const by = toks.slice(at + 1).map((t) => t.v);
  if (!by.length) fail(`"by" needs a field name after it, e.g. ${cmd} count by user`);
  return [toks.slice(0, at), by];
}

/** Group rows by the by-fields, skipping rows missing any of them; groups ascending by their values. */
function groupRows(rows, by) {
  const groups = new Map();
  for (const r of rows) {
    const key = by.map((f) => getField(r, f));
    if (key.some(isMissing)) continue;
    const k = JSON.stringify(key.map(String));
    if (!groups.has(k)) groups.set(k, { key, rows: [] });
    groups.get(k).rows.push(r);
  }
  const list = [...groups.values()];
  list.sort((a, b) => { for (let i = 0; i < by.length; i++) { const c = compareVals(a.key[i], b.key[i]); if (c) return c; } return 0; });
  return list;
}

function stats(st, args) {
  const [aggToks, by] = splitBy(lexArgs(args), "stats");
  const aggs = parseAggs(aggToks, "stats");
  const groups = by.length ? groupRows(st.rows, by) : [{ key: [], rows: st.rows }];
  const rows = groups.map((g) => {
    const row = {};
    by.forEach((f, i) => { row[f] = g.key[i]; });
    for (const a of aggs) row[a.name] = AGGS[a.fn](g.rows, a.field);
    return row;
  });
  return { rows, cols: [...by, ...aggs.map((a) => a.name)] };
}

function topRare(st, args, cmd) {
  const [toks, by] = splitBy(lexArgs(args), cmd);
  let limit = 10;
  const fields = [];
  for (const t of toks) {
    const m = t.v.match(/^limit=(\d+)$/i);
    if (m) limit = Number(m[1]); else fields.push(t.v);
  }
  const f = fields[0];
  if (!f) fail(`${cmd} needs a field, e.g. "${cmd} src_ip".`);
  const groups = by.length ? groupRows(st.rows, by) : [{ key: [], rows: st.rows }];
  const rows = [];
  for (const g of groups) {
    const counts = new Map();
    for (const r of g.rows) {
      const v = getField(r, f);
      if (isMissing(v)) continue;
      const c = counts.get(String(v)) ?? { v, n: 0 };
      c.n++;
      counts.set(String(v), c);
    }
    const total = [...counts.values()].reduce((a, c) => a + c.n, 0);
    const list = [...counts.values()].sort((a, b) => (cmd === "top" ? b.n - a.n : a.n - b.n) || compareVals(a.v, b.v));
    for (const c of limit ? list.slice(0, limit) : list) {
      const row = {};
      by.forEach((b, i) => { row[b] = g.key[i]; });
      Object.assign(row, { [f]: c.v, count: c.n, percent: round2((c.n / total) * 100) });
      rows.push(row);
    }
  }
  return { rows, cols: [...by, f, "count", "percent"] };
}

function sortCmd(st, args) {
  const toks = lexArgs(args);
  let limit = 0;
  if (toks[0] && /^\d+$/.test(toks[0].v)) limit = Number(toks.shift().v);
  const keys = [];
  let pending = 1;
  for (const t of toks) {
    if (t.v === "-" || t.v === "+") { pending = t.v === "-" ? -1 : 1; continue; }
    const m = t.v.match(/^([-+]?)(.+)$/);
    keys.push({ f: m[2], dir: m[1] === "-" ? -1 : m[1] === "+" ? 1 : pending });
    pending = 1;
  }
  if (!keys.length) fail('sort needs a field, e.g. "sort -count" (the minus sorts biggest first).');
  const rows = [...st.rows].sort((a, b) => {
    for (const { f, dir } of keys) {
      const x = getField(a, f), y = getField(b, f);
      if (isMissing(x) || isMissing(y)) { if (isMissing(x) !== isMissing(y)) return isMissing(x) ? 1 : -1; continue; }
      const c = compareVals(x, y);
      if (c) return dir * c;
    }
    return 0;
  });
  return { ...st, rows: limit ? rows.slice(0, limit) : rows };
}

function countArg(args, cmd) {
  const a = args.trim();
  if (!a) return 10;
  if (!/^\d+$/.test(a)) fail(`${cmd} needs a whole number, e.g. "${cmd} 5".`);
  return Number(a);
}

/** Field names an event list or table actually has, in first-seen order. */
function knownFields(st) {
  if (st.cols) return st.cols;
  const seen = new Set();
  for (const r of st.rows) for (const k of Object.keys(r)) seen.add(k);
  return [...seen];
}

function tableCmd(st, args, cmd) {
  const toks = lexArgs(args);
  if (toks[0]?.v === "-" || toks[0]?.v.startsWith("-")) fail(`"${cmd} - field" (removing fields) isn't supported here. List the fields you want to keep instead, e.g. "table _time user action".`);
  if (!toks.length) fail(`${cmd} needs field names, e.g. "${cmd} _time host user".`);
  const known = knownFields(st);
  const cols = [];
  for (const { v } of toks) {
    const add = v.includes("*") ? known.filter((k) => wildRe(v, true).test(k)) : [v];
    for (const c of add) if (!cols.includes(c)) cols.push(c);
  }
  return { rows: st.rows.map((r) => Object.fromEntries(cols.map((c) => [c, getField(r, c)]))), cols };
}

function dedup(st, args) {
  const fields = lexArgs(args).map((t) => t.v);
  if (!fields.length) fail('dedup needs a field, e.g. "dedup user".');
  const seen = new Set();
  return { ...st, rows: st.rows.filter((r) => {
    const key = fields.map((f) => getField(r, f));
    if (key.some(isMissing)) return false;
    const k = JSON.stringify(key.map(String));
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  }) };
}

function where(st, args) {
  const like = args.match(/^\s*like\(\s*([\w.:-]+)\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)\s*$/i);
  if (like) {
    const body = unquote(like[2]).split("").map((ch) => (ch === "%" ? ".*" : ch === "_" ? "." : ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).join("");
    const re = new RegExp(`^${body}$`, "is");
    return { ...st, rows: st.rows.filter((r) => { const v = getField(r, like[1]); return !isMissing(v) && re.test(String(v)); }) };
  }
  const m = args.match(/^\s*([\w.:-]+)\s*(==|!=|>=|<=|=|>|<)\s*(.*?)\s*$/);
  if (!m) fail('where needs a comparison, e.g. where count > 5   or   where action="blocked"');
  const [, field, op, rv] = m;
  if (!rv) fail(`Missing value after "${field} ${op}" in where.`);
  // A quoted value is a string, a number is a number, anything else names another field (like Splunk).
  const quoted = /^"[\s\S]*"$/.test(rv);
  const rhs = (r) => (quoted ? unquote(rv) : !Number.isNaN(toNum(rv)) ? toNum(rv) : getField(r, rv) ?? rv);
  const test = (a, b) => {
    const numeric = !Number.isNaN(toNum(a)) && !Number.isNaN(toNum(b));
    const c = numeric ? toNum(a) - toNum(b) : String(a).toLowerCase().localeCompare(String(b).toLowerCase());
    return { "=": c === 0, "==": c === 0, "!=": c !== 0, ">": c > 0, "<": c < 0, ">=": c >= 0, "<=": c <= 0 }[op];
  };
  return { ...st, rows: st.rows.filter((r) => { const v = getField(r, field); return !isMissing(v) && test(v, rhs(r)); }) };
}

function rename(st, args) {
  const toks = lexArgs(args).map((t) => t.v);
  const pairs = [];
  for (let i = 0; i < toks.length; i += 3) {
    if (toks[i + 1]?.toLowerCase() !== "as" || !toks[i + 2]) fail('rename needs "old as new", e.g. rename src_ip as source');
    pairs.push([toks[i], toks[i + 2]]);
  }
  if (!pairs.length) fail('rename needs "old as new", e.g. rename src_ip as source');
  const rows = st.rows.map((r) => {
    const out = { ...r };
    for (const [from, to] of pairs) {
      const key = Object.keys(out).find((k) => k.toLowerCase() === from.toLowerCase());
      if (key === undefined) continue;
      const v = out[key];
      delete out[key];
      out[to] = v;
    }
    return out;
  });
  const cols = st.cols && st.cols.map((c) => pairs.find(([from]) => from.toLowerCase() === c.toLowerCase())?.[1] ?? c);
  return { rows, cols };
}

const SPAN_STEPS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800].map((s) => s * 1000);

function timechart(st, args) {
  let span = 0;
  const rest = [];
  for (const t of lexArgs(args)) {
    const m = t.v.match(/^span=(\d+)(s|sec|m|min|h|hr|d)$/i);
    if (m) span = Number(m[1]) * { s: 1, sec: 1, m: 60, min: 60, h: 3600, hr: 3600, d: 86400 }[m[2].toLowerCase()] * 1000;
    else if (/^span=/i.test(t.v)) fail(`Can't read "${t.v}". Use a span like span=30s, span=5m, span=1h or span=1d.`);
    else rest.push(t);
  }
  const [aggToks, by] = splitBy(rest, "timechart");
  if (aggToks.length && (aggToks.length !== 1 || aggToks[0].v.toLowerCase() !== "count")) fail('timechart here supports only "count", e.g. timechart span=5m count by action');
  if (by.length > 1) fail("timechart can split by one field only.");
  const rows = st.rows.filter((r) => Number.isFinite(timeOf(r)));
  if (!rows.length) return { rows: [], cols: ["_time", ...(by.length ? [] : ["count"])] };
  const times = rows.map(timeOf);
  const lo = Math.min(...times), hi = Math.max(...times);
  if (!span) span = SPAN_STEPS.find((s) => Math.floor(hi / s) - Math.floor(lo / s) + 1 <= 30) ?? SPAN_STEPS.at(-1);
  if (span <= 0) fail("timechart span must be greater than zero.");
  const start = Math.floor(lo / span) * span, n = Math.floor((hi - start) / span) + 1;
  if (n > 1000) fail("That span makes too many time buckets. Try a bigger span, e.g. span=1h.");
  let series = ["count"];
  let pick = () => "count"; // which column a row counts towards (null = skip)
  if (by.length) {
    const tally = new Map();
    for (const r of rows) { const v = getField(r, by[0]); if (!isMissing(v)) tally.set(String(v), (tally.get(String(v)) ?? 0) + 1); }
    const top = [...tally].sort((a, b) => b[1] - a[1] || compareVals(a[0], b[0])).slice(0, 10).map(([v]) => v).sort(compareVals);
    series = tally.size > 10 ? [...top, "OTHER"] : top;
    pick = (r) => { const v = getField(r, by[0]); return isMissing(v) ? null : top.includes(String(v)) ? String(v) : "OTHER"; };
  }
  const out = Array.from({ length: n }, (_, i) => Object.fromEntries([["_time", isoSec(start + i * span)], ...series.map((s) => [s, 0])]));
  rows.forEach((r, i) => { const s = pick(r); if (s !== null) out[Math.floor((times[i] - start) / span)][s]++; });
  return { rows: out, cols: ["_time", ...series] };
}

const COMMANDS = {
  search: (st, a) => (a.trim() ? { ...st, rows: st.rows.filter(parseSearch(a)) } : st),
  stats,
  top: (st, a) => topRare(st, a, "top"),
  rare: (st, a) => topRare(st, a, "rare"),
  sort: sortCmd,
  head: (st, a) => ({ ...st, rows: st.rows.slice(0, countArg(a, "head")) }),
  tail: (st, a) => { const n = countArg(a, "tail"); return { ...st, rows: n ? st.rows.slice(-n) : [] }; },
  table: (st, a) => tableCmd(st, a, "table"),
  fields: (st, a) => tableCmd(st, a, "fields"),
  dedup,
  where,
  rename,
  timechart,
};

// ---------- public API ----------
export function runQuery(events, query) {
  try {
    const list = Array.isArray(events) ? events : [];
    const segs = splitPipes(String(query ?? ""));
    let st = { rows: [...list].sort((a, b) => (timeOf(b) || 0) - (timeOf(a) || 0)), cols: null };
    segs.forEach((seg, idx) => {
      const s = seg.trim();
      if (idx === 0) { st = COMMANDS.search(st, s.replace(/^search(\s+|$)/i, "")); return; }
      if (!s) fail('Empty command after "|". Add a command such as stats, sort or head, or remove the extra "|".');
      const name = s.match(/^\S+/)[0];
      const cmd = COMMANDS[name.toLowerCase()];
      if (!/^\w+$/.test(name) || !cmd) fail(`Unknown command "${name}". Supported: ${SPL_COMMANDS.join(", ")}.`);
      st = cmd(st, s.slice(name.length));
    });
    if (st.cols) return { kind: "table", columns: st.cols, rows: st.rows.map((r) => st.cols.map((c) => { const v = getField(r, c); return isMissing(v) ? "" : v; })) };
    return { kind: "events", events: st.rows, fields: fieldSummary(st.rows) };
  } catch (e) {
    return { kind: "error", message: e instanceof SplError ? e.message : `Something went wrong running that search (${e.message}).` };
  }
}

/** Per-field counts for the "interesting fields" sidebar; host, sourcetype and index always come first. */
export function fieldSummary(events, max = 12) {
  const acc = new Map();
  for (const e of events ?? []) {
    for (const [k, v] of Object.entries(e)) {
      if (k === "_raw" || k === "_time" || isMissing(v)) continue;
      if (!acc.has(k)) acc.set(k, { count: 0, vals: new Map() });
      const s = acc.get(k);
      s.count++;
      s.vals.set(String(v), (s.vals.get(String(v)) ?? 0) + 1);
    }
  }
  const all = [...acc].map(([field, s]) => ({
    field, count: s.count, distinct: s.vals.size,
    top: [...s.vals].sort((a, b) => b[1] - a[1] || compareVals(a[0], b[0])).slice(0, 5).map(([value, count]) => ({ value, count })),
  }));
  all.sort((a, b) => b.count - a.count || a.field.localeCompare(b.field));
  const pinned = ["host", "sourcetype", "index"].map((f) => all.find((s) => s.field === f)).filter(Boolean);
  return [...pinned, ...all.filter((s) => !pinned.includes(s))].slice(0, Math.max(max, pinned.length));
}

/** Event counts over time in equal buckets (the bar chart above the results). */
export function histogram(events, buckets = 24) {
  const n = Math.max(1, Math.floor(buckets) || 24);
  const times = (events ?? []).map(timeOf).filter(Number.isFinite);
  const counts = new Array(n).fill(0);
  if (!times.length) return { start: 0, end: 0, span: 0, counts };
  const start = Math.min(...times);
  let end = Math.max(...times);
  if (end === start) end = start + 60000; // a single moment: show one minute
  const span = Math.ceil((end - start) / n);
  for (const t of times) counts[Math.min(n - 1, Math.floor((t - start) / span))]++;
  return { start, end, span, counts };
}
