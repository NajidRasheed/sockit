// C2 beacon detector: parse connection-style logs, group by (source, destination, port) and score how
// machine-regular the callbacks are. Pure logic, no DOM. The scoring idea (interval skew, MAD, connection
// coverage over time, data-size consistency) follows the approach popularised by RITA; the exact formula here is SOCkit's own.

import { findTimestamp } from "./timeline.js";

export const MAX_LINES = 200000;
export const DEFAULTS = { minEvents: 6, minSpan: 600, burst: 1, allowlist: "", dnsBase: true };

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
export const isIPv4 = (s) => IPV4.test(String(s ?? ""));
const isIP = (s) => isIPv4(s) || /^[0-9a-f:]+$/i.test(String(s ?? "")) && String(s).includes(":");

// ---------------------------------------------------------------- helpers

const norm = (k) => String(k).toLowerCase().replace(/[^a-z0-9]/g, "");
const NULLISH = new Set(["", "-", "(empty)", "null", "none", "n/a"]);
const clean = (v) => {
  if (v == null) return null;
  const s = String(v).trim();
  return NULLISH.has(s.toLowerCase()) ? null : s;
};
const num = (v) => {
  const s = clean(v);
  if (s == null || !/^-?\d+(\.\d+)?$/.test(s)) return null;
  return Number(s);
};

/** Parse a timestamp value: epoch seconds or ms (number or numeric string), or any text timeline.js understands. */
export function parseTime(v) {
  if (v == null) return null;
  if (typeof v === "number") return v > 1e11 ? v : v * 1000;
  const s = String(v).trim();
  if (!s) return null;
  if (/^\d{9,11}(\.\d+)?$/.test(s)) return Math.round(Number(s) * 1000);
  if (/^\d{12,14}$/.test(s)) return Number(s);
  const t = findTimestamp(s) ?? findTimestamp(`[${s}]`);
  return t ? t.ms : null;
}

/** Host part of a URL, "host:port" or bare host. Returns { host, port }. */
export function hostOf(value) {
  let s = clean(value);
  if (!s) return { host: null, port: null };
  let port = null;
  const url = s.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i);
  if (url) {
    const scheme = s.slice(0, s.indexOf(":")).toLowerCase();
    port = scheme === "https" ? 443 : scheme === "http" ? 80 : null;
    s = url[1];
  } else s = s.split(/[/?#]/)[0];
  s = s.replace(/^[^@]*@/, "");
  const bracket = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (bracket) return { host: bracket[1].toLowerCase(), port: bracket[2] ? Number(bracket[2]) : port };
  const hp = s.match(/^([^:]+):(\d{1,5})$/);
  if (hp) return { host: hp[1].toLowerCase().replace(/\.$/, ""), port: Number(hp[2]) };
  return { host: s.toLowerCase().replace(/\.$/, ""), port };
}

const TWO_LEVEL = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.in", "co.za", "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk", "co.kr"]);

/** "a8f3.t.data-sync.example" -> "data-sync.example" (keeps three labels for common two-level suffixes such as co.uk). */
export function baseDomain(name) {
  const n = String(name ?? "").toLowerCase().replace(/\.$/, "");
  if (!n || isIP(n)) return n;
  const labels = n.split(".");
  if (labels.length <= 2) return n;
  const keep = TWO_LEVEL.has(labels.slice(-2).join(".")) ? 3 : 2;
  return labels.slice(-keep).join(".");
}

// ---------------------------------------------------------------- field mapping (CSV and JSON share it)

const TIME_KEYS = ["timestamp", "ts", "time", "datetime", "date", "eventtime", "starttime", "receivedtime", "logtime", "generatedtime", "devicetime", "eventcreated", "start"];
const SRC_KEYS = ["sourceip", "srcip", "src", "source", "sourceaddress", "srcaddr", "sourceaddr", "clientip", "cip", "client", "clientaddress", "clientipaddress", "idorigh", "origh", "localip", "ipsrc", "sourcehost", "srchost"];
const DNS_KEYS = ["dnsquestionname", "query", "qname", "dnsquery", "questionname", "queryname"];
const HOST_KEYS = ["urldomain", "destinationdomain", "dsthost", "desthost", "destinationhost", "destinationhostname", "serverdomain", "servername", "tlsservername", "sni", "fqdn", "cshost", "requesthost", "httphost", "host", "domain", "dstdomain"];
const URL_KEYS = ["urlfull", "url", "uri", "requesturl", "requesturi", "urloriginal", "request"];
const DSTIP_KEYS = ["destinationip", "dstip", "dst", "dest", "destination", "destip", "destaddr", "dstaddr", "destinationaddress", "destaddress", "serverip", "remoteip", "remoteaddress", "idresph", "resph", "ipdst", "hostname"];
const PORT_KEYS = ["destinationport", "dstport", "destport", "dport", "dpt", "port", "serverport", "idrespp", "respp", "remoteport"];
const BYTE_KEYS = ["bytesout", "sentbytes", "bytessent", "sourcebytes", "origbytes", "csbytes", "requestbytes", "outbytes", "clientbytes", "bytes", "size", "totalbytes", "networkbytes", "bytesin", "receivedbytes", "scbytes", "respbytes", "destinationbytes", "responsebytes", "responsebodylen"];
const UA_KEYS = ["useragent", "csuseragent", "useragentoriginal", "httpuseragent", "ua"];

const pick = (row, keys) => {
  for (const k of keys) {
    const v = clean(row[k]);
    if (v != null) return { key: k, value: v };
  }
  return null;
};

/** Build a record from a row whose keys are already normalised (lowercase, alphanumerics only). */
export function recordFromRow(row) {
  const t = pick(row, TIME_KEYS);
  const ts = t ? parseTime(t.value) : null;
  const src = pick(row, SRC_KEYS);
  if (ts == null || !src) return null;
  let dst = null;
  let port = null;
  let kind = "conn";
  let name = null;
  const dns = pick(row, DNS_KEYS);
  if (dns) {
    name = hostOf(dns.value).host;
    dst = name;
    kind = "dns";
  } else {
    const hostField = pick(row, HOST_KEYS) ?? pick(row, URL_KEYS);
    if (hostField) {
      const hp = hostOf(hostField.value);
      dst = hp.host;
      port = hp.port;
      if (URL_KEYS.includes(hostField.key) || pick(row, UA_KEYS)) kind = "http";
    }
    if (!dst) {
      const ip = pick(row, DSTIP_KEYS);
      if (ip) {
        const hp = hostOf(ip.value);
        dst = hp.host;
        port = hp.port;
      }
    }
  }
  if (!dst) return null;
  const p = num(pick(row, PORT_KEYS)?.value);
  if (p != null) port = p;
  if (kind === "dns" && port == null) port = 53;
  const b = pick(row, BYTE_KEYS);
  const ua = pick(row, UA_KEYS);
  return { ts, src: hostOf(src.value).host, dst, port, bytes: b ? num(b.value) : null, kind, name: name ?? dst, ua: ua?.value ?? null };
}

// ---------------------------------------------------------------- format parsers

/** Split one CSV line (RFC 4180 quotes) on the given delimiter. */
export function splitCsv(line, delim = ",") {
  const out = [];
  let cur = "";
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; } else q = false;
      } else cur += c;
    } else if (c === '"' && cur === "") q = true;
    else if (c === delim) { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

function parseZeek(lines) {
  let sep = "\t";
  let fields = null;
  let path = "";
  const records = [];
  let unparsed = 0;
  for (const line of lines) {
    if (!line.trim()) continue;
    if (line.startsWith("#")) {
      const m = line.match(/^#separator\s+(.+)$/);
      if (m) sep = m[1].trim().replace(/\\x([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16)));
      else if (line.startsWith("#fields")) fields = line.split(/\s+/).slice(1);
      else if (line.startsWith("#path")) path = line.split(/\s+/)[1] ?? "";
      continue;
    }
    if (!fields) { unparsed++; continue; }
    let cols = line.split(sep);
    if (cols.length < fields.length && sep === "\t") cols = line.trim().split(/\s+/);
    const row = {};
    fields.forEach((f, i) => { row[f] = cols[i]; });
    const ts = num(row.ts);
    const src = clean(row["id.orig_h"]);
    let dst = clean(row["id.resp_h"]);
    let port = num(row["id.resp_p"]);
    let kind = "conn";
    let name = null;
    let bytes = num(row.orig_bytes);
    if (row.query !== undefined && (path === "dns" || !path)) {
      name = hostOf(row.query).host;
      if (name) { dst = name; kind = "dns"; }
      bytes = null;
    } else if (row.host !== undefined && (path === "http" || !path)) {
      const h = clean(row.host);
      if (h) dst = hostOf(h).host;
      kind = "http";
      bytes = num(row.response_body_len);
    }
    if (ts == null || !src || !dst) { unparsed++; continue; }
    records.push({ ts: Math.round(ts * 1000), src, dst, port, bytes, kind, name: name ?? dst, ua: clean(row.user_agent) });
  }
  return { format: `Zeek ${path || "TSV"}${path ? ".log" : ""}`, records, unparsed };
}

const SQUID = /^(\d{9,11}(?:\.\d+)?)\s+(-?\d+)\s+(\S+)\s+([A-Z_]+)\/(\d{3})\s+(\d+)\s+([A-Z_]+)\s+(\S+)/;
const isSquid = (line) => SQUID.test(line.trim());

function parseSquid(lines) {
  const records = [];
  let unparsed = 0;
  for (const line of lines) {
    if (!line.trim()) continue;
    const m = line.trim().match(SQUID);
    if (!m) { unparsed++; continue; }
    const method = m[7];
    const hp = hostOf(m[8]);
    if (!hp.host) { unparsed++; continue; }
    records.push({ ts: Math.round(Number(m[1]) * 1000), src: m[3], dst: hp.host, port: hp.port ?? (method === "CONNECT" ? 443 : 80), bytes: Number(m[6]), kind: "http", name: hp.host, ua: null });
  }
  return { format: "Squid access.log", records, unparsed };
}

function detectDelimiter(header) {
  const counts = [",", "\t", ";", "|"].map((d) => [d, header.split(d).length - 1]);
  counts.sort((a, b) => b[1] - a[1]);
  return counts[0][1] > 0 ? counts[0][0] : null;
}

function csvHeader(line) {
  const d = detectDelimiter(line);
  if (!d) return null;
  const cols = splitCsv(line, d).map(norm);
  const has = (keys) => cols.some((c) => keys.includes(c));
  if (has(TIME_KEYS) && has(SRC_KEYS) && (has(DNS_KEYS) || has(HOST_KEYS) || has(URL_KEYS) || has(DSTIP_KEYS))) return { d, cols };
  return null;
}

function parseCsv(lines, hdr) {
  const records = [];
  let unparsed = 0;
  for (const line of lines.slice(1)) {
    if (!line.trim()) continue;
    const cells = splitCsv(line, hdr.d);
    const row = {};
    hdr.cols.forEach((c, i) => { if (!(c in row) || clean(row[c]) == null) row[c] = cells[i]; });
    const r = recordFromRow(row);
    if (r) records.push(r); else unparsed++;
  }
  return { format: hdr.d === "\t" ? "TSV with header" : "CSV with header", records, unparsed };
}

/** Flatten nested JSON to { normalisedKey: scalar } ("source.ip" -> "sourceip"). */
export function flatten(obj, prefix = "", out = {}, depth = 0) {
  if (obj == null || typeof obj !== "object" || depth > 5) return out;
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix + k;
    if (v && typeof v === "object" && !Array.isArray(v)) flatten(v, `${key}.`, out, depth + 1);
    else {
      const nk = norm(key);
      if (!(nk in out)) out[nk] = Array.isArray(v) ? (v.length && typeof v[0] !== "object" ? v[0] : null) : v;
    }
  }
  return out;
}

function parseJson(text, lines) {
  let items = null;
  const t = text.trim();
  try {
    const v = JSON.parse(t);
    if (Array.isArray(v)) items = v;
    else if (v && typeof v === "object") {
      const arr = Object.values(v).find((x) => Array.isArray(x) && x.length && typeof x[0] === "object");
      items = arr ?? [v];
    }
  } catch {
    items = null;
  }
  let unparsed = 0;
  if (!items) {
    items = [];
    for (const line of lines) {
      const s = line.trim();
      if (!s) continue;
      try { items.push(JSON.parse(s)); } catch { unparsed++; }
    }
  }
  const records = [];
  for (const it of items.slice(0, MAX_LINES)) {
    const r = it && typeof it === "object" ? recordFromRow(flatten(it)) : null;
    if (r) records.push(r); else unparsed++;
  }
  return { format: "JSON", records, unparsed };
}

const HOST_RE = /(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23})(?::(\d{1,5}))?(?![\w-])/gi;
const IP_RE = /(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?:[:#](\d{1,5}))?(?![\w.])/g;
const FILE_EXT = new Set(["exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "log", "txt", "php", "html", "htm", "asp", "aspx", "jsp", "json", "xml", "zip", "gz", "tar", "rar", "doc", "docx", "xls", "xlsx", "pdf", "png", "jpg", "gif", "css", "conf", "ini", "py", "sh", "local", "lan", "internal", "arpa"]);

/** Fallback for free-form lines: first timestamp, then the first two IPs / host names in order (source, destination). */
export function parsePlainLine(line) {
  const t = findTimestamp(line);
  if (!t) return null;
  const rest = line.slice(0, t.index) + " ".repeat(t.text.length) + line.slice(t.index + t.text.length);
  // dnsmasq: "query[A] name from 10.0.0.5"; BIND: "client 10.0.0.5#5353 ... query: name IN A"
  const dm = rest.match(/query\[\w+\]\s+(\S+)\s+from\s+(\S+)/i);
  if (dm) return { ts: t.ms, src: dm[2], dst: hostOf(dm[1]).host, port: 53, bytes: null, kind: "dns", name: hostOf(dm[1]).host, ua: null };
  const bm = rest.match(/client\s+(?:@\S+\s+)?([\d.:a-f]+)#\d+.*?query:\s+(\S+)/i);
  if (bm) return { ts: t.ms, src: bm[1], dst: hostOf(bm[2]).host, port: 53, bytes: null, kind: "dns", name: hostOf(bm[2]).host, ua: null };
  const tokens = [];
  for (const m of rest.matchAll(IP_RE)) if (isIPv4(m[1])) tokens.push({ i: m.index, v: m[1], port: m[2] ? Number(m[2]) : null });
  for (const m of rest.matchAll(HOST_RE)) {
    const v = m[1].toLowerCase();
    if (/^[\d.]+$/.test(v) || FILE_EXT.has(v.split(".").pop())) continue;
    tokens.push({ i: m.index, v, port: m[2] ? Number(m[2]) : null });
  }
  tokens.sort((a, b) => a.i - b.i);
  if (tokens.length < 2) return null;
  const [s, d] = tokens;
  let port = d.port;
  const pm = rest.match(/\b(?:dpt|dport|dst_?port|destination_?port|destport)[=:]\s*(\d{1,5})\b/i);
  if (pm) port = Number(pm[1]);
  const bm2 = rest.match(/\b(?:bytes_?out|sent_?bytes|sentbyte|bytes)[=:]\s*(\d+)\b/i);
  return { ts: t.ms, src: s.v, dst: d.v, port, bytes: bm2 ? Number(bm2[1]) : null, kind: port === 53 ? "dns" : "conn", name: d.v, ua: null };
}

function parsePlain(lines) {
  const records = [];
  let unparsed = 0;
  for (const line of lines) {
    if (!line.trim()) continue;
    const r = parsePlainLine(line);
    if (r) records.push(r); else unparsed++;
  }
  return { format: "Plain text (timestamp + first two addresses)", records, unparsed };
}

/** Detect the format and parse. Returns { format, records, unparsed, total, truncated }. */
export function parseLog(text) {
  const src = String(text ?? "").replace(/^\uFEFF/, "");
  let lines = src.split(/\r?\n/);
  const truncated = lines.length > MAX_LINES;
  if (truncated) lines = lines.slice(0, MAX_LINES);
  const first = lines.find((l) => l.trim()) ?? "";
  const total = lines.filter((l) => l.trim()).length;
  let res;
  if (/^#(separator|fields|path)/.test(first.trim())) res = parseZeek(lines);
  else if (/^[[{]/.test(first.trim())) res = parseJson(truncated ? lines.join("\n") : src, lines);
  else if (isSquid(first)) res = parseSquid(lines);
  else {
    const hdr = csvHeader(first);
    res = hdr ? parseCsv(lines, hdr) : parsePlain(lines);
  }
  return { ...res, total, truncated };
}

// ---------------------------------------------------------------- allowlist

/** Parse allowlist text (one per line or comma separated): IPs, CIDR ranges, domains ("example.org" also covers subdomains, "*." optional). */
export function parseAllowlist(text) {
  const out = [];
  for (let raw of String(text ?? "").split(/[\s,;]+/)) {
    raw = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
    if (!raw || raw.startsWith("#")) continue;
    const cidr = raw.match(/^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/);
    if (cidr && isIPv4(cidr[1]) && +cidr[2] <= 32) {
      const bits = +cidr[2];
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      out.push({ type: "cidr", net: (ipToInt(cidr[1]) & mask) >>> 0, mask, text: raw });
    } else out.push({ type: "name", text: raw });
  }
  return out;
}

const ipToInt = (ip) => ip.split(".").reduce((a, o) => ((a << 8) + Number(o)) >>> 0, 0);

export function isAllowed(value, list) {
  const v = String(value ?? "").toLowerCase();
  if (!v) return false;
  for (const e of list) {
    if (e.type === "cidr") {
      if (isIPv4(v) && ((ipToInt(v) & e.mask) >>> 0) === e.net) return true;
    } else if (v === e.text || v.endsWith(`.${e.text}`)) return true;
  }
  return false;
}

// ---------------------------------------------------------------- statistics

const sortNum = (a) => [...a].sort((x, y) => x - y);
/** Quantile with linear interpolation on a sorted array. */
export function quantile(sorted, q) {
  if (!sorted.length) return NaN;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}
const mean = (a) => a.reduce((s, x) => s + x, 0) / a.length;
const stdev = (a, m = mean(a)) => Math.sqrt(a.reduce((s, x) => s + (x - m) ** 2, 0) / a.length);
const clamp01 = (x) => Math.max(0, Math.min(1, x));

/** Descriptive statistics for a list of intervals (seconds). */
export function intervalStats(intervals) {
  const s = sortNum(intervals);
  const n = s.length;
  const m = mean(s);
  const sd = stdev(s, m);
  const q1 = quantile(s, 0.25);
  const med = quantile(s, 0.5);
  const q3 = quantile(s, 0.75);
  const mad = quantile(sortNum(s.map((x) => Math.abs(x - med))), 0.5);
  const iqr = q3 - q1;
  const bowley = iqr > 0 ? (q1 + q3 - 2 * med) / iqr : 0;
  // Dominant interval: the densest window of width ±20% (at least ±1 s) found with two pointers.
  let best = { count: 0, lo: 0, hi: 0 };
  let j = 0;
  for (let i = 0; i < n; i++) {
    const width = Math.max(2, s[i] * 0.4);
    if (j < i) j = i;
    while (j + 1 < n && s[j + 1] - s[i] <= width) j++;
    if (j - i + 1 > best.count) best = { count: j - i + 1, lo: i, hi: j };
  }
  const inWin = s.slice(best.lo, best.hi + 1);
  const dominant = quantile(inWin, 0.5);
  const tol = Math.max(1, dominant * 0.2);
  const hits = s.filter((x) => Math.abs(x - dominant) <= tol).length;
  // Gap-tolerant view: intervals that are whole multiples of the dominant one (missed check-ins while a host was offline).
  const harmonic = dominant > 0 ? s.filter((x) => {
    const k = Math.round(x / dominant);
    return k >= 1 && Math.abs(x - k * dominant) <= Math.max(1, dominant * 0.2 * Math.sqrt(k));
  }).length : 0;
  // Jitter estimate: for a sleep with uniform ±j jitter, IQR / median = j. Use intervals within ±60% of the
  // dominant one so that gaps (missed check-ins) do not inflate it.
  const near = s.filter((x) => Math.abs(x - dominant) <= dominant * 0.6);
  const nmed = quantile(near, 0.5);
  const jitter = near.length >= 3 && nmed > 0 ? Math.min(1, (quantile(near, 0.75) - quantile(near, 0.25)) / nmed) : 0;
  return {
    n, min: s[0], max: s[n - 1], mean: m, median: med, stdev: sd, mad, q1, q3, iqr, bowley,
    cv: m > 0 ? sd / m : 0, dominant, dominantShare: n ? hits / n : 0, hits, harmonicShare: n ? harmonic / n : 0, jitter,
  };
}

/**
 * Score a series of event times (ms, sorted). opts.bytes: per-event byte counts (optional).
 * Returns { score 0-100, components: [{ id, label, value 0-1, weight, detail }], stats, bytes }.
 */
export function scoreSeries(times, bytes = null) {
  const intervals = [];
  for (let i = 1; i < times.length; i++) intervals.push((times[i] - times[i - 1]) / 1000);
  const st = intervalStats(intervals);
  const span = (times[times.length - 1] - times[0]) / 1000;
  const comps = [];
  const skew = st.iqr > 0 ? 1 - Math.min(1, Math.abs(st.bowley)) : 1;
  comps.push({ id: "skew", label: "Interval symmetry", value: skew, weight: 0.2, detail: `Bowley skew ${st.bowley.toFixed(2)} (0 = intervals spread evenly around the median, as with sleep + random jitter)` });
  const madRatio = st.median > 0 ? st.mad / st.median : 1;
  const disp = 1 - Math.min(1, 2 * madRatio);
  comps.push({ id: "mad", label: "Interval spread (MAD)", value: disp, weight: 0.3, detail: `MAD ${fmtDuration(st.mad)} is ${(madRatio * 100).toFixed(0)}% of the median ${fmtDuration(st.median)} (robust to gaps)` });
  comps.push({ id: "mode", label: "Dominant interval", value: st.dominantShare, weight: 0.2, detail: `${(st.dominantShare * 100).toFixed(0)}% of intervals within ±20% of ${fmtDuration(st.dominant)}` });
  const coverage = span > 0 ? clamp01(((st.harmonicShare * st.n) * st.dominant) / span) : 0;
  comps.push({ id: "coverage", label: "Check-ins over time", value: coverage, weight: 0.15, detail: `regular check-ins explain ${(coverage * 100).toFixed(0)}% of the ${fmtDuration(span)} span` });
  let b = null;
  const bv = (bytes ?? []).filter((x) => x != null && Number.isFinite(x));
  if (bv.length >= Math.max(3, times.length * 0.5)) {
    const bm = mean(bv);
    const bsd = stdev(bv, bm);
    const bs = sortNum(bv);
    b = { mean: bm, median: quantile(bs, 0.5), cv: bm > 0 ? bsd / bm : 0 };
    comps.push({ id: "bytes", label: "Data size consistency", value: bm > 0 ? 1 - Math.min(1, b.cv) : 1, weight: 0.15, detail: `bytes coefficient of variation ${b.cv.toFixed(2)} (0 = every request the same size)` });
  }
  const wsum = comps.reduce((s, c) => s + c.weight, 0);
  let raw = comps.reduce((s, c) => s + c.value * c.weight, 0) / wsum;
  // Few intervals give little evidence: scale down below ~20 intervals.
  const confidence = Math.min(1, 0.5 + st.n / 40);
  raw *= confidence;
  return { score: Math.round(raw * 100), components: comps, confidence, stats: st, bytes: b, span };
}

// ---------------------------------------------------------------- formatting

/** 60 -> "60 s", 300 -> "5 min", 5400 -> "1.5 h", 0.25 -> "0.25 s". */
export function fmtDuration(sec) {
  if (sec == null || !Number.isFinite(sec)) return "–";
  const r = (x) => String(Number(x.toFixed(x < 10 ? 1 : 0)));
  if (sec < 1) return `${Number(sec.toFixed(2))} s`;
  if (sec < 120) return `${r(sec)} s`;
  if (sec < 7200) return `${r(sec / 60)} min`;
  if (sec < 172800) return `${r(sec / 3600)} h`;
  return `${r(sec / 86400)} d`;
}

/** Interval histogram: bins from the minimum to the 95th percentile, plus an overflow bin for gaps. */
export function histogram(intervals, bins = 16) {
  if (!intervals.length) return [];
  const s = sortNum(intervals);
  const lo = s[0];
  let hi = quantile(s, 0.95);
  if (hi <= lo) hi = lo + Math.max(1, lo * 0.1);
  const w = (hi - lo) / bins;
  const out = Array.from({ length: bins }, (_, i) => ({ from: lo + i * w, to: lo + (i + 1) * w, count: 0 }));
  const over = { from: hi, to: s[s.length - 1], count: 0, overflow: true };
  for (const x of s) {
    if (x > hi) over.count++;
    else out[Math.min(bins - 1, Math.floor((x - lo) / w))].count++;
  }
  if (over.count) out.push(over);
  return out;
}

export function verdict(score) {
  if (score >= 80) return { label: "Likely beacon", severity: "high" };
  if (score >= 60) return { label: "Possible beacon", severity: "medium" };
  if (score >= 40) return { label: "Some regularity", severity: "low" };
  return { label: "Irregular", severity: "neutral" };
}

const ROUTINE = /(update|ntp|time|telemetry|metrics|heartbeat|health|licens|antivirus|defender|crl|ocsp)/i;
const ROUTINE_PORTS = new Set([123]);

// ---------------------------------------------------------------- analysis

/**
 * Analyse text (or an already parsed { records }) for beacons.
 * opts: { minEvents = 6, minSpan = 600 (seconds), burst = 1 (seconds; events closer than this count as one check-in), allowlist (text), dnsBase = true }.
 */
export function analyzeBeacons(input, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const parsed = typeof input === "string" ? parseLog(input) : input;
  const allow = parseAllowlist(o.allowlist);
  const groups = new Map();
  let allowlisted = 0;
  for (const r of parsed.records) {
    if (allow.length && (isAllowed(r.dst, allow) || isAllowed(r.name, allow) || isAllowed(r.src, allow))) { allowlisted++; continue; }
    const dst = r.kind === "dns" && o.dnsBase ? baseDomain(r.dst) : r.dst;
    const key = `${r.src}\u0000${dst}\u0000${r.port ?? ""}`;
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { src: r.src, dst, port: r.port, kind: r.kind, events: [], names: new Set() }));
    g.events.push(r);
    if (r.kind === "dns") g.names.add(r.name);
  }
  const minEvents = Math.max(3, Number(o.minEvents) || DEFAULTS.minEvents);
  const minSpan = Math.max(0, Number(o.minSpan) || 0);
  const burstMs = Math.max(0, Number(o.burst ?? 1)) * 1000;
  const results = [];
  let tooFew = 0;
  for (const g of groups.values()) {
    g.events.sort((a, b) => a.ts - b.ts);
    // Collapse bursts (several requests within `burst` seconds) into one check-in.
    const times = [];
    const bytes = [];
    for (const e of g.events) {
      if (times.length && e.ts - times[times.length - 1] < burstMs) {
        if (e.bytes != null) bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) + e.bytes;
        continue;
      }
      times.push(e.ts);
      bytes.push(e.bytes);
    }
    const span = times.length ? (times[times.length - 1] - times[0]) / 1000 : 0;
    if (times.length < minEvents || span < minSpan || span <= 0) { tooFew++; continue; }
    const sc = scoreSeries(times, bytes);
    const v = verdict(sc.score);
    const st = sc.stats;
    const notes = [];
    const jitterPct = Math.round(st.jitter * 100);
    const sleep = `${fmtDuration(st.dominant)}${jitterPct >= 2 ? ` ±${jitterPct}%` : ""}`;
    if (sc.score >= 60) notes.push(`Looks like a fixed sleep of about ${sleep}${jitterPct >= 2 ? " jitter" : ""}.`);
    if (st.harmonicShare - st.dominantShare >= 0.05) notes.push(`${Math.round((st.harmonicShare - st.dominantShare) * 100)}% of intervals are whole multiples of the sleep: missed check-ins (host asleep or offline).`);
    if (g.kind === "dns" && g.names.size >= Math.max(5, g.events.length * 0.5)) notes.push(`${g.names.size} different names under ${g.dst}: unique subdomains on a timer can mean DNS tunnelling or data encoded in queries.`);
    if (ROUTINE.test(g.dst) || ROUTINE_PORTS.has(g.port)) notes.push("Name or port looks like routine software traffic (updates, time sync, telemetry). Attackers pick such names too, so confirm who owns it before allowlisting.");
    results.push({
      src: g.src, dst: g.dst, port: g.port, kind: g.kind,
      connections: g.events.length, checkins: times.length,
      first: times[0], last: times[times.length - 1], span: sc.span,
      score: sc.score, verdict: v.label, severity: v.severity, components: sc.components, confidence: sc.confidence,
      stats: st, bytes: sc.bytes, jitterPct, sleep, notes,
      uniqueNames: g.kind === "dns" ? g.names.size : null,
      sampleNames: g.kind === "dns" ? [...g.names].slice(0, 5) : [],
      times, histogram: histogram(times.slice(1).map((t, i) => (t - times[i]) / 1000)),
    });
  }
  results.sort((a, b) => b.score - a.score || b.checkins - a.checkins);
  return {
    format: parsed.format, total: parsed.total ?? parsed.records.length, parsed: parsed.records.length, unparsed: parsed.unparsed ?? 0,
    truncated: !!parsed.truncated, allowlisted, pairs: groups.size, tooFew, results, findings: buildFindings(results),
    options: { minEvents, minSpan, burst: burstMs / 1000 },
  };
}

function attackFor(r) {
  if (r.kind === "dns" || r.port === 53) return "T1071.004";
  if (r.kind === "http" || [80, 443, 8080, 8443].includes(r.port)) return "T1071.001";
  return "T1071";
}

function buildFindings(results) {
  const out = [];
  for (const r of results.filter((x) => x.score >= 60).slice(0, 10)) {
    const where = `${r.src} → ${r.dst}${r.port != null ? `:${r.port}` : ""}`;
    out.push({
      severity: r.severity,
      title: `${r.verdict} (${r.score}/100): ${where} every ~${r.sleep}`,
      detail: `${r.checkins} check-ins over ${fmtDuration(r.span)}. ${r.notes.join(" ")}`.trim(),
      attack: attackFor(r),
    });
    if (r.kind === "dns" && r.uniqueNames >= Math.max(5, r.connections * 0.5)) {
      out.push({ severity: r.severity === "high" ? "high" : "medium", title: `Unique subdomains on a timer under ${r.dst} (${r.uniqueNames} names)`, detail: "Check query lengths and record types (TXT, NULL) for encoded data.", attack: "T1572" });
    }
  }
  if (!out.length && results.length) out.push({ severity: "info", title: "No pair scored 60 or more", detail: "Nothing here looks machine-regular. Try a lower minimum event count or a longer log window." });
  return out;
}

const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
const iso = (ms) => (ms == null ? "" : new Date(ms).toISOString());

/** CSV of all scored pairs. */
export function resultsCsv(res) {
  const head = ["score", "verdict", "src", "dst", "port", "kind", "connections", "checkins", "median_interval_s", "dominant_interval_s", "mean_interval_s", "stdev_s", "mad_s", "cv", "bowley_skew", "jitter_pct", "dominant_share", "span_s", "bytes_mean", "bytes_cv", "unique_names", "first", "last", "notes"];
  const rows = res.results.map((r) => [
    r.score, r.verdict, r.src, r.dst, r.port ?? "", r.kind, r.connections, r.checkins,
    r.stats.median.toFixed(3), r.stats.dominant.toFixed(3), r.stats.mean.toFixed(3), r.stats.stdev.toFixed(3), r.stats.mad.toFixed(3),
    r.stats.cv.toFixed(3), r.stats.bowley.toFixed(3), r.jitterPct, r.stats.dominantShare.toFixed(3), r.span.toFixed(0),
    r.bytes ? r.bytes.mean.toFixed(1) : "", r.bytes ? r.bytes.cv.toFixed(3) : "", r.uniqueNames ?? "", iso(r.first), iso(r.last), r.notes.join(" "),
  ].map(q).join(","));
  return [head.join(","), ...rows].join("\n");
}

/** Plain-text report of the top results. */
export function reportText(res, top = 15) {
  const lines = [
    `C2 beacon analysis (${res.format}): ${res.parsed} events parsed, ${res.pairs} source/destination pairs, ${res.results.length} scored.`,
    `Settings: min ${res.options.minEvents} check-ins, min span ${fmtDuration(res.options.minSpan)}.${res.allowlisted ? ` ${res.allowlisted} allowlisted events ignored.` : ""}`,
    "",
  ];
  for (const r of res.results.slice(0, top)) {
    lines.push(`[${r.score}] ${r.verdict}: ${r.src} -> ${r.dst}${r.port != null ? `:${r.port}` : ""}  check-ins=${r.checkins} median=${fmtDuration(r.stats.median)} sleep≈${r.sleep} span=${fmtDuration(r.span)}${r.bytes ? ` bytesCV=${r.bytes.cv.toFixed(2)}` : ""}`);
    for (const n of r.notes) lines.push(`      ${n}`);
  }
  if (!res.results.length) lines.push("No pair had enough events to score.");
  lines.push("", "Regular is not the same as malicious: updates, NTP, telemetry and AV check-ins beacon too. Review each destination.");
  return lines.join("\n");
}
