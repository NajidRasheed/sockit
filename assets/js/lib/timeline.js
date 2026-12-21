// Timeline builder: find the first timestamp in each log line, normalise it to UTC and sort.

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const MON = "(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)";

/** UTC offsets from -12:00 to +14:00, including the half and quarter hours in common use. */
export const OFFSETS = [
  "-12:00", "-11:00", "-10:00", "-09:30", "-09:00", "-08:00", "-07:00", "-06:00", "-05:00", "-04:00", "-03:30", "-03:00", "-02:00", "-01:00",
  "+00:00", "+01:00", "+02:00", "+03:00", "+03:30", "+04:00", "+04:30", "+05:00", "+05:30", "+05:45", "+06:00", "+06:30", "+07:00", "+08:00",
  "+09:00", "+09:30", "+10:00", "+10:30", "+11:00", "+12:00", "+12:45", "+13:00", "+14:00",
];

/** "+03:00", "+0300", "Z", "UTC" or a number of minutes -> minutes east of UTC. */
export function parseOffset(value) {
  if (typeof value === "number") return value;
  const v = String(value ?? "").trim();
  if (!v || /^(z|utc|gmt)$/i.test(v)) return 0;
  const m = v.match(/^([+-])(\d{2}):?(\d{2})$/);
  if (!m) return 0;
  return (m[1] === "-" ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3]));
}

const frac = (s) => (s ? Number(s.slice(0, 3).padEnd(3, "0")) : 0);

/** Build a UTC epoch-ms from wall-clock parts in a zone given in minutes east of UTC. Returns null if invalid. */
function toMs(y, mo, d, hh, mi, ss, ms, offsetMin) {
  const t = Date.UTC(y, mo, d, hh, mi, ss, ms);
  const dt = new Date(t);
  if (mo < 0 || mo > 11 || hh > 23 || mi > 59 || ss > 60 || dt.getUTCDate() !== d || dt.getUTCMonth() !== mo) return null;
  return t - offsetMin * 60000;
}

// Each matcher: a global regex and a function from the match to epoch ms (or null).
const MATCHERS = [
  {
    format: "Apache",
    re: new RegExp(`\\[(\\d{2})\\/${MON}\\/(\\d{4}):(\\d{2}):(\\d{2}):(\\d{2})(?:\\.(\\d+))?\\s*([+-]\\d{2}:?\\d{2})?\\]`, "gi"),
    parse: (m, o) => toMs(+m[3], MONTHS[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6], frac(m[7]), m[8] ? parseOffset(m[8]) : o.offset),
  },
  {
    format: "ISO 8601",
    re: /(?<!\d)(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?(?:\s?(Z|UTC|GMT|[+-]\d{2}:?\d{2})(?![\d:]))?/gi,
    parse: (m, o) => toMs(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0), frac(m[7]), m[8] ? parseOffset(m[8]) : o.offset),
  },
  {
    format: "Slash date",
    re: /(?<![\d/])(\d{1,2})\/(\d{1,2})\/(\d{4}),?[ T]+(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(?:\s*([AaPp][Mm])\b)?/g,
    parse: (m, o) => {
      let [mo, d] = o.slashOrder === "DMY" ? [+m[2], +m[1]] : [+m[1], +m[2]];
      let hh = +m[4];
      if (m[8]) {
        if (hh < 1 || hh > 12) return null;
        hh = (hh % 12) + (/p/i.test(m[8]) ? 12 : 0);
      }
      return toMs(+m[3], mo - 1, d, hh, +m[5], +(m[6] ?? 0), frac(m[7]), o.offset);
    },
  },
  {
    format: "Syslog",
    re: new RegExp(`\\b${MON}\\s+(\\d{1,2})\\s+(\\d{2}):(\\d{2}):(\\d{2})(?:\\.(\\d{1,9}))?(?!\\d)`, "gi"),
    parse: (m, o) => toMs(o.syslogYear, MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5], frac(m[6]), o.offset),
  },
];

// Epoch values are only trusted between 2000-01-01 and 2100-01-01, and only when nothing else matched.
const EPOCH = /(?<![\w.])(\d{13}|\d{10})(?:\.(\d{1,6}))?(?![\w])/g;
const EPOCH_MIN = 946684800000;
const EPOCH_MAX = 4102444800000;

function normalise(options = {}) {
  return {
    offset: parseOffset(options.offset ?? 0),
    slashOrder: options.slashOrder === "DMY" ? "DMY" : "MDY",
    syslogYear: Number(options.syslogYear) || new Date().getUTCFullYear(),
  };
}

/**
 * Find the first timestamp in a line.
 * options: { offset: "+03:00" (zone for timestamps without one), slashOrder: "MDY" | "DMY", syslogYear }.
 * Returns { ms, iso, text, index, format } or null.
 */
export function findTimestamp(line, options = {}) {
  return findWith(line, normalise(options));
}

function findWith(line, o) {
  let best = null;
  for (const { format, re, parse } of MATCHERS) {
    re.lastIndex = 0;
    for (const m of String(line).matchAll(re)) {
      if (best && m.index >= best.index) break;
      const ms = parse(m, o);
      if (ms == null || Number.isNaN(ms)) continue;
      best = { ms, text: m[0], index: m.index, format };
      break;
    }
  }
  if (!best) {
    for (const m of String(line).matchAll(EPOCH)) {
      let ms = m[1].length === 13 ? Number(m[1]) : Number(m[1]) * 1000 + (m[2] ? frac(m[2]) : 0);
      if (ms < EPOCH_MIN || ms > EPOCH_MAX) continue;
      best = { ms, text: m[0], index: m.index, format: m[1].length === 13 ? "Epoch ms" : "Epoch s" };
      break;
    }
  }
  return best && { ...best, iso: new Date(best.ms).toISOString() };
}

/** 252000 -> "+4m 12s"; 0 -> "+0s"; 1500 -> "+1.5s"; 90061000 -> "+1d 1h 1m 1s". */
export function formatDelta(ms) {
  if (ms == null) return "";
  const sign = ms < 0 ? "-" : "+";
  let rest = Math.abs(ms);
  const d = Math.floor(rest / 86400000); rest -= d * 86400000;
  const h = Math.floor(rest / 3600000); rest -= h * 3600000;
  const m = Math.floor(rest / 60000); rest -= m * 60000;
  const s = rest / 1000;
  const parts = [];
  if (d) parts.push(`${d}d`);
  if (d || h) parts.push(`${h}h`);
  if (d || h || m) parts.push(`${m}m`);
  parts.push(`${Number.isInteger(s) ? s : Number(s.toFixed(3))}s`);
  return sign + parts.join(" ");
}

// Optional "label | original line" prefix. Labels have no spaces or colons, so "CEF:0|..." is not mistaken for one.
const LABEL = /^\s*([A-Za-z0-9_.\-]{1,40})\s*\|\s?(.*)$/;

/**
 * Build a timeline from pasted text. options as for findTimestamp, plus labels (default true).
 * Returns { events: [{ ms, iso, delta, deltaText, source, line, lineNo, format }], unparsed: [{ source, line, lineNo }] }.
 */
export function buildTimeline(text, options = {}) {
  const o = normalise(options);
  const events = [];
  const unparsed = [];
  String(text ?? "").split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim()) return;
    let source = "";
    let line = raw;
    const lm = options.labels === false ? null : raw.match(LABEL);
    if (lm) [, source, line] = lm;
    const ts = findWith(line, o);
    if (ts) events.push({ ms: ts.ms, iso: ts.iso, format: ts.format, source, line, lineNo: i + 1 });
    else unparsed.push({ source, line, lineNo: i + 1 });
  });
  events.sort((a, b) => a.ms - b.ms || a.lineNo - b.lineNo);
  events.forEach((e, i) => {
    e.delta = i ? e.ms - events[i - 1].ms : null;
    e.deltaText = formatDelta(e.delta);
  });
  return { events, unparsed };
}

const csvCell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;

export function timelineCsv({ events, unparsed }) {
  const rows = [["utc_time", "delta", "source", "line_no", "line"]];
  for (const e of events) rows.push([e.iso, e.deltaText, e.source, e.lineNo, e.line]);
  for (const u of unparsed) rows.push(["", "", u.source, u.lineNo, u.line]);
  return rows.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}

export function timelineText({ events, unparsed }) {
  const out = events.map((e) => [e.iso, e.deltaText.padEnd(12), e.source ? `[${e.source}]` : "", e.line].filter(Boolean).join("  "));
  if (unparsed.length) out.push("", "# No timestamp found", ...unparsed.map((u) => (u.source ? `[${u.source}] ${u.line}` : u.line)));
  return out.join("\n") + "\n";
}
