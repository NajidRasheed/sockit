// Convert the timestamp formats that show up in logs and forensic artefacts.

const EPOCH_1601_MS = Date.UTC(1601, 0, 1); // Windows FILETIME / WebKit epoch
const EPOCH_2001_MS = Date.UTC(2001, 0, 1); // Apple Cocoa / Mac absolute time
const MIN_MS = Date.UTC(1990, 0, 1);
const MAX_MS = Date.UTC(2100, 0, 1);

const plausible = (ms) => Number.isFinite(ms) && ms >= MIN_MS && ms < MAX_MS;

/**
 * Interpret a value as every plausible timestamp format.
 * Returns [{ format, date }] (several entries when a number is ambiguous).
 */
export function interpretTimestamp(input) {
  const text = String(input).trim();
  const out = [];
  if (!text) return out;

  if (/^0x[0-9a-f]{1,16}$/i.test(text) || /^[0-9a-f]{8}:[0-9a-f]{8}$/i.test(text)) {
    // hex FILETIME, e.g. 0x01DB2E... or "01DB2E3A:4B5C6D7E" (high:low)
    const big = text.includes(":") ? BigInt("0x" + text.replace(":", "")) : BigInt(text);
    const ms = Number(big / 10000n) + EPOCH_1601_MS;
    if (plausible(ms)) out.push({ format: "Windows FILETIME (hex)", date: new Date(ms) });
    return out;
  }

  if (/^\d+(\.\d+)?$/.test(text)) {
    const n = Number(text);
    const digits = text.split(".")[0].length;
    const candidates = [
      ["Unix epoch (seconds)", n * 1000],
      ["Unix epoch (milliseconds)", n],
      ["Unix epoch (microseconds)", n / 1000],
      ["Unix epoch (nanoseconds)", n / 1e6],
      ["Windows FILETIME / LDAP (100 ns since 1601)", n / 10000 + EPOCH_1601_MS],
      ["Chrome / WebKit (µs since 1601)", n / 1000 + EPOCH_1601_MS],
      ["Apple Cocoa (seconds since 2001)", n * 1000 + EPOCH_2001_MS],
    ];
    for (const [format, ms] of candidates) {
      // Cocoa seconds overlap Unix seconds; only offer it when Unix seconds would be implausible.
      if (format.startsWith("Apple") && (digits < 9 || plausible(n * 1000))) continue;
      if (plausible(ms)) out.push({ format, date: new Date(Math.floor(ms)) });
    }
    return out;
  }

  const ms = Date.parse(text.replace(/^(\d{4}-\d{2}-\d{2}) (\d)/, "$1T$2"));
  if (!Number.isNaN(ms)) out.push({ format: "Date string", date: new Date(ms) });
  return out;
}

/** The same instant in every format. */
export function formatAll(date) {
  const ms = date.getTime();
  const filetime = BigInt(ms - EPOCH_1601_MS) * 10000n;
  return [
    ["ISO 8601 (UTC)", date.toISOString()],
    ["RFC 2822", date.toUTCString()],
    ["Local time", date.toLocaleString(undefined, { dateStyle: "full", timeStyle: "long" })],
    ["Unix seconds", String(Math.floor(ms / 1000))],
    ["Unix milliseconds", String(ms)],
    ["Windows FILETIME / LDAP", filetime.toString()],
    ["FILETIME (hex)", "0x" + filetime.toString(16).toUpperCase().padStart(16, "0")],
    ["Chrome / WebKit", String((ms - EPOCH_1601_MS) * 1000)],
    ["Relative", relative(ms)],
  ];
}

export function relative(ms, now = Date.now()) {
  const diff = Math.round((ms - now) / 1000);
  const abs = Math.abs(diff);
  const units = [["year", 31536000], ["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];
  const [unit, size] = units.find(([, s]) => abs >= s) ?? ["second", 1];
  const n = Math.floor(abs / size);
  if (n === 0) return "now";
  return diff < 0 ? `${n} ${unit}${n > 1 ? "s" : ""} ago` : `in ${n} ${unit}${n > 1 ? "s" : ""}`;
}
