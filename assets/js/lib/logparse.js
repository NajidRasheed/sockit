// Turn one log event (JSON, Windows Event XML, CEF, or key=value / syslog) into a flat field list.

function flatten(obj, prefix = "", out = []) {
  if (obj !== null && typeof obj === "object") {
    const entries = Array.isArray(obj) ? obj.map((v, i) => [String(i), v]) : Object.entries(obj);
    if (!entries.length) out.push([prefix, Array.isArray(obj) ? "[]" : "{}"]);
    for (const [k, v] of entries) flatten(v, prefix ? `${prefix}.${k}` : k, out);
  } else {
    out.push([prefix, obj === null ? "null" : String(obj)]);
  }
  return out;
}

const decodeXml = (s) =>
  s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_m, n) => String.fromCharCode(Number(n))).replace(/&amp;/g, "&");

function parseWindowsXml(text) {
  const fields = [];
  const system = text.match(/<System>([\s\S]*?)<\/System>/i)?.[1] ?? "";
  for (const m of system.matchAll(/<(\w+)((?:\s+\w+=(?:"[^"]*"|'[^']*'))*)\s*(?:\/>|>([^<]*)<\/\1>)/g)) {
    const [, tag, attrs, value] = m;
    if (value !== undefined && value.trim()) fields.push([tag, decodeXml(value.trim())]);
    for (const a of attrs.matchAll(/(\w+)=(?:"([^"]*)"|'([^']*)')/g)) fields.push([`${tag}.${a[1]}`, decodeXml(a[2] ?? a[3])]);
  }
  for (const m of text.matchAll(/<Data\s+Name=(?:"([^"]+)"|'([^']+)')\s*(?:\/>|>([\s\S]*?)<\/Data>)/gi)) {
    fields.push([m[1] ?? m[2], decodeXml(m[3] ?? "")]);
  }
  return fields;
}

const CEF_HEADER = ["Version", "DeviceVendor", "DeviceProduct", "DeviceVersion", "SignatureID", "Name", "Severity"];

function parseCef(text) {
  const start = text.indexOf("CEF:");
  const body = text.slice(start + 4);
  const parts = [];
  let cur = "";
  let i = 0;
  // Header fields are separated by unescaped "|" (escaped as "\|").
  for (; i < body.length && parts.length < 7; i++) {
    if (body[i] === "\\" && (body[i + 1] === "|" || body[i + 1] === "\\")) { cur += body[++i]; continue; }
    if (body[i] === "|") { parts.push(cur); cur = ""; continue; }
    cur += body[i];
  }
  const fields = parts.map((v, n) => [CEF_HEADER[n], v]);
  if (start > 0) fields.unshift(["SyslogHeader", text.slice(0, start).trim()]);
  // Extension: key=value pairs; a value runs until the next " key=".
  const ext = body.slice(i);
  const keyRe = /(?:^|\s)([\w.\-[\]]+)=/g;
  const keys = [...ext.matchAll(keyRe)];
  keys.forEach((m, n) => {
    const valueStart = m.index + m[0].length;
    const valueEnd = n + 1 < keys.length ? keys[n + 1].index : ext.length;
    const value = ext.slice(valueStart, valueEnd).trim().replace(/\\=/g, "=").replace(/\\n/g, "\n").replace(/\\\\/g, "\\");
    fields.push([m[1], value]);
  });
  return fields;
}

function parseKeyValue(text) {
  const fields = [];
  // Use "=" as the separator when present, so "traffic: action=deny" is not read as key "traffic".
  const sep = text.includes("=") ? "=" : ":";
  const re = new RegExp(String.raw`([\w.\-@/]+)\s*${sep}\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+?))(?=[,;]?\s+[\w.\-@/]+\s*${sep}|[,;]?\s*$)`, "g");
  let firstKey = Infinity;
  for (const m of text.matchAll(re)) {
    firstKey = Math.min(firstKey, m.index);
    fields.push([m[1], m[2] !== undefined ? m[2].replace(/\\(.)/g, "$1") : m[3] ?? m[4] ?? ""]);
  }
  if (firstKey > 0 && firstKey !== Infinity) {
    const prefix = text.slice(0, firstKey).trim();
    const syslog = prefix.match(/^(?:<(\d+)>)?(\w{3}\s+\d+\s+[\d:]+|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-][\d:]+)?)?\s*(\S+)?\s*(.*)$/);
    if (syslog?.[1]) fields.unshift(["syslog.priority", syslog[1]]);
    if (syslog?.[2]) fields.unshift(["syslog.timestamp", syslog[2]]);
    if (syslog?.[3]) fields.unshift(["syslog.host", syslog[3]]);
    if (syslog?.[4]) fields.unshift(["syslog.message", syslog[4].replace(/[:\s]+$/, "")]);
  }
  return fields;
}

/** Detect the format and return { format, fields: [[name, value], ...] }. */
export function parseLog(input) {
  const text = String(input).trim();
  if (!text) return { format: "empty", fields: [] };
  if (/^[[{]/.test(text)) {
    try {
      return { format: "JSON", fields: flatten(JSON.parse(text)) };
    } catch {
      /* not JSON after all */
    }
  }
  if (/<Event[\s>]/i.test(text) && /<\/Event>/i.test(text)) return { format: "Windows Event XML", fields: parseWindowsXml(text) };
  if (/(?:^|\s)CEF:\d+\|/.test(text)) return { format: "CEF", fields: parseCef(text) };
  const kv = parseKeyValue(text);
  if (kv.length) return { format: "key=value", fields: kv };
  return { format: "unrecognised", fields: [] };
}
