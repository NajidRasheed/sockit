// Sign-in log analyzer: parse Entra ID, Windows Security (4624/4625/4771/4776), Linux sshd and generic CSV
// sign-in logs into one row shape, then look for account attacks. Pure logic, no DOM.
//
// Row shape: { n, time, t, user, ip, country, city, lat, lon, app, result: "success"|"failure"|"interrupted",
//              code, reason, client, ua, mfa, logonType, eventId, port, source }
// `t` is epoch milliseconds (UTC) or null when the time could not be read.

import { lookupCode, normaliseCode } from "./entra.js";
import { classifyIPv4 } from "./ip.js";

export const LIMITS = { maxLines: 200000, evidence: 50 };

export const DEFAULTS = {
  windowMin: 60, // sliding window for spray / brute force / MFA fatigue
  sprayUsers: 5, // distinct users failed from one source in the window
  sprayAvgMax: 3, // "few attempts each": average failures per user at most this
  bruteFails: 10, // failures for one user in the window
  afterFails: 3, // failures from an IP before a success from it
  mfaFails: 3, // MFA denials for one user in the window
  travelKmh: 900,
  countryChangeMin: 60,
  enumUsers: 5, // distinct non-existent usernames from one IP
};

const MIN = 60000;
const HOUR = 3600000;

// ------------------------------------------------------------------ small helpers

const lc = (s) => String(s ?? "").toLowerCase();
const clean = (v) => {
  if (v == null) return null;
  const s = String(v).trim();
  return s === "" || s === "-" || s === "--" || /^(null|undefined|n\/a)$/i.test(s) ? null : s;
};

function decodeXml(s) {
  return String(s)
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_, x) => String.fromCodePoint(parseInt(x, 16)))
    .replace(/&amp;/g, "&");
}

function cleanIp(v) {
  let s = clean(v);
  if (!s) return null;
  s = s.replace(/^::ffff:/i, "");
  const m4 = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
  if (m4) return m4[1];
  const m6 = s.match(/^\[([0-9a-f:]+)\](?::\d+)?$/i);
  if (m6) return m6[1].toLowerCase();
  if (/^[0-9a-f:]+$/i.test(s) && s.includes(":")) return s.toLowerCase();
  return null;
}

function cleanUser(v) {
  let s = clean(v);
  if (!s) return null;
  if (s.includes("\\")) s = s.split("\\").pop();
  return s.toLowerCase();
}

/** "internal" | "external" | null. Documentation ranges count as external so the fictional samples behave like real ones. */
export function ipScope(ip) {
  if (!ip) return null;
  if (ip.includes(":")) {
    if (ip === "::1" || /^(fe[89ab]|f[cd])/i.test(ip)) return "internal";
    return "external";
  }
  const c = classifyIPv4(ip);
  if (!c) return null;
  return c.kind === "public" || c.kind === "documentation" ? "external" : "internal";
}

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/**
 * Parse a timestamp to epoch ms (UTC). Handles ISO 8601 (any fraction length), "M/D/YYYY h:mm:ss AM",
 * "D/M/YYYY HH:mm" when the day is > 12, syslog "Dec 20 10:00:01" (with `year`) and epoch seconds / ms.
 * Times without a zone are read as UTC.
 */
export function parseTime(input, year = new Date().getUTCFullYear()) {
  const s = String(input ?? "").trim();
  if (!s) return null;
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT)?$/i);
  if (m) {
    const ms = m[7] ? Number(m[7].slice(0, 3).padEnd(3, "0")) : 0;
    let t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0), ms);
    const z = m[8];
    if (z && /^[+-]/.test(z)) {
      const zz = z.replace(":", "");
      const off = (Number(zz.slice(1, 3)) * 60 + Number(zz.slice(3, 5))) * MIN;
      t -= zz[0] === "+" ? off : -off;
    }
    return Number.isNaN(t) ? null : t;
  }
  m = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (m) return Date.UTC(+m[1], +m[2] - 1, +m[3]);
  m = s.match(/^(\d{1,2})[/.](\d{1,2})[/.](\d{4}),?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*([AP]M)?/i);
  if (m) {
    let a = +m[1];
    let b = +m[2];
    let [mon, day] = a > 12 ? [b, a] : [a, b];
    if (s.includes(".") && !m[7] && b <= 12 && a <= 31) [mon, day] = [b, a]; // 20.12.2026 is day-first
    let hh = +m[4];
    if (m[7]) {
      if (/pm/i.test(m[7]) && hh < 12) hh += 12;
      if (/am/i.test(m[7]) && hh === 12) hh = 0;
    }
    return Date.UTC(+m[3], mon - 1, day, hh, +m[5], +(m[6] ?? 0));
  }
  m = s.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/);
  if (m && MONTHS[m[1].toLowerCase()] != null) return Date.UTC(year, MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]);
  if (/^\d{10}(\.\d+)?$/.test(s)) return Math.round(Number(s) * 1000);
  if (/^\d{13}$/.test(s)) return Number(s);
  return null;
}

const iso = (t) => (t == null ? null : new Date(t).toISOString().replace(".000Z", "Z"));

// ------------------------------------------------------------------ result / code meaning

// Entra codes the portal shows as "Interrupted": the user (or attacker) is part-way through, not refused.
const ENTRA_INTERRUPT = new Set(["50074", "50076", "50079", "50072", "50158", "50140", "50125", "50199", "50097", "50055", "50144"]);

const WIN_STATUS = {
  "0xc000006a": "Wrong password (the username exists)",
  "0xc0000064": "No such user",
  "0xc000006d": "Bad username or authentication information",
  "0xc0000234": "Account locked out",
  "0xc0000072": "Account disabled",
  "0xc000006f": "Outside allowed logon hours",
  "0xc0000070": "Workstation restriction",
  "0xc0000071": "Password expired",
  "0xc0000193": "Account expired",
  "0xc0000224": "Must change password at next logon",
  "0xc000015b": "Logon type not granted",
  "0xc0000133": "Clock difference too large",
  "0xc0000413": "Authentication firewall blocked the logon",
  "0x0": "Success",
};
// Kerberos pre-authentication failure codes seen in 4771.
const KERB_STATUS = {
  "0x18": "Kerberos pre-authentication failed (wrong password)",
  "0x12": "Kerberos: account disabled, expired or locked",
  "0x17": "Kerberos: password expired",
};
export const LOGON_TYPES = {
  2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock", 8: "NetworkCleartext",
  9: "NewCredentials", 10: "RemoteInteractive (RDP)", 11: "CachedInteractive",
};

function resultFromText(v) {
  const s = lc(clean(v));
  if (!s) return null;
  if (/interrupt/.test(s)) return "interrupted";
  if (/fail|unsuccess|denied|deny|reject|invalid|error|block|locked|^false$|^no$|^0x[1-9a-f]/.test(s)) return "failure";
  if (/success|succeeded|accept|allow|^ok$|^pass|^true$|^yes$|^0$|^0x0$/.test(s)) return "success";
  return null;
}

function entraResult(code, statusText) {
  const r = resultFromText(statusText);
  if (r) return r;
  if (code == null) return null;
  if (code === "0") return "success";
  return ENTRA_INTERRUPT.has(code) ? "interrupted" : "failure";
}

const MFA_WORDS = /\bMFA\b|multi-?factor|authenticator|notification|phone|\bsms\b|text message|\bcall\b|\botp\b|fraud/i;
const MFA_DENIED = /denied|declined|did not respond|not respond|timed? ?out|fraud|rejected|failed/i;

/** The sign-in was stopped at the MFA step (prompt denied, ignored or failed). */
export function isMfaFail(r) {
  if (r.code === "500121" || r.code === "50074") return true;
  return !!(r.mfa && r.result !== "success" && MFA_WORDS.test(r.mfa) && MFA_DENIED.test(r.mfa));
}

/** The password itself was accepted, according to the Entra code (not counting plain success). */
export function passwordAccepted(r) {
  if (!r.code || r.code === "0" || r.source !== "entra") return false;
  return lookupCode(r.code)?.pwOk === true;
}

/** A failed password / guessed account attempt (not an MFA or policy stop after a correct password). */
export function isPwFail(r) {
  return r.result === "failure" && !isMfaFail(r) && !passwordAccepted(r);
}

// ------------------------------------------------------------------ CSV

function sniffDelim(line) {
  const count = (ch) => line.split(ch).length - 1;
  const c = [["\t", count("\t")], [",", count(",")], [";", count(";")], ["|", count("|")]].sort((a, b) => b[1] - a[1]);
  return c[0][1] ? c[0][0] : ",";
}

/** Proper CSV parser (quotes, doubled quotes, newlines inside quotes). Returns rows of strings and the line each started on. */
function parseCsv(text, delim, maxRows) {
  const rows = [];
  let row = [];
  let cur = "";
  let q = false;
  let line = 1;
  let start = 1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"') {
        if (text[i + 1] === '"') { cur += '"'; i++; } else q = false;
      } else {
        if (ch === "\n") line++;
        cur += ch;
      }
      continue;
    }
    if (ch === '"' && cur.trim() === "") { q = true; cur = ""; }
    else if (ch === delim) { row.push(cur.trim()); cur = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cur.trim());
      if (row.length > 1 || row[0] !== "") rows.push({ cells: row, line: start });
      row = [];
      cur = "";
      line++;
      start = line;
      if (rows.length >= maxRows) return { rows, truncated: true };
    } else cur += ch;
  }
  row.push(cur.trim());
  if (row.length > 1 || row[0] !== "") rows.push({ cells: row, line: start });
  return { rows, truncated: false };
}

// Field → header names. `exact` is tried first, then `has` (substring) with `not` exclusions.
// Order matters: more specific fields claim their column before broader ones.
const FIELDS = [
  ["ua", { exact: ["user agent", "useragent", "user-agent", "user_agent", "http_user_agent"], has: ["user agent", "useragent"] }],
  ["code", { exact: ["sign-in error code", "signin error code", "error code", "errorcode", "error_code", "resulttype", "result type", "status.errorcode"], has: ["error code", "errorcode"] }],
  ["reason", { exact: ["failure reason", "failurereason", "resultdescription", "result description", "status.failurereason", "failure_reason", "reason"], has: ["failure reason", "reason"] }],
  ["mfa", { exact: ["multifactor authentication result", "mfa result", "mfa", "status.additionaldetails", "additional details"], has: ["multifactor authentication result", "mfa result"] }],
  ["ca", { exact: ["conditional access", "conditionalaccessstatus", "conditional access status"], has: ["conditional access"] }],
  ["client", { exact: ["client app", "clientappused", "client app used", "client_app", "clientapp"], has: ["client app"] }],
  ["app", { exact: ["application", "appdisplayname", "app display name", "app", "application name", "resource", "resourcedisplayname", "service"], has: ["application"], not: ["id"] }],
  ["eventId", { exact: ["id", "eventid", "event id", "event_id", "eventcode", "event code"], has: ["event id", "eventid"] }],
  ["logonType", { exact: ["logontype", "logon type", "logon_type"], has: ["logon type", "logontype"] }],
  ["subStatus", { exact: ["substatus", "sub status", "sub_status"], has: ["substatus", "sub status"] }],
  ["user", {
    exact: ["username", "userprincipalname", "user principal name", "upn", "targetusername", "target user name", "account name", "accountname", "account", "user", "user name", "user_name", "login", "email", "identity", "subject", "user.name"],
    has: ["userprincipal", "username", "user name", "targetuser", "account name", "user"],
    not: ["agent", "id", "type", "display", "risk", "domain", "sid"],
  }],
  ["ip", {
    exact: ["ip address", "ipaddress", "ip", "client ip", "clientip", "client_ip", "source ip", "sourceip", "src_ip", "srcip", "src", "source network address", "source address", "remote ip", "remoteip", "callerip", "source.ip", "c-ip"],
    has: ["ip address", "ipaddress", "source ip", "client ip", "src_ip", "network address"],
    not: ["seen by resource"],
  }],
  ["country", { exact: ["country", "countryorregion", "country or region", "location.countryorregion", "country_name", "geo.country_name"], has: ["country"] }],
  ["city", { exact: ["city", "location.city"], has: ["city"] }],
  ["lat", { exact: ["latitude", "lat"], has: ["latitude"] }],
  ["lon", { exact: ["longitude", "lon", "lng", "long"], has: ["longitude"] }],
  ["location", { exact: ["location", "geo", "geolocation"], has: ["location"], not: ["id", "ip"] }],
  ["time", {
    exact: ["date (utc)", "date", "createddatetime", "timegenerated", "timecreated", "time", "timestamp", "@timestamp", "datetime", "date/time", "date and time", "event time", "time (utc)", "eventtime", "_time"],
    has: ["date", "time"],
    not: ["id", "taken", "zone"],
  }],
  ["status", { exact: ["status", "result", "outcome", "action", "event.outcome", "login result", "login_result", "auth result", "success"], has: ["status", "result", "outcome"], not: ["code", "conditional", "sub", "mfa", "multifactor"] }],
  ["port", { exact: ["port", "ipport", "source port", "src_port"], has: ["port"], not: ["report", "support", "transport"] }],
  ["message", { exact: ["message", "msg", "general", "description", "details"], has: [] }],
];

export function mapColumns(headers) {
  const hs = headers.map((h) => lc(h).replace(/^\ufeff/, "").trim());
  const used = new Set();
  const out = {};
  for (const [field, { exact, has, not = [] }] of FIELDS) {
    let idx = -1;
    for (const e of exact) {
      const i = hs.findIndex((h, j) => h === e && !used.has(j));
      if (i >= 0) { idx = i; break; }
    }
    if (idx < 0) {
      for (const c of has) {
        const i = hs.findIndex((h, j) => !used.has(j) && h.includes(c) && !not.some((n) => h.includes(n)));
        if (i >= 0) { idx = i; break; }
      }
    }
    if (idx >= 0) { used.add(idx); out[field] = idx; }
  }
  return out;
}

// Windows message-text fields (Event Viewer "Save as CSV" or Get-WinEvent | Export-Csv keep the message only).
function fromWinMessage(msg) {
  const out = {};
  const la = msg.match(/Logon Account:\s*([^\r\n]+)/i);
  const sect = msg.match(/(?:Account For Which Logon Failed|New Logon|Logon Account|Account Information):[\s\S]*?Account Name:\s*([^\r\n]+)/i);
  if (la) out.user = la[1].trim();
  else if (sect) out.user = sect[1].trim();
  else {
    const any = msg.match(/Account Name:\s*([^\r\n]+)/gi);
    if (any) out.user = any[any.length - 1].replace(/Account Name:\s*/i, "").trim();
  }
  const ip = msg.match(/(?:Source Network Address|Client Address):\s*([^\s\r\n]+)/i);
  if (ip) out.ip = ip[1];
  const lt = msg.match(/Logon Type:\s*(\d+)/i);
  if (lt) out.logonType = lt[1];
  const st = msg.match(/(?<!Sub )Status:\s*(0x[0-9a-f]+)/i);
  if (st) out.status = st[1];
  const sub = msg.match(/Sub Status:\s*(0x[0-9a-f]+)/i);
  if (sub) out.subStatus = sub[1];
  const code = msg.match(/(?:Failure Code|Error Code):\s*(0x[0-9a-f]+)/i);
  if (code && !out.status) out.status = code[1];
  return out;
}

function winRow(base, f) {
  const id = Number(f.eventId);
  const status = lc(clean(f.status));
  const sub = lc(clean(f.subStatus));
  let result = null;
  let code = null;
  let reason = clean(f.reason);
  if (id === 4624) result = "success";
  else if (id === 4625) {
    result = "failure";
    code = sub && sub !== "0x0" ? sub : status;
    reason = WIN_STATUS[code] ?? reason ?? WIN_STATUS[status] ?? null;
  } else if (id === 4771) {
    result = "failure";
    code = status;
    reason = KERB_STATUS[code] ?? reason;
  } else if (id === 4776) {
    result = !status || status === "0x0" ? "success" : "failure";
    code = result === "failure" ? status : null;
    if (code) reason = WIN_STATUS[code] ?? reason;
  } else if (id === 4740) {
    result = "failure";
    reason = "Account locked out (4740)";
    code = "0xc0000234";
  } else return null;
  const lt = clean(f.logonType);
  return {
    ...base,
    user: cleanUser(f.user),
    ip: cleanIp(f.ip),
    result,
    code: code || null,
    reason: reason || null,
    logonType: lt ? Number(lt) : null,
    eventId: id,
    port: clean(f.port),
    app: clean(f.app) ?? (lt ? `Logon type ${lt}${LOGON_TYPES[lt] ? ` (${LOGON_TYPES[lt]})` : ""}` : null),
    source: "windows",
  };
}

function splitLocation(loc) {
  const parts = String(loc).split(",").map((s) => s.trim()).filter(Boolean);
  if (!parts.length) return {};
  return { city: parts.length > 1 ? parts[0] : null, country: parts[parts.length - 1] };
}

function rowsFromCsv(text, year) {
  const lines = text.split(/\r?\n/, 6);
  let skip = 0;
  while (skip < lines.length && (/^#TYPE\b/i.test(lines[skip]) || !lines[skip].trim())) skip++;
  const body = text.split(/\r?\n/).slice(skip).join("\n");
  const delim = sniffDelim(lines[skip] ?? "");
  const { rows: recs, truncated } = parseCsv(body, delim, LIMITS.maxLines);
  if (recs.length < 2) return null;
  const headers = recs[0].cells;
  const col = mapColumns(headers);
  const hset = headers.map(lc).join("|");
  const isWin = col.eventId != null && (col.logonType != null || col.subStatus != null || /targetusername|keywords|task category|providername/.test(hset) || col.message != null);
  const isEntra = /sign-in error code|client app|conditional access|createddatetime|userprincipalname|multifactor|appdisplayname|resulttype/.test(hset);
  if (!isWin && col.user == null && col.ip == null) return null;
  const format = isWin ? "windows-csv" : isEntra ? "entra-csv" : "csv";
  const out = [];
  let skipped = 0;
  for (let i = 1; i < recs.length; i++) {
    const c = recs[i].cells;
    const get = (k) => (col[k] != null ? c[col[k]] : undefined);
    const time = clean(get("time"));
    const base = { n: recs[i].line + skip, time: null, t: parseTime(time, year) };
    base.time = base.t != null ? iso(base.t) : time;
    if (isWin) {
      const f = { eventId: get("eventId"), user: get("user"), ip: get("ip"), logonType: get("logonType"), status: get("status"), subStatus: get("subStatus"), reason: get("reason"), port: get("port") };
      if (!clean(f.user) || !clean(f.ip) || !clean(f.logonType)) {
        const m = fromWinMessage(col.message != null ? c[col.message] : c.join("\n"));
        for (const k of Object.keys(m)) if (!clean(f[k])) f[k] = m[k];
      }
      const r = winRow(base, f);
      if (r) out.push(r); else skipped++;
      continue;
    }
    const codeRaw = clean(get("code"));
    const code = codeRaw != null ? normaliseCode(codeRaw.replace(/^AADSTS/i, "")) ?? codeRaw : null;
    const statusText = get("status");
    let country = clean(get("country"));
    let city = clean(get("city"));
    if (!country && get("location")) {
      const loc = splitLocation(get("location"));
      country = loc.country ?? null;
      city = city ?? loc.city ?? null;
    }
    const result = isEntra ? entraResult(code, statusText) : resultFromText(statusText) ?? (code != null ? entraResult(code, null) : null);
    const user = cleanUser(get("user"));
    const ip = cleanIp(get("ip"));
    if (!result || (!user && !ip)) { skipped++; continue; }
    const lat = Number(get("lat"));
    const lon = Number(get("lon"));
    out.push({
      ...base,
      user, ip, country, city,
      lat: get("lat") != null && Number.isFinite(lat) && clean(get("lat")) ? lat : null,
      lon: get("lon") != null && Number.isFinite(lon) && clean(get("lon")) ? lon : null,
      app: clean(get("app")),
      result,
      code,
      reason: clean(get("reason")),
      client: clean(get("client")),
      ua: clean(get("ua")),
      mfa: clean(get("mfa")),
      port: clean(get("port")),
      source: isEntra || code != null ? "entra" : "csv",
    });
  }
  return { format, rows: out, skipped, truncated };
}

// ------------------------------------------------------------------ JSON (Graph signIns, Log Analytics SigninLogs, NDJSON)

function pick(o, ...keys) {
  for (const k of keys) {
    let v = o;
    for (const part of k.split(".")) v = v == null ? undefined : v[part];
    if (v != null && v !== "") return v;
  }
  return null;
}

function rowsFromJson(text, year) {
  let list = null;
  try {
    const d = JSON.parse(text);
    list = Array.isArray(d) ? d : Array.isArray(d?.value) ? d.value : Array.isArray(d?.records) ? d.records : [d];
  } catch {
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    try { list = lines.slice(0, LIMITS.maxLines).map((l) => JSON.parse(l)); } catch { return null; }
  }
  const truncated = list.length > LIMITS.maxLines;
  const out = [];
  let skipped = 0;
  list.slice(0, LIMITS.maxLines).forEach((o, i) => {
    if (!o || typeof o !== "object") { skipped++; return; }
    if (o.properties && typeof o.properties === "object" && !o.userPrincipalName) o = { ...o.properties, time: o.time ?? o.properties.createdDateTime };
    const time = pick(o, "createdDateTime", "TimeGenerated", "timeGenerated", "time", "timestamp", "@timestamp", "CreatedDateTime");
    const t = parseTime(time, year);
    const loc = pick(o, "location", "LocationDetails", "locationDetails") ?? {};
    const locObj = typeof loc === "string" ? (() => { try { return JSON.parse(loc); } catch { return splitLocation(loc); } })() : loc;
    const st = pick(o, "status", "Status");
    const stObj = typeof st === "string" ? (() => { try { return JSON.parse(st); } catch { return { text: st }; } })() : st ?? {};
    const codeRaw = pick(stObj, "errorCode") ?? pick(o, "ResultType", "resultType", "errorCode");
    const code = codeRaw != null ? normaliseCode(String(codeRaw)) : null;
    const dev = pick(o, "deviceDetail", "DeviceDetail") ?? {};
    const mfaObj = pick(o, "mfaDetail", "MfaDetail") ?? {};
    const additional = pick(stObj, "additionalDetails");
    const mfa = additional && MFA_WORDS.test(additional) ? additional : (mfaObj.authDetail ?? mfaObj.authMethod ?? null);
    const user = cleanUser(pick(o, "userPrincipalName", "UserPrincipalName", "userName", "user", "username", "TargetUserName"));
    const ip = cleanIp(pick(o, "ipAddress", "IPAddress", "ip", "clientIp", "sourceIp", "src_ip"));
    const result = code != null ? entraResult(code, null) : resultFromText(pick(o, "result", "outcome", "status", "Result"));
    if (!result || (!user && !ip)) { skipped++; return; }
    const lat = Number(pick(locObj, "geoCoordinates.latitude", "latitude"));
    const lon = Number(pick(locObj, "geoCoordinates.longitude", "longitude"));
    out.push({
      n: i + 1,
      time: t != null ? iso(t) : clean(time),
      t,
      user,
      ip,
      country: clean(pick(locObj, "countryOrRegion", "country")),
      city: clean(pick(locObj, "city")),
      lat: Number.isFinite(lat) && pick(locObj, "geoCoordinates.latitude", "latitude") != null ? lat : null,
      lon: Number.isFinite(lon) && pick(locObj, "geoCoordinates.longitude", "longitude") != null ? lon : null,
      app: clean(pick(o, "appDisplayName", "AppDisplayName", "application", "app")),
      result,
      code,
      reason: clean(pick(stObj, "failureReason", "text") ?? pick(o, "ResultDescription", "resultDescription", "failureReason")),
      client: clean(pick(o, "clientAppUsed", "ClientAppUsed")),
      ua: clean(pick(o, "userAgent", "UserAgent")),
      mfa: clean(mfa),
      os: clean(dev.operatingSystem),
      browser: clean(dev.browser),
      ca: clean(pick(o, "conditionalAccessStatus", "ConditionalAccessStatus")),
      source: code != null ? "entra" : "json",
    });
  });
  return { format: out.some((r) => r.source === "entra") ? "entra-json" : "json", rows: out, skipped, truncated };
}

// ------------------------------------------------------------------ Windows event XML

function rowsFromWinXml(text, year) {
  const out = [];
  let skipped = 0;
  let count = 0;
  let truncated = false;
  const re = /<Event[\s>][\s\S]*?<\/Event>/g;
  let m;
  while ((m = re.exec(text))) {
    if (++count > LIMITS.maxLines) { truncated = true; break; }
    const ev = m[0];
    const id = ev.match(/<EventID[^>]*>\s*(\d+)\s*<\/EventID>/)?.[1];
    const time = ev.match(/<TimeCreated[^>]*SystemTime=["']([^"']+)["']/)?.[1];
    const data = {};
    for (const d of ev.matchAll(/<Data Name=["']([^"']+)["']\s*(?:\/>|>([\s\S]*?)<\/Data>)/g)) data[d[1]] = d[2] != null ? decodeXml(d[2]).trim() : "";
    const t = parseTime(time, year);
    const base = { n: count, time: t != null ? iso(t) : time ?? null, t };
    const r = winRow(base, {
      eventId: id,
      user: data.TargetUserName,
      ip: data.IpAddress ?? data.Workstation,
      logonType: data.LogonType,
      status: data.Status,
      subStatus: data.SubStatus,
      port: data.IpPort,
      reason: data.FailureReason && !/^%%/.test(data.FailureReason) ? data.FailureReason : null,
    });
    if (r) {
      if (id === "4776" && r.ip == null && data.Workstation) r.host = data.Workstation;
      out.push(r);
    } else skipped++;
  }
  return { format: "windows-xml", rows: out, skipped, truncated };
}

// ------------------------------------------------------------------ Linux auth.log / secure

const SYSLOG = /^(?:<\d+>)?(?:([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+(\S+)\s+(sshd(?:-session)?)\[\d+\]:\s+(.*)$/;
const ANY_SYSLOG = /^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*)\s+\S+\s+[\w.\-/]+(?:\[\d+\])?:\s/;
const SSH_FAILED = /^Failed (password|publickey|keyboard-interactive\/pam|none|hostbased) for (invalid user )?(.*?) from (\S+) port (\d+)/;
const SSH_OK = /^Accepted (password|publickey|keyboard-interactive\/pam|gssapi-with-mic|hostbased) for (\S+) from (\S+) port (\d+)/;
const SSH_INVALID = /^Invalid user (.*?) from (\S+)(?: port (\d+))?\s*$/;

function rowsFromAuthLog(text, year) {
  const lines = text.split(/\r?\n/);
  const truncated = lines.length > LIMITS.maxLines;
  const out = [];
  let skipped = 0;
  const failedKeys = new Set();
  for (let i = 0; i < Math.min(lines.length, LIMITS.maxLines); i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    const m = line.match(SYSLOG);
    if (!m) { skipped++; continue; }
    const t = parseTime(m[1] ?? m[2], year);
    let msg = m[5];
    let repeat = 1;
    const rep = msg.match(/^message repeated (\d+) times: \[\s*(.*?)\s*\]$/);
    if (rep) { repeat = Math.min(Number(rep[1]), 1000); msg = rep[2]; }
    const base = { n: i + 1, time: t != null ? iso(t) : m[1] ?? m[2], t, host: m[3], source: "linux", app: "sshd" };
    let row = null;
    let f;
    if ((f = msg.match(SSH_FAILED))) {
      row = { ...base, user: f[3].toLowerCase(), ip: cleanIp(f[4]), port: f[5], result: "failure", reason: f[2] ? "Invalid user (does not exist)" : `Failed ${f[1]}`, code: f[2] ? "invalid-user" : null, client: `ssh ${f[1]}` };
      failedKeys.add(`${row.user}|${row.ip}|${row.port}`);
    } else if ((f = msg.match(SSH_OK))) {
      row = { ...base, user: f[2].toLowerCase(), ip: cleanIp(f[3]), port: f[4], result: "success", reason: `Accepted ${f[1]}`, code: null, client: `ssh ${f[1]}` };
    } else if ((f = msg.match(SSH_INVALID))) {
      row = { ...base, user: f[1].toLowerCase() || "(empty)", ip: cleanIp(f[2]), port: f[3] ?? null, result: "failure", reason: "Invalid user (does not exist)", code: "invalid-user", client: "ssh", probe: true };
    }
    if (!row) continue; // other sshd chatter (disconnects, pam lines) is not a sign-in event
    for (let k = 0; k < repeat; k++) out.push(k ? { ...row } : row);
  }
  // "Invalid user X from IP port N" is followed by "Failed password for invalid user X from IP port N" for the same
  // attempt; keep only the Failed line so attempts are not counted twice.
  const rows = out.filter((r) => !(r.probe && failedKeys.has(`${r.user}|${r.ip}|${r.port}`))).map((r) => {
    delete r.probe;
    return r;
  });
  return { format: "linux-auth", rows, skipped, truncated };
}

// ------------------------------------------------------------------ detection of format + parse

/** Guess the input format without parsing everything. */
export function detectFormat(text) {
  const s = String(text ?? "").replace(/^\ufeff/, "").trimStart();
  if (!s) return "empty";
  if (s.startsWith("<") && /<Event[\s>]/.test(s.slice(0, 5000))) return "windows-xml";
  if (/^[[{]/.test(s)) return "json";
  const head = s.split(/\r?\n/, 60).filter((l) => l.trim());
  if (head.some((l) => SYSLOG.test(l)) && head.filter((l) => ANY_SYSLOG.test(l)).length * 2 >= head.length) return "linux-auth";
  return "csv";
}

/** Parse any supported sign-in log. Returns { format, rows, skipped, truncated }. */
export function parseSigninLog(text, opts = {}) {
  const src = String(text ?? "").replace(/^\ufeff/, "").trim();
  const year = opts.year ?? new Date().getUTCFullYear();
  const fmt = detectFormat(src);
  let res = null;
  if (fmt === "empty") return { format: "empty", rows: [], skipped: 0, truncated: false };
  if (fmt === "windows-xml") res = rowsFromWinXml(src, year);
  else if (fmt === "json") res = rowsFromJson(src, year);
  else if (fmt === "linux-auth") res = rowsFromAuthLog(src, year);
  else res = rowsFromCsv(src, year);
  if (!res) {
    // Last try: maybe a few sshd lines mixed with other syslog
    const linux = rowsFromAuthLog(src, year);
    res = linux.rows.length ? linux : { format: "unknown", rows: [], skipped: src.split(/\r?\n/).length, truncated: false };
  }
  // Stable time order (rows without a time keep their input order at the start).
  res.rows.sort((a, b) => (a.t ?? -Infinity) - (b.t ?? -Infinity) || a.n - b.n);
  return res;
}

// ------------------------------------------------------------------ detections

/** Great-circle distance in km. */
export function haversineKm(lat1, lon1, lat2, lon2) {
  const rad = Math.PI / 180;
  const dLat = (lat2 - lat1) * rad;
  const dLon = (lon2 - lon1) * rad;
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin(dLon / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(a)));
}

function groupBy(rows, key) {
  const m = new Map();
  for (const r of rows) {
    const k = key(r);
    if (k == null) continue;
    (m.get(k) ?? m.set(k, []).get(k)).push(r);
  }
  return m;
}

/**
 * Best sliding window over time-sorted rows. `distinct` (optional) returns the key counted for distinctness.
 * Returns { start, end, count, distinct, rows } for the window with the most distinct keys (or most rows).
 */
function bestWindow(rows, windowMs, distinct) {
  let best = null;
  const counts = new Map();
  let lo = 0;
  for (let hi = 0; hi < rows.length; hi++) {
    const k = distinct ? distinct(rows[hi]) : null;
    if (distinct) counts.set(k, (counts.get(k) ?? 0) + 1);
    const thi = rows[hi].t;
    while (thi != null && rows[lo].t != null && thi - rows[lo].t > windowMs) {
      if (distinct) {
        const kl = distinct(rows[lo]);
        const c = counts.get(kl) - 1;
        if (c) counts.set(kl, c); else counts.delete(kl);
      }
      lo++;
    }
    const score = distinct ? counts.size : hi - lo + 1;
    const n = hi - lo + 1;
    if (!best || score > best.score || (score === best.score && n > best.count)) best = { lo, hi, score, count: n };
  }
  if (!best) return null;
  const win = rows.slice(best.lo, best.hi + 1);
  return { start: win[0].t, end: win[win.length - 1].t, count: win.length, distinct: best.score, rows: win };
}

const plural = (n, w, pl = `${w}s`) => `${n} ${n === 1 ? w : pl}`;
const ev = (rows) => rows.slice(0, LIMITS.evidence);
const span = (a, b) => {
  if (a == null || b == null) return "";
  const m = Math.round((b - a) / MIN);
  return m < 1 ? " within a minute" : m < 120 ? ` within ${plural(m, "minute")}` : ` over ${Math.round(m / 60)} hours`;
};
const listSome = (arr, n = 5) => (arr.length > n ? `${arr.slice(0, n).join(", ")} and ${arr.length - n} more` : arr.join(", "));
const where = (r) => [r.city, r.country].filter(Boolean).join(", ");

const LEGACY_CLIENT = /imap|pop3?\b|smtp|activesync|exchange web services|mapi over http|offline address book|other clients|autodiscover|outlook anywhere|rpc over http|exchange online powershell|reporting web services|universal outlook/i;
const TOOL_UA = [
  [/BAV2ROPC/i, "BAV2ROPC", "the user agent Exchange Online records when a legacy (basic auth) sign-in is converted to the ROPC flow; it is common in password spraying through legacy mail protocols"],
  [/python-requests|python-urllib|aiohttp|python-httpx/i, "Python HTTP library", "a scripting library, not a browser or Office client"],
  [/^curl\/|\bcurl\/\d/i, "curl", "a command-line HTTP client"],
  [/Go-http-client/i, "Go-http-client", "the default user agent of Go programs"],
  [/\baxios\/|node-fetch|undici/i, "Node.js HTTP library", "a scripting library, not a browser"],
  [/libwww-perl|\bWget\//i, "Perl / Wget", "a command-line or scripting HTTP client"],
];

export function toolAgent(ua) {
  if (!ua) return null;
  for (const [re, name, why] of TOOL_UA) if (re.test(ua)) return { name, why };
  return null;
}

/** Run all detections over parsed rows. Returns findings [{ id, severity, title, detail, attack, evidence, count }]. */
export function detect(rows, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const W = o.windowMin * MIN;
  const findings = [];
  const add = (f) => findings.push({ count: f.evidence.length, ...f, evidence: ev(f.evidence) });
  const pwFails = rows.filter(isPwFail);
  const successes = rows.filter((r) => r.result === "success");
  const usedSuccess = new Set();

  // --- Password spray: one source, many users, few attempts each
  const sprayIps = new Set();
  const sprayCheck = (key, list, label) => {
    const w = bestWindow(list, W, (r) => r.user);
    if (!w || w.distinct < o.sprayUsers) return false;
    const avg = w.count / w.distinct;
    const users = [...new Set(w.rows.map((r) => r.user))];
    const few = avg <= o.sprayAvgMax;
    add({
      id: "spray",
      severity: w.distinct >= o.sprayUsers * 2 || few ? "high" : "medium",
      title: few ? `Password spray from ${label}` : `Password guessing against many accounts from ${label}`,
      detail: `${plural(w.count, "failed sign-in")} against ${plural(w.distinct, "different account")}${span(w.start, w.end)} (about ${avg.toFixed(1)} per account). ${few ? "Few tries per account across many accounts is how password spraying avoids lockout." : "Many accounts and many tries each: broad brute force."} Accounts: ${listSome(users, 8)}. Check each of them for a later success or a correct-password code from this source.`,
      attack: few ? "T1110.003" : "T1110",
      evidence: w.rows,
      key,
    });
    return true;
  };
  const byIpFails = groupBy(pwFails, (r) => r.ip);
  for (const [ip, list] of byIpFails) if (sprayCheck(ip, list, ip)) sprayIps.add(ip);
  // A small set of IPs in one /24 sharing the work
  const bySubnet = groupBy(pwFails.filter((r) => r.ip && !r.ip.includes(":") && !sprayIps.has(r.ip)), (r) => r.ip.split(".").slice(0, 3).join("."));
  for (const [net, list] of bySubnet) {
    const ips = new Set(list.map((r) => r.ip));
    if (ips.size >= 2) sprayCheck(`${net}.0/24`, list, `${ips.size} addresses in ${net}.0/24`);
  }

  // --- Brute force against one user (optionally then success)
  const byUserFails = groupBy(pwFails, (r) => r.user);
  for (const [user, list] of byUserFails) {
    const w = bestWindow(list, W);
    if (!w || w.count < o.bruteFails) continue;
    const ips = [...new Set(w.rows.map((r) => r.ip).filter(Boolean))];
    const lastN = w.rows[w.rows.length - 1].n;
    const after = successes.find((s) => s.user === user && (s.t == null || w.end == null ? s.n > lastN : s.t >= w.end && s.t - w.end <= W));
    const locked = w.rows.filter((r) => r.code === "0xc0000234" || r.code === "50053").length;
    const wrongPw = w.rows.filter((r) => r.code === "0xc000006a" || r.code === "50126" || r.code === "0x18" || /^Failed password$/.test(r.reason ?? "")).length;
    const noUser = w.rows.filter((r) => r.code === "0xc0000064" || r.code === "50034" || r.code === "invalid-user").length;
    const notes = [];
    if (wrongPw) notes.push(`${wrongPw} wrong password`);
    if (noUser) notes.push(`${noUser} for an account that does not exist`);
    if (locked) notes.push(`${locked} account-locked`);
    if (after) {
      usedSuccess.add(after);
      add({
        id: "brute-success",
        severity: "high",
        title: `Brute force then success: ${user}`,
        detail: `${plural(w.count, "failed sign-in")} for ${user}${span(w.start, w.end)} from ${listSome(ips, 4) || "unknown IPs"}${notes.length ? ` (${notes.join(", ")})` : ""}, then a successful sign-in at ${after.time ?? "an unknown time"} from ${after.ip ?? "an unknown IP"}${ips.includes(after.ip) ? " — one of the attacking IPs" : ""}. Treat the account as compromised: reset the password, revoke sessions and review what it did after.`,
        attack: "T1110.001, T1078",
        evidence: [...w.rows, after],
        key: user,
      });
    } else {
      add({
        id: "brute",
        severity: w.count >= o.bruteFails * 2.5 ? "high" : "medium",
        title: `Brute force against ${user}`,
        detail: `${plural(w.count, "failed sign-in")} for one account${span(w.start, w.end)} from ${plural(ips.length, "IP")} (${listSome(ips, 4) || "unknown"})${notes.length ? `: ${notes.join(", ")}` : ""}. No success followed in this data. Confirm it is not just the user with an old saved password on a device.`,
        attack: "T1110.001",
        evidence: w.rows,
        key: user,
      });
    }
  }

  // --- Success after failures from the same IP
  const afterHits = new Map();
  for (const s of successes) {
    if (!s.ip || usedSuccess.has(s)) continue;
    const list = byIpFails.get(s.ip);
    if (!list) continue;
    const before = list.filter((f) => f.t == null || s.t == null ? f.n < s.n : f.t <= s.t && s.t - f.t <= W);
    if (before.length < o.afterFails) continue;
    const key = `${s.ip}|${s.user}`;
    if (!afterHits.has(key)) afterHits.set(key, { s, before });
  }
  for (const { s, before } of afterHits.values()) {
    const users = [...new Set(before.map((r) => r.user).filter(Boolean))];
    add({
      id: "success-after-fail",
      severity: before.length >= 5 || sprayIps.has(s.ip) ? "high" : "medium",
      title: `Success after failures from ${s.ip}`,
      detail: `${s.ip} had ${plural(before.length, "failed sign-in")} (${plural(users.length, "account")}: ${listSome(users, 4)}) and then signed in successfully as ${s.user ?? "an unknown user"} at ${s.time ?? "an unknown time"}. Possible compromise: confirm with the user, reset the password and revoke sessions.`,
      attack: "T1078",
      evidence: [...before, s],
      key: s.ip,
    });
  }

  // --- Correct password from an attacking IP (Entra codes that need the right password)
  const pwOkRows = rows.filter(passwordAccepted);
  const attackIps = new Set([...byIpFails.keys()].filter((ip) => byIpFails.get(ip).length >= o.afterFails));
  const pwOkFromAttack = groupBy(pwOkRows.filter((r) => attackIps.has(r.ip) && !isMfaFail(r)), (r) => r.ip);
  for (const [ip, list] of pwOkFromAttack) {
    const users = [...new Set(list.map((r) => r.user).filter(Boolean))];
    const codes = [...new Set(list.map((r) => r.code))];
    add({
      id: "pw-correct",
      severity: "high",
      title: `Correct password from attacking IP ${ip}`,
      detail: `${ip} also failed ${plural(byIpFails.get(ip).length, "password")}, but got codes ${codes.join(", ")} for ${listSome(users)}. Entra only returns ${codes.length === 1 ? "this code" : "these codes"} after the password was accepted, so the password is known to the attacker even though MFA or Conditional Access stopped the sign-in. Reset the password${users.length === 1 ? "" : "s"}.`,
      attack: "T1078.004",
      evidence: list,
      key: ip,
    });
  }
  const enrol = pwOkRows.filter((r) => (r.code === "50079" || r.code === "50072") && !attackIps.has(r.ip));
  if (enrol.length) {
    const users = [...new Set(enrol.map((r) => r.user).filter(Boolean))];
    add({
      id: "mfa-enrol",
      severity: "medium",
      title: "Correct password, MFA registration required",
      detail: `${listSome(users)} reached MFA registration (50079 / 50072). The password was right and whoever is signing in could register their own MFA method. Make sure the IP and device belong to the user.`,
      attack: "T1098.005",
      evidence: enrol,
    });
  }

  // --- MFA fatigue / push bombing
  const mfaFails = rows.filter(isMfaFail);
  for (const [user, list] of groupBy(mfaFails, (r) => r.user)) {
    const w = bestWindow(list, W);
    if (!w || w.count < o.mfaFails) continue;
    const ok = rows.find((r) => r.user === user && (r.result === "success" || r.code === "50140") && (r.t == null || w.end == null ? r.n > w.rows[w.rows.length - 1].n : r.t >= w.end && r.t - w.end <= W));
    const ips = [...new Set(w.rows.map((r) => r.ip).filter(Boolean))];
    add({
      id: "mfa-fatigue",
      severity: ok || w.count >= 5 ? "high" : "medium",
      title: ok ? `MFA fatigue then success: ${user}` : `MFA fatigue / push bombing: ${user}`,
      detail: `${plural(w.count, "MFA prompt")} denied, ignored or failed for ${user}${span(w.start, w.end)} from ${listSome(ips, 3) || "unknown IPs"}. Reaching MFA means the password was accepted.${ok ? ` Then a successful sign-in at ${ok.time ?? "?"} from ${ok.ip ?? "?"}: the user may have approved a prompt. Revoke sessions now.` : " Reset the password, revoke sessions and tell the user not to approve prompts they did not start."}`,
      attack: "T1621",
      evidence: ok ? [...w.rows, ok] : w.rows,
      key: user,
    });
  }
  const fraud = rows.filter((r) => r.mfa && /fraud/i.test(r.mfa));
  if (fraud.length) {
    add({
      id: "mfa-fraud",
      severity: "high",
      title: "User reported an MFA prompt as fraud",
      detail: `${plural(fraud.length, "sign-in")} where the user reported the MFA request as fraud (${listSome([...new Set(fraud.map((r) => r.user))])}). Someone else has the password.`,
      attack: "T1621",
      evidence: fraud,
    });
  }

  // --- Impossible travel / country change
  for (const [user, list] of groupBy(successes.filter((r) => r.t != null && (r.country || r.lat != null)), (r) => r.user)) {
    const hits = [];
    let worst = null;
    for (let i = 1; i < list.length; i++) {
      const a = list[i - 1];
      const b = list[i];
      const hours = Math.max((b.t - a.t) / HOUR, 1 / 60);
      if (a.lat != null && b.lat != null && a.lon != null && b.lon != null) {
        const km = haversineKm(a.lat, a.lon, b.lat, b.lon);
        const kmh = km / hours;
        if (km >= 500 && kmh > o.travelKmh) {
          hits.push(a, b);
          if (!worst || kmh > worst.kmh) worst = { a, b, km, kmh, kind: "travel" };
        }
      } else if (a.country && b.country && lc(a.country) !== lc(b.country) && b.t - a.t <= o.countryChangeMin * MIN) {
        hits.push(a, b);
        if (!worst) worst = { a, b, kind: "country" };
      }
    }
    if (!worst) continue;
    const { a, b } = worst;
    const mins = Math.round((b.t - a.t) / MIN);
    add(worst.kind === "travel"
      ? {
        id: "impossible-travel",
        severity: "high",
        title: `Impossible travel: ${user}`,
        detail: `Successful sign-ins from ${where(a) || a.ip} and ${where(b) || b.ip}, ${Math.round(worst.km)} km apart, ${plural(mins, "minute")} apart (about ${Math.round(worst.kmh)} km/h, faster than a ${o.travelKmh} km/h flight). Rule out a VPN, proxy or mobile carrier first; otherwise one of these sessions is not the user.`,
        attack: "T1078",
        evidence: [...new Set(hits)],
        key: user,
      }
      : {
        id: "country-change",
        severity: "medium",
        title: `Country change within an hour: ${user}`,
        detail: `Successful sign-ins from ${a.country} (${a.ip ?? "?"}) and ${b.country} (${b.ip ?? "?"}) ${plural(mins, "minute")} apart. No coordinates in the log, so distance is not calculated. VPNs and cloud proxies cause this too; check whether both IPs are known for the user.`,
        attack: "T1078",
        evidence: [...new Set(hits)],
        key: user,
      });
  }

  // --- Legacy authentication
  const legacy = rows.filter((r) => r.client && LEGACY_CLIENT.test(r.client));
  if (legacy.length) {
    const ok = legacy.filter((r) => r.result === "success");
    const bad = legacy.filter((r) => r.result !== "success");
    const clients = [...new Set(legacy.map((r) => r.client))];
    if (ok.length) {
      add({
        id: "legacy-success",
        severity: ok.some((r) => attackIps.has(r.ip)) ? "high" : "medium",
        title: "Legacy authentication succeeded",
        detail: `${plural(ok.length, "successful sign-in")} over legacy protocols (${listSome(clients)}) for ${listSome([...new Set(ok.map((r) => r.user))])}. Legacy auth cannot do MFA, so a guessed password is enough. Block legacy authentication with Conditional Access and check these accounts.`,
        attack: "T1078",
        evidence: ok,
      });
    }
    if (bad.length) {
      add({
        id: "legacy-attempts",
        severity: bad.length >= 10 ? "medium" : "low",
        title: "Legacy authentication attempts",
        detail: `${plural(bad.length, "failed or blocked sign-in")} over legacy protocols (${listSome(clients)}). Password spraying often uses these because they skip MFA.`,
        attack: "T1110",
        evidence: bad,
      });
    }
  }

  // --- Attack-tool / scripted user agents
  const byTool = new Map();
  for (const r of rows) {
    const t = toolAgent(r.ua);
    if (t) (byTool.get(t.name) ?? byTool.set(t.name, { t, rows: [] }).get(t.name)).rows.push(r);
  }
  for (const { t, rows: list } of byTool.values()) {
    const ok = list.filter((r) => r.result === "success");
    add({
      id: "tool-ua",
      severity: ok.length ? "high" : "medium",
      title: `Scripted client user agent: ${t.name}`,
      detail: `${plural(list.length, "sign-in")} with a ${t.name} user agent — ${t.why}. ${ok.length ? `${plural(ok.length, "of them")} succeeded (${listSome([...new Set(ok.map((r) => r.user))])}).` : "None succeeded."} Users do not normally sign in from these.`,
      attack: ok.length ? "T1078" : "T1110",
      evidence: list,
    });
  }

  // --- Windows specifics
  const win = rows.filter((r) => r.source === "windows");
  if (win.length) {
    const noUser = groupBy(win.filter((r) => r.code === "0xc0000064"), (r) => r.ip ?? "(no IP)");
    for (const [ip, list] of noUser) {
      const users = [...new Set(list.map((r) => r.user))];
      if (users.length < o.enumUsers) continue;
      add({
        id: "win-nouser",
        severity: "medium",
        title: `Username guessing from ${ip}`,
        detail: `${plural(list.length, "4625 failure")} with sub-status 0xC0000064 (no such user) for ${plural(users.length, "username")}: ${listSome(users, 8)}. The source is trying a list of names.`,
        attack: "T1110",
        evidence: list,
      });
    }
    const locked = win.filter((r) => r.code === "0xc0000234");
    if (locked.length) {
      add({
        id: "win-locked",
        severity: "medium",
        title: "Account lockouts",
        detail: `${plural(locked.length, "event")} for locked-out accounts (0xC0000234 / 4740): ${listSome([...new Set(locked.map((r) => r.user))])}. Guessing continued after the lockout threshold.`,
        attack: "T1110",
        evidence: locked,
      });
    }
    const remote = win.filter((r) => r.result === "success" && (r.logonType === 10 || r.logonType === 3) && ipScope(r.ip) === "external" && !/\$$/.test(r.user ?? ""));
    for (const [type, list] of groupBy(remote, (r) => r.logonType)) {
      add({
        id: `win-remote-${type}`,
        severity: type === 10 ? "high" : "medium",
        title: type === 10 ? "RDP logon from an external IP" : "Network logon from an external IP",
        detail: `${plural(list.length, "successful logon")} of type ${type} (${LOGON_TYPES[type]}) from outside addresses: ${listSome([...new Set(list.map((r) => `${r.user} ← ${r.ip}`))], 4)}. ${type === 10 ? "RDP should not be reachable from the internet." : "SMB / network logons from the internet usually mean an exposed service."}`,
        attack: type === 10 ? "T1021.001, T1078" : "T1078",
        evidence: list,
      });
    }
  }

  // --- Linux specifics
  const linux = rows.filter((r) => r.source === "linux");
  if (linux.length) {
    for (const [ip, list] of groupBy(linux.filter((r) => r.code === "invalid-user"), (r) => r.ip)) {
      const users = [...new Set(list.map((r) => r.user))];
      if (users.length < o.enumUsers) continue;
      add({
        id: "ssh-invalid",
        severity: "medium",
        title: `Invalid-user guessing from ${ip}`,
        detail: `${ip} tried ${plural(users.length, "username")} that do not exist on this host: ${listSome(users, 10)}. Typical of automated SSH scanners working through a wordlist.`,
        attack: "T1110",
        evidence: list,
      });
    }
    const root = linux.filter((r) => r.result === "success" && r.user === "root");
    if (root.length) {
      const ext = root.some((r) => ipScope(r.ip) === "external");
      add({
        id: "ssh-root",
        severity: ext || root.some((r) => attackIps.has(r.ip)) ? "high" : "medium",
        title: "Root logged in over SSH",
        detail: `${plural(root.length, "successful root login")} from ${listSome([...new Set(root.map((r) => r.ip))])}. Direct root SSH should be disabled (PermitRootLogin no); find out who this was.`,
        attack: "T1078.003",
        evidence: root,
      });
    }
  }

  const order = { high: 0, medium: 1, low: 2, info: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || b.count - a.count);
  return findings;
}

// ------------------------------------------------------------------ roll-ups

function summariseUsers(rows) {
  return [...groupBy(rows, (r) => r.user)].map(([user, list]) => {
    const ok = list.filter((r) => r.result === "success");
    return {
      user,
      total: list.length,
      successes: ok.length,
      failures: list.filter((r) => r.result === "failure").length,
      interrupted: list.filter((r) => r.result === "interrupted").length,
      mfaFails: list.filter(isMfaFail).length,
      ips: new Set(list.map((r) => r.ip).filter(Boolean)).size,
      countries: [...new Set(list.map((r) => r.country).filter(Boolean))],
      lastSuccess: ok.length ? ok[ok.length - 1].time : null,
      lastSuccessIp: ok.length ? ok[ok.length - 1].ip : null,
    };
  }).sort((a, b) => b.failures - a.failures || b.total - a.total);
}

function summariseIps(rows) {
  return [...groupBy(rows, (r) => r.ip)].map(([ip, list]) => {
    const users = [...new Set(list.map((r) => r.user).filter(Boolean))];
    return {
      ip,
      scope: ipScope(ip),
      total: list.length,
      successes: list.filter((r) => r.result === "success").length,
      failures: list.filter((r) => r.result === "failure").length,
      users: users.length,
      userList: users.slice(0, 10),
      countries: [...new Set(list.map((r) => r.country).filter(Boolean))],
      first: list[0].time,
      last: list[list.length - 1].time,
      tools: [...new Set(list.map((r) => toolAgent(r.ua)?.name).filter(Boolean))],
    };
  }).sort((a, b) => b.failures - a.failures || b.total - a.total);
}

/** Failures and successes per hour (or per day when the data spans more than 7 days). */
export function histogram(rows) {
  const timed = rows.filter((r) => r.t != null);
  if (!timed.length) return { unit: "hour", buckets: [] };
  const min = timed[0].t;
  const max = timed[timed.length - 1].t;
  const unit = max - min > 7 * 24 * HOUR ? "day" : "hour";
  const size = unit === "day" ? 24 * HOUR : HOUR;
  const first = Math.floor(min / size) * size;
  const n = Math.min(Math.floor((max - first) / size) + 1, 400);
  const buckets = Array.from({ length: n }, (_, i) => {
    const t = first + i * size;
    const s = new Date(t).toISOString();
    return { t, label: unit === "day" ? s.slice(0, 10) : `${s.slice(0, 10)} ${s.slice(11, 13)}:00`, failures: 0, successes: 0, other: 0 };
  });
  for (const r of timed) {
    const i = Math.floor((r.t - first) / size);
    if (i < 0 || i >= n) continue;
    if (r.result === "failure") buckets[i].failures++;
    else if (r.result === "success") buckets[i].successes++;
    else buckets[i].other++;
  }
  return { unit, buckets, capped: Math.floor((max - first) / size) + 1 > n };
}

export const FORMAT_NAMES = {
  "entra-csv": "Microsoft Entra ID sign-in export (CSV)",
  "entra-json": "Microsoft Entra ID sign-ins (JSON)",
  json: "JSON sign-in records",
  "windows-xml": "Windows Security events (XML)",
  "windows-csv": "Windows Security events (CSV)",
  "linux-auth": "Linux auth.log / secure (sshd)",
  csv: "Generic CSV",
  unknown: "Unrecognised",
  empty: "Empty",
};

/** Parse and analyse. Returns { format, formatName, rows, skipped, truncated, counts, findings, users, ips, histogram }. */
export function analyzeSigninLog(text, opts = {}) {
  const parsed = parseSigninLog(text, opts);
  const { rows } = parsed;
  const counts = {
    rows: rows.length,
    success: rows.filter((r) => r.result === "success").length,
    failure: rows.filter((r) => r.result === "failure").length,
    interrupted: rows.filter((r) => r.result === "interrupted").length,
    users: new Set(rows.map((r) => r.user).filter(Boolean)).size,
    ips: new Set(rows.map((r) => r.ip).filter(Boolean)).size,
    untimed: rows.filter((r) => r.t == null).length,
  };
  return {
    ...parsed,
    formatName: FORMAT_NAMES[parsed.format] ?? parsed.format,
    counts,
    findings: detect(rows, opts),
    users: summariseUsers(rows),
    ips: summariseIps(rows),
    histogram: histogram(rows),
  };
}

export const CSV_COLUMNS = ["time", "user", "ip", "country", "city", "app", "result", "code", "reason", "client", "ua", "mfa", "logonType", "eventId", "source", "n"];

/** Normalised rows as CSV text. */
export function rowsToCsv(rows) {
  const q = (v) => {
    const s = String(v ?? "");
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s; // keep spreadsheet formulas from running
    return /[",\n\r]/.test(safe) || safe !== s ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  return [CSV_COLUMNS.map((c) => (c === "n" ? "line" : c)).join(",")].concat(rows.map((r) => CSV_COLUMNS.map((c) => q(r[c])).join(","))).join("\n");
}

/** Plain-text report for a ticket or chat. */
export function reportText(res) {
  const c = res.counts;
  const lines = [
    `Sign-in log analysis (${res.formatName})`,
    `${c.rows} sign-ins: ${c.success} success, ${c.failure} failure, ${c.interrupted} interrupted; ${c.users} users, ${c.ips} source IPs.`,
    "",
    res.findings.length ? "Findings:" : "No attack pattern found.",
  ];
  for (const f of res.findings) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.title}${f.attack ? ` (${f.attack})` : ""}`);
    lines.push(`    ${f.detail}`);
  }
  const topIps = res.ips.filter((i) => i.failures).slice(0, 10);
  if (topIps.length) {
    lines.push("", "Top failing IPs:");
    for (const i of topIps) lines.push(`  ${i.ip}  failures=${i.failures} successes=${i.successes} users=${i.users}${i.countries.length ? ` countries=${i.countries.join("/")}` : ""}`);
  }
  return lines.join("\n");
}

// ------------------------------------------------------------------ fictional samples (documentation IPs, .example domains)

const D = "northwind-trading.example";
const pad = (n) => String(n).padStart(2, "0");
const at = (h, m, sec = 0) => `2026-12-20T${pad(h)}:${pad(m)}:${pad(sec)}Z`;
const csvLine = (cells) => cells.map((c) => (/[",]/.test(String(c)) ? `"${String(c).replace(/"/g, '""')}"` : c)).join(",");

function entraSample() {
  const head = ["Date (UTC)", "Request ID", "User", "Username", "Application", "IP address", "Location", "Status", "Sign-in error code", "Failure reason", "Client app", "Operating System", "Browser", "Multifactor authentication result", "Conditional Access", "User agent"];
  const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
  const rows = [];
  let id = 1000;
  const add = (time, name, upn, app, ip, loc, status, code, reason, client, os, browser, mfa, ca, ua) =>
    rows.push([time, `0f3c${id++}-aa11-4b2c-9d00-5e6f7a8b9c0d`, name, upn, app, ip, loc, status, code, reason, client, os, browser, mfa, ca, ua]);
  add(at(8, 2), "Aisha Rahman", `a.rahman@${D}`, "Office 365 Exchange Online", "192.0.2.10", "London, England, GB", "Success", 0, "", "Browser", "Windows 10", "Chrome 131", "MFA successfully completed", "Success", BROWSER);
  add(at(9, 55), "Jonah Doe", `j.doe@${D}`, "Microsoft Teams", "192.0.2.10", "London, England, GB", "Success", 0, "", "Mobile Apps and Desktop clients", "Windows 10", "", "MFA requirement satisfied by claim in the token", "Success", BROWSER);
  const sprayed = ["a.rahman", "j.doe", "m.okafor", "l.chen", "p.novak", "s.iyer", "t.berg", "r.alvarez", "k.mensah", "e.lindqvist", "h.sato", "f.duarte"];
  sprayed.forEach((u, i) => {
    const ok = u === "m.okafor";
    add(at(9, 1 + i, 7 * i % 60), u, `${u}@${D}`, "Office 365 Exchange Online", "203.0.113.45", "Amsterdam, North Holland, NL", "Failure", ok ? 53003 : 50126,
      ok ? "Access has been blocked by Conditional Access policies. The access policy does not allow token issuance." : "Error validating credentials due to invalid username or password.",
      "Authenticated SMTP", "", "", "", ok ? "Failure" : "Not Applied", "BAV2ROPC");
  });
  for (let i = 0; i < 6; i++) {
    add(at(10, 1 + i * 2, 15), "Jonah Doe", `j.doe@${D}`, "OfficeHome", "198.51.100.77", "Sao Paulo, Sao Paulo, BR", "Failure", 500121, "Authentication failed during strong authentication request.", "Browser", "Windows 10", "Edge 131",
      i % 2 ? "MFA denied; user declined the authentication" : "MFA denied; user did not respond to mobile app notification", "Not Applied", BROWSER);
  }
  add(at(10, 14, 40), "Jonah Doe", `j.doe@${D}`, "OfficeHome", "198.51.100.77", "Sao Paulo, Sao Paulo, BR", "Success", 0, "", "Browser", "Windows 10", "Edge 131", "MFA successfully completed", "Success", BROWSER);
  add(at(11, 5), "Lena Chen", `l.chen@${D}`, "Microsoft Teams", "192.0.2.11", "London, England, GB", "Success", 0, "", "Browser", "macOS", "Safari 18", "MFA successfully completed", "Success", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15");
  return [csvLine(head), ...rows.map(csvLine)].join("\n");
}

function windowsSample() {
  const ev = (id, time, data) => `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/><EventID>${id}</EventID><Level>0</Level><Keywords>${id === 4625 ? "0x8010000000000000" : "0x8020000000000000"}</Keywords><TimeCreated SystemTime="${time.replace("Z", ".1234567Z")}"/><Computer>FS01.corp.${D}</Computer></System><EventData>${Object.entries(data).map(([k, v]) => `<Data Name="${k}">${v}</Data>`).join("")}</EventData></Event>`;
  const fail = (time, user, sub, ip = "203.0.113.80", type = 3) => ev(4625, time, { TargetUserName: user, TargetDomainName: "CORP", Status: "0xc000006d", FailureReason: "%%2313", SubStatus: sub, LogonType: type, WorkstationName: "-", IpAddress: ip, IpPort: 50000 + Math.floor(Math.random() * 9000) });
  const ok = (time, user, ip, type) => ev(4624, time, { TargetUserName: user, TargetDomainName: "CORP", LogonType: type, WorkstationName: "-", IpAddress: ip, IpPort: 51515, AuthenticationPackageName: "Negotiate" });
  const out = [ok(at(7, 55), "svc-backup", "10.0.4.15", 3)];
  ["admin", "test", "scanner", "backup", "user1", "guest"].forEach((u, i) => out.push(fail(at(8, 0, i * 6), u, "0xc0000064")));
  for (let i = 0; i < 18; i++) out.push(fail(at(8, 1 + Math.floor(i / 2), (i % 2) * 30), "Administrator", "0xc000006a"));
  out.push(fail(at(8, 11, 5), "j.doe", "0xc0000234"));
  out.push(ok(at(8, 12, 30), "Administrator", "203.0.113.80", 10));
  out.push(ok(at(9, 0), "a.rahman", "10.0.4.22", 2));
  return `<Events>\n${out.join("\n")}\n</Events>`;
}

function linuxSample() {
  const L = (time, pid, msg) => `Dec 20 ${time} web01 sshd[${pid}]: ${msg}`;
  const out = [L("06:58:12", 1180, "Accepted publickey for deploy from 10.0.0.12 port 51122 ssh2: ED25519 SHA256:k3yF1ngerPrintExampleOnly0000000000000"),
    "Dec 20 07:00:01 web01 CRON[1201]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"];
  ["admin", "oracle", "test", "ubuntu", "guest", "pi", "ftpuser"].forEach((u, i) => {
    const port = 40100 + i;
    out.push(L(`07:10:${pad(i * 4)}`, 1300 + i, `Invalid user ${u} from 198.51.100.23 port ${port}`));
    out.push(L(`07:10:${pad(i * 4 + 2)}`, 1300 + i, `Failed password for invalid user ${u} from 198.51.100.23 port ${port} ssh2`));
  });
  for (let i = 0; i < 12; i++) out.push(L(`07:2${Math.floor(i / 6)}:${pad((i % 6) * 9)}`, 1400 + i, `Failed password for root from 203.0.113.99 port ${45000 + i} ssh2`));
  out.push(L("07:22:10", 1420, "message repeated 3 times: [ Failed password for root from 203.0.113.99 port 45020 ssh2]"));
  out.push(L("07:22:40", 1421, "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.99  user=root"));
  out.push(L("07:23:05", 1422, "Accepted password for root from 203.0.113.99 port 45031 ssh2"));
  out.push(L("07:23:05", 1422, "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)"));
  out.push(L("08:15:00", 1500, "Accepted publickey for deploy from 10.0.0.12 port 51190 ssh2: ED25519 SHA256:k3yF1ngerPrintExampleOnly0000000000000"));
  return out.join("\n");
}

export const SAMPLES = { entra: entraSample, windows: windowsSample, linux: linuxSample };
