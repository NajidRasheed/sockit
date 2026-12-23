// Web server access log analyser: Apache / Nginx (common, combined, vhost_combined) and IIS W3C. Pure logic, no DOM.

// Combined: [vhost:port] ip ident user [time] "request" status size "referer" "user-agent"
const LINE_RE = /^(?:\S+:\d+ )?(\S+) \S+ (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;

// IIS default field order, used when a log has no #Fields header.
const IIS_DEFAULT = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken".split(" ");
const IIS_LINE = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} /;

// Checked against the URL-decoded request line. Order sets display order.
export const ATTACKS = [
  { id: "jndi", severity: "high", label: "Log4Shell / JNDI injection", attack: "T1190", re: /\$\{(?:jndi|\$\{|lower:|upper:|env:|sys:|::-)/i },
  { id: "sqli", severity: "high", label: "SQL injection", attack: "T1190", re: /\bunion\b[\s\S]{0,40}\bselect\b|'\s*(?:or|and)\s*'?\d*'?\s*=|\b(?:or|and)\s+\d+\s*=\s*\d+|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b|;\s*drop\s+table\b|\bselect\b[\s\S]{1,60}\bfrom\b|'\s*--|\/\*\*\//i },
  { id: "xss", severity: "high", label: "Cross-site scripting", attack: "T1189", re: /<\s*script|javascript\s*:|\bon(?:error|load|mouseover|focus)\s*=|<\s*svg[\s/]|<\s*img[^>]*\bsrc|\balert\s*\(|document\.cookie/i },
  { id: "traversal", severity: "high", label: "Path traversal / file inclusion", attack: "T1190", re: /\.\.[\\/]|\/etc\/(?:passwd|shadow|hosts)\b|\bwin\.ini\b|\bboot\.ini\b|\/proc\/self\/|php:\/\/(?:filter|input)/i },
  { id: "cmdi", severity: "high", label: "Command injection", attack: "T1190", re: /(?:;|\||`|\$\(|&&)\s*(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|cmd(?:\.exe)?|ping|nslookup)\b/i },
  { id: "rfi", severity: "high", label: "Remote file inclusion / SSRF", attack: "T1190", re: /[?&][\w.-]+=(?:https?|ftp|gopher|dict|file|data):/i },
  { id: "sensitive", severity: "medium", label: "Probe for secrets or config", attack: "T1595.003", re: /\/(?:\.env\b|\.git\/|\.svn\/|\.aws\/|\.ssh\/|\.DS_Store|wp-config\.php|config\.(?:php|json|ya?ml)\b|phpinfo\.php|server-status\b|web\.config\b|[\w-]*backup[\w-]*\.(?:zip|sql|tar|gz)\b|[\w-]+\.sql\b)/i },
  { id: "webshell", severity: "medium", label: "Web shell or admin panel probe", attack: "T1505.003", re: /\/(?:shell|cmd|c99|r57|wso|b374k)\.(?:php|aspx?|jsp)\b|\/(?:phpmyadmin|pma|manager\/html|cgi-bin\/|actuator\b|solr\/admin|HNAP1)\b/i },
];
// Header values (User-Agent, Referer) are only checked for injection classes that are commonly sent there.
const HEADER_ATTACKS = new Set(["jndi", "sqli", "xss", "cmdi"]);

const SCANNER_UA = /\b(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|feroxbuster|acunetix|nessus|openvas|wfuzz|hydra|whatweb|joomscan|commix|arachni|netsparker|burp)/i;
const SCRIPT_UA = /^-?$|\b(python-requests|python-urllib|curl\/|wget\/|go-http-client|libwww-perl|java\/|okhttp|powershell|httpclient)/i;
const LOGIN_PATH = /login|signin|sign-in|wp-login|xmlrpc|auth|session|account/i;
const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/** URL-decode up to three times (double encoding), tolerating malformed % sequences. */
export function decode(s) {
  let out = String(s);
  for (let i = 0; i < 3; i++) {
    let next;
    try {
      next = decodeURIComponent(out.replace(/\+/g, " "));
    } catch {
      next = out.replace(/\+/g, " ").replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === out) break;
    out = next;
  }
  return out;
}

/** Log timestamp → epoch ms (Apache "10/Oct/2026:13:55:36 +0000" or IIS "2026-10-10 13:55:36", UTC). NaN if unknown. */
export function parseTime(t) {
  if (!t) return NaN;
  let m = t.match(/^(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-])(\d{2})(\d{2}))?/);
  if (m) {
    const mon = MONTHS[m[2].toLowerCase()];
    if (mon === undefined) return NaN;
    const off = m[7] ? (m[7] === "-" ? -1 : 1) * (Number(m[8]) * 60 + Number(m[9])) : 0;
    return Date.UTC(+m[3], mon, +m[1], +m[4], +m[5], +m[6]) - off * 60000;
  }
  m = t.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (m) return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  return NaN;
}

function unparsed(line) {
  return { raw: line, parsed: false, format: "raw", ip: (line.match(/^\S+/) || [""])[0], request: line, path: line, method: "", status: 0, ua: "", hasUa: false, referer: "" };
}

/** Parse one IIS W3C data line with the given #Fields list. */
export function parseIisLine(line, fields = IIS_DEFAULT) {
  const parts = line.split(" ");
  if (parts.length < fields.length) return unparsed(line);
  const f = {};
  fields.forEach((name, i) => (f[name.toLowerCase()] = parts[i] === "-" ? "" : parts[i]));
  const method = f["cs-method"] ?? "";
  const path = (f["cs-uri-stem"] ?? "") + (f["cs-uri-query"] ? `?${f["cs-uri-query"]}` : "");
  const proto = f["cs-version"] ?? "";
  const hasUa = "cs(user-agent)" in f;
  return {
    raw: line, parsed: true, format: "iis", ip: f["c-ip"] ?? "", user: f["cs-username"] ?? "", time: [f.date, f.time].filter(Boolean).join(" "),
    request: [method, path, proto].filter(Boolean).join(" "), method, path, proto, status: Number(f["sc-status"]) || 0, size: f["sc-bytes"] ?? "",
    referer: (f["cs(referer)"] ?? "").replace(/\+/g, " "), ua: (f["cs(user-agent)"] ?? "").replace(/\+/g, " "), hasUa,
  };
}

/** Parse one Apache / Nginx log line. Unparseable lines still get scanned as raw text. */
export function parseLine(line) {
  if (IIS_LINE.test(line)) return parseIisLine(line);
  const m = line.match(LINE_RE);
  if (!m) return unparsed(line);
  const [method = "", path = "", proto = ""] = m[4].split(" ");
  const hasUa = m[8] !== undefined;
  return { raw: line, parsed: true, format: hasUa ? "combined" : "common", ip: m[1], user: m[2], time: m[3], request: m[4], method, path, proto, status: Number(m[5]), size: m[6], referer: m[7] ?? "", ua: m[8] ?? "", hasUa };
}

/** Attack hits for one parsed entry. */
export function scanEntry(e) {
  const target = decode(e.request);
  const hits = ATTACKS.filter((a) => a.re.test(target)).map(({ id, severity, label, attack }) => ({ id, severity, label, attack }));
  for (const [where, value] of [["User-Agent", e.ua], ["Referer", e.referer]]) {
    if (!value || value === "-") continue;
    const v = decode(value);
    for (const a of ATTACKS) {
      if (!HEADER_ATTACKS.has(a.id) || hits.some((x) => x.id === a.id) || !a.re.test(v)) continue;
      hits.push({ id: a.id, severity: a.severity, label: `${a.label} (in ${where})`, attack: a.attack });
    }
  }
  const scanner = e.ua.match(SCANNER_UA);
  if (scanner) hits.push({ id: "scanner", severity: "medium", label: `Scanner user-agent (${scanner[1]})`, attack: "T1595.002" });
  else if (e.parsed && e.hasUa && SCRIPT_UA.test(e.ua)) hits.push({ id: "script", severity: "low", label: e.ua && e.ua !== "-" ? "Scripted client user-agent" : "Empty user-agent", attack: null });
  return { decoded: target, hits };
}

/** Largest number of timestamps (sorted ms) that fall inside any window of `ms`. Returns { count, at }. */
function peak(times, ms = 60000) {
  let best = { count: 0, at: NaN };
  for (let i = 0, j = 0; j < times.length; j++) {
    while (times[j] - times[i] >= ms) i++;
    if (j - i + 1 > best.count) best = { count: j - i + 1, at: times[i] };
  }
  return best;
}

const iso = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString().replace(".000Z", "Z") : "?");

/** Analyse a whole log. Returns entries, per-IP summary, status counts and findings ({severity,title,detail,attack}). */
export function analyzeLog(text, { maxLines = 50000, rateThreshold = 60, burst5xx = 10 } = {}) {
  const all = String(text).split(/\r?\n/);
  let fields = null;
  const entries = [];
  let truncated = false;
  for (const rawLine of all) {
    const l = rawLine.trim();
    if (!l) continue;
    if (l.startsWith("#")) {
      const f = l.match(/^#Fields:\s*(.+)$/i);
      if (f) fields = f[1].trim().split(/\s+/);
      continue;
    }
    if (entries.length >= maxLines) {
      truncated = true;
      break;
    }
    const e = fields ? parseIisLine(l, fields) : parseLine(l);
    const { decoded, hits } = scanEntry(e);
    const attack = hits.some((h) => h.severity !== "low" && h.id !== "scanner");
    entries.push({ n: entries.length + 1, ...e, ms: parseTime(e.time), decoded, hits, succeeded: attack && e.status >= 200 && e.status < 300 });
  }

  const byIp = new Map();
  const statusCounts = {};
  const uaCounts = new Map();
  for (const e of entries) {
    if (e.status) statusCounts[e.status] = (statusCounts[e.status] ?? 0) + 1;
    if (e.hasUa) uaCounts.set(e.ua || "-", (uaCounts.get(e.ua || "-") ?? 0) + 1);
    const s = byIp.get(e.ip) ?? { ip: e.ip, requests: 0, attacks: 0, types: new Set(), errors: 0, loginPosts: 0, first: e.time, last: e.time, times: [], scanners: new Set() };
    s.requests++;
    if (e.time) s.last = e.time;
    if (Number.isFinite(e.ms)) s.times.push(e.ms);
    if (e.status >= 400) s.errors++;
    if (e.method === "POST" && LOGIN_PATH.test(e.path)) s.loginPosts++;
    if (e.hits.some((h) => h.severity !== "low" && h.id !== "scanner")) s.attacks++;
    for (const h of e.hits) {
      s.types.add(h.label);
      if (h.id === "scanner") s.scanners.add(h.label.replace(/^.*\(|\)$/g, ""));
    }
    byIp.set(e.ip, s);
  }
  const ips = [...byIp.values()]
    .map(({ times, scanners, ...s }) => {
      times.sort((a, b) => a - b);
      return { ...s, types: [...s.types], scanners: [...scanners], peakPerMinute: peak(times) };
    })
    .sort((a, b) => b.attacks - a.attacks || b.requests - a.requests);

  const findings = [];
  // Attacks the server answered with 2xx, grouped by IP and attack type.
  const ok = new Map();
  for (const e of entries.filter((x) => x.succeeded)) {
    for (const h of e.hits.filter((x) => x.severity !== "low" && x.id !== "scanner")) {
      const k = `${e.ip}|${h.id}`;
      const g = ok.get(k) ?? { ip: e.ip, hit: h, lines: [], statuses: new Set(), posts: 0 };
      g.lines.push(e.n);
      g.statuses.add(e.status);
      if (e.method === "POST") g.posts++;
      ok.set(k, g);
    }
  }
  for (const g of ok.values()) {
    const shell = g.hit.id === "webshell" && g.posts > 0;
    findings.push({
      severity: "high",
      title: shell ? `${g.ip}: POST to a web shell path answered with HTTP ${[...g.statuses].join("/")}` : `${g.ip}: ${g.hit.label} answered with HTTP ${[...g.statuses].join("/")}`,
      detail: `${g.lines.length} request${g.lines.length === 1 ? "" : "s"} (line${g.lines.length === 1 ? "" : "s"} ${g.lines.slice(0, 8).join(", ")}${g.lines.length > 8 ? ", …" : ""}). A success code on an attack request does not prove it worked: compare the response size with normal requests and check the application logs.`,
      attack: shell ? "T1505.003" : g.hit.attack,
    });
  }
  for (const s of ips) {
    if (s.attacks) {
      const kinds = s.types.filter((t) => !/^Scanner|^Scripted|^Empty/.test(t));
      findings.push({ severity: s.attacks >= 5 ? "high" : "medium", title: `${s.ip}: ${s.attacks} attack request${s.attacks === 1 ? "" : "s"}`, detail: `Types: ${kinds.join(", ")}. Seen ${s.first ?? "?"} → ${s.last ?? "?"}.`, attack: "T1190" });
    }
    if (s.scanners.length) findings.push({ severity: "medium", title: `${s.ip}: vulnerability scanner (${s.scanners.join(", ")})`, detail: "The user-agent names a known scanning tool. Authorised scans should be on a change ticket; otherwise this is reconnaissance.", attack: "T1595.002" });
    if (s.loginPosts >= 10) findings.push({ severity: "high", title: `${s.ip}: ${s.loginPosts} POSTs to login pages`, detail: "Repeated login submissions from one address: password guessing or credential stuffing.", attack: "T1110" });
    if (s.requests >= 20 && s.errors / s.requests > 0.5) findings.push({ severity: "medium", title: `${s.ip}: ${Math.round((100 * s.errors) / s.requests)}% of ${s.requests} requests failed`, detail: "Mostly 4xx/5xx responses: typical of directory brute-forcing or vulnerability scanning.", attack: "T1595.003" });
    if (s.peakPerMinute.count >= rateThreshold) findings.push({ severity: "medium", title: `${s.ip}: ${s.peakPerMinute.count} requests in one minute`, detail: `Peak starting ${iso(s.peakPerMinute.at)}. Far faster than a person browsing: automated crawling, brute force or a flood.`, attack: "T1595" });
  }
  const t5 = entries.filter((e) => e.status >= 500 && Number.isFinite(e.ms)).map((e) => e.ms).sort((a, b) => a - b);
  const p5 = peak(t5);
  if (p5.count >= burst5xx) findings.push({ severity: "medium", title: `Burst of ${p5.count} server errors (5xx) in one minute`, detail: `Starting ${iso(p5.at)}. Sudden 5xx spikes can mean exploitation attempts crashing the application, or a denial-of-service.`, attack: "T1499" });
  const unparsedCount = entries.filter((e) => !e.parsed).length;
  if (unparsedCount) findings.push({ severity: "info", title: `${unparsedCount} line${unparsedCount === 1 ? "" : "s"} not in a known access-log format`, detail: "They were still scanned for attack patterns as raw text." });

  const userAgents = [...uaCounts.entries()].map(([ua, count]) => ({ ua, count })).sort((a, b) => b.count - a.count);
  const flagged = entries.filter((e) => e.hits.length);
  return { total: entries.length, parsed: entries.length - unparsedCount, truncated, entries, flagged, ips, statusCounts, userAgents, findings };
}
