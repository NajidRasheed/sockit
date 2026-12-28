// "Paste anything": guess what a blob of text is and which SOCkit tools should open it. Pure logic, no DOM.
// detect(text) -> [{ slug, score, reason }] best first. Only tools listed in tools.js are returned.
// Only the first ~200 KB is examined and every pattern is bounded, so a 1 MB paste stays fast.

import { TOOLS } from "../tools.js";
import { extractIocs } from "./ioc.js";
import { detectType } from "./emailauth.js";

const SCAN = 200_000; // characters examined
const IOC_SCAN = 60_000; // characters handed to the IOC extractor
const MAX_LINES = 3000;
const LIMIT = 5;

const KNOWN = new Set(TOOLS.map((t) => t.slug));

// --- patterns (all linear: bounded repeats, no nested quantifiers)
const EMAIL_HEADERS = ["Received", "Authentication-Results", "DKIM-Signature", "Return-Path", "Received-SPF", "ARC-Seal", "ARC-Authentication-Results", "Message-ID", "X-Originating-IP", "X-MS-Exchange-Organization-AuthAs", "Delivered-To", "X-Mailer"];
const EMAIL_HEADER_RE = new RegExp(`^(${EMAIL_HEADERS.join("|")}):`, "gim");
const BASIC_HEADER_RE = /^(From|To|Subject|Date|Reply-To|MIME-Version|Cc):/gim;
const SEC_HEADERS = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy", "X-XSS-Protection"];
const SEC_HEADER_RE = new RegExp(`^(${SEC_HEADERS.join("|")})\\s*:`, "gim");
const WEB_LOG_RE = /^\S{1,100} \S{1,100} \S{1,200} \[[^\]\n]{10,40}\] "[A-Z]{3,10} \S{1,4000}(?: [^"\n]{0,20})?" \d{3} (?:\d+|-)/;
const IIS_FIELDS_RE = /^#Fields: date time .{0,200}cs-uri-stem/m;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,2000}/;
const PS_ENC_RE = /(?:^|[\s"'])[-/–](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+["']?[A-Za-z0-9+/]{16,}/i;
const PS_HINT_RE = /\bpowershell(?:\.exe)?\b|\bpwsh\b|FromBase64String|\bIEX\b|Invoke-Expression|Invoke-WebRequest|DownloadString|Net\.WebClient|-nop\b|-w(?:indowstyle)?\s+hidden/gi;
const LOLBINS = ["certutil", "mshta", "rundll32", "regsvr32", "bitsadmin", "wmic", "msiexec", "cscript", "wscript", "installutil", "regasm", "regsvcs", "msbuild", "cmstp", "odbcconf", "forfiles", "schtasks", "vssadmin", "bcdedit", "wevtutil", "esentutl", "expand", "makecab", "certreq", "msdt", "hh", "pcalua", "mavinject", "ntdsutil", "reg"];
const LOLBIN_RE = new RegExp(`(?:^|[\\s"'\\\\/&|(])(${LOLBINS.join("|")})(?:\\.exe)?(?=[\\s"']|$)`, "gim");
const LOLBIN_STRICT = new Set(["hh", "expand", "reg"]); // short names: need .exe or a typical switch nearby
const LINUX_RULES = [
  [/\/dev\/(?:tcp|udp)\/[\w.-]{1,255}\/\d{1,5}/, "a /dev/tcp reverse shell"],
  [/\b(?:curl|wget)\b[^\n|]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/, "curl / wget piped into a shell"],
  [/\bnc(?:at)?\b[^\n]{0,200}\s-[a-z]*e\s+\/bin\/(?:ba)?sh/, "netcat spawning a shell"],
  [/\bbase64\s+(?:-d|--decode)\b[^\n]{0,200}\|\s*(?:ba)?sh\b/, "base64 decoded into a shell"],
  [/\bpython[23]?\s+-c\s+["'][^\n]{0,300}socket/, "a Python socket one-liner"],
  [/\bmkfifo\b[^\n]{0,200}\bnc\b/, "a mkfifo + netcat shell"],
  [/\bchmod\s+(?:\+x|[0-7]?7[0-7]{2})\s+\/(?:tmp|dev\/shm|var\/tmp)\//, "chmod +x on a file in /tmp"],
  [/\bcrontab\b[^\n]{0,40}(?:-l|-e|-r)|\/etc\/cron\.\w+\//, "a crontab change"],
];
const CMD_CARET_RE = /\w\^\w(?:\^?\w){0,40}\^\w/g;
const CMD_SUBSTR_RE = /%[A-Za-z_][\w]{0,40}:~-?\d{1,4}(?:,-?\d{1,4})?%/;
const CMD_DELAYED_RE = /\bcmd(?:\.exe)?\b[^\n]{0,40}\/v(?::on)?\b[^\n]{0,400}![A-Za-z_]\w{0,40}(?::~-?\d{1,4}(?:,-?\d{1,4})?)?!/i;
const AADSTS_RE = /\bAADSTS\d{5,8}\b/;
const SIGNIN_FIELDS_RE = /userPrincipalName|appDisplayName|conditionalAccessStatus|ResultType|errorCode|ResultDescription|Sign-in error code|riskLevelDuringSignIn/gi;
const EVENT_XML_RE = /<Event\s+xmlns=["']http:\/\/schemas\.microsoft\.com\/win\/2004\/08\/events\/event["']|<EventID(?:\s[^>]{0,80})?>\d{1,5}<\/EventID>/i;
const CEF_RE = /(?:^|\s)CEF:\d\|/m;
const LEEF_RE = /(?:^|\s)LEEF:\d(?:\.\d)?\|/m;
const MITRE_RE = /\b(?:T\d{4}(?:\.\d{3})?|TA00\d{2})\b/g;
const CVSS_RE = /\bCVSS:[234]\.\d\/AV:[NALP]\b|\bAV:[NALP]\/AC:[LH]\/(?:PR|Au):/;
const SID_RE = /\bS-1-(?:0|1|2|3|5|15|16|18)(?:-\d{1,10}){1,14}\b/g;
const UAC_RE = /\b(?:userAccountControl|User Account Control|UAC(?:\s+flags?|\s+value)?)\b["'\s]{0,3}[:=]?\s*["']?(?:0x[0-9a-f]{1,8}|\d{1,10})\b/i;
const MASK_RE = /\b(?:Access\s*Mask|AccessMask|Accesses|GrantedAccess|DesiredAccess|Access\s*Rights?|Access\s*List)\b["'\s]{0,3}[:=]?\s*["']?0x[0-9a-f]{1,8}\b/i;
const UA_RE = /\bMozilla\/\d\.\d \(|\b(?:curl|Wget|python-requests|Go-http-client|okhttp)\/\d/;
const PEM_CERT_RE = /-----BEGIN (?:TRUSTED )?CERTIFICATE-----/;
const SAFELINKS_RE = /safelinks\.protection\.outlook\.com|urldefense(?:\.proofpoint)?\.com|urldefense\.us|\/\/l\.facebook\.com\/l\.php|linkedin\.com\/redir\/redirect|google\.[a-z.]{2,6}\/url\?/i;
const DEFANGED_RE = /\bhxxps?\b|\[\.\]|\(\.\)|\[dot\]|\[:\/\/\]|\[@\]/i;
const HIDDEN_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD]/g;
const TS_LINE_RE = /^\s*\[?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4},? \d{1,2}:\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} \d{2}:\d{2}:\d{2}|\d{2}:\d{2}:\d{2})/;
const HTML_RE = /<!doctype html|<html[\s>]|<a\s[^>]{0,500}href\s*=|<form[\s>]|<iframe[\s>]|<body[\s>]|<meta\s[^>]{0,200}http-equiv/i;

/**
 * Rank SOCkit tools for a pasted blob.
 * @param {string} text
 * @returns {{ slug: string, score: number, reason: string }[]}
 */
export function detect(text) {
  const full = String(text ?? "");
  const s = full.length > SCAN ? full.slice(0, SCAN) : full;
  const t = s.trim();
  if (!t) return [];

  const best = new Map();
  const add = (slug, score, reason) => {
    const prev = best.get(slug);
    if (!prev || score > prev.score) best.set(slug, { slug, score, reason });
  };

  const lines = t.split(/\r?\n/, MAX_LINES);
  const nonEmpty = lines.filter((l) => l.trim());
  const oneLine = nonEmpty.length <= 1;
  const short = t.length <= 600;
  const token = oneLine && !/\s/.test(t) ? t : null; // a single whitespace-free value

  // ---- email: full .eml, or a header block
  const headBlock = s.slice(0, 64_000);
  const emailHeaders = [...new Set([...headBlock.matchAll(EMAIL_HEADER_RE)].map((m) => canonHeader(m[1])))];
  const basicHeaders = new Set([...headBlock.matchAll(BASIC_HEADER_RE)].map((m) => canonHeader(m[1])));
  const multipart = /^Content-Type:\s*multipart\/[\w-]{1,30}/im.test(s) && /boundary\s*=/i.test(s);
  const attachment = /^Content-Disposition:\s*attachment/im.test(s);
  if ((multipart || attachment) && (emailHeaders.length || basicHeaders.size >= 2)) {
    const what = [multipart && "MIME multipart body", attachment && "attachment parts"].filter(Boolean).join(" with ");
    add("phishing-triage", 98, "Looks like a full reported email: get one scored phishing verdict");
    add("eml-attachment-extractor", 96, `Looks like a full .eml message: ${what}`);
    add("email-header-analyzer", 84, `Its header block can be checked for spoofing (${listOf(emailHeaders.length ? emailHeaders : [...basicHeaders])})`);
  } else if (emailHeaders.length >= 2 || (emailHeaders.length === 1 && basicHeaders.size >= 2)) {
    add("email-header-analyzer", 93, `Looks like raw email headers: ${listOf(emailHeaders)}`);
    const hasBody = /\r?\n\r?\n\S/.test(headBlock);
    add("phishing-triage", hasBody ? 95 : 80, hasBody ? "Raw email with headers and a body: get a scored phishing verdict" : "Email headers: a scored verdict (body checks need the full message)");
  } else if (emailHeaders.length === 1 || basicHeaders.size >= 3) {
    add("email-header-analyzer", 62, `Has email header fields: ${listOf([...emailHeaders, ...basicHeaders])}`);
  }

  // ---- process creation events (Sysmon 1 / Security 4688) and sign-in logs
  if (/<EventID[^>]*>\s*(?:1|4688)\s*<\/EventID>/.test(headBlock) || /^(?:Process Create:|A new process has been created\.)/m.test(headBlock)) {
    add("process-tree", 91, "Process creation events: build the parent/child process tree");
  }
  if (/sshd\[\d+\]: (?:Failed password|Accepted (?:password|publickey)|Invalid user)/.test(headBlock) || /Sign-in error code|AADSTS\d{5}.*\b(?:Failure|Interrupted)\b|<EventID[^>]*>\s*462[45]\s*<\/EventID>/.test(headBlock)) {
    add("signin-log-analyzer", 90, "Sign-in log: look for spraying, brute force and MFA fatigue");
  }

  // ---- HTML
  if (HTML_RE.test(s)) {
    const form = /<form[\s>]/i.test(s);
    add("html-link-inspector", multipart ? 70 : 86, form ? "HTML with a <form>: check where it posts and where the links really go" : "HTML markup: compare link text with where each link really goes");
  }

  // ---- Sigma rules (YAML with detection + condition)
  if (/^detection:\s*$/m.test(s) && /^\s+condition:/m.test(s) && /^(?:title|logsource):/m.test(s)) {
    add("sigma-converter", 97, "Sigma rule (title / logsource / detection / condition)");
  }

  // ---- certificates, tokens
  if (PEM_CERT_RE.test(s)) add("certificate-decoder", 97, "PEM certificate (-----BEGIN CERTIFICATE-----)");
  const jwt = s.match(JWT_RE);
  if (jwt) add("jwt-decoder", jwt[0].length >= t.length - 10 || /^(?:Authorization:\s*)?Bearer\s/i.test(t) ? 97 : 82, "Contains a JWT (eyJ… header.payload.signature)");

  // ---- email auth DNS records
  if (t.length < 8000) {
    const kind = detectType(t);
    if (kind) add("spf-dmarc-checker", 96, `${kind.toUpperCase()} record (${kind === "spf" ? "v=spf1" : kind === "dmarc" ? "v=DMARC1" : "v=DKIM1"})`);
  }
  if (!best.has("spf-dmarc-checker") && /(?:^|["\s])v=(?:spf1|DMARC1|DKIM1)\b/im.test(s) && !emailHeaders.length) {
    add("spf-dmarc-checker", 78, "Contains an SPF, DMARC or DKIM TXT record");
  }

  // ---- HTTP response headers
  const secHeaders = [...new Set([...headBlock.matchAll(SEC_HEADER_RE)].map((m) => canonHeader(m[1])))];
  const statusLine = /^HTTP\/[\d.]{1,3} \d{3}\b/m.test(headBlock);
  if (secHeaders.length >= 2 || (statusLine && (secHeaders.length || /^(?:Server|Content-Type|Set-Cookie):/im.test(headBlock)))) {
    add("security-headers", 90, `HTTP response headers${secHeaders.length ? `: ${listOf(secHeaders)}` : ""}`);
  } else if (secHeaders.length === 1) {
    add("security-headers", 70, `HTTP security header: ${secHeaders[0]}`);
  }

  // ---- commands
  const psEnc = PS_ENC_RE.test(s);
  const psB64 = /FromBase64String/i.test(s);
  const psHints = new Set([...s.slice(0, 100_000).matchAll(PS_HINT_RE)].map((m) => m[0].toLowerCase()));
  if (psEnc) add("powershell-decoder", 95, "PowerShell -EncodedCommand with a Base64 payload");
  else if (psB64) add("powershell-decoder", 92, "PowerShell decoding Base64 at run time ([Convert]::FromBase64String)");
  else if (psHints.size >= 2 || (psHints.has("iex") || psHints.has("invoke-expression") || psHints.has("downloadstring"))) {
    add("powershell-decoder", 84, `PowerShell with ${listOf([...psHints].slice(0, 3))}`);
  } else if (psHints.size === 1 && (psHints.has("powershell") || psHints.has("powershell.exe") || psHints.has("pwsh"))) {
    add("powershell-decoder", 55, "Mentions PowerShell");
  }

  const carets = (s.slice(0, 100_000).match(CMD_CARET_RE) ?? []).length;
  const substr = CMD_SUBSTR_RE.test(s);
  const delayed = CMD_DELAYED_RE.test(s);
  if (substr || delayed || carets >= 2) {
    const how = [carets && "^ caret escapes", substr && "%var:~x,y% substrings", delayed && "!var! delayed expansion"].filter(Boolean);
    add("cmd-deobfuscator", 91, `Obfuscated cmd.exe: ${listOf(how)}`);
  }

  const bins = new Set();
  for (const m of s.slice(0, 100_000).matchAll(LOLBIN_RE)) {
    const name = m[1].toLowerCase();
    if (LOLBIN_STRICT.has(name) && !/\.exe/i.test(m[0])) {
      if (!(name === "reg" && /\breg(?:\.exe)?\s+(?:add|query|save|export|delete)\b/i.test(s))) continue;
    }
    bins.add(name);
    if (bins.size >= 4) break;
  }
  if (bins.size) add("lolbin-explainer", psEnc ? 60 : 87, `Windows living-off-the-land binary: ${listOf([...bins])}`);
  if (psHints.size && !best.has("lolbin-explainer") && (psEnc || psB64)) add("lolbin-explainer", 50, "Explain the rest of the command line");

  const linux = LINUX_RULES.filter(([re]) => re.test(s)).map(([, why]) => why);
  if (linux.length) add("linux-command-explainer", 90, `Linux command: ${listOf(linux)}`);

  // ---- logs
  let webLines = 0;
  for (const l of nonEmpty.slice(0, 200)) if (WEB_LOG_RE.test(l)) webLines++;
  if (webLines && webLines >= Math.min(3, nonEmpty.length) * 0.5 || IIS_FIELDS_RE.test(s)) {
    add("web-log-analyzer", 92, IIS_FIELDS_RE.test(s) ? "IIS W3C web server log (#Fields: header)" : `Apache / Nginx access log (${webLines} line${webLines === 1 ? "" : "s"} in combined format)`);
    add("log-parser", 50, "Parse a single log line into fields");
  }
  if (EVENT_XML_RE.test(s)) add("log-parser", 91, "Windows event XML (<Event xmlns=…> / <EventID>)");
  if (CEF_RE.test(s)) add("log-parser", 90, "CEF event (CEF:0|vendor|product|…)");
  if (LEEF_RE.test(s)) add("log-parser", 90, "LEEF event (LEEF:…|vendor|product|…)");

  const aad = s.match(AADSTS_RE);
  const signinFields = new Set([...headBlock.matchAll(SIGNIN_FIELDS_RE)].map((m) => m[0].toLowerCase()));
  if (aad) add("entra-signin-errors", 94, `Entra ID error code ${aad[0]}`);
  else if (signinFields.size >= 2) add("entra-signin-errors", 89, `Entra ID sign-in log export (${listOf([...signinFields].slice(0, 3))})`);

  // JSON / NDJSON / CSV
  const json = jsonShape(t, full.length);
  if (json) {
    add("log-parser", json.logish ? 72 : 45, json.logish ? `JSON log event${json.records > 1 ? `s (${json.records})` : ""}` : "JSON data");
    add("json-csv-converter", json.records > 1 ? 48 : 30, json.records > 1 ? `JSON with ${json.records} records: flatten it into a table` : "JSON: flatten it into a table");
  } else if (looksCsv(nonEmpty)) {
    add("json-csv-converter", 42, `CSV with ${nonEmpty.length - 1} rows: convert to JSON or filter`);
  }
  if (!json && /(?:^|\s)\w{2,30}=(?:"[^"\n]{0,200}"|\S{1,200})(?:\s+\w{2,30}=(?:"[^"\n]{0,200}"|\S{1,200})){3,}/.test(nonEmpty[0] ?? "")) {
    add("log-parser", 60, "key=value log line");
  }

  // Windows event IDs
  const eventIds = t.length <= 200 && /^(?:(?:Event\s*ID|EventID|EventCode)s?\s*[:=#]?\s*)?\d{3,5}(?:[,;\s]{1,4}\d{3,5}){0,20}$/i.test(t);
  if (eventIds && /^(?:\d{4}\b|Event)/i.test(t)) {
    const ids = t.match(/\d{3,5}/g);
    add("windows-event-lookup", 86, `Windows event ID${ids.length > 1 ? "s" : ""} ${ids.slice(0, 4).join(", ")}`);
    if (ids.length === 1 && Number(ids[0]) <= 65535) add("port-reference", 40, `Or TCP/UDP port ${ids[0]}`);
  } else {
    const ev = s.match(/\b(?:Event\s*ID|EventID|EventCode)\b["'\s]{0,3}[:=#]?\s*["']?(\d{1,5})\b/i);
    if (ev) add("windows-event-lookup", 58, `Mentions Windows event ID ${ev[1]}`);
  }
  const port = t.match(/^(?:port|tcp|udp)[\s/:]{1,3}(\d{1,5})$/i);
  if (port) add("port-reference", 90, `Port ${port[1]}`);

  // ---- ATT&CK, CVSS, SIDs, UAC, access masks
  const techniques = [...new Set((s.slice(0, 100_000).match(MITRE_RE) ?? []).map((x) => x.toUpperCase()))];
  if (techniques.length) add("mitre-attack-lookup", short ? 88 : 52, `MITRE ATT&CK ID${techniques.length > 1 ? "s" : ""} ${listOf(techniques.slice(0, 3))}`);
  if (CVSS_RE.test(s)) add("cvss-calculator", 96, "CVSS vector string (AV:/AC:/PR:…)");

  const sids = [...new Set(s.slice(0, 100_000).match(SID_RE) ?? [])];
  if (sids.length) add("sid-lookup", short ? 90 : 50, `Windows SID${sids.length > 1 ? "s" : ""} ${listOf(sids.slice(0, 2))}`);
  if (UAC_RE.test(s)) add("uac-decoder", 90, "userAccountControl value to decode into flags");
  if (MASK_RE.test(s)) add("access-mask-decoder", 89, "Access mask (0x…) next to an access field");

  // ---- small single values
  if (UA_RE.test(s)) {
    const ua = t.length < 1200 && /^(?:User-Agent:\s*)?["']?(?:Mozilla\/|curl\/|Wget\/|python-requests\/|Go-http-client\/|okhttp\/)/i.test(t);
    add("user-agent-parser", ua ? 90 : 35, ua ? "Browser or client user-agent string" : "Contains user-agent strings");
  }

  if (oneLine) singleValue(t, token, add);

  // ---- hidden characters
  const hidden = (s.slice(0, 100_000).match(HIDDEN_RE) ?? []).length;
  if (hidden) add("hidden-character-detector", 74, `${hidden} invisible or direction-changing character${hidden === 1 ? "" : "s"}`);

  // ---- URLs inside larger text
  if (!token && SAFELINKS_RE.test(s)) add("url-unwrapper", 72, "Contains wrapped links (Safe Links / URL Defense / redirect)");
  if (/\bxn--[a-z0-9-]{2,59}/i.test(s) && !best.has("homoglyph-checker")) add("homoglyph-checker", token ? 88 : 60, "Punycode domain (xn--): check for look-alike characters");

  // ---- encoded blobs
  if (!best.size || [...best.values()].every((r) => r.score < 80)) blob(t, add);

  // ---- indicators: hunt, extract, timeline
  const iocs = extractIocs(s.length > IOC_SCAN ? s.slice(0, IOC_SCAN) : s);
  const counts = Object.entries(iocs).filter(([, v]) => v.length).map(([k, v]) => [k, v.length]);
  const total = counts.reduce((n, [, c]) => n + c, 0);
  if (total) {
    const summary = counts.slice(0, 4).map(([k, c]) => `${c} ${LABELS[k] ?? k}`).join(", ");
    if (token && total === 1) {
      const kind = LABELS[counts[0][0]] ?? counts[0][0];
      add("hunt-query-generator", 80, `Single ${kind.replace(/s$/, "")}: build SIEM / EDR hunt queries for it`);
      add("ioc-extractor", 66, `Single ${kind.replace(/s$/, "")}: defang it and see its type`);
    } else {
      add("ioc-extractor", Math.min(78, 58 + total), `Indicators found: ${summary}`);
      add("hunt-query-generator", Math.min(66, 46 + total), `Hunt for these ${total} indicators in your SIEM / EDR`);
    }
  }
  if (DEFANGED_RE.test(s)) add("ioc-extractor", 74, "Defanged indicators (hxxp, [.]): extract and refang them");

  let tsLines = 0;
  for (const l of nonEmpty.slice(0, 400)) if (TS_LINE_RE.test(l)) tsLines++;
  if (tsLines >= 3) add("timeline-builder", Math.min(70, 52 + tsLines), `${tsLines} timestamped lines: sort them into a timeline`);

  return [...best.values()]
    .filter((r) => KNOWN.has(r.slug))
    .sort((a, b) => b.score - a.score)
    .slice(0, LIMIT);
}

const LABELS = { url: "URLs", domain: "domains", ipv4: "IPv4 addresses", ipv6: "IPv6 addresses", email: "email addresses", sha256: "SHA-256 hashes", sha1: "SHA-1 hashes", md5: "MD5 hashes", cve: "CVE IDs" };

function canonHeader(name) {
  const lower = name.toLowerCase();
  return [...EMAIL_HEADERS, ...SEC_HEADERS, "From", "To", "Subject", "Date", "Reply-To", "MIME-Version", "Cc"].find((h) => h.toLowerCase() === lower) ?? name;
}

function listOf(items) {
  const a = [...items];
  if (a.length <= 1) return a.join("");
  return `${a.slice(0, -1).join(", ")} + ${a[a.length - 1]}`;
}

/** One-line inputs: URLs, IP forms, CIDR, timestamps, hashes. */
function singleValue(t, token, add) {
  // URL (possibly defanged)
  const url = token && /^(?:h(?:tt|xx)ps?|ftp)(?::\/\/|\[:\/\/\])/i.test(token) ? token : null;
  if (url) {
    const host = (url.match(/^[^:[]+(?::\/\/|\[:\/\/\])([^/?#:]+)/)?.[1] ?? "").replace(/\[\.\]/g, ".");
    if (SAFELINKS_RE.test(url)) add("url-unwrapper", 95, "Wrapped link (Safe Links / URL Defense / redirect): unwrap it to the real target");
    else add("url-unwrapper", 82, "A single URL: unwrap redirects and break it into parts");
    if (/^xn--|\.xn--/i.test(host) || /[^\x00-\x7F]/.test(host)) add("homoglyph-checker", 91, "Punycode or non-ASCII host name: check for look-alike characters");
    if (isObfuscatedIp(host)) add("ip-obfuscation-converter", 94, `URL host ${host} is an IP written in hex, octal or as one number`);
    return;
  }
  // CIDR / netmask
  if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(t) || /^[0-9a-f:]{2,39}\/\d{1,3}$/i.test(t)) {
    add("subnet-calculator", 93, `CIDR range ${t}`);
    return;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}\s+(?:255|254|252|248|240|224|192|128|0)\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(t) || /^255\.(?:255|254|252|248|240|224|192|128|0)\.\d{1,3}\.\d{1,3}$/.test(t)) {
    add("subnet-calculator", 88, "IP address and subnet mask");
    return;
  }
  if (!token) {
    if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?\s?(?:Z|[+-]\d{2}:?\d{2}|UTC)?$/i.test(t)) add("timestamp-converter", 86, "Date and time: convert between time zones and formats");
    return;
  }
  // Obfuscated IPs
  if (isObfuscatedIp(token)) add("ip-obfuscation-converter", /^\d+$/.test(token) ? 62 : 90, /^\d+$/.test(token) ? "Or an IPv4 address written as one decimal number" : "IP written in hex or octal");
  // Timestamps
  if (/^\d{10}(?:\.\d{1,6})?$/.test(token) || /^\d{13}$/.test(token)) {
    const ms = token.length === 13 ? Number(token) : Number(token) * 1000;
    if (ms > 631152000000 && ms < 4102444800000) add("timestamp-converter", 88, `Unix epoch ${token.length === 13 ? "milliseconds" : "seconds"} → ${new Date(ms).toISOString().replace(".000", "")}`);
  } else if (/^1[23]\d{16}$/.test(token)) {
    add("timestamp-converter", 89, "Windows FILETIME (100 ns ticks since 1601)");
  } else if (/^0x01d[0-9a-f]{13}$/i.test(token)) {
    add("timestamp-converter", 87, "Hex Windows FILETIME");
  } else if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(token)) {
    add("timestamp-converter", 86, "ISO 8601 timestamp");
  }
  // Bare domain with punycode
  if (/^(?:[a-z0-9-]{1,63}\.)*xn--[a-z0-9-]{1,59}(?:\.[a-z0-9-]{1,63})*$/i.test(token) || (/[^\x00-\x7F]/.test(token) && /\.[a-z]{2,}$/i.test(token))) {
    add("homoglyph-checker", 92, "Punycode or non-ASCII domain: check for look-alike characters");
  }
  // Bare domain: look-alikes and DGA
  if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i.test(token) && !/^\d/.test(token)) {
    add("lookalike-domains", 48, "Generate look-alike variants of this domain");
    add("dga-domain-scorer", 42, "Score how random (DGA-like) the name looks");
  }
}

function isObfuscatedIp(v) {
  if (/^0x[0-9a-f]{8}$/i.test(v)) return true;
  if (/^\d{8,10}$/.test(v)) return Number(v) >= 16777216 && Number(v) <= 4294967295;
  const parts = v.split(".");
  if (parts.length < 2 || parts.length > 4) return false;
  if (!parts.every((p) => /^(?:0x[0-9a-f]{1,8}|\d{1,10})$/i.test(p))) return false;
  return parts.some((p) => /^0x/i.test(p) || /^0\d/.test(p)) || (parts.length < 4 && Number(parts[parts.length - 1]) > 255);
}

function jsonShape(t, fullLength) {
  const c = t[0];
  if (c !== "{" && c !== "[") return null;
  const logKeys = /"(?:@?timestamp|time(?:Generated|Created)?|TimeCreated|eventTime|EventID|eventName|event_type|eventType|severity|level|src_?ip|source(?:Address|IPAddress)|action|ProcessName|CommandLine|host(?:name)?|user(?:Name)?)"\s*:/i;
  if (fullLength <= SCAN) {
    try {
      const v = JSON.parse(t);
      const records = Array.isArray(v) ? v.length : Array.isArray(v?.value) ? v.value.length : 1;
      return { records, logish: logKeys.test(t.slice(0, 20_000)) };
    } catch { /* maybe NDJSON */ }
  }
  const lines = t.split(/\r?\n/, 200).filter((l) => l.trim());
  let ok = 0;
  for (const l of lines.slice(0, 50)) {
    const x = l.trim();
    if (x[0] !== "{" || x[x.length - 1] !== "}") continue;
    try { JSON.parse(x); ok++; } catch { /* not JSON */ }
  }
  if (ok >= 1 && ok >= Math.min(lines.length, 50) * 0.6) return { records: lines.length, logish: logKeys.test(t.slice(0, 20_000)) };
  if (fullLength > SCAN && /^[[{]\s*"/.test(t)) return { records: 2, logish: logKeys.test(t.slice(0, 20_000)) };
  return null;
}

function looksCsv(lines) {
  if (lines.length < 2) return false;
  const sample = lines.slice(0, 20);
  const n = (sample[0].match(/,/g) ?? []).length;
  if (n < 2) return false;
  return sample.every((l) => (l.match(/,/g) ?? []).length >= n - 1);
}

/** Whole-input encoded blobs: Base64, hex, URL-encoding, hashes. */
function blob(t, add) {
  const compact = t.replace(/\s+/g, "");
  if (compact.length < 8) return;
  if (/^[0-9a-f]+$/i.test(compact) && [32, 40, 64, 128].includes(compact.length) && !/\s/.test(t)) return; // a hash: the IOC rules handle it
  if (/^(?:[0-9a-f]{2}[\s:-]?){12,}$/i.test(t.length > 20000 ? t.slice(0, 20000) : t) || /^(?:\\x[0-9a-f]{2}){8,}$/i.test(compact) || /^(?:0x[0-9a-f]{2},?\s*){8,}$/i.test(t.slice(0, 20000))) {
    add("decoder", 72, "Hex-encoded bytes: decode them");
    add("hex-viewer", 40, "View the bytes as a hex dump");
    return;
  }
  if (compact.length >= 16 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(compact) && /[A-Za-z]/.test(compact) && /\d|[+/]/.test(compact)) {
    const mixed = /[a-z]/.test(compact) && /[A-Z]/.test(compact);
    if (mixed) {
      add("decoder", 76, `Base64-looking blob (${compact.length} chars): decode it`);
      if (/^(?:SQBFAF|SUVY|JAB|aQBlAHgA|cABvAHcAZQByAHMAaABlAGwAbA|UwB0AGEAcgB0)/.test(compact)) add("powershell-decoder", 90, "Base64 of UTF-16 PowerShell (starts like IEX / $ / Start)");
      if (/^TVqQ|^TVpQ|^TVoA/.test(compact)) add("file-inspector", 50, "Base64 of a Windows executable (MZ header)");
      return;
    }
  }
  if ((compact.match(/%[0-9a-f]{2}/gi) ?? []).length >= 3) add("decoder", 70, "URL-encoded text (%xx): decode it");
}
