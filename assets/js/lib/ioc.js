// Indicator of compromise (IOC) extraction, defanging and refanging.

import { classifyIPv4 } from "./ip.js";

/** Turn defanged notation (hxxp, [.], (.), [dot], [@], [:]) back into live indicators. */
export function refang(text) {
  return String(text)
    .replace(/h(?:xx|\*\*)p(s?)(?:\[:\/\/\]|\[:\]\/\/|:\/\/)/gi, (_m, s) => `http${s}://`)
    .replace(/fxp(?:\[:\/\/\]|:\/\/)/gi, "ftp://")
    .replace(/\[:\/\/\]/g, "://")
    .replace(/\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}/gi, ".")
    .replace(/\[(?:@|at)\]|\((?:@|at)\)/gi, "@")
    .replace(/\[:\]/g, ":");
}

/** Defang one indicator (URL, domain, IP or email). */
export function defangIndicator(value) {
  return String(value)
    .replace(/^http(s?):\/\//i, (_m, s) => `hxxp${s}[://]`)
    .replace(/^ftp:\/\//i, "fxp[://]")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
}

// File extensions that look like TLDs. "invoice.pdf" is a file name, not a domain.
const FILE_EXTENSIONS = new Set(
  ("exe dll sys drv ps1 psm1 psd1 bat cmd vbs vbe js jse wsf wsh hta scr cpl ocx msi msp lnk iso img vhd vhdx " +
    "pdf doc docx docm xls xlsx xlsm ppt pptx pptm rtf txt log csv tsv json xml yml yaml ini cfg conf dat tmp bak " +
    "zip rar 7z gz tgz tar cab jar war apk dmg pkg deb rpm png jpg jpeg gif bmp svg ico webp tif tiff mp3 mp4 mov avi wav " +
    "html htm php asp aspx jsp py rb go java class cs cpp h c md eml msg pst ost evtx etl pcap pcapng db sqlite one")
    .split(" "),
);

// Generic TLDs accepted besides two-letter country codes. Unknown long "TLDs" are usually code
// (System.Net.WebClient), so they are left out to keep the results clean.
const GENERIC_TLDS = new Set(
  ("com net org edu gov mil int info biz name pro mobi asia tel travel jobs aero coop museum " +
    "io ai app dev xyz online site top club shop store tech cloud live life world today news blog email " +
    "click link icu cyou buzz rest fun bond sbs cfd lol work support help win bid loan date download " +
    "review stream racing party trade science accountant cricket host website space press pw tk ml ga cf gq " +
    "digital network systems services solutions company group agency center global media zone guru " +
    "page web site microsoft google amazon apple windows office azure example")
    .split(" "),
);

export function isLikelyDomain(name) {
  const tld = name.split(".").pop().toLowerCase();
  if (FILE_EXTENSIONS.has(tld)) return false;
  return tld.length === 2 || GENERIC_TLDS.has(tld) || tld.startsWith("xn--");
}

const PATTERNS = {
  url: /\b(?:https?|ftp):\/\/[^\s"'<>`]+/gi,
  email: /\b[A-Z0-9._%+-]+@(?:[A-Z0-9-]+\.)+[A-Z]{2,}\b/gi,
  ipv4: /(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.]*\d)/g,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b/gi,
  sha256: /\b[a-f0-9]{64}\b/gi,
  sha1: /\b[a-f0-9]{40}\b/gi,
  md5: /\b[a-f0-9]{32}\b/gi,
  cve: /\bCVE-\d{4}-\d{4,7}\b/gi,
  // IPv6 candidates; each one is then validated by the URL parser.
  ipv6: /(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![\w:])/gi,
};

export function isIPv6(text) {
  if (!/[0-9a-f]/i.test(text) || (text.match(/:/g) || []).length < 2) return false;
  try {
    new URL(`http://[${text}]/`);
    return true;
  } catch {
    return false;
  }
}

function trimUrl(url) {
  // Drop trailing punctuation that belongs to the sentence, and unbalanced closing brackets.
  let u = url.replace(/[.,;:!?'"]+$/, "");
  for (const [open, close] of [["(", ")"], ["[", "]"], ["{", "}"]]) {
    while (u.endsWith(close) && u.split(open).length < u.split(close).length) u = u.slice(0, -1);
  }
  return u.replace(/[.,;:!?'"]+$/, "");
}

/**
 * Extract IOCs from free text (logs, emails, reports). Defanged input is refanged first.
 * Returns { url, domain, ipv4, ipv6, email, md5, sha1, sha256, cve }, each a de-duplicated array in first-seen order.
 */
export function extractIocs(text) {
  const src = refang(text);
  const out = {};
  const add = (type, value) => {
    out[type] ??= new Map();
    const key = type === "cve" ? value.toUpperCase() : value.toLowerCase();
    if (!out[type].has(key)) out[type].set(key, type === "cve" ? key : value);
  };
  for (const m of src.matchAll(PATTERNS.url)) add("url", trimUrl(m[0]));
  for (const m of src.matchAll(PATTERNS.email)) add("email", m[0]);
  for (const m of src.matchAll(PATTERNS.ipv4)) add("ipv4", m[0]);
  for (const m of src.matchAll(PATTERNS.ipv6)) if (isIPv6(m[0])) add("ipv6", m[0].toLowerCase());
  for (const m of src.matchAll(PATTERNS.domain)) {
    if (isLikelyDomain(m[0]) && !/^[\d.]+$/.test(m[0])) add("domain", m[0].toLowerCase());
  }
  for (const type of ["sha256", "sha1", "md5", "cve"]) {
    for (const m of src.matchAll(PATTERNS[type])) add(type, type === "cve" ? m[0] : m[0].toLowerCase());
  }
  const result = {};
  for (const type of ["url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "cve"]) {
    result[type] = out[type] ? [...out[type].values()] : [];
  }
  return result;
}

/** Annotate IPv4 addresses with their class (public, private, loopback...). */
export function describeIps(ips) {
  return ips.map((ip) => ({ ip, ...classifyIPv4(ip) }));
}

/** Defang every URL, email, IP and domain in free text, leaving the rest alone. */
export function defangText(text) {
  const src = refang(text); // idempotent: already-defanged input is normalised first
  const found = [];
  for (const type of ["url", "email", "ipv4", "domain"]) {
    for (const m of src.matchAll(PATTERNS[type])) {
      let value = m[0];
      if (type === "url") value = trimUrl(value);
      if (type === "domain" && !isLikelyDomain(value)) continue;
      found.push({ start: m.index, end: m.index + value.length, value });
    }
  }
  found.sort((a, b) => a.start - b.start || b.end - a.end);
  const pieces = [];
  let last = 0;
  for (const f of found) {
    if (f.start < last) continue; // inside a match already taken (e.g. the domain inside a URL)
    pieces.push(src.slice(last, f.start), defangIndicator(f.value));
    last = f.end;
  }
  pieces.push(src.slice(last));
  return pieces.join("");
}
