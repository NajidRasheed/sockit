// Phishing triage: one reported email in, one explainable verdict out.
// Pure logic (no DOM). It composes the other SOCkit libraries instead of re-implementing them:
//   eml.js (MIME, attachments), email.js (headers, auth, hops), htmllinks.js (HTML links, forms),
//   url.js (Safe Links / Proofpoint unwrapping), domains.js (homoglyphs, look-alikes), hiddenchars.js,
//   fileinspect.js (magic bytes), hash.js (hashes), ioc.js, huntquery.js (KQL escaping), ticket.js.
// Every point in the score comes with a reason, so the verdict can be checked by hand.

import { attachmentFlags, decodeCharset, parseEml } from "./eml.js";
import { analyzeHeaders, orgDomain, parseAddress } from "./email.js";
import { analyzeLink, claimedHost, inspectHtml, tokenize } from "./htmllinks.js";
import { unwrapUrl } from "./url.js";
import { extractIocs } from "./ioc.js";
import { analyzeDomain, lookalikes, toUnicode } from "./domains.js";
import { scanText } from "./hiddenchars.js";
import { inspectFile } from "./fileinspect.js";
import { hashAll } from "./hash.js";
import { kqlString } from "./huntquery.js";
import { classifyIPv4 } from "./ip.js";

export const MAX_TEXT = 200_000; // characters of body text scanned for language and hidden characters
export const MAX_LINKS = 300;
export const MAX_ATTACHMENTS = 100;

export const VERDICTS = {
  safe: { key: "safe", label: "Likely safe", severity: "ok" },
  suspicious: { key: "suspicious", label: "Suspicious", severity: "medium" },
  phishing: { key: "phishing", label: "Likely phishing", severity: "high" },
  malicious: { key: "malicious", label: "Malicious attachment/link likely", severity: "high" },
};

/** Score bands. A "payload" reason (dangerous file, credential form, link to a file) at 40+ gives the malicious verdict. */
export const BANDS = { suspicious: 20, phishing: 45, malicious: 40 };

// ---------------------------------------------------------------- small helpers

const SEV_BY_POINTS = (p) => (p >= 20 ? "high" : p >= 10 ? "medium" : "low");
const lc = (s) => String(s ?? "").toLowerCase();
const short = (s, n = 120) => {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
};
/** Registrable name without the TLD: "mail.brightwater.example" -> "brightwater". */
const nameLabel = (domain) => orgDomain(domain).split(".")[0] ?? "";

function levenshtein(a, b) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 3) return 99;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}

/**
 * Is `candidate` a look-alike of `target` (both domains)? Returns a short reason or null.
 * Checks: same skeleton after homoglyph folding, the typosquat list from domains.js, a small edit distance,
 * and the target's name embedded in a longer name (brightwater-secure.example).
 */
export function lookalikeReason(candidate, target) {
  const c = lc(candidate).replace(/\.$/, "");
  const t = lc(target).replace(/\.$/, "");
  if (!c || !t || !c.includes(".") || !t.includes(".")) return null;
  const co = orgDomain(c);
  const to = orgDomain(t);
  if (co === to) return null;
  const cn = co.split(".")[0];
  const tn = to.split(".")[0];
  if (!cn || tn.length < 4) return null;
  const skeleton = analyzeDomain(toUnicode(co)).skeleton;
  if (skeleton && orgDomain(skeleton) === to) return `uses look-alike characters to read as ${to}`;
  const typo = lookalikes(to).find((x) => orgDomain(x.domain) === co);
  if (typo) return `${typo.kind.toLowerCase()} of ${to}`;
  const d = levenshtein(cn, tn);
  if (d > 0 && d <= (tn.length >= 8 ? 2 : 1)) return `${d} character${d === 1 ? "" : "s"} away from ${to}`;
  if (cn !== tn && cn.length > tn.length && cn.includes(tn)) return `contains "${tn}" inside a different domain`;
  return null;
}

// Free webmail providers. A message from one of these that claims to be a company is a classic BEC sign.
const FREEMAIL = new Set(
  ("gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com aol.com icloud.com me.com " +
    "proton.me protonmail.com pm.me gmx.com gmx.net gmx.de mail.com yandex.com yandex.ru zoho.com tutanota.com tuta.io " +
    "mail.ru qq.com 163.com fastmail.com hushmail.com")
    .split(" "),
);
const COMPANY_WORDS = /\b(inc|ltd|llc|plc|gmbh|corp|company|bank|support|team|payroll|hr|human resources|it|helpdesk|help desk|service ?desk|security|billing|accounts?|finance|invoice|admin|administrator|ceo|cfo|director|department|services?)\b/i;

// Body language: a modest, readable list. Each category counts once, however many phrases match.
export const BODY_RULES = [
  {
    id: "body-urgency",
    points: 8,
    title: "Urgent or threatening language",
    patterns: [
      /\burgent(?:ly)?\b/i,
      /\bimmediate(?:ly)?\b/i,
      /\bwithin (?:24|48|72|twenty-four) hours\b/i,
      /\b(?:account|mailbox|access|email) (?:will be|has been|is being) (?:suspended|disabled|locked|closed|deleted|terminated|deactivated)\b/i,
      /\bfinal (?:notice|warning|reminder)\b/i,
      /\baction required\b/i,
      /\b(?:expires?|expiring) (?:today|tonight|soon)\b/i,
      /\blate[- ]payment (?:fee|charge)\b/i,
      /\bavoid (?:suspension|interruption|deactivation|losing access)\b/i,
    ],
  },
  {
    id: "body-credential",
    points: 12,
    title: "Asks the reader to sign in or confirm credentials",
    patterns: [
      /\b(?:verify|confirm|validate|update|re-?activate) your (?:account|identity|password|credentials|login|mailbox|email(?: account)?)\b/i,
      /\bsign[- ]?in to (?:view|access|open|read|download|continue|keep)\b/i,
      /\b(?:log ?in|sign ?in) (?:with|using) your (?:email|corporate|office|work|company)\b/i,
      /\bpassword (?:will )?(?:expire|expires|expired)\b/i,
      /\b(?:re-?)?enter your (?:password|credentials)\b/i,
      /\bmailbox (?:is )?(?:full|over (?:its )?quota)\b/i,
    ],
  },
  {
    id: "body-payment",
    points: 10,
    title: "Payment or bank-detail request",
    patterns: [
      /\bwire transfer\b/i,
      /\b(?:bank|banking|payment|remittance) (?:details|information|instructions)\b/i,
      /\bnew (?:bank )?account (?:number|details)\b/i,
      /\boverdue\b/i,
      /\boutstanding (?:invoice|balance|payment)\b/i,
      /\b(?:changed?|updated?) (?:our|the) (?:bank|payment)\b/i,
      /\bIBAN\b/,
    ],
  },
  {
    id: "body-giftcard",
    points: 12,
    title: "Gift-card request",
    patterns: [/\bgift ?cards?\b/i, /\bscratch (?:off )?the (?:back|code)\b/i, /\b(?:send|share|email) (?:me )?the (?:card )?(?:codes|pins)\b/i],
  },
  {
    id: "body-mfa",
    points: 10,
    title: "MFA or security-reset lure",
    patterns: [
      /\b(?:mfa|multi-factor|two-factor|2fa)\b/i,
      /\bauthenticator app\b/i,
      /\b(?:verification|security|one-time) code\b/i,
      /\bapprove the (?:sign-in|request|prompt|notification)\b/i,
      /\bre-?(?:register|enrol|enroll)\b/i,
      /\breset your (?:password|mfa|security)\b/i,
    ],
  },
];
const BODY_CAP = 35;

// Attachment classes by extension.
const EXT = {
  exec: /^(exe|scr|com|pif|cpl|msi|msix|msp|appx|appxbundle|bat|cmd|ps1|psm1|psd1|dll|jar|reg|chm|xll|gadget|application|appref-ms|inf|hlp|js|jse|vbs|vbe|wsf|wsh|wsc|hta|sct|lnk|url|website|library-ms|search-ms|settingcontent-ms|scf|iqy|slk|dqy|rqy|one|onepkg)$/,
  disk: /^(iso|img|vhd|vhdx|udf)$/,
  macro: /^(docm|dotm|xlsm|xltm|xlam|pptm|potm|ppam|ppsm|sldm)$/,
  html: /^(html?|shtml|xhtml|mht|mhtml|svg|svgz)$/,
  archive: /^(zip|7z|rar|gz|tgz|tar|bz2|xz|cab|ace|arj|lzh|z|zipx|uue|xxe)$/,
  legacy: /^(doc|xls|ppt|dot|xlt|rtf|wbk)$/,
};

/** Visible text of an HTML document: text nodes only, no script/style/title. */
export function htmlToText(html) {
  return tokenize(String(html ?? "").slice(0, MAX_TEXT * 3))
    .filter((t) => t.type === "text" && !t.raw)
    .map((t) => t.text)
    .join(" ")
    .replace(/[ \t\r\f\v]+/g, " ")
    .replace(/\s*\n\s*/g, "\n")
    .trim();
}

/** Body-language matches: [{ id, points, title, phrases }]. */
export function bodySignals(text) {
  const t = String(text ?? "").slice(0, MAX_TEXT);
  const out = [];
  for (const rule of BODY_RULES) {
    const phrases = [];
    for (const re of rule.patterns) {
      const m = t.match(re);
      if (m && !phrases.some((p) => lc(p) === lc(m[0]))) phrases.push(m[0]);
    }
    if (phrases.length) out.push({ id: rule.id, points: rule.points, title: rule.title, phrases });
  }
  return out;
}

// Characters scanText() can flag: invisible/format/control characters, Greek and Cyrillic look-alikes, tags, selectors.
const SUSPECT_CHAR = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u034f\u0370-\u052f\u061c\u115f\u1160\u1680\u180e\u2000-\u200f\u2028-\u202e\u205f-\u2069\u3000\u3164\ufe00-\ufe0f\ufeff\uffa0\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u;

/**
 * Hidden-character scan that stays fast on long bodies: scanText() is only run on the lines that hold a
 * character it could flag (at most 400 lines of 4,000 characters), with line numbers mapped back.
 */
export function scanHidden(text) {
  const lines = String(text ?? "").split("\n");
  const findings = [];
  let scanned = 0;
  for (let i = 0; i < lines.length && scanned < 400; i++) {
    if (!SUSPECT_CHAR.test(lines[i])) continue;
    scanned++;
    for (const f of scanText(lines[i].slice(0, 4000)).findings) findings.push({ ...f, line: i + 1 });
  }
  return findings;
}

// ---------------------------------------------------------------- main entry

/**
 * Triage a reported email. `input` is a Uint8Array (an .eml file) or a string (pasted source).
 * Async only because attachment hashes use Web Crypto. Never throws on malformed input.
 * opts.now (Date) fixes the date used in generated search names.
 */
export async function triageEmail(input, opts = {}) {
  const now = opts.now instanceof Date ? opts.now : new Date();
  const parsed = parseEml(input ?? "");
  const warnings = [...parsed.warnings];

  // ---- headers: use the decoded values (encoded words already turned into text)
  const headerBlock = parsed.headers.map((x) => `${x.name}: ${String(x.value).replace(/[\r\n]+/g, " ")}`).join("\n");
  const hdr = analyzeHeaders(headerBlock);
  const toAll = [...hdr.to.matchAll(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi)].map((m) => m[0]);
  const deliveredTo = parsed.headers.find((x) => /^(delivered-to|x-original-to)$/i.test(x.name))?.value ?? "";
  const recipient = (toAll[0] ?? deliveredTo.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i)?.[0] ?? "").toLowerCase();
  const recipientDomain = recipient.split("@")[1] ?? "";
  const origin = hdr.hops.find((x) => x.ipKind === "public" || x.ipKind === "documentation") ?? null;

  const summary = {
    from: hdr.from,
    replyTo: hdr.replyTo,
    returnPath: hdr.returnPath,
    to: hdr.to,
    recipient,
    recipientDomain,
    subject: hdr.subject,
    date: hdr.date,
    messageId: hdr.messageId,
    xMailer: hdr.xMailer,
    xOriginatingIp: hdr.xOriginatingIp,
    originIp: origin?.ip ?? "",
  };
  const hops = hdr.hops.map((x) => ({ from: x.from, by: x.by, ip: x.ip, ipKind: x.ipKind, date: x.date ? x.date.toISOString() : "", delaySeconds: x.delaySeconds }));

  // ---- score bookkeeping
  const reasons = [];
  const positives = [];
  const reason = (section, id, points, title, detail, extra = {}) => {
    const prev = reasons.find((r) => r.id === id);
    if (prev) {
      if (detail && !prev.evidence.includes(detail)) prev.evidence.push(detail);
      return prev;
    }
    const r = { section, id, points, title, detail: detail ?? "", evidence: detail ? [detail] : [], severity: SEV_BY_POINTS(points), ...extra };
    reasons.push(r);
    return r;
  };

  // ---- authentication
  const auth = { ...hdr.auth, present: parsed.headers.some((x) => /^(authentication-results|arc-authentication-results|received-spf)$/i.test(x.name)) };
  const A = (v) => lc(v);
  if (A(auth.dmarc) === "fail") reason("auth", "auth-dmarc-fail", 25, "DMARC failed", `The From domain ${hdr.from.domain || "(unknown)"} did not authenticate: spoofed, or sent from a service the domain has not authorised.`, { attack: "T1656" });
  else if (A(auth.dmarc) === "none") reason("auth", "auth-dmarc-none", 5, "No DMARC result", "The sending domain publishes no DMARC policy, so spoofing it is easy.");
  if (["fail", "hardfail", "permerror"].includes(A(auth.spf))) reason("auth", "auth-spf-fail", 15, "SPF failed", `SPF result: ${auth.spf}. The sending server is not allowed to send for the envelope domain.`);
  else if (A(auth.spf) === "softfail") reason("auth", "auth-spf-softfail", 8, "SPF soft fail", "The sending server is probably not authorised (SPF ~all).");
  else if (["neutral", "none"].includes(A(auth.spf))) reason("auth", "auth-spf-none", 3, `SPF ${A(auth.spf)}`, "SPF gave no clear answer.");
  if (["fail", "permerror"].includes(A(auth.dkim))) reason("auth", "auth-dkim-fail", 10, "DKIM failed", "The signature does not match: the message was altered or the signature is forged.");
  else if (A(auth.dkim) === "none") reason("auth", "auth-dkim-none", 3, "No DKIM signature", "The message is not signed.");
  if (A(auth.dmarc) === "pass") positives.push("DMARC passed: the From domain is authenticated. It can still be a look-alike domain or a compromised mailbox.");
  else if (A(auth.spf) === "pass" && A(auth.dkim) === "pass") positives.push("SPF and DKIM passed.");
  if (!auth.present && parsed.headers.length) warnings.push("No Authentication-Results header: SPF, DKIM and DMARC could not be checked. Paste the full source as received, not a forwarded copy.");

  // ---- sender
  const from = hdr.from;
  const fromOrg = from.domain ? orgDomain(from.domain) : "";
  if (hdr.replyTo?.domain && fromOrg && orgDomain(hdr.replyTo.domain) !== fromOrg) {
    reason("sender", "sender-replyto", 15, "Reply-To goes to a different domain", `Replies go to ${hdr.replyTo.address}, not ${from.address}.`, { attack: "T1656" });
  }
  if (hdr.returnPath?.domain && fromOrg && orgDomain(hdr.returnPath.domain) !== fromOrg) {
    reason("sender", "sender-returnpath", 5, "Return-Path domain differs from From", `Bounces go to ${hdr.returnPath.domain}. Normal for mailing services, also common in spoofing.`);
  }
  const displayEmail = from.display.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i)?.[0];
  if (displayEmail && lc(displayEmail) !== lc(from.address) && orgDomain(displayEmail.split("@")[1]) !== fromOrg) {
    reason("sender", "sender-display-address", 20, "Display name shows another address", `The name shows ${displayEmail} but the real sender is ${from.address}.`, { attack: "T1656" });
  }
  if (FREEMAIL.has(lc(from.domain)) && COMPANY_WORDS.test(from.display)) {
    reason("sender", "sender-freemail", 10, "Free-mail sender posing as an organisation", `"${short(from.display, 60)}" writes from a free webmail address (${from.domain}).`, { attack: "T1656" });
  }
  const orgName = recipientDomain ? nameLabel(recipientDomain) : "";
  if (orgName.length >= 4 && fromOrg && fromOrg !== orgDomain(recipientDomain)) {
    const compactDisplay = lc(from.display).replace(/[^a-z0-9]/g, "");
    if (compactDisplay.includes(orgName)) {
      reason("sender", "sender-claims-internal", 20, "External sender uses your organisation's name", `Display name "${short(from.display, 60)}" names ${orgName}, but the mail comes from ${from.domain}.`, { attack: "T1656" });
    }
  }
  const senderDomains = [from.domain, hdr.replyTo?.domain].filter(Boolean);
  for (const d of [...new Set(senderDomains)]) {
    const why = recipientDomain ? lookalikeReason(d, recipientDomain) : null;
    if (why) reason("sender", "sender-lookalike", 25, "Sender or Reply-To domain imitates your domain", `${d}: ${why}.`, { attack: "T1583.001" });
    const dom = analyzeDomain(d);
    const glyph = dom.flags.find((f) => f.severity === "high" || f.severity === "medium");
    if (glyph || dom.ascii.includes("xn--")) reason("sender", "sender-homoglyph", 20, "Sender domain uses punycode or look-alike letters", `${d}${dom.unicode !== d ? ` (shows as ${dom.unicode})` : ""}: ${glyph?.message ?? "internationalised domain"}.`, { attack: "T1583.001" });
  }
  const hiddenInHeaders = scanHidden(`${hdr.subject}\n${from.display}`).filter((f) => f.severity === "high" || f.severity === "medium");
  if (hiddenInHeaders.length) reason("sender", "sender-hidden-chars", 10, "Invisible or look-alike characters in the subject or sender name", hiddenInHeaders.slice(0, 5).map((f) => `${f.code} ${f.name}`).join(", "), { attack: "T1036" });

  // ---- bodies
  const textParts = [];
  const htmlReports = [];
  for (const b of parsed.bodies) {
    const raw = String(b.text ?? "");
    if (b.type === "text/html") {
      const rep = inspectHtml(raw.slice(0, MAX_TEXT * 5));
      htmlReports.push({ source: `HTML body${b.path ? ` (part ${b.path})` : ""}`, rep });
      textParts.push(htmlToText(raw));
    } else textParts.push(raw);
  }
  const bodyText = textParts.join("\n\n").slice(0, MAX_TEXT);

  // ---- attachments
  const attachments = [];
  const attachmentHtml = [];
  for (const node of parsed.attachments.slice(0, MAX_ATTACHMENTS)) {
    const bytes = node.bytes ?? new Uint8Array();
    const name = node.filename || "";
    const lower = lc(name).replace(/[\s.]+$/, "");
    const ext = lower.includes(".") ? lower.split(".").pop() : "";
    let inspect;
    try {
      inspect = inspectFile(bytes, name);
    } catch {
      inspect = { type: "Unknown / plain data", flags: [] };
    }
    let extra;
    try {
      extra = attachmentFlags(name, node.type, bytes, inspect);
    } catch {
      extra = { flags: [], zip: null };
    }
    const flags = [...inspect.flags.filter((f) => f.severity !== "info"), ...extra.flags];
    let hashes = null;
    try {
      hashes = bytes.length || node.type ? await hashAll(bytes) : null;
    } catch {
      hashes = null;
    }
    const a = {
      name,
      path: node.path,
      declaredType: node.type,
      detectedType: inspect.type,
      ext,
      size: bytes.length,
      sha256: hashes?.["SHA-256"] ?? "",
      sha1: hashes?.["SHA-1"] ?? "",
      md5: hashes?.MD5 ?? "",
      flags,
      zip: extra.zip,
      isEmail: node.type === "message/rfc822" || node.type === "message/global",
      html: null,
      bytes,
    };
    const isHtml = EXT.html.test(ext) || inspect.type === "HTML document" || node.type === "text/html" || node.type === "image/svg+xml";
    if (isHtml && bytes.length) {
      const rep = inspectHtml(decodeCharset(bytes.subarray(0, MAX_TEXT * 5), node.charset || "utf-8"));
      const smuggling = rep.findings.some((f) => /HTML smuggling/.test(f.detail ?? ""));
      const redirect = rep.findings.some((f) => /redirect via location|Meta refresh/i.test(`${f.title} ${f.detail}`));
      a.html = { credentialForm: rep.forms.some((f) => f.hasPassword), forms: rep.forms.length, links: rep.links.length, smuggling, redirect, title: rep.title, findings: rep.findings };
      attachmentHtml.push({ source: `attachment ${name || node.path}`, rep });
    }
    attachments.push(a);

    // score this attachment
    const label = name || `(unnamed part ${node.path})`;
    if (EXT.exec.test(ext)) reason("attachments", "att-exec", 40, "Executable, script or shortcut attachment", `${label}: should never arrive by email.`, { attack: "T1566.001", payload: true });
    else if (EXT.disk.test(ext)) reason("attachments", "att-disk", 35, "Disk-image attachment", `${label}: mounts with a double-click and can hide payloads from Mark-of-the-Web.`, { attack: "T1553.005", payload: true });
    else if (EXT.macro.test(ext)) reason("attachments", "att-macro", 30, "Macro-enabled Office attachment", `${label}: can run VBA macros when enabled.`, { attack: "T1566.001", payload: true });
    else if (EXT.html.test(ext) || (isHtml && !EXT.archive.test(ext))) reason("attachments", "att-html", 30, "HTML or SVG attachment", `${label}: opens in the browser, the most common credential-phishing and HTML-smuggling lure.`, { attack: "T1566.001" });
    else if (EXT.archive.test(ext)) reason("attachments", "att-archive", 5, "Archive attachment", `${label}: can hide executables from mail filters${extra.zip ? "" : " (contents of non-ZIP archives are not listed)"}.`);
    else if (EXT.legacy.test(ext)) reason("attachments", "att-legacy", 8, "Legacy Office or RTF attachment", `${label}: older formats can carry macros or exploits.`);
    for (const f of flags) {
      if (/^Double extension|uses a double extension/i.test(f.message)) reason("attachments", "att-double-ext", 25, "Double file extension", `${label}: ${f.message}`, { attack: "T1036.007" });
      else if (/right-to-left override/i.test(f.message)) reason("attachments", "att-rtlo", 25, "Right-to-left override in the file name", `${label}: the shown extension is fake.`, { attack: "T1036.002" });
      else if (f.attack === "T1036.008") reason("attachments", "att-magic", 15, "File content does not match its extension", `${label}: ${f.message}`, { attack: "T1036.008" });
      else if (/^Password-protected ZIP/.test(f.message)) reason("attachments", "att-encrypted", 20, "Password-protected archive", `${label}: gateways cannot scan inside it.`, { attack: "T1027.013" });
      else if (/^Archive contains risky files/.test(f.message)) reason("attachments", "att-archive-exec", 35, "Archive holds executable or script files", `${label}: ${f.message.replace(/^Archive contains risky files: /, "")}`, { attack: "T1566.001", payload: true });
    }
    if (a.html?.credentialForm) reason("attachments", "att-cred-form", 25, "Attachment contains a credential form", `${label}: asks for a password and posts it elsewhere.`, { attack: "T1056.003", payload: true });
    if (a.html?.smuggling) reason("attachments", "att-smuggling", 20, "Attachment builds a file in the browser (HTML smuggling)", `${label}: uses Blob / createObjectURL to drop a file past the mail filter.`, { attack: "T1027.006", payload: true });
    else if (a.html?.redirect) reason("attachments", "att-redirect", 5, "Attachment redirects the browser", `${label}: sends the reader to another page when opened.`);
  }
  if (parsed.attachments.length > MAX_ATTACHMENTS) warnings.push(`Only the first ${MAX_ATTACHMENTS} attachments were analysed.`);
  const archiveAttached = attachments.some((a) => EXT.archive.test(a.ext));
  if (archiveAttached && /\b(?:archive|zip|attachment|file|document|pdf)\b[^.\n]{0,60}\bpass(?:word|code)\b|\bpass(?:word|code)\b[^.\n]{0,40}\b(?:archive|zip|attachment|file|document)\b/i.test(bodyText)) {
    reason("attachments", "att-password-in-body", 15, "The body gives a password for the attachment", "Encrypting the archive and sending the password alongside it is a standard trick to get past mail scanning.", { attack: "T1027.013" });
  }

  // ---- links
  const links = [];
  const seenLinks = new Set();
  const pushLink = (source, text, href, extraFlags = []) => {
    if (links.length >= MAX_LINKS) return;
    const rawHref = String(href ?? "").trim();
    if (!rawHref || seenLinks.has(`${source}|${rawHref}|${text}`)) return;
    seenLinks.add(`${source}|${rawHref}|${text}`);
    let unwrapped = { steps: [], final: rawHref };
    try {
      unwrapped = unwrapUrl(rawHref);
    } catch {
      /* keep raw */
    }
    const info = analyzeLink(unwrapped.final);
    if (!info.url && !["javascript", "vbscript", "data"].includes(info.scheme)) return; // mailto:, cid:, relative
    const traits = [...extraFlags, ...info.flags.map((f) => ({ severity: f.severity, label: f.label, detail: f.detail }))];
    const host = info.host;
    const claimed = text ? claimedHost(text) : null;
    let mismatch = false;
    if (claimed && (["javascript", "vbscript", "data"].includes(info.scheme) || (host && orgDomain(claimed.replace(/^www\./, "")) !== orgDomain(host)))) {
      mismatch = true;
      traits.unshift({ severity: "high", label: "text shows a different destination", detail: `Text shows ${claimed} but the link goes to ${host || info.scheme + ":"}` });
    }
    if (host && !/^[\d.]+$/.test(host) && !host.startsWith("[")) {
      const dom = analyzeDomain(host);
      const glyph = dom.flags.find((f) => (f.severity === "high" || f.severity === "medium") && /script|imitate|Visually/i.test(f.message));
      if (glyph) traits.push({ severity: "high", label: "homoglyph", detail: `${host} (${dom.unicode}): ${glyph.message}` });
      const targets = [...new Set([recipientDomain, from.domain].filter(Boolean))];
      for (const t of targets) {
        const why = lookalikeReason(host, t);
        if (why) {
          traits.push({ severity: "high", label: "look-alike domain", detail: `${host}: ${why}` });
          break;
        }
      }
      if (/(?:^|[/._-])(?:log-?in|sign-?in|signon|sso|verify|verification|auth|password|passwd|mfa|account|secure|webmail|owa)(?:[/._?-]|$)/i.test(`${host}${new URL(info.url).pathname}`) && fromOrg && orgDomain(host) !== fromOrg && (!recipientDomain || orgDomain(host) !== orgDomain(recipientDomain))) {
        traits.push({ severity: "low", label: "credential-themed URL", detail: "Login / verify words in the address of an external site" });
      }
    }
    links.push({ source, text: short(text, 200), href: rawHref, wrappedBy: unwrapped.steps.map((s) => s.via), final: info.url ?? unwrapped.final, scheme: info.scheme, host, hostUnicode: info.hostUnicode, claimed, mismatch, traits });
  };

  for (const { source, rep } of [...htmlReports, ...attachmentHtml]) {
    for (const l of rep.links) {
      if (l.tag === "a" || l.tag === "area") pushLink(source, l.text, l.raw);
      else if (["meta", "iframe", "frame"].includes(l.tag)) pushLink(source, "", l.raw, [{ severity: "medium", label: `<${l.tag}> redirect/embed`, detail: "Loaded without a click" }]);
    }
    for (const f of rep.forms) {
      if (f.hasPassword) pushLink(source, "", f.link.raw || "", [{ severity: "high", label: "credential form target", detail: `Form posts a password (${f.method.toUpperCase()})` }]);
    }
  }
  const textUrls = extractIocs(parsed.bodies.filter((b) => b.type !== "text/html").map((b) => String(b.text ?? "")).join("\n").slice(0, MAX_TEXT)).url;
  for (const u of textUrls) {
    let final = u;
    try {
      final = new URL(unwrapUrl(u).final).href;
    } catch {
      /* keep */
    }
    if (!links.some((l) => l.final === final)) pushLink("text body", "", u); // same URL already listed from the HTML part
  }
  if (links.length >= MAX_LINKS) warnings.push(`Only the first ${MAX_LINKS} links were analysed.`);

  for (const l of links) {
    const where = short(l.final, 100);
    for (const t of l.traits) {
      switch (t.label) {
        case "text shows a different destination": reason("links", "link-mismatch", 20, "Link text shows a different destination", `"${short(l.text, 60)}" goes to ${where}`, { attack: "T1566.002" }); break;
        case "look-alike domain": reason("links", "link-lookalike", 25, "Link to a look-alike domain", t.detail, { attack: "T1583.001" }); break;
        case "homoglyph":
        case "punycode host": reason("links", "link-homoglyph", 20, "Link domain uses punycode or look-alike letters", t.detail, { attack: "T1583.001" }); break;
        case "raw IP host":
        case "obfuscated IP host": reason("links", "link-ip", 15, "Link points to a raw IP address", `${t.detail}`); break;
        case "user@host trick": reason("links", "link-userinfo", 15, "Link hides its real host behind user@", t.detail, { attack: "T1566.002" }); break;
        case "URL shortener": reason("links", "link-shortener", 8, "URL shortener hides the destination", where); break;
        case "free / abused hosting": reason("links", "link-freehost", 8, "Link to free or abused hosting", `${l.host}: ${t.detail}`); break;
        case "direct file download": reason("links", "link-file", 25, "Link downloads a file directly", t.detail ? `${t.detail}: ${where}` : where, { attack: "T1204.001", payload: true }); break;
        case "credential form target":
          if (l.source.startsWith("attachment")) break; // scored once, as att-cred-form
          reason("links", "link-cred-form", 25, "Credential form in the message", `${l.source}: posts a password to ${where}`, { attack: "T1056.003", payload: true }); break;
        case "credentials over HTTP": reason("links", "link-http-login", 5, "Login page over plain HTTP", where); break;
        case "credential-themed URL": reason("links", "link-cred-url", 5, "Login-themed link to an external site", where); break;
        default:
          if (/^javascript: link|^vbscript: link/.test(t.label)) reason("links", "link-script", 20, "Link runs script", where, { payload: true });
          else if (/^\.\w+ TLD$/.test(t.label)) reason("links", "link-tld", 5, "Link uses a TLD popular with abuse", `${l.host}`);
          else if (/redirect\/embed$/.test(t.label)) reason("links", "link-autoload", 5, "Page loads or redirects without a click", where);
      }
    }
  }
  if (links.some((l) => l.wrappedBy.length)) positives.push("Links were rewritten by a URL-protection service; the analysis uses the unwrapped destination.");

  // ---- body language and hidden characters
  const signals = bodySignals(`${hdr.subject}\n${bodyText}`);
  let bodyPoints = 0;
  for (const s of signals) {
    const pts = Math.max(0, Math.min(s.points, BODY_CAP - bodyPoints));
    bodyPoints += pts;
    reason("body", s.id, pts, s.title, `Matched: ${s.phrases.map((p) => `"${p}"`).join(", ")}`);
  }
  const hiddenHits = scanHidden(bodyText).filter((f) => f.severity === "high" || f.severity === "medium");
  if (hiddenHits.length) {
    const kinds = [...new Set(hiddenHits.map((f) => f.category))];
    reason("body", "body-hidden-chars", 10, "Invisible or look-alike characters in the body", `${hiddenHits.length} found (${kinds.join(", ")}). Used to split keywords so filters miss them.`, { attack: "T1027" });
  }
  const hiddenHtml = htmlReports.flatMap((x) => x.rep.findings).filter((f) => /^Hidden text/.test(f.title));
  if (hiddenHtml.length) reason("body", "body-hidden-html", 5, "Hidden text in the HTML body", short(hiddenHtml[0].detail, 120) + (hiddenHtml.length > 1 ? ` (+${hiddenHtml.length - 1} more)` : ""), { attack: "T1027" });

  // ---- IOCs (extractIocs shape, so huntquery.buildQueries() takes it directly)
  const iocs = { url: [], domain: [], ipv4: [], ipv6: [], email: [], sha256: [], sha1: [], md5: [], cve: [] };
  const addIoc = (type, v) => {
    const value = String(v ?? "").trim();
    if (value && !iocs[type].some((x) => lc(x) === lc(value))) iocs[type].push(value);
  };
  for (const a of [from, hdr.replyTo, hdr.returnPath]) if (a?.address?.includes("@")) addIoc("email", a.address.toLowerCase());
  for (const d of [from.domain, hdr.replyTo?.domain, hdr.returnPath?.domain]) if (d) addIoc("domain", d);
  for (const l of links) {
    if (/^https?:/i.test(l.final)) addIoc("url", l.final);
    if (l.host && /^[\d.]+$/.test(l.host)) addIoc("ipv4", l.host);
    else if (l.host && l.host.startsWith("[")) addIoc("ipv6", l.host.slice(1, -1));
    else if (l.host) addIoc("domain", l.host);
  }
  for (const ip of [summary.originIp, summary.xOriginatingIp]) {
    if (!ip) continue;
    if (ip.includes(":")) addIoc("ipv6", ip);
    else if (classifyIPv4(ip) && !["private", "loopback", "link-local"].includes(classifyIPv4(ip).kind)) addIoc("ipv4", ip);
  }
  for (const a of attachments) {
    if (a.sha256) addIoc("sha256", a.sha256);
    if (a.sha1) addIoc("sha1", a.sha1);
    if (a.md5) addIoc("md5", a.md5);
  }
  // Your own organisation's domain is context, not an indicator to block (a spoofed From is still in the hunt queries).
  const ownOrg = recipientDomain ? orgDomain(recipientDomain) : "";
  const isOwn = (host) => !!ownOrg && orgDomain(host) === ownOrg;
  const hostOfUrl = (u) => {
    try {
      return new URL(u).hostname;
    } catch {
      return "";
    }
  };
  const ownLeftOut = ownOrg && (iocs.domain.some(isOwn) || iocs.url.some((u) => isOwn(hostOfUrl(u))) || iocs.email.some((e) => isOwn(e.split("@")[1])));
  if (ownOrg) {
    iocs.domain = iocs.domain.filter((d) => !isOwn(d));
    iocs.url = iocs.url.filter((u) => !isOwn(hostOfUrl(u)));
    iocs.email = iocs.email.filter((e) => !isOwn(e.split("@")[1]));
  }

  // ---- total and verdict
  const rawScore = reasons.reduce((n, r) => n + r.points, 0);
  const total = Math.min(100, rawScore);
  const payload = reasons.some((r) => r.payload);
  let verdict = VERDICTS.safe;
  if (payload && total >= BANDS.malicious) verdict = VERDICTS.malicious;
  else if (total >= BANDS.phishing) verdict = VERDICTS.phishing;
  else if (total >= BANDS.suspicious) verdict = VERDICTS.suspicious;
  reasons.sort((a, b) => b.points - a.points);

  const incomplete = !parsed.headers.length;
  if (incomplete && !String(input ?? "").length) warnings.push("Nothing to analyse.");

  const report = {
    summary,
    auth,
    hops,
    headerFindings: hdr.findings,
    links,
    attachments,
    bodyText,
    bodySignals: signals,
    hiddenChars: hiddenHits.slice(0, 50).map((f) => ({ code: f.code, name: f.name, category: f.category, severity: f.severity, line: f.line, col: f.col })),
    iocs,
    reasons,
    positives,
    score: total,
    rawScore,
    ownDomainLeftOut: ownLeftOut ? ownOrg : "",
    verdict,
    payload,
    incomplete,
    warnings,
    size: parsed.size,
    generated: now.toISOString(),
  };
  report.actions = recommendedActions(report);
  report.queries = huntQueries(report, { now });
  return report;
}

// ---------------------------------------------------------------- response guidance

/** Plain-language next steps for the verdict: [{ step, detail }]. */
export function recommendedActions(report) {
  const v = report.verdict.key;
  const s = report.summary;
  const sender = s.from?.address || "the sender";
  const out = [];
  const add = (step, detail) => out.push({ step, detail });
  if (v === "safe") {
    add("Close the report as a false positive", "Thank the reporter: reporting is the behaviour you want.");
    add("If anything still feels off, verify out of band", "Contact the sender with details you already have, not the ones in the email.");
    if (report.incomplete) add("Get the full message", "Headers were missing, so the verdict is based on partial data. Ask for the original as an .eml attachment.");
    return out;
  }
  if (v === "suspicious") {
    add("Hold the message and verify with the sender out of band", "Use a known phone number or a new email, never a reply to this one.");
    add("Check whether others received it", "Run the EmailEvents query below. More than a few recipients points to a campaign.");
    add("Open links and attachments only in a sandbox", "Detonate the unwrapped URLs and hashes in an isolated analysis service or VM.");
    add("Escalate to phishing if any check fails", "Then follow the purge and block steps for a phishing verdict.");
    return out;
  }
  add("Purge every copy from mailboxes", "Use Defender Threat Explorer / Advanced hunting “Take action → Soft delete”, or the Compliance search-and-purge commands below.");
  add(`Block the sender${report.iocs.domain.length ? " and its domains" : ""}`, `Add ${sender}${s.from?.domain ? ` / ${s.from.domain}` : ""} and look-alike link domains to the Tenant Allow/Block List and your web proxy. Do not block shared services (free mail, cloud storage) by domain.`);
  add("Find who clicked", "Run the UrlClickEvents query. Ask every recipient who clicked whether they entered a password or approved an MFA prompt.");
  add("If credentials were entered: contain the account", "Reset the password, revoke sessions (Revoke-MgUserSignInSession), review MFA methods and sign-in logs, and remove new inbox rules or forwarding.");
  if (v === "malicious") {
    add("Block the file hashes and check endpoints", "Add the SHA-256 hashes as Defender file indicators (block) and run the DeviceFileEvents query. Isolate any device that opened the file.");
    add("Detonate the payload safely", "Analyse the attachment or downloaded file in a sandbox to get the next-stage IOCs (C2 domains, dropped files).");
  }
  add("Notify users if the campaign is wide", "Send a short warning with a screenshot and the subject line.");
  return out;
}

const ymd = (d) => d.toISOString().slice(0, 10).replace(/-/g, "");
const psSingle = (v) => `'${String(v).replace(/'/g, "''")}'`;

/** Ready-to-run hunting and response queries: [{ id, title, language, query, notes }]. */
export function huntQueries(report, { now = new Date(), days = 30 } = {}) {
  const s = report.summary;
  const out = [];
  const sender = s.from?.address ?? "";
  const subject = String(s.subject ?? "").replace(/[\r\n]+/g, " ").slice(0, 200);
  const msgId = String(s.messageId ?? "").trim();

  const conds = [];
  if (sender) conds.push(`SenderFromAddress =~ ${kqlString(sender)}`);
  if (s.returnPath?.address && lc(s.returnPath.address) !== lc(sender)) conds.push(`SenderMailFromAddress =~ ${kqlString(s.returnPath.address)}`);
  if (subject) conds.push(`Subject == ${kqlString(subject)}`);
  if (msgId) conds.push(`InternetMessageId == ${kqlString(msgId)}`);
  if (conds.length) {
    out.push({
      id: "kql-copies",
      title: "Every copy of this message (Defender XDR advanced hunting, KQL)",
      language: "kql",
      query: [
        `// Copies of the reported message, last ${days} days`,
        "EmailEvents",
        `| where Timestamp > ago(${days}d)`,
        `| where ${conds.join("\n    or ")}`,
        "| project Timestamp, NetworkMessageId, InternetMessageId, SenderFromAddress, SenderMailFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes",
        "| sort by Timestamp desc",
      ].join("\n"),
      notes: "Matching on the subject alone can pull in unrelated mail with the same subject: check the sender column.",
    });
  }

  const linkDomains = [...new Set(report.links.map((l) => l.host).filter((h) => h && !h.startsWith("[")))].filter((h) => !s.recipientDomain || orgDomain(h) !== orgDomain(s.recipientDomain)).slice(0, 50);
  if (linkDomains.length) {
    out.push({
      id: "kql-clicks",
      title: "Who clicked the links (Defender for Office 365 Safe Links, KQL)",
      language: "kql",
      query: [
        `let domains = dynamic([${linkDomains.map(kqlString).join(", ")}]);`,
        "UrlClickEvents",
        `| where Timestamp > ago(${days}d)`,
        "| where Url has_any (domains)",
        "| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, IPAddress, NetworkMessageId",
        "| sort by Timestamp desc",
      ].join("\n"),
      notes: "UrlClickEvents only records clicks on links rewritten by Safe Links.",
    });
  }

  const hashes = report.attachments.map((a) => a.sha256).filter(Boolean);
  if (hashes.length) {
    out.push({
      id: "kql-files",
      title: "Where the attachments went (mail and endpoints, KQL)",
      language: "kql",
      query: [
        `let hashes = dynamic([${hashes.map(kqlString).join(", ")}]);`,
        "union isfuzzy=true",
        `    (EmailAttachmentInfo | where Timestamp > ago(${days}d) | where SHA256 in (hashes)`,
        "     | project Timestamp, Source = \"Email\", Who = RecipientEmailAddress, FileName, SHA256),",
        `    (DeviceFileEvents | where Timestamp > ago(${days}d) | where SHA256 in (hashes)`,
        "     | project Timestamp, Source = \"Endpoint\", Who = DeviceName, FileName, SHA256)",
        "| sort by Timestamp desc",
      ].join("\n"),
      notes: "Endpoint hits mean the file was saved or opened on a device: check those devices first.",
    });
  }

  if (sender || subject) {
    const name = `Phish-${ymd(now)}-${(s.from?.domain || "unknown").replace(/[^a-z0-9.-]/gi, "")}`.slice(0, 60);
    const kq = [sender ? `(From:${sender.replace(/[\s"'()]/g, "")})` : "", subject ? `(Subject:"${subject.replace(/["]/g, "")}")` : ""].filter(Boolean).join(" AND ");
    out.push({
      id: "ps-purge",
      title: "Search and purge (Security & Compliance PowerShell)",
      language: "powershell",
      query: [
        "# Connect-IPPSSession first (Exchange Online Management module)",
        `New-ComplianceSearch -Name ${psSingle(name)} -ExchangeLocation All -ContentMatchQuery ${psSingle(kq)}`,
        `Start-ComplianceSearch -Identity ${psSingle(name)}`,
        `Get-ComplianceSearch -Identity ${psSingle(name)} | Format-List Name,Status,Items`,
        "# Review the hit count, then:",
        `New-ComplianceSearchAction -SearchName ${psSingle(name)} -Purge -PurgeType SoftDelete`,
      ].join("\n"),
      notes: "Check the item count before purging. One purge action removes at most 10 items per mailbox; run it again if needed.",
    });
  }

  const own = s.recipientDomain ? orgDomain(s.recipientDomain) : "";
  const notOwn = (d) => !own || orgDomain(d) !== own;
  const senderDomains = [s.from?.domain, s.replyTo?.domain].filter((d) => d && notOwn(d) && !FREEMAIL.has(lc(d)));
  const blockSenders = [...new Set([sender, s.replyTo?.address].filter((a) => a && notOwn(a.split("@")[1] ?? "")).map(lc))];
  const flaggedHosts = [...new Set(report.links.filter((l) => l.traits.length && l.host && !l.host.startsWith("[") && notOwn(l.host)).map((l) => (/^[\d.]+$/.test(l.host) ? l.host : orgDomain(l.host))))].slice(0, 20);
  const urlEntries = flaggedHosts.flatMap((h) => (/^[\d.]+$/.test(h) ? [h] : [h, `*.${h}`]));
  if ((blockSenders.length || urlEntries.length || hashes.length) && report.verdict.key !== "safe") {
    out.push({
      id: "ps-block",
      title: "Block sender and look-alike domains (Exchange Online PowerShell)",
      language: "powershell",
      query: [
        "# Connect-ExchangeOnline first",
        ...(blockSenders.length ? [`New-TenantAllowBlockListItems -ListType Sender -Block -NoExpiration -Entries ${blockSenders.map(psSingle).join(",")}`] : []),
        ...(senderDomains.length && report.auth.dmarc !== "pass" ? [`# Whole sending domain (only if it is not a real partner): New-TenantAllowBlockListItems -ListType Sender -Block -NoExpiration -Entries ${[...new Set(senderDomains.map(lc))].map(psSingle).join(",")}`] : []),
        ...(urlEntries.length ? [`New-TenantAllowBlockListItems -ListType Url -Block -NoExpiration -Entries ${urlEntries.map(psSingle).join(",")}`] : []),
        ...(hashes.length ? [`New-TenantAllowBlockListItems -ListType FileHash -Block -NoExpiration -Entries ${hashes.map(psSingle).join(",")}`] : []),
      ].join("\n"),
      notes: "Review every entry first: never block your own domain, a real partner's whole domain, or a shared service. Your own domain is left out on purpose.",
    });
  }
  return out;
}

// ---------------------------------------------------------------- ticket note

/** Data for ticket.js formatTicket(): { summary, findings, iocs, notes }. */
export function ticketData(report) {
  const s = report.summary;
  const flat = [];
  for (const [type, values] of Object.entries(report.iocs)) for (const value of values) flat.push({ type, value });
  return {
    summary: `${report.verdict.label} (score ${report.score}/100): "${s.subject || "(no subject)"}" from ${s.from?.address || "unknown sender"}${s.recipient ? ` to ${s.recipient}` : ""}`,
    findings: report.reasons.map((r) => ({ severity: r.severity, title: `${r.title} (+${r.points})`, detail: r.evidence.slice(0, 3).join(" | "), attack: r.attack })),
    iocs: flat.filter((i) => i.type !== "sha1" && i.type !== "md5"),
    notes: [
      `Authentication: SPF ${report.auth.spf || "n/a"}, DKIM ${report.auth.dkim || "n/a"}, DMARC ${report.auth.dmarc || "n/a"}`,
      s.originIp ? `Sending IP: ${s.originIp}` : "",
      ...report.attachments.map((a) => `Attachment: ${a.name || "(no name)"} · ${a.detectedType} · ${a.size} bytes · SHA-256 ${a.sha256}`),
      "",
      "Recommended actions:",
      ...report.actions.map((a, i) => `${i + 1}. ${a.step}`),
    ].filter((x, i, arr) => x !== "" || arr[i - 1] !== "").join("\n"),
  };
}

// ---------------------------------------------------------------- fictional samples
// All names, domains and IPs are made up (.example domains, documentation IP ranges).

const b64 = (s) => {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).match(/.{1,76}/g).join("\n");
};

const CRED_ATTACHMENT = `<!DOCTYPE html>
<html><head><title>Invoice INV-20417 - Secure Document</title></head>
<body style="font-family:Segoe UI,Arial,sans-serif">
<h2>Secure document viewer</h2>
<p>This invoice is protected. Confirm your email password to view it.</p>
<form action="https://203.0.113.45/docs/view.php" method="post">
  <input type="email" name="email" value="d.okafor@brightwater.example">
  <input type="password" name="password" placeholder="Password">
  <button type="submit">View invoice</button>
</form>
</body></html>`;

/** Three fictional sample messages: { id, label, eml }. */
export function sampleEmails() {
  const credLink = "https://login.brightvvater.example/mfa/reset?user=d.okafor%40brightwater.example&session=7f3a91";
  const wrapped = `https://eur01.safelinks.protection.outlook.com/?url=${encodeURIComponent(credLink)}&data=05%7C02%7Cd.okafor%40brightwater.example%7C1b2c&sdata=Xk2%2FzQ%3D&reserved=0`;

  const phish = `Received: from mx1.brightwater.example (10.20.0.5) by mbx02.brightwater.example (10.20.0.12) with Microsoft SMTP Server; Mon, 14 Dec 2026 08:12:44 +0000
Received: from relay.mailhost-17.example (relay.mailhost-17.example [198.51.100.23])
	by mx1.brightwater.example with ESMTPS id 4Q9vX2;
	Mon, 14 Dec 2026 08:12:41 +0000
Authentication-Results: mx1.brightwater.example;
	spf=softfail (sender IP is 198.51.100.23) smtp.mailfrom=mailhost-17.example;
	dkim=none (message not signed);
	dmarc=fail action=quarantine header.from=brightwater.example
Return-Path: <bounce-8812@mailhost-17.example>
From: "Brightwater IT Service Desk" <it-servicedesk@brightwater.example>
Reply-To: <servicedesk@brightvvater.example>
To: Daniel Okafor <d.okafor@brightwater.example>
Subject: Action required: MFA re-registration within 24 hours
Date: Mon, 14 Dec 2026 08:12:38 +0000
Message-ID: <a81f3c20-77d1@relay.mailhost-17.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1_mfa"

--b1_mfa
Content-Type: text/plain; charset=utf-8

Dear Daniel,

Our records show your multi-factor authentication must be re-registered.
Your mailbox will be suspended within 24 hours unless you verify your account.

Re-register now: https://login.brightwater.example/mfa

IT Service Desk

--b1_mfa
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear Daniel,</p>
<p>Our records show your <b>multi-factor authentication</b> must be re-registered.
Your mailbox will be suspended <b>within 24 hours</b> unless you verify your account.</p>
<p><a href="${wrapped.replace(/&/g, "&amp;")}">https://login.brightwater.example/mfa</a></p>
<p>IT Service Desk</p>
</body></html>

--b1_mfa--
`;

  const invoice = `Received: from mail.halvorsen-supply.example (mail.halvorsen-supply.example [203.0.113.80])
	by mx1.brightwater.example with ESMTPS id 7Hk2mP;
	Tue, 15 Dec 2026 14:03:10 +0000
Authentication-Results: mx1.brightwater.example;
	spf=pass smtp.mailfrom=halvorsen-supply.example;
	dkim=pass header.d=halvorsen-supply.example;
	dmarc=pass header.from=halvorsen-supply.example
Return-Path: <accounts@halvorsen-supply.example>
From: Accounts Receivable <accounts@halvorsen-supply.example>
To: Daniel Okafor <d.okafor@brightwater.example>
Subject: Overdue invoice INV-20417
Date: Tue, 15 Dec 2026 14:03:02 +0000
Message-ID: <inv20417.9921@mail.halvorsen-supply.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mix_20417"

--mix_20417
Content-Type: text/plain; charset=utf-8

Hello Daniel,

Invoice INV-20417 is now overdue. Please review the attached invoice and
arrange payment today to avoid a late payment fee.

Kind regards,
Accounts Receivable, Halvorsen Supply

--mix_20417
Content-Type: text/html; name="INV-20417.pdf.html"
Content-Disposition: attachment; filename="INV-20417.pdf.html"
Content-Transfer-Encoding: base64

${b64(CRED_ATTACHMENT)}

--mix_20417--
`;

  const newsletter = `Received: from comms01.brightwater.example (10.20.4.31) by mbx02.brightwater.example (10.20.0.12) with Microsoft SMTP Server; Fri, 11 Dec 2026 09:00:05 +0000
Authentication-Results: mx1.brightwater.example;
	spf=pass smtp.mailfrom=brightwater.example;
	dkim=pass header.d=brightwater.example;
	dmarc=pass header.from=brightwater.example
Return-Path: <news@brightwater.example>
From: Brightwater Internal Communications <news@brightwater.example>
To: All Staff <all-staff@brightwater.example>
Subject: The Brightwater Weekly: canteen menu, charity run and new starters
Date: Fri, 11 Dec 2026 09:00:01 +0000
Message-ID: <weekly-2026-50@brightwater.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="weekly50"

--weekly50
Content-Type: text/plain; charset=utf-8

The Brightwater Weekly

Charity run: 42 colleagues raised money for the local food bank. Photos are on the intranet:
https://intranet.brightwater.example/news/charity-run

New starters: please welcome Amara Lindgren (Finance) and Tomas Reyes (Engineering).

Canteen menu for next week: https://intranet.brightwater.example/canteen

--weekly50
Content-Type: text/html; charset=utf-8

<html><body>
<h1>The Brightwater Weekly</h1>
<p>Charity run: 42 colleagues raised money for the local food bank.
<a href="https://intranet.brightwater.example/news/charity-run">See the photos on the intranet</a>.</p>
<p>New starters: please welcome Amara Lindgren (Finance) and Tomas Reyes (Engineering).</p>
<p><a href="https://intranet.brightwater.example/canteen">intranet.brightwater.example/canteen</a></p>
</body></html>

--weekly50--
`;

  return [
    { id: "phish", label: "Credential phish (MFA reset)", eml: phish },
    { id: "invoice", label: "Invoice with HTML attachment", eml: invoice },
    { id: "newsletter", label: "Clean internal newsletter", eml: newsletter },
  ];
}
