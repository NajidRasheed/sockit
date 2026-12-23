// Email header analysis for phishing triage.

import { classifyIPv4 } from "./ip.js";

/** Parse raw headers (stops at the first blank line) into [{ name, value }], unfolding continuation lines. */
export function parseHeaders(raw) {
  const lines = String(raw).replace(/\r\n?/g, "\n").split("\n");
  const headers = [];
  for (const line of lines) {
    if (line.trim() === "") {
      if (headers.length) break; // end of the header block
      continue;
    }
    if (/^[ \t]/.test(line) && headers.length) {
      headers[headers.length - 1].value += " " + line.trim();
      continue;
    }
    const m = line.match(/^([!-9;-~]+):\s?(.*)$/); // printable ASCII name, no colon
    if (m) headers.push({ name: m[1], value: m[2].trim() });
  }
  return headers;
}

const get = (headers, name) => headers.find((h) => h.name.toLowerCase() === name)?.value ?? "";
const getAll = (headers, name) => headers.filter((h) => h.name.toLowerCase() === name).map((h) => h.value);

/** "Name <a@b.c>" -> { display, address, domain } */
export function parseAddress(value) {
  // The real address is the LAST <...>: a display name may itself contain a fake "<a@b>".
  const v = String(value).trim();
  const lt = v.lastIndexOf("<");
  const bracketed = lt !== -1 && v.endsWith(">");
  const display = bracketed ? v.slice(0, lt).trim().replace(/^"([\s\S]*)"$/, "$1").trim() : "";
  const address = (bracketed ? v.slice(lt + 1, -1) : v).trim();
  const domain = address.includes("@") ? address.split("@").pop().toLowerCase() : "";
  return { display, address, domain };
}

/** example.co.uk -> co.uk-aware "organisational" domain (good enough for alignment checks). */
export function orgDomain(domain) {
  const parts = String(domain).toLowerCase().split(".").filter(Boolean);
  const twoLevel = /^(?:co|com|net|org|gov|edu|ac|ltd|plc)$/;
  if (parts.length >= 3 && twoLevel.test(parts[parts.length - 2]) && parts[parts.length - 1].length === 2) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

function parseReceived(value) {
  const [body, dateText] = splitLast(value, ";");
  const from = body.match(/\bfrom\s+(\S+)/i)?.[1] ?? "";
  const by = body.match(/\bby\s+(\S+)/i)?.[1] ?? "";
  const ips = [...body.matchAll(/\[(?:IPv6:)?([0-9a-f.:]+)\]|\((?:[^()]*?\s)?(\d{1,3}(?:\.\d{1,3}){3})\)/gi)]
    .map((m) => m[1] || m[2])
    .filter(Boolean);
  const date = dateText ? new Date(dateText.trim().replace(/\s*\([^)]*\)\s*$/, "")) : null;
  return { from, by, ip: ips[0] ?? "", date: date && !isNaN(date) ? date : null, raw: value };
}

function splitLast(text, sep) {
  const i = text.lastIndexOf(sep);
  return i === -1 ? [text, ""] : [text.slice(0, i), text.slice(i + 1)];
}

function authResult(text, mech) {
  return text.match(new RegExp(`\\b${mech}=(\\w+)`, "i"))?.[1]?.toLowerCase() ?? "";
}

/**
 * Analyse raw email headers. Returns parsed fields, the delivery path (oldest hop first),
 * SPF/DKIM/DMARC results and a list of findings { severity, title, detail }.
 */
export function analyzeHeaders(raw) {
  const headers = parseHeaders(raw);
  const from = parseAddress(get(headers, "from"));
  const replyTo = get(headers, "reply-to") ? parseAddress(get(headers, "reply-to")) : null;
  const returnPath = get(headers, "return-path") ? parseAddress(get(headers, "return-path")) : null;
  const authText = [...getAll(headers, "authentication-results"), ...getAll(headers, "arc-authentication-results")].join(" ");
  const receivedSpf = get(headers, "received-spf");
  const auth = {
    spf: authResult(authText, "spf") || receivedSpf.match(/^\s*(\w+)/)?.[1]?.toLowerCase() || "",
    dkim: authResult(authText, "dkim"),
    dmarc: authResult(authText, "dmarc"),
  };

  const hops = getAll(headers, "received").map(parseReceived).reverse(); // oldest first
  hops.forEach((hop, i) => {
    const prev = hops[i - 1];
    hop.delaySeconds = prev?.date && hop.date ? Math.round((hop.date - prev.date) / 1000) : null;
    const cls = hop.ip ? classifyIPv4(hop.ip) : null;
    hop.ipKind = cls?.kind ?? (hop.ip.includes(":") ? "ipv6" : "");
  });
  const origin = hops.find((h) => h.ipKind === "public") ?? null;

  const findings = [];
  const add = (severity, title, detail, attack) => findings.push(attack ? { severity, title, detail, attack } : { severity, title, detail });

  if (!headers.length) add("high", "No headers found", "Paste the full header block, starting at the first header line.");
  for (const [mech, result] of Object.entries(auth)) {
    const name = mech.toUpperCase();
    if (["fail", "permerror", "hardfail"].includes(result)) add("high", `${name} failed`, `The message did not pass ${name} (result: ${result}).`);
    else if (["softfail", "temperror", "neutral"].includes(result)) add("medium", `${name} ${result}`, `${name} did not give a clear pass.`);
    else if (result === "none") add("medium", `No ${name}`, `The sending domain publishes no ${name} or the message carries none.`);
    else if (!result && headers.length) add("low", `${name} result missing`, "No Authentication-Results for this check. The receiving server may not record it.");
  }
  if (from.domain && returnPath?.domain && orgDomain(from.domain) !== orgDomain(returnPath.domain)) {
    add("medium", "From and Return-Path domains differ",
      `From is ${from.domain} but bounces go to ${returnPath.domain}. Common for mailing services, also common in spoofing.`);
  }
  if (from.domain && replyTo?.domain && orgDomain(from.domain) !== orgDomain(replyTo.domain)) {
    add("high", "Reply-To points to a different domain",
      `Replies go to ${replyTo.address}, not ${from.address}. A classic BEC / phishing trick.`, "T1656");
  }
  const displayEmail = from.display.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i)?.[0];
  if (displayEmail && displayEmail.toLowerCase() !== from.address.toLowerCase()) {
    add("high", "Display name contains a different address",
      `The name shows "${displayEmail}" but the real sender is ${from.address}.`, "T1656");
  }
  if (from.domain.startsWith("xn--") || from.domain.includes(".xn--")) {
    add("medium", "Sender domain uses punycode", `${from.domain} may imitate another domain with look-alike characters.`, "T1583.001");
  }
  const msgId = get(headers, "message-id").match(/@([^>\s]+)/)?.[1]?.toLowerCase();
  if (msgId && from.domain && orgDomain(msgId) !== orgDomain(from.domain)) {
    add("low", "Message-ID domain differs from sender", `Message-ID was generated by ${msgId}.`);
  }
  const slow = hops.filter((h) => h.delaySeconds !== null && h.delaySeconds > 3600);
  if (slow.length) add("low", "Long delay between hops", `${slow.length} hop(s) took over an hour. Possible queueing or clock skew.`);
  if (!findings.some((f) => f.severity !== "low") && headers.length) {
    add("info", "No strong phishing signals in the headers", "Still check the links, attachments and the request in the body.");
  }

  return {
    headers,
    from,
    replyTo,
    returnPath,
    to: get(headers, "to"),
    subject: get(headers, "subject"),
    date: get(headers, "date"),
    messageId: get(headers, "message-id"),
    xMailer: get(headers, "x-mailer") || get(headers, "user-agent"),
    xOriginatingIp: get(headers, "x-originating-ip").replace(/[[\]]/g, ""),
    auth,
    hops,
    origin,
    findings,
  };
}
