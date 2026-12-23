// Unwrap rewritten links (Safe Links, Proofpoint, redirectors) and flag risky URL traits.

import { parseIPv4 } from "./ip.js";
import { refang } from "./ioc.js";

const PP_RUN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function base64UrlToUtf8(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

function proofpointV3(url) {
  const m = url.match(/\/v3\/__(.+?)__;([^!]*)!/);
  if (!m) return null;
  const encoded = decodeURIComponent(m[1]);
  const chars = [...base64UrlToUtf8(m[2])];
  let pos = 0;
  // "*" takes the next replaced character; "**X" takes a run whose length X encodes.
  return encoded.replace(/\*(\*.)?/g, (token, run) => {
    if (!run) return chars[pos++] ?? "";
    const n = PP_RUN_CHARS.indexOf(run[1]) + 2;
    const out = chars.slice(pos, pos + n).join("");
    pos += n;
    return out;
  });
}

function proofpointV2(params) {
  const u = params.get("u");
  return u ? decodeURIComponent(u.replace(/-/g, "%").replace(/_/g, "/")) : null;
}

/** One unwrapping step, or null when the URL is not a known wrapper. */
function unwrapOnce(text) {
  let u;
  try {
    u = new URL(text);
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  const p = u.searchParams;
  if (host.endsWith("safelinks.protection.outlook.com") && p.get("url")) return { via: "Microsoft Safe Links", url: p.get("url") };
  if (/(^|\.)urldefense(\.proofpoint)?\.com$/.test(host)) {
    if (u.pathname.startsWith("/v3/")) {
      const out = proofpointV3(text);
      if (out) return { via: "Proofpoint URL Defense v3", url: out };
    }
    if (u.pathname.startsWith("/v2/")) {
      const out = proofpointV2(p);
      if (out) return { via: "Proofpoint URL Defense v2", url: out };
    }
    if (u.pathname.startsWith("/v1/") && p.get("u")) return { via: "Proofpoint URL Defense v1", url: p.get("u") };
  }
  if (/(^|\.)google\.[a-z.]+$/.test(host) && u.pathname === "/url" && (p.get("q") || p.get("url"))) {
    return { via: "Google redirect", url: p.get("q") || p.get("url") };
  }
  if (host === "l.facebook.com" && p.get("u")) return { via: "Facebook link shim", url: p.get("u") };
  if (host.endsWith("linkedin.com") && u.pathname.startsWith("/redir/redirect") && p.get("url")) {
    return { via: "LinkedIn redirect", url: p.get("url") };
  }
  if (host.endsWith("mimecastprotect.com") || host.endsWith("mimecast.com")) {
    return null; // Mimecast links are opaque tokens; they cannot be decoded offline.
  }
  return null;
}

/** Follow every wrapper layer. Returns { steps: [{ via, url }], final }. */
export function unwrapUrl(input) {
  let current = refang(String(input).trim());
  const steps = [];
  for (let i = 0; i < 10; i++) {
    const next = unwrapOnce(current);
    if (!next || next.url === current) break;
    steps.push(next);
    current = next.url;
  }
  return { steps, final: current };
}

const SHORTENERS = new Set(
  "bit.ly t.co tinyurl.com goo.gl ow.ly is.gd buff.ly cutt.ly rebrand.ly s.id t.ly rb.gy shorturl.at tiny.cc bl.ink lnkd.in qrco.de".split(" "),
);
const RISKY_TLDS = new Set("zip mov xyz top click icu cyou buzz rest bond sbs cfd lol tk ml ga cf gq pw support work".split(" "));
const BRANDS = ["microsoft", "office365", "outlook", "paypal", "apple", "amazon", "netflix", "docusign", "dhl", "fedex", "linkedin", "wellsfargo", "chase"];

function safeDecode(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** Break a URL into parts and list risky traits. Returns null for an unparseable URL. */
export function analyzeUrl(text) {
  let u;
  try {
    u = new URL(refang(String(text).trim()));
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  const labels = host.split(".");
  const tld = labels[labels.length - 1];
  const flags = [];
  const add = (severity, message, attack) => flags.push(attack ? { severity, message, attack } : { severity, message });

  if (u.username || u.password) add("high", `Contains "user@" before the host. The real destination is ${host}, not "${u.username}".`);
  if (parseIPv4(host) !== null || host.startsWith("[")) add("high", "Host is a raw IP address instead of a domain");
  if (host.split(".").some((l) => l.startsWith("xn--"))) add("high", "Punycode (internationalised) domain: may imitate a known brand", "T1583.001");
  if (u.protocol === "http:") add("medium", "Unencrypted HTTP");
  if (u.protocol === "data:" || u.protocol === "javascript:") add("high", `${u.protocol} URL runs content directly`);
  if (SHORTENERS.has(host)) add("medium", "URL shortener hides the final destination");
  if (RISKY_TLDS.has(tld)) add("medium", `.${tld} is a top-level domain heavily used for abuse`);
  if (labels.length > 4) add("low", `Many subdomain levels (${labels.length - 2})`);
  const brand = BRANDS.find((b) => host.includes(b) && !new RegExp(`(^|\\.)${b}\\.(com|net|org)$`).test(host));
  if (brand) add("medium", `Mentions "${brand}" but is not ${brand}'s own domain`);
  if (u.port && !["80", "443"].includes(u.port)) add("low", `Non-standard port ${u.port}`);
  if (text.length > 200) add("low", "Very long URL");
  if (/%[0-9a-f]{2}/i.test(u.pathname + u.search) && /%2f|%3a|%40/i.test(u.pathname + u.search)) add("low", "Encoded characters in the path or query");
  if (/\.(exe|scr|js|vbs|hta|iso|img|lnk|zip|rar|7z|msi|ps1|bat|docm|xlsm)$/i.test(u.pathname)) {
    add("high", `Links directly to a ${u.pathname.split(".").pop().toUpperCase()} file`, "T1204.001");
  }
  if (/login|signin|verify|account|update|secure|password|wallet|invoice/i.test(host + u.pathname) && !flags.length) {
    add("low", "Credential- or payment-themed words in the URL");
  }

  return {
    href: u.href,
    protocol: u.protocol.replace(":", ""),
    host,
    port: u.port,
    path: safeDecode(u.pathname),
    params: [...u.searchParams.entries()],
    fragment: u.hash.slice(1),
    flags,
  };
}
