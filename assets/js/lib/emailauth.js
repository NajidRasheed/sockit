// SPF, DMARC and DKIM TXT record parsing and checks. Pure logic, no DOM.

/** Join quoted TXT chunks ("v=spf1 ..." "include:...") the way DNS does: straight concatenation. */
export function normaliseRecord(text) {
  let s = String(text).trim();
  // Strip a leading zone-file prefix such as: example.com. 300 IN TXT
  s = s.replace(/^[^"]*?\bIN\s+TXT\s+/i, "").replace(/^[^"]*?\bTXT\s+(?=")/i, "");
  const chunks = [...s.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, "$1"));
  if (chunks.length) s = chunks.join("");
  return s.replace(/\s+/g, " ").trim();
}

export function detectType(record) {
  const r = normaliseRecord(record);
  if (/^v=spf1(\s|$)/i.test(r)) return "spf";
  if (/^v\s*=\s*DMARC1\b/i.test(r)) return "dmarc";
  if (/^v\s*=\s*DKIM1\b/i.test(r) || /(^|;)\s*p\s*=\s*[A-Za-z0-9+/]{20,}/.test(r) || /(^|;)\s*k\s*=\s*(rsa|ed25519)\b/i.test(r)) return "dkim";
  return null;
}

// ---------------------------------------------------------------- SPF
const QUALIFIERS = { "+": "pass", "-": "fail", "~": "softfail", "?": "neutral" };
const MECHANISMS = new Set(["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"]);
const LOOKUP = new Set(["include", "a", "mx", "ptr", "exists", "redirect"]);

export function parseSpf(text) {
  const record = normaliseRecord(text);
  const findings = [];
  const terms = [];
  const count = (record.match(/\bv=spf1\b/gi) || []).length;
  if (count > 1) findings.push({ severity: "high", title: "More than one SPF record", detail: "A domain must publish exactly one v=spf1 record. Two or more cause a permerror and SPF fails for everyone." });
  const tokens = record.split(" ").slice(1);
  let all = null;
  let redirect = null;
  let afterAll = 0;
  for (const tok of tokens) {
    if (!tok) continue;
    const mod = tok.match(/^([a-z][a-z0-9_.-]*)=(.*)$/i);
    if (mod) {
      const name = mod[1].toLowerCase();
      terms.push({ kind: "modifier", qualifier: "", result: "", mechanism: name, value: mod[2], lookup: LOOKUP.has(name), raw: tok });
      if (name === "redirect") redirect = mod[2];
      else if (name !== "exp") findings.push({ severity: "low", title: `Unknown modifier "${name}"`, detail: "Unknown modifiers are ignored by receivers, so this term has no effect." });
      continue;
    }
    const m = tok.match(/^([+\-~?]?)([a-z0-9]+)(?:[:/](.*))?$/i);
    const name = m?.[2].toLowerCase();
    if (!m || !MECHANISMS.has(name)) {
      findings.push({ severity: "high", title: `Invalid term "${tok}"`, detail: "Receivers return permerror on unknown mechanisms, which most treat as an SPF failure." });
      terms.push({ kind: "invalid", qualifier: "", result: "", mechanism: tok, value: "", lookup: false, raw: tok });
      continue;
    }
    const q = m[1] || "+";
    const value = tok.slice(m[1].length + m[2].length).replace(/^:/, "");
    if (all) afterAll++;
    terms.push({ kind: "mechanism", qualifier: q, result: QUALIFIERS[q], mechanism: name, value, lookup: LOOKUP.has(name), raw: tok });
    if (name === "all" && !all) all = q;
    if (name === "ptr") findings.push({ severity: "low", title: "ptr mechanism is deprecated", detail: "RFC 7208 says not to use ptr: it is slow, unreliable and some receivers ignore it. Replace it with ip4/ip6 or include." });
    if (name === "ip4" && /\/(?:[0-7])$/.test(value)) findings.push({ severity: "high", title: `Very wide range ${value}`, detail: "This authorises a huge part of the internet to send as your domain." });
    if (/^(?:ip4|ip6)$/.test(name) && !value) findings.push({ severity: "high", title: `${name} without an address`, detail: "This is a syntax error (permerror)." });
  }
  const lookups = terms.filter((t) => t.lookup).length;
  if (lookups > 10) findings.push({ severity: "high", title: `${lookups} DNS-lookup terms (limit is 10)`, detail: "More than 10 include/a/mx/ptr/exists/redirect lookups returns permerror. Nested includes count too, so the real total can be higher than shown here." });
  else if (lookups >= 8) findings.push({ severity: "medium", title: `${lookups} DNS-lookup terms at the top level`, detail: "Close to the limit of 10, and lookups inside each include count too. Flatten or trim includes." });
  else findings.push({ severity: "info", title: `${lookups} DNS-lookup term${lookups === 1 ? "" : "s"} at the top level`, detail: "Under the limit of 10. Includes can add their own lookups, so check them too." });
  if (all === "+") findings.push({ severity: "high", title: "+all lets anyone send as this domain", detail: "Every server on the internet passes SPF. Use -all (or ~all while testing)." });
  else if (all === "?") findings.push({ severity: "medium", title: "?all (neutral) gives no protection", detail: "Unlisted senders get a neutral result, which receivers treat like no SPF at all." });
  else if (all === "~") findings.push({ severity: "info", title: "~all (softfail)", detail: "Unlisted senders softfail: usually delivered but marked. Fine together with an enforcing DMARC policy; -all is stricter." });
  else if (all === "-") findings.push({ severity: "info", title: "-all (hard fail)", detail: "Unlisted senders fail SPF. This is the strongest setting." });
  else if (redirect) findings.push({ severity: "info", title: `Policy delegated with redirect=${redirect}`, detail: "The final all comes from the redirected domain's record." });
  else findings.push({ severity: "medium", title: "No all mechanism", detail: "Without all or redirect, unmatched senders get a neutral result. End the record with -all or ~all." });
  if (afterAll) findings.push({ severity: "low", title: "Terms after all are ignored", detail: `${afterAll} mechanism(s) come after all and are never evaluated.` });
  if (all && redirect) findings.push({ severity: "low", title: "redirect is ignored when all is present", detail: "Receivers skip redirect= if the record contains an all mechanism." });
  return { type: "spf", record, terms, lookups, all, redirect, findings };
}

// ---------------------------------------------------------------- tag=value records
export function parseTags(text) {
  const record = normaliseRecord(text);
  const tags = [];
  for (const part of record.split(";")) {
    const p = part.trim();
    if (!p) continue;
    const i = p.indexOf("=");
    if (i < 0) tags.push({ name: p.toLowerCase(), value: "", bad: true });
    else tags.push({ name: p.slice(0, i).trim().toLowerCase(), value: p.slice(i + 1).trim() });
  }
  return { record, tags, map: Object.fromEntries(tags.map((t) => [t.name, t.value])) };
}

// ---------------------------------------------------------------- DMARC
const DMARC_TAGS = { v: "Version", p: "Policy", sp: "Subdomain policy", pct: "Percentage of mail the policy applies to", rua: "Aggregate report address(es)", ruf: "Forensic (failure) report address(es)", adkim: "DKIM alignment", aspf: "SPF alignment", fo: "Failure reporting options", ri: "Aggregate report interval (seconds)", rf: "Failure report format", np: "Non-existent subdomain policy" };
const POLICIES = new Set(["none", "quarantine", "reject"]);

export function parseDmarc(text) {
  const { record, tags, map } = parseTags(text);
  const findings = [];
  if (tags[0]?.name !== "v" || map.v.toUpperCase() !== "DMARC1") findings.push({ severity: "high", title: "v=DMARC1 must be the first tag", detail: "Receivers ignore the record otherwise." });
  const p = map.p?.toLowerCase();
  if (!p) findings.push({ severity: "high", title: "Missing p= policy", detail: "p is required. Without it the record is invalid." });
  else if (!POLICIES.has(p)) findings.push({ severity: "high", title: `Invalid policy p=${map.p}`, detail: "p must be none, quarantine or reject." });
  else if (p === "none") findings.push({ severity: "medium", title: "p=none: monitoring only", detail: "Spoofed mail is still delivered. Use the reports to find legitimate senders, then move to quarantine and reject." });
  else if (p === "quarantine") findings.push({ severity: "info", title: "p=quarantine", detail: "Failing mail goes to spam. Consider reject once reports are clean." });
  else findings.push({ severity: "info", title: "p=reject", detail: "Failing mail is refused: the strongest protection." });
  const sp = map.sp?.toLowerCase();
  if (sp && !POLICIES.has(sp)) findings.push({ severity: "high", title: `Invalid subdomain policy sp=${map.sp}`, detail: "sp must be none, quarantine or reject." });
  else if (sp === "none" && p && p !== "none") findings.push({ severity: "low", title: "sp=none weakens subdomains", detail: "Attackers can spoof any subdomain (for example billing.yourdomain) without being blocked." });
  if (map.pct !== undefined) {
    const pct = Number(map.pct);
    if (!/^\d+$/.test(map.pct) || pct > 100) findings.push({ severity: "high", title: `Invalid pct=${map.pct}`, detail: "pct must be a whole number from 0 to 100." });
    else if (pct < 100) findings.push({ severity: "low", title: `pct=${pct}: policy covers only part of the mail`, detail: "The rest is treated one level softer. Raise pct to 100 when you are confident." });
  }
  if (!map.rua) findings.push({ severity: "low", title: "No rua= aggregate reports", detail: "Without aggregate reports you cannot see who sends mail as your domain or whether legitimate mail fails." });
  else for (const a of map.rua.split(",")) if (!/^mailto:/i.test(a.trim())) findings.push({ severity: "medium", title: `rua entry "${a.trim()}" is not a mailto: URI`, detail: "Report addresses must start with mailto:." });
  if (map.ruf) findings.push({ severity: "info", title: "ruf= failure reports requested", detail: "Many large receivers never send failure reports for privacy reasons; do not rely on them." });
  for (const k of ["adkim", "aspf"]) {
    if (map[k] && !/^[rs]$/i.test(map[k])) findings.push({ severity: "high", title: `Invalid ${k}=${map[k]}`, detail: "Alignment must be r (relaxed) or s (strict)." });
  }
  if (map.fo && !/^[01ds](:[01ds])*$/i.test(map.fo)) findings.push({ severity: "low", title: `Unusual fo=${map.fo}`, detail: "fo takes 0, 1, d or s, separated by colons." });
  for (const t of tags) if (!DMARC_TAGS[t.name]) findings.push({ severity: "low", title: `Unknown tag "${t.name}"`, detail: "Receivers ignore unknown tags; check for typos." });
  const described = tags.map((t) => ({ ...t, meaning: DMARC_TAGS[t.name] ?? "Unknown tag" }));
  const effective = { p: p ?? null, sp: sp ?? p ?? null, pct: map.pct ? Number(map.pct) : 100, adkim: (map.adkim ?? "r").toLowerCase() === "s" ? "strict" : "relaxed", aspf: (map.aspf ?? "r").toLowerCase() === "s" ? "strict" : "relaxed" };
  return { type: "dmarc", record, tags: described, effective, findings };
}

// ---------------------------------------------------------------- DKIM
function b64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

// Minimal DER reader: returns { tag, len, start (content offset), end }.
function derNode(bytes, pos) {
  const tag = bytes[pos];
  let len = bytes[pos + 1];
  let off = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error("bad length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[off + i];
    off += n;
  }
  if (off + len > bytes.length) throw new Error("truncated");
  return { tag, len, start: off, end: off + len };
}

function integerBits(bytes, node) {
  let i = node.start;
  while (i < node.end && bytes[i] === 0) i++;
  if (i === node.end) return 0;
  return (node.end - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
}

/** RSA modulus size in bits from a Base64 SubjectPublicKeyInfo (or PKCS#1 RSAPublicKey). Null if not parseable. */
export function rsaKeyBits(b64) {
  try {
    const bytes = b64ToBytes(b64);
    const outer = derNode(bytes, 0);
    if (outer.tag !== 0x30) return null;
    const first = derNode(bytes, outer.start);
    if (first.tag === 0x02) return integerBits(bytes, first); // PKCS#1: SEQUENCE { modulus, exponent }
    if (first.tag !== 0x30) return null;
    const bitString = derNode(bytes, first.end);
    if (bitString.tag !== 0x03) return null;
    const inner = derNode(bytes, bitString.start + 1); // skip "unused bits" byte
    if (inner.tag !== 0x30) return null;
    const mod = derNode(bytes, inner.start);
    return mod.tag === 0x02 ? integerBits(bytes, mod) : null;
  } catch {
    return null;
  }
}

const DKIM_TAGS = { v: "Version", k: "Key type", p: "Public key (Base64)", t: "Flags", h: "Acceptable hash algorithms", s: "Service type", n: "Notes", g: "Granularity (obsolete)" };

export function parseDkim(text) {
  const { record, tags, map } = parseTags(text);
  const findings = [];
  const k = (map.k ?? "rsa").toLowerCase();
  let keyBits = null;
  if (map.v !== undefined && map.v !== "DKIM1") findings.push({ severity: "high", title: `Invalid version v=${map.v}`, detail: "v must be DKIM1 when present." });
  if (tags.length && map.v !== undefined && tags[0].name !== "v") findings.push({ severity: "medium", title: "v= is not the first tag", detail: "RFC 6376 requires v= to come first when present." });
  if (map.p === undefined) findings.push({ severity: "high", title: "Missing p= public key", detail: "p is required. Without it signatures cannot be verified." });
  else if (map.p.replace(/\s+/g, "") === "") findings.push({ severity: "medium", title: "Empty p=: key revoked", detail: "An empty key means this selector has been revoked. Signatures with it fail. Fine if retired on purpose." });
  else if (k === "rsa") {
    keyBits = rsaKeyBits(map.p);
    if (keyBits === null) {
      const approx = Math.round((map.p.replace(/\s+/g, "").length * 6) / 8);
      findings.push({ severity: "medium", title: "Could not parse the RSA key", detail: `The Base64 is not a valid SubjectPublicKeyInfo (about ${approx} bytes). It may be truncated or split incorrectly across TXT strings.` });
    } else if (keyBits < 1024) findings.push({ severity: "high", title: `${keyBits}-bit RSA key is too weak`, detail: "Keys under 1024 bits can be factored. RFC 8301 says verifiers must not accept them. Rotate to 2048 bits." });
    else if (keyBits < 2048) findings.push({ severity: "medium", title: `${keyBits}-bit RSA key`, detail: "1024-bit keys are still accepted but below current guidance. Rotate to a 2048-bit key." });
    else findings.push({ severity: "info", title: `${keyBits}-bit RSA key`, detail: "Meets the 2048-bit recommendation." });
  } else if (k === "ed25519") {
    const len = b64ToBytesSafe(map.p);
    findings.push(len === 32 ? { severity: "info", title: "Ed25519 key", detail: "Modern key type (RFC 8463). Some receivers still only verify RSA, so pair it with an RSA selector." } : { severity: "high", title: "Ed25519 key has the wrong length", detail: `Expected 32 bytes, got ${len ?? "unparseable"}.` });
  } else findings.push({ severity: "high", title: `Unknown key type k=${map.k}`, detail: "k must be rsa or ed25519." });
  const flags = (map.t ?? "").split(":").map((f) => f.trim().toLowerCase());
  if (flags.includes("y")) findings.push({ severity: "low", title: "t=y testing mode", detail: "Receivers are told to treat failures like unsigned mail. Remove t=y once signing works." });
  if (flags.includes("s")) findings.push({ severity: "info", title: "t=s strict domain", detail: "The i= identity must exactly match d=; subdomains cannot use this key." });
  if (map.h && /\bsha1\b/i.test(map.h)) findings.push({ severity: "medium", title: "h= allows sha1", detail: "RFC 8301 deprecates rsa-sha1. Signers must use sha256." });
  const described = tags.map((t) => ({ ...t, meaning: DKIM_TAGS[t.name] ?? "Unknown tag" }));
  return { type: "dkim", record, tags: described, keyType: k, keyBits, findings };
}

function b64ToBytesSafe(b64) {
  try {
    return b64ToBytes(b64).length;
  } catch {
    return null;
  }
}

/** Auto-detect the record type and run the matching check. */
export function checkRecord(text) {
  const type = detectType(text);
  if (type === "spf") return parseSpf(text);
  if (type === "dmarc") return parseDmarc(text);
  if (type === "dkim") return parseDkim(text);
  return null;
}
