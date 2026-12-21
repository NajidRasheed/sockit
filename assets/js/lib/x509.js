// Minimal DER/ASN.1 reader and X.509 certificate decoder. No dependencies; works in the browser and in Node.

export const OIDS = {
  "1.2.840.113549.1.1.1": "rsaEncryption",
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.10045.2.1": "ecPublicKey",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "1.2.840.10040.4.1": "DSA",
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521",
  "1.3.132.0.10": "secp256k1",
  "2.5.4.3": "CN",
  "2.5.4.4": "SN",
  "2.5.4.5": "serialNumber",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.9": "street",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.12": "title",
  "2.5.4.42": "GN",
  "1.2.840.113549.1.9.1": "emailAddress",
  "0.9.2342.19200300.100.1.25": "DC",
  "0.9.2342.19200300.100.1.1": "UID",
  "2.5.29.14": "subjectKeyIdentifier",
  "2.5.29.15": "keyUsage",
  "2.5.29.17": "subjectAltName",
  "2.5.29.18": "issuerAltName",
  "2.5.29.19": "basicConstraints",
  "2.5.29.31": "cRLDistributionPoints",
  "2.5.29.32": "certificatePolicies",
  "2.5.29.35": "authorityKeyIdentifier",
  "2.5.29.37": "extendedKeyUsage",
  "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
  "1.3.6.1.4.1.11129.2.4.2": "signedCertificateTimestamps",
  "1.3.6.1.5.5.7.3.1": "serverAuth",
  "1.3.6.1.5.5.7.3.2": "clientAuth",
  "1.3.6.1.5.5.7.3.3": "codeSigning",
  "1.3.6.1.5.5.7.3.4": "emailProtection",
  "1.3.6.1.5.5.7.3.8": "timeStamping",
  "1.3.6.1.5.5.7.3.9": "OCSPSigning",
  "2.5.29.37.0": "anyExtendedKeyUsage",
};

const KEY_USAGE = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"];
const CURVE_BITS = { "P-256": 256, "P-384": 384, "P-521": 521, secp256k1: 256 };

const hex = (bytes, sep = "") => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(sep);

// ---------- DER reader ----------

/** Read one TLV at pos. Returns { tag, cls, constructed, num, hdr, start, vStart, vEnd, end }. */
export function readTlv(bytes, pos = 0) {
  if (pos + 2 > bytes.length) throw new Error(`Truncated DER at offset ${pos}`);
  const tag = bytes[pos];
  let p = pos + 1;
  let num = tag & 0x1f;
  if (num === 0x1f) {
    num = 0;
    let b;
    do {
      if (p >= bytes.length) throw new Error("Truncated DER tag");
      b = bytes[p++];
      num = num * 128 + (b & 0x7f);
    } while (b & 0x80);
  }
  let len = bytes[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error(`Unsupported DER length form at offset ${pos}`);
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[p++];
  }
  const end = p + len;
  if (end > bytes.length) throw new Error(`DER element at offset ${pos} runs past the end of the data`);
  return { tag, cls: tag >> 6, constructed: !!(tag & 0x20), num, start: pos, vStart: p, vEnd: end, end };
}

/** Child TLVs of a constructed element. */
export function children(bytes, node) {
  const out = [];
  for (let p = node.vStart; p < node.vEnd; ) {
    const c = readTlv(bytes, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

const value = (bytes, n) => bytes.subarray(n.vStart, n.vEnd);

export function decodeOid(v) {
  const parts = [];
  let n = 0;
  for (let i = 0; i < v.length; i++) {
    n = n * 128 + (v[i] & 0x7f);
    if (!(v[i] & 0x80)) {
      if (!parts.length) {
        const first = n < 40 ? 0 : n < 80 ? 1 : 2;
        parts.push(first, n - first * 40);
      } else parts.push(n);
      n = 0;
    }
  }
  return parts.join(".");
}

const oidName = (oid) => OIDS[oid] ?? oid;

function decodeString(bytes, n) {
  const v = value(bytes, n);
  switch (n.tag) {
    case 0x0c: return new TextDecoder().decode(v); // UTF8String
    case 0x1e: { // BMPString (UTF-16BE)
      let s = "";
      for (let i = 0; i + 1 < v.length; i += 2) s += String.fromCharCode((v[i] << 8) | v[i + 1]);
      return s;
    }
    case 0x1c: { // UniversalString (UTF-32BE)
      let s = "";
      for (let i = 0; i + 3 < v.length; i += 4) s += String.fromCodePoint(((v[i] << 24) | (v[i + 1] << 16) | (v[i + 2] << 8) | v[i + 3]) >>> 0);
      return s;
    }
    default: return Array.from(v, (b) => String.fromCharCode(b)).join(""); // Printable, IA5, T61, Visible
  }
}

function decodeTime(bytes, n) {
  const s = Array.from(value(bytes, n), (b) => String.fromCharCode(b)).join("");
  let m;
  let y;
  if (n.tag === 0x17) {
    m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/);
    if (!m) throw new Error(`Bad UTCTime ${s}`);
    y = Number(m[1]);
    y += y < 50 ? 2000 : 1900;
  } else {
    m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/);
    if (!m) throw new Error(`Bad GeneralizedTime ${s}`);
    y = Number(m[1]);
  }
  const d = new Date(Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
  return { date: d, iso: d.toISOString().replace(".000Z", "Z"), raw: s, type: n.tag === 0x17 ? "UTCTime" : "GeneralizedTime" };
}

function parseName(bytes, n) {
  const attrs = [];
  for (const set of children(bytes, n)) {
    for (const atv of children(bytes, set)) {
      const [t, v] = children(bytes, atv);
      const oid = decodeOid(value(bytes, t));
      attrs.push({ oid, type: oidName(oid), value: decodeString(bytes, v) });
    }
  }
  return {
    attrs,
    text: attrs.map((a) => `${a.type}=${a.value}`).join(", "),
    raw: hex(bytes.subarray(n.start, n.end)),
    get: (type) => attrs.filter((a) => a.type === type).map((a) => a.value),
  };
}

function bitLength(intBytes) {
  let i = 0;
  while (i < intBytes.length - 1 && intBytes[i] === 0) i++;
  const first = intBytes[i];
  return (intBytes.length - i - 1) * 8 + (first ? 32 - Math.clz32(first) : 0);
}

function parseSpki(bytes, n) {
  const [alg, bits] = children(bytes, n);
  const [algOid, params] = children(bytes, alg);
  const oid = decodeOid(value(bytes, algOid));
  const key = { oid, algorithm: oidName(oid), bits: null, curve: null, exponent: null };
  const keyBytes = value(bytes, bits).subarray(1); // skip "unused bits" byte
  if (key.algorithm === "rsaEncryption") {
    key.algorithm = "RSA";
    const seq = readTlv(keyBytes, 0);
    const [mod, exp] = children(keyBytes, seq);
    key.bits = bitLength(value(keyBytes, mod));
    key.exponent = parseInt(hex(value(keyBytes, exp)) || "0", 16);
  } else if (key.algorithm === "ecPublicKey") {
    key.algorithm = "EC";
    if (params?.tag === 0x06) {
      const c = decodeOid(value(bytes, params));
      key.curve = oidName(c);
      key.bits = CURVE_BITS[key.curve] ?? null;
    }
  } else if (key.algorithm === "Ed25519") key.bits = 256;
  else if (key.algorithm === "Ed448") key.bits = 456;
  return key;
}

function parseGeneralNames(bytes, n) {
  const out = [];
  for (const g of children(bytes, n)) {
    const v = value(bytes, g);
    const latin = () => Array.from(v, (b) => String.fromCharCode(b)).join("");
    switch (g.tag) {
      case 0x81: out.push({ type: "email", value: latin() }); break;
      case 0x82: out.push({ type: "DNS", value: latin() }); break;
      case 0x86: out.push({ type: "URI", value: latin() }); break;
      case 0x87:
        if (v.length === 4) out.push({ type: "IP", value: Array.from(v).join(".") });
        else if (v.length === 16) {
          const groups = [];
          for (let i = 0; i < 16; i += 2) groups.push(((v[i] << 8) | v[i + 1]).toString(16));
          let best = [-1, 0];
          for (let s = 0; s < 8; s++) {
            let e = s;
            while (e < 8 && groups[e] === "0") e++;
            if (e - s > best[1]) best = [s, e - s];
          }
          const ip = best[1] >= 2 ? `${groups.slice(0, best[0]).join(":")}::${groups.slice(best[0] + best[1]).join(":")}` : groups.join(":");
          out.push({ type: "IP", value: ip });
        } else out.push({ type: "IP", value: hex(v) });
        break;
      case 0xa4: out.push({ type: "DirName", value: parseName(bytes, readTlv(bytes, g.vStart)).text }); break;
      default: out.push({ type: `other[${g.num}]`, value: hex(v) });
    }
  }
  return out;
}

function parseExtensions(bytes, n) {
  const ext = { list: [], san: [], basicConstraints: null, keyUsage: null, extKeyUsage: null };
  for (const e of children(bytes, n)) {
    const parts = children(bytes, e);
    const oid = decodeOid(value(bytes, parts[0]));
    const critical = parts.length === 3 && parts[1].tag === 0x01 && bytes[parts[1].vStart] !== 0;
    const octets = parts[parts.length - 1];
    const inner = value(bytes, octets);
    ext.list.push({ oid, name: oidName(oid), critical });
    try {
      const root = readTlv(inner, 0);
      if (oid === "2.5.29.17") ext.san = parseGeneralNames(inner, root);
      else if (oid === "2.5.29.19") {
        const bc = { ca: false, pathLen: null };
        for (const c of children(inner, root)) {
          if (c.tag === 0x01) bc.ca = inner[c.vStart] !== 0;
          else if (c.tag === 0x02) bc.pathLen = parseInt(hex(value(inner, c)), 16);
        }
        ext.basicConstraints = bc;
      } else if (oid === "2.5.29.15") {
        const v = value(inner, root);
        const bits = v.subarray(1);
        ext.keyUsage = KEY_USAGE.filter((_, i) => (bits[i >> 3] ?? 0) & (0x80 >> (i & 7)));
      } else if (oid === "2.5.29.37") {
        ext.extKeyUsage = children(inner, root).map((c) => {
          const o = decodeOid(value(inner, c));
          return { oid: o, name: oidName(o) };
        });
      }
    } catch {
      // keep the extension listed even if we cannot decode its body
    }
  }
  return ext;
}

// ---------- PEM / input ----------

/** Extract DER certificates from PEM text, bare Base64, or raw DER bytes. Returns Uint8Array[]. */
export function loadCertificates(input) {
  if (input instanceof Uint8Array || input instanceof ArrayBuffer) {
    const b = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (b[0] === 0x30) return [b];
    input = new TextDecoder().decode(b);
  }
  const text = String(input);
  const blocks = [...text.matchAll(/-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----([\s\S]*?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----/g)].map((m) => m[1]);
  if (!blocks.length) {
    const bare = text.replace(/\s+/g, "");
    if (/^[A-Za-z0-9+/]+=*$/.test(bare) && bare.length > 100) blocks.push(bare);
  }
  if (!blocks.length) throw new Error("No certificate found. Paste a PEM block (-----BEGIN CERTIFICATE-----) or load a .crt/.cer/.pem/.der file.");
  return blocks.map((b) => {
    const bin = atob(b.replace(/\s+/g, ""));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  });
}

// ---------- Certificate ----------

/** Decode a DER X.509 certificate. `now` drives the expiry flags. */
export function parseCertificate(der, { now = new Date() } = {}) {
  const cert = readTlv(der, 0);
  const [tbs, sigAlgNode] = children(der, cert);
  const t = children(der, tbs);
  let i = 0;
  let version = 1;
  if (t[0].tag === 0xa0) {
    const v = readTlv(der, t[0].vStart);
    version = der[v.vStart] + 1;
    i = 1;
  }
  const serialBytes = value(der, t[i++]);
  let serialStart = 0;
  while (serialStart < serialBytes.length - 1 && serialBytes[serialStart] === 0) serialStart++;
  const serial = hex(serialBytes.subarray(serialStart));
  i++; // inner signature algorithm (repeats the outer one)
  const issuer = parseName(der, t[i++]);
  const [nb, na] = children(der, t[i++]);
  const notBefore = decodeTime(der, nb);
  const notAfter = decodeTime(der, na);
  const subject = parseName(der, t[i++]);
  const publicKey = parseSpki(der, t[i++]);
  let extensions = { list: [], san: [], basicConstraints: null, keyUsage: null, extKeyUsage: null };
  for (; i < t.length; i++) if (t[i].tag === 0xa3) extensions = parseExtensions(der, readTlv(der, t[i].vStart));
  const sigOid = decodeOid(value(der, children(der, sigAlgNode)[0]));
  const result = {
    version,
    serial,
    serialColon: hex(serialBytes.subarray(serialStart), ":"),
    signatureAlgorithm: { oid: sigOid, name: oidName(sigOid) },
    issuer,
    subject,
    notBefore,
    notAfter,
    validityDays: Math.round((notAfter.date - notBefore.date) / 864e5),
    publicKey,
    extensions,
    isCA: !!extensions.basicConstraints?.ca,
    selfSigned: issuer.raw === subject.raw,
    der,
  };
  result.flags = certFlags(result, now);
  return result;
}

export function certFlags(c, now = new Date()) {
  const flags = [];
  const add = (severity, title, detail) => flags.push({ severity, title, detail });
  const days = (ms) => Math.round(ms / 864e5);
  if (now > c.notAfter.date) add("high", "Expired", `Expired ${days(now - c.notAfter.date)} days ago (${c.notAfter.iso}).`);
  if (now < c.notBefore.date) add("high", "Not yet valid", `Becomes valid on ${c.notBefore.iso}. A future start date can indicate a forged or backdated certificate, or a wrong clock.`);
  if (c.selfSigned) add(c.isCA ? "low" : "medium", "Self-signed", c.isCA ? "Issuer and subject are the same: a root CA. Trust it only if it is a CA you know." : "Issuer and subject are the same and it is not a CA. Browsers will not trust it; common on internal services, test boxes and malware infrastructure.");
  if (c.publicKey.algorithm === "RSA" && c.publicKey.bits < 2048) add("high", `Weak RSA key (${c.publicKey.bits} bits)`, "RSA keys below 2048 bits are considered breakable and are rejected by public CAs.");
  if (/sha1|md5/i.test(c.signatureAlgorithm.name)) add("high", `Weak signature algorithm (${c.signatureAlgorithm.name})`, "SHA-1 and MD5 signatures can be forged with collision attacks.");
  if (!c.isCA && c.validityDays > 398) add("medium", `Long validity (${c.validityDays} days)`, "Publicly trusted TLS leaf certificates are limited to 398 days. Longer lifetimes point to a private CA or a self-made certificate.");
  const wild = c.extensions.san.filter((s) => s.type === "DNS" && s.value.startsWith("*."));
  if (wild.length) add("low", "Wildcard name", `${wild.map((w) => w.value).join(", ")}: a stolen key would cover every host under the domain.`);
  if (c.extensions.extKeyUsage?.some((e) => e.name === "codeSigning")) add("medium", "Code-signing certificate", "Allowed to sign executables. If it signed a suspicious binary, check who it was issued to and whether it has been revoked.");
  if (!flags.some((f) => f.severity !== "info")) add("info", "No issues found", "Nothing unusual in the fields this tool checks.");
  return flags;
}

/** SHA-1 and SHA-256 fingerprints (uppercase, colon separated) using Web Crypto. */
export async function fingerprints(der, subtle = globalThis.crypto.subtle) {
  const fp = async (alg) => hex(new Uint8Array(await subtle.digest(alg, der)), ":").toUpperCase();
  return { sha1: await fp("SHA-1"), sha256: await fp("SHA-256") };
}

/** DER -> PEM text. */
export function derToPem(der) {
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  return `-----BEGIN CERTIFICATE-----\n${btoa(bin).match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;
}
