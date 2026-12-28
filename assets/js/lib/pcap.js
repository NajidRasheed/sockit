// PCAP / PCAPNG triage. Pure logic, no DOM: give it the file bytes, get back parsed facts and findings.
// One pass over the file; payloads are looked at and dropped, only small parsed facts are kept.

import { scoreLabel, registrableLabel, shannonEntropy } from "./dga.js";
import { md5 } from "./hash.js";
import { classifyIPv4 } from "./ip.js";

export const MAX_PACKETS = 2_000_000;
const MAX_CONVERSATIONS = 200_000;
const MAX_ENDPOINTS = 100_000;
const MAX_DNS_NAMES = 50_000;
const MAX_HTTP = 5_000;
const MAX_TLS = 20_000;
const MAX_CREDS = 500;
const MAX_BEACON_KEYS = 100_000;
const MAX_BEACON_TIMES = 5_000;

export const LINKTYPES = {
  0: "NULL / loopback",
  1: "Ethernet",
  12: "Raw IP",
  14: "Raw IP",
  101: "Raw IP",
  108: "OpenBSD loopback",
  113: "Linux cooked (SLL)",
  228: "Raw IPv4",
  229: "Raw IPv6",
  276: "Linux cooked v2 (SLL2)",
};

/* ------------------------------------------------------------------ file formats */

/** { format: "pcap"|"pcapng", le, nano } from the first bytes, or null. */
export function detectFormat(bytes) {
  if (bytes.length < 4) return null;
  const m = (bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24)) >>> 0;
  if (m === 0xa1b2c3d4) return { format: "pcap", le: true, nano: false };
  if (m === 0xa1b23c4d) return { format: "pcap", le: true, nano: true };
  if (m === 0xd4c3b2a1) return { format: "pcap", le: false, nano: false };
  if (m === 0x4d3cb2a1) return { format: "pcap", le: false, nano: true };
  if (m === 0x0a0d0d0a) return { format: "pcapng", le: true, nano: false };
  return null;
}

/** Walk every packet: onPacket(linktype, tsSeconds, dataBytes, origLen). Returns { label, linktypes, warnings, packets, truncated }. */
export function readCapture(bytes, onPacket, maxPackets = MAX_PACKETS) {
  const fmt = detectFormat(bytes);
  if (!fmt) throw new Error("Not a pcap or pcapng file (unknown magic number). Save the capture as .pcap or .pcapng and try again.");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const len = bytes.length;
  const warnings = [];
  const linktypes = new Set();
  let packets = 0;
  let truncated = false;
  let lastTs = NaN;

  if (fmt.format === "pcap") {
    if (len < 24) throw new Error("File is shorter than a pcap header.");
    const le = fmt.le;
    const lt = dv.getUint32(20, le) & 0xffff;
    linktypes.add(lt);
    const div = fmt.nano ? 1e9 : 1e6;
    let o = 24;
    while (o + 16 <= len) {
      if (packets >= maxPackets) {
        truncated = true;
        break;
      }
      const sec = dv.getUint32(o, le);
      const frac = dv.getUint32(o + 4, le);
      const incl = dv.getUint32(o + 8, le);
      const orig = dv.getUint32(o + 12, le);
      if (incl > 0x4000000 || o + 16 + incl > len) {
        warnings.push(`File ends mid-packet at byte ${o.toLocaleString("en-GB")} (truncated or corrupt); stopped there.`);
        break;
      }
      packets++;
      onPacket(lt, sec + frac / div, bytes.subarray(o + 16, o + 16 + incl), orig || incl);
      o += 16 + incl;
    }
    if (o < len && o + 16 > len && !truncated) warnings.push("A few stray bytes at the end of the file were ignored.");
    const label = `pcap (${fmt.le ? "little" : "big"}-endian, ${fmt.nano ? "nanosecond" : "microsecond"} timestamps)`;
    return { label, linktypes: [...linktypes], warnings, packets, truncated };
  }

  // pcapng
  let le = true;
  let ifaces = [];
  let o = 0;
  let sections = 0;
  let skipped = 0;
  let ifaceCount = 0;
  let resolutions = new Set();
  while (o + 12 <= len) {
    if (packets >= maxPackets) {
      truncated = true;
      break;
    }
    let type = dv.getUint32(o, le);
    if (type === 0x0a0d0d0a) {
      const bom = dv.getUint32(o + 8, true);
      if (bom === 0x1a2b3c4d) le = true;
      else if (bom === 0x4d3c2b1a) le = false;
      else {
        warnings.push(`Bad section header at byte ${o}; stopped there.`);
        break;
      }
      type = 0x0a0d0d0a;
      ifaces = [];
      sections++;
    }
    const blen = dv.getUint32(o + 4, le);
    if (blen < 12 || blen % 4 !== 0 || o + blen > len) {
      warnings.push(`File ends mid-block at byte ${o.toLocaleString("en-GB")} (truncated or corrupt); stopped there.`);
      break;
    }
    const body = o + 8;
    const end = o + blen - 4;
    if (type === 1 && end - body >= 8) {
      const lt = dv.getUint16(body, le);
      const snap = dv.getUint32(body + 4, le);
      let div = 1e6;
      let offset = 0;
      let p = body + 8;
      while (p + 4 <= end) {
        const code = dv.getUint16(p, le);
        const olen = dv.getUint16(p + 2, le);
        if (code === 0) break;
        if (p + 4 + olen > end) break;
        if (code === 9 && olen >= 1) {
          const r = bytes[p + 4];
          div = r & 0x80 ? 2 ** (r & 0x7f) : 10 ** r;
        } else if (code === 14 && olen >= 8) {
          offset = Number(dv.getBigInt64(p + 4, le));
        }
        p += 4 + olen + ((4 - (olen % 4)) % 4);
      }
      ifaces.push({ lt, div, offset, snap });
      ifaceCount++;
      linktypes.add(lt);
      resolutions.add(div);
    } else if ((type === 6 || type === 2) && end - body >= 20) {
      // Enhanced Packet Block, or the obsolete Packet Block (16-bit interface id + drops count)
      const ifid = type === 6 ? dv.getUint32(body, le) : dv.getUint16(body, le);
      const iface = ifaces[ifid];
      const hi = dv.getUint32(body + 4, le);
      const lo = dv.getUint32(body + 8, le);
      const cap = Math.min(dv.getUint32(body + 12, le), Math.max(0, end - body - 20));
      const orig = dv.getUint32(body + 16, le);
      if (iface) {
        const ts = (hi * 4294967296 + lo) / iface.div + iface.offset;
        lastTs = ts;
        packets++;
        onPacket(iface.lt, ts, bytes.subarray(body + 20, body + 20 + cap), orig || cap);
      } else skipped++;
    } else if (type === 3 && end - body >= 4) {
      // Simple Packet Block: no timestamp, always interface 0
      const iface = ifaces[0];
      const orig = dv.getUint32(body, le);
      const cap = Math.min(orig, end - body - 4, iface?.snap || Infinity);
      if (iface) {
        packets++;
        onPacket(iface.lt, lastTs, bytes.subarray(body + 4, body + 4 + cap), orig);
      } else skipped++;
    }
    o += blen;
  }
  if (skipped) warnings.push(`${skipped} packet block(s) referred to an interface that was never described and were skipped.`);
  const res = [...resolutions].map((d) => (d === 1e9 ? "nanosecond" : d === 1e6 ? "microsecond" : `1/${d} s`));
  const label = `pcapng (${sections} section${sections === 1 ? "" : "s"}, ${ifaceCount} interface${ifaceCount === 1 ? "" : "s"}${res.length ? `, ${res.join(" / ")} timestamps` : ""})`;
  return { label, linktypes: [...linktypes], warnings, packets, truncated };
}

/* ------------------------------------------------------------------ small helpers */

const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function latin1(b, start = 0, end = b.length) {
  let s = "";
  for (let i = start; i < end; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, Math.min(end, i + 8192)));
  return s;
}

export function formatIPv6(b, o = 0) {
  const g = [];
  for (let i = 0; i < 8; i++) g.push(u16(b, o + i * 2));
  // IPv4-mapped ::ffff:a.b.c.d
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `::ffff:${b[o + 12]}.${b[o + 13]}.${b[o + 14]}.${b[o + 15]}`;
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestStart < 0) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

const endpoint = (ip, port) => (port === null ? ip : ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);

/** "public" | "private" | "loopback" | "link-local" | "multicast" | "reserved" | "documentation" for an IPv4 or IPv6 string. */
export function ipKind(ip) {
  if (!ip.includes(":")) return classifyIPv4(ip)?.kind ?? "reserved";
  const s = ip.toLowerCase();
  if (s === "::1") return "loopback";
  if (s === "::") return "reserved";
  if (s.startsWith("::ffff:")) return classifyIPv4(s.slice(7))?.kind ?? "reserved";
  const first = parseInt(s.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return "private";
  if ((first & 0xffc0) === 0xfe80) return "link-local";
  if ((first & 0xff00) === 0xff00) return "multicast";
  if (/^2001:db8:/.test(s)) return "documentation";
  return "public";
}

/** Internet-facing for IOC purposes. Documentation ranges count, so the fictional sample produces IOCs. */
const isExternal = (kind) => kind === "public" || kind === "documentation";

function b64text(s) {
  try {
    const bin = atob(s.trim());
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8").decode(bytes);
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------ DNS */

function readName(b, off, base, end) {
  const labels = [];
  let jumps = 0;
  let next = -1;
  let total = 0;
  let o = off;
  while (o < end) {
    const l = b[o];
    if (l === 0) {
      if (next < 0) next = o + 1;
      return { name: labels.join("."), next };
    }
    if ((l & 0xc0) === 0xc0) {
      if (o + 1 >= end || ++jumps > 20) return null;
      if (next < 0) next = o + 2;
      o = base + (((l & 0x3f) << 8) | b[o + 1]);
      continue;
    }
    if (l & 0xc0) return null;
    if (o + 1 + l > end) return null;
    total += l + 1;
    if (total > 255) return null;
    labels.push(latin1(b, o + 1, o + 1 + l));
    o += 1 + l;
  }
  return null;
}

export const DNS_TYPES = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY" };
export const RCODES = { 0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED" };

/** Parse one DNS message held in b[base..end). Returns { id, qr, opcode, rcode, questions, answers } or null. */
export function parseDns(b, base = 0, end = b.length) {
  if (end - base < 12) return null;
  const id = u16(b, base);
  const flags = u16(b, base + 2);
  const qd = u16(b, base + 4);
  const an = u16(b, base + 6);
  if (qd > 50 || an > 500) return null;
  const msg = { id, qr: !!(flags & 0x8000), opcode: (flags >> 11) & 15, rcode: flags & 15, questions: [], answers: [] };
  let o = base + 12;
  for (let i = 0; i < qd; i++) {
    const n = readName(b, o, base, end);
    if (!n || n.next + 4 > end) return i ? msg : null;
    msg.questions.push({ name: n.name.toLowerCase(), type: u16(b, n.next) });
    o = n.next + 4;
  }
  for (let i = 0; i < an; i++) {
    const n = readName(b, o, base, end);
    if (!n || n.next + 10 > end) break;
    const type = u16(b, n.next);
    const ttl = u32(b, n.next + 4);
    const rdlen = u16(b, n.next + 8);
    const rd = n.next + 10;
    if (rd + rdlen > end) break;
    let value = null;
    if (type === 1 && rdlen === 4) value = `${b[rd]}.${b[rd + 1]}.${b[rd + 2]}.${b[rd + 3]}`;
    else if (type === 28 && rdlen === 16) value = formatIPv6(b, rd);
    else if (type === 5 || type === 2 || type === 12) value = readName(b, rd, base, end)?.name ?? null;
    else if (type === 15 && rdlen > 2) value = readName(b, rd + 2, base, end)?.name ?? null;
    else if (type === 16) {
      const parts = [];
      for (let p = rd; p < rd + rdlen; ) {
        const l = b[p];
        parts.push(latin1(b, p + 1, Math.min(p + 1 + l, rd + rdlen)));
        p += 1 + l;
      }
      value = parts.join("");
      if (value.length > 120) value = `${value.slice(0, 120)}…`;
    }
    if (value !== null) msg.answers.push({ name: n.name.toLowerCase(), type, ttl, value });
    o = rd + rdlen;
  }
  return msg;
}

/* ------------------------------------------------------------------ TLS ClientHello + JA3 */

const isGrease = (v) => (v & 0x0f0f) === 0x0a0a && v >> 8 === (v & 0xff);
export const TLS_VERSIONS = { 0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3" };

/** Bytes needed for a complete TLS record starting at b[0] if it is a ClientHello, else 0. */
export function clientHelloLength(b) {
  if (b.length < 6 || b[0] !== 0x16 || b[1] !== 3 || b[2] > 4 || b[5] !== 1) return 0;
  const rec = u16(b, 3);
  return rec > 0 && rec <= 18432 ? 5 + rec : 0;
}

/** Parse a TLS record containing a ClientHello. Returns null if it is not one or is cut short. */
export function parseClientHello(b) {
  const need = clientHelloLength(b);
  if (!need || b.length < 9) return null;
  const hsLen = (b[6] << 16) | (b[7] << 8) | b[8];
  const end = Math.min(9 + hsLen, b.length);
  let o = 9;
  if (o + 35 > end) return null;
  const version = u16(b, o);
  o += 34;
  o += 1 + b[o];
  if (o + 2 > end) return null;
  const csLen = u16(b, o);
  o += 2;
  if (o + csLen > end) return null;
  const ciphers = [];
  for (let i = 0; i < csLen; i += 2) ciphers.push(u16(b, o + i));
  o += csLen;
  if (o + 1 > end) return null;
  o += 1 + b[o];
  const r = { version, ciphers, extensions: [], groups: [], pointFormats: [], sni: null, alpn: [], supportedVersions: [], complete: true };
  if (o + 2 > end) return r; // no extensions (very old clients)
  const extEnd = Math.min(o + 2 + u16(b, o), end);
  if (o + 2 + u16(b, o) > end) r.complete = false;
  o += 2;
  while (o + 4 <= extEnd) {
    const type = u16(b, o);
    const len = u16(b, o + 2);
    const d = o + 4;
    if (d + len > extEnd) {
      r.complete = false;
      break;
    }
    r.extensions.push(type);
    if (type === 0 && len >= 5) {
      const nlen = u16(b, d + 3);
      if (b[d + 2] === 0 && d + 5 + nlen <= d + len) r.sni = latin1(b, d + 5, d + 5 + nlen).toLowerCase();
    } else if (type === 10 && len >= 2) {
      const l = u16(b, d);
      for (let i = 0; i + 1 < l && i + 4 <= len; i += 2) r.groups.push(u16(b, d + 2 + i));
    } else if (type === 11 && len >= 1) {
      for (let i = 0; i < b[d] && i + 1 < len; i++) r.pointFormats.push(b[d + 1 + i]);
    } else if (type === 16 && len >= 2) {
      for (let p = d + 2; p < d + len; ) {
        const l = b[p];
        r.alpn.push(latin1(b, p + 1, Math.min(p + 1 + l, d + len)));
        p += 1 + l;
      }
    } else if (type === 43 && len >= 1) {
      for (let i = 0; i + 1 < b[d] && i + 3 <= len; i += 2) r.supportedVersions.push(u16(b, d + 1 + i));
    }
    o = d + len;
  }
  return r;
}

/** JA3 fingerprint string (GREASE values removed) for a parsed ClientHello. */
export function ja3String(ch) {
  const j = (a) => a.filter((v) => !isGrease(v)).join("-");
  return `${ch.version},${j(ch.ciphers)},${j(ch.extensions)},${j(ch.groups)},${ch.pointFormats.join("-")}`;
}

/** Highest offered version, using supported_versions when present. */
export function tlsVersionName(ch) {
  const sv = ch.supportedVersions.filter((v) => !isGrease(v));
  const v = sv.length ? Math.max(...sv) : ch.version;
  return TLS_VERSIONS[v] ?? `0x${v.toString(16).padStart(4, "0")}`;
}

/* ------------------------------------------------------------------ HTTP */

const METHOD_RE = /^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND) (\S+) HTTP\/(\d\.\d)\r?\n/;
const RESPONSE_RE = /^HTTP\/\d(?:\.\d)? (\d{3})/;
const EXEC_EXT_RE = /\.(exe|dll|scr|pif|cpl|msi|msp|hta|ps1|psm1|vbs|vbe|jse|wsf|bat|cmd|jar|lnk|iso|img|vhdx?|elf|sh|bin)$/i;
const EXEC_CT_RE = /application\/(x-msdownload|x-msdos-program|x-dosexec|vnd\.microsoft\.portable-executable|x-executable|java-archive|hta|x-sh)/i;
const SUSPICIOUS_UA_RE = /curl\/|wget\/|python-requests|python-urllib|python\/|aiohttp|powershell|CertUtil URL Agent|certutil|bitsadmin|Go-http-client|libwww-perl|WinHttp|Nim httpclient/i;

function parseHeaders(txt) {
  const head = txt.split(/\r?\n\r?\n/)[0];
  const lines = head.split(/\r?\n/).slice(1);
  const out = {};
  for (const l of lines) {
    const i = l.indexOf(":");
    if (i > 0) out[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
  }
  return out;
}

const DOS_STUB = Array.from("This program cannot be run in DOS mode", (c) => c.charCodeAt(0));
function hasDosStub(b) {
  if (b.length < 64) return false;
  for (let i = b.indexOf(0x54); i >= 0 && i + DOS_STUB.length <= b.length; i = b.indexOf(0x54, i + 1)) {
    let ok = true;
    for (let k = 1; k < DOS_STUB.length; k++)
      if (b[i + k] !== DOS_STUB[k]) {
        ok = false;
        break;
      }
    if (ok) return true;
  }
  return false;
}

/* ------------------------------------------------------------------ the analyser */

const APP_PORTS = { 20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 67: "DHCP", 68: "DHCP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP", 389: "LDAP", 445: "SMB", 514: "Syslog", 587: "SMTP", 1900: "SSDP", 3389: "RDP", 5353: "mDNS", 5355: "LLMNR" };
const CRED_PORTS = { 21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP", 2525: "SMTP" };
const TLS_PORTS = new Set([443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 5223, 5986, 8443, 8883, 9443]);
const UDP_BEACON_SKIP = new Set([53, 67, 68, 123, 137, 138, 1900, 5353, 5355]);

/** Analyse a capture. `input` is a Uint8Array or ArrayBuffer. */
export function analyzePcap(input, { maxPackets = MAX_PACKETS } = {}) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);

  let ipPackets = 0;
  let totalBytes = 0;
  let capturedBytes = 0;
  let first = Infinity;
  let last = -Infinity;
  let fragments = 0;
  let vlanTagged = 0;
  let malformed = 0;
  let unsupportedLink = 0;
  let droppedConversations = 0;
  const protocols = new Map();
  const conversations = new Map();
  const endpoints = new Map();
  const dnsNames = new Map();
  const dnsStats = { queries: 0, responses: 0, txt: 0, nx: 0 };
  const nxByClient = new Map();
  const http = [];
  let httpTotal = 0;
  const pendingHttp = new Map();
  const awaitingBody = new Map();
  const tlsAgg = new Map();
  let tlsTotal = 0;
  const pendingTls = new Map();
  const ja3Cache = new Map();
  const creds = [];
  const credState = new Map();
  const transfers = [];
  const transferFlows = new Set();
  const beaconTimes = new Map();
  const udpLast = new Map();
  const scans = new Map();

  // dotted-quad strings are built once per address, not once per packet
  const v4cache = new Map();
  const v4 = (b, o) => {
    const k = u32(b, o);
    let str = v4cache.get(k);
    if (str === undefined) {
      str = `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
      if (v4cache.size < 200000) v4cache.set(k, str);
    }
    return str;
  };

  const count = (name, len) => {
    let p = protocols.get(name);
    if (!p) protocols.set(name, (p = { name, packets: 0, bytes: 0 }));
    p.packets++;
    p.bytes += len;
  };

  const touchEndpoint = (ip, sent, len, ts) => {
    let e = endpoints.get(ip);
    if (!e) {
      if (endpoints.size >= MAX_ENDPOINTS) return;
      endpoints.set(ip, (e = { ip, packetsSent: 0, packetsReceived: 0, bytesSent: 0, bytesReceived: 0, first: ts, last: ts, peers: new Set() }));
    }
    if (sent) {
      e.packetsSent++;
      e.bytesSent += len;
    } else {
      e.packetsReceived++;
      e.bytesReceived += len;
    }
    if (ts < e.first) e.first = ts;
    if (ts > e.last) e.last = ts;
    return e;
  };

  const addCred = (c) => {
    if (creds.length < MAX_CREDS && !creds.some((x) => x.proto === c.proto && x.server === c.server && x.user === c.user && x.password === c.password)) creds.push(c);
  };

  function handleDns(b, start, end, ctx) {
    const m = parseDns(b, start, end);
    if (!m || m.opcode !== 0 || !m.questions.length) return false;
    const q = m.questions[0];
    let n = dnsNames.get(q.name);
    if (!n && dnsNames.size < MAX_DNS_NAMES) dnsNames.set(q.name, (n = { name: q.name, types: new Set(), queries: 0, responses: 0, rcodes: {}, answers: new Set(), clients: new Set(), first: ctx.ts }));
    if (!m.qr) {
      dnsStats.queries++;
      if (q.type === 16) dnsStats.txt++;
      if (n) {
        n.queries++;
        n.types.add(DNS_TYPES[q.type] ?? `TYPE${q.type}`);
        if (n.clients.size < 50) n.clients.add(ctx.src);
      }
    } else {
      dnsStats.responses++;
      const rc = RCODES[m.rcode] ?? `RCODE${m.rcode}`;
      if (n) {
        n.responses++;
        n.rcodes[rc] = (n.rcodes[rc] ?? 0) + 1;
        if (!n.queries) n.types.add(DNS_TYPES[q.type] ?? `TYPE${q.type}`);
        for (const a of m.answers) if (n.answers.size < 12) n.answers.add(`${DNS_TYPES[a.type] ?? a.type} ${a.value}`);
      }
      if (m.rcode === 3) {
        dnsStats.nx++;
        let l = nxByClient.get(ctx.dst);
        if (!l) nxByClient.set(ctx.dst, (l = []));
        if (l.length < 10000) l.push(ctx.ts);
      }
    }
    return true;
  }

  function handleTlsHello(data, ctx, flowKey) {
    const ch = parseClientHello(data);
    if (!ch) return;
    tlsTotal++;
    const ja3 = ja3String(ch);
    let hash = ja3Cache.get(ja3);
    if (!hash) {
      hash = md5(new TextEncoder().encode(ja3));
      if (ja3Cache.size < 5000) ja3Cache.set(ja3, hash);
    }
    const key = `${ctx.dst}|${ctx.dport}|${ch.sni ?? ""}|${hash}`;
    let a = tlsAgg.get(key);
    if (!a) {
      if (tlsAgg.size >= MAX_TLS) return;
      tlsAgg.set(key, (a = { serverIp: ctx.dst, port: ctx.dport, sni: ch.sni, version: tlsVersionName(ch), alpn: ch.alpn.join(", "), ja3, ja3Hash: hash, count: 0, clients: new Set(), first: ctx.ts, last: ctx.ts, partial: !ch.complete }));
    }
    a.count++;
    a.last = ctx.ts;
    if (a.clients.size < 50) a.clients.add(ctx.src);
    pendingTls.delete(flowKey);
  }

  function handleHttp(payload, ctx, flowKey, conv) {
    const c0 = payload[0];
    if (c0 < 0x41 || c0 > 0x5a) return false;
    const txt = latin1(payload, 0, Math.min(payload.length, 8192));
    const m = METHOD_RE.exec(txt);
    if (m) {
      httpTotal++;
      const hd = parseHeaders(txt);
      const host = hd.host ?? "";
      const uri = m[2];
      let url;
      if (/^https?:\/\//i.test(uri)) url = uri;
      else if (m[1] === "CONNECT") url = null;
      else url = `http://${host || endpoint(ctx.dst, ctx.dport === 80 ? null : ctx.dport)}${uri.startsWith("/") ? uri : `/${uri}`}`;
      const rec = { ts: ctx.ts, client: endpoint(ctx.src, ctx.sport), server: endpoint(ctx.dst, ctx.dport), serverIp: ctx.dst, method: m[1], host, uri, url, ua: hd["user-agent"] ?? "", status: null, contentType: "", length: null, mz: false };
      for (const h of ["authorization", "proxy-authorization"]) {
        const am = /^basic\s+(\S+)/i.exec(hd[h] ?? "");
        const dec = am && b64text(am[1]);
        if (dec !== null && dec !== undefined && dec.includes(":")) {
          const i = dec.indexOf(":");
          addCred({ ts: ctx.ts, proto: h === "authorization" ? "HTTP Basic" : "HTTP proxy Basic", client: rec.client, server: rec.server, user: dec.slice(0, i), password: dec.slice(i + 1), note: host ? `Host: ${host}` : "" });
        }
      }
      if (http.length < MAX_HTTP) http.push(rec);
      let q = pendingHttp.get(flowKey);
      if (!q) {
        if (pendingHttp.size > 20000) pendingHttp.clear();
        pendingHttp.set(flowKey, (q = []));
      }
      if (q.length < 20) q.push(rec);
      if (conv && !conv.app) conv.app = "HTTP";
      return true;
    }
    const r = RESPONSE_RE.exec(txt);
    if (r) {
      httpTotal++;
      const back = `${endpoint(ctx.dst, ctx.dport)}>${endpoint(ctx.src, ctx.sport)}`;
      const q = pendingHttp.get(back);
      const rec = q?.shift();
      const hd = parseHeaders(txt);
      const sep = /\r?\n\r?\n/.exec(txt);
      if (rec) {
        rec.status = Number(r[1]);
        rec.contentType = hd["content-type"] ?? "";
        rec.length = hd["content-length"] ? Number(hd["content-length"]) : null;
      }
      if (sep) {
        const off = sep.index + sep[0].length;
        if (off + 1 < payload.length) {
          if (payload[off] === 0x4d && payload[off + 1] === 0x5a) markPe(ctx, flowKey, rec, "HTTP response body starts with MZ");
        } else if (rec) awaitingBody.set(flowKey, rec);
      }
      if (conv && !conv.app) conv.app = "HTTP";
      return true;
    }
    return false;
  }

  function markPe(ctx, flowKey, rec, why) {
    if (rec) rec.mz = true;
    if (transferFlows.has(flowKey)) return;
    transferFlows.add(flowKey);
    if (transfers.length < 500) transfers.push({ ts: ctx.ts, from: endpoint(ctx.src, ctx.sport), to: endpoint(ctx.dst, ctx.dport), fromIp: ctx.src, why, url: rec?.url ?? null });
  }

  function handleCreds(proto, payload, ctx, flowKey) {
    if (proto === "Telnet") {
      if (!credState.has(flowKey)) {
        credState.set(flowKey, {});
        addCred({ ts: ctx.ts, proto: "Telnet", client: endpoint(ctx.src, ctx.sport), server: endpoint(ctx.dst, ctx.dport), user: "", password: null, note: "Telnet session: everything typed, including any login, crosses the network in clear text." });
      }
      return;
    }
    if (payload.length > 2048) return;
    let st = credState.get(flowKey);
    if (!st) {
      if (credState.size > 50000) credState.clear();
      credState.set(flowKey, (st = {}));
    }
    const base = { proto, client: endpoint(ctx.src, ctx.sport), server: endpoint(ctx.dst, ctx.dport), note: "" };
    for (const raw of latin1(payload).split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      let m;
      if (st.await === "plain") {
        st.await = null;
        const d = b64text(line);
        if (d !== null && d.includes("\0")) {
          const [, user = "", pass = ""] = d.split("\0");
          addCred({ ...base, ts: ctx.ts, user, password: pass, note: "AUTH PLAIN" });
        }
        continue;
      }
      if (st.await === "login-user") {
        st.user = b64text(line) ?? line;
        st.await = "login-pass";
        continue;
      }
      if (st.await === "login-pass") {
        st.await = null;
        addCred({ ...base, ts: ctx.ts, user: st.user ?? "", password: b64text(line) ?? line, note: "AUTH LOGIN" });
        continue;
      }
      if ((m = /^USER (.+)$/i.exec(line)) && (proto === "FTP" || proto === "POP3")) st.user = m[1];
      else if ((m = /^PASS (.*)$/i.exec(line)) && (proto === "FTP" || proto === "POP3")) addCred({ ...base, ts: ctx.ts, user: st.user ?? "", password: m[1], note: "" });
      else if ((m = /^\S+ LOGIN ("[^"]*"|\S+) ("[^"]*"|\S+)/i.exec(line)) && proto === "IMAP") {
        const uq = (s) => (s.startsWith('"') ? s.slice(1, -1) : s);
        addCred({ ...base, ts: ctx.ts, user: uq(m[1]), password: uq(m[2]), note: "IMAP LOGIN" });
      } else if ((m = /^(?:\S+ )?(?:AUTH|AUTHENTICATE) PLAIN(?: (\S+))?$/i.exec(line))) {
        if (m[1] && m[1] !== "=") {
          const d = b64text(m[1]);
          if (d !== null && d.includes("\0")) {
            const [, user = "", pass = ""] = d.split("\0");
            addCred({ ...base, ts: ctx.ts, user, password: pass, note: "AUTH PLAIN" });
          }
        } else st.await = "plain";
      } else if ((m = /^(?:\S+ )?(?:AUTH|AUTHENTICATE) LOGIN(?: (\S+))?$/i.exec(line))) {
        if (m[1]) {
          st.user = b64text(m[1]) ?? m[1];
          st.await = "login-pass";
        } else st.await = "login-user";
      }
    }
  }

  function handleTcp(b, o, end, ctx, len, conv) {
    if (end - o < 20) {
      malformed++;
      return;
    }
    const sport = u16(b, o);
    const dport = u16(b, o + 2);
    const doff = (b[o + 12] >> 4) * 4;
    const flags = b[o + 13];
    ctx.sport = sport;
    ctx.dport = dport;
    const syn = flags & 2;
    const ack = flags & 16;
    if (syn && !ack) {
      // connection start: beacon timing + scan tracking
      const bk = `TCP|${ctx.src}|${ctx.dst}|${dport}`;
      let t = beaconTimes.get(bk);
      if (!t && beaconTimes.size < MAX_BEACON_KEYS) beaconTimes.set(bk, (t = { proto: "TCP", src: ctx.src, dst: ctx.dst, port: dport, times: [] }));
      // a SYN from the same source port again is a retransmission, not a new connection
      if (t && t.times.length < MAX_BEACON_TIMES && t.lastSport !== sport) {
        t.times.push(ctx.ts);
        t.lastSport = sport;
      }
      let s = scans.get(ctx.src);
      if (!s) scans.set(ctx.src, (s = { src: ctx.src, syns: 0, synAcks: 0, rsts: 0, targets: new Map(), byPort: new Map() }));
      s.syns++;
      let ports = s.targets.get(ctx.dst);
      if (!ports && s.targets.size < 5000) s.targets.set(ctx.dst, (ports = new Set()));
      if (ports && ports.size < 70000) ports.add(dport);
      let hosts = s.byPort.get(dport);
      if (!hosts && s.byPort.size < 5000) s.byPort.set(dport, (hosts = new Set()));
      if (hosts && hosts.size < 70000) hosts.add(ctx.dst);
    } else if (syn && ack) {
      const s = scans.get(ctx.dst);
      if (s) s.synAcks++;
    } else if (flags & 4) {
      const s = scans.get(ctx.dst);
      if (s) s.rsts++;
    }
    const pstart = o + doff;
    if (doff < 20 || pstart >= end) return;
    const payload = b.subarray(pstart, end);
    const flowKey = `${endpoint(ctx.src, sport)}>${endpoint(ctx.dst, dport)}`;

    if (sport === 53 || dport === 53) {
      if (payload.length > 14 && u16(payload, 0) <= payload.length - 2 && handleDns(payload, 2, 2 + u16(payload, 0), ctx)) {
        count("DNS", len);
        if (conv && !conv.app) conv.app = "DNS";
        return;
      }
    }

    // TLS ClientHello, possibly spread over a few segments
    const pend = pendingTls.get(flowKey);
    if (pend) {
      pend.parts.push(payload);
      pend.have += payload.length;
      if (pend.have >= pend.need || pend.parts.length >= 8) {
        const all = new Uint8Array(pend.have);
        let p = 0;
        for (const part of pend.parts) {
          all.set(part, p);
          p += part.length;
        }
        handleTlsHello(all, pend.ctx, flowKey);
        pendingTls.delete(flowKey);
      }
      count("TLS", len);
      return;
    }
    const need = clientHelloLength(payload);
    if (need) {
      count("TLS", len);
      if (conv) conv.app = "TLS";
      if (payload.length >= need) handleTlsHello(payload, ctx, flowKey);
      else {
        if (pendingTls.size > 10000) pendingTls.clear();
        pendingTls.set(flowKey, { parts: [payload], have: payload.length, need, ctx: { ...ctx } });
      }
      return;
    }
    if (payload.length >= 5 && payload[0] >= 0x14 && payload[0] <= 0x17 && payload[1] === 3 && payload[2] <= 4) {
      count("TLS", len);
      if (conv && !conv.app) conv.app = "TLS";
      return;
    }

    const waiting = awaitingBody.get(flowKey);
    if (waiting) {
      awaitingBody.delete(flowKey);
      if (payload[0] === 0x4d && payload[1] === 0x5a) markPe(ctx, flowKey, waiting, "HTTP response body starts with MZ");
    }
    if (handleHttp(payload, ctx, flowKey, conv)) {
      count("HTTP", len);
    } else {
      const credProto = CRED_PORTS[dport];
      if (credProto) handleCreds(credProto, payload, ctx, flowKey);
      const app = APP_PORTS[dport] ?? APP_PORTS[sport];
      if (app) {
        count(app, len);
        if (conv && !conv.app) conv.app = app;
      }
    }
    if (!transferFlows.has(flowKey) && hasDosStub(payload)) markPe(ctx, flowKey, null, "PE header text (\"This program cannot be run in DOS mode\") in the TCP payload");
  }

  function handleUdp(b, o, end, ctx, len, conv) {
    if (end - o < 8) {
      malformed++;
      return;
    }
    const sport = u16(b, o);
    const dport = u16(b, o + 2);
    ctx.sport = sport;
    ctx.dport = dport;
    if (!UDP_BEACON_SKIP.has(dport) && !UDP_BEACON_SKIP.has(sport) && !ctx.mcast) {
      const bk = `UDP|${ctx.src}|${ctx.dst}|${dport}`;
      const lastSeen = udpLast.get(bk);
      if (lastSeen === undefined || ctx.ts - lastSeen > 1) {
        let t = beaconTimes.get(bk);
        if (!t && beaconTimes.size < MAX_BEACON_KEYS) beaconTimes.set(bk, (t = { proto: "UDP", src: ctx.src, dst: ctx.dst, port: dport, times: [] }));
        if (t && t.times.length < MAX_BEACON_TIMES) t.times.push(ctx.ts);
      }
      if (udpLast.size < MAX_BEACON_KEYS || lastSeen !== undefined) udpLast.set(bk, ctx.ts);
    }
    if ((sport === 53 || dport === 53 || sport === 5353 || dport === 5353 || dport === 5355 || sport === 5355) && handleDns(b, o + 8, end, ctx)) {
      const name = sport === 53 || dport === 53 ? "DNS" : sport === 5353 || dport === 5353 ? "mDNS" : "LLMNR";
      count(name, len);
      if (conv && !conv.app) conv.app = name;
      return;
    }
    const app = APP_PORTS[dport] ?? APP_PORTS[sport];
    if (app) {
      count(app, len);
      if (conv && !conv.app) conv.app = app;
    }
  }

  function onPacket(lt, ts, b, origLen) {
    totalBytes += origLen;
    capturedBytes += b.length;
    if (Number.isFinite(ts)) {
      if (ts < first) first = ts;
      if (ts > last) last = ts;
    }
    // link layer → network layer
    let et;
    let o;
    if (lt === 1) {
      if (b.length < 14) return void malformed++;
      et = u16(b, 12);
      o = 14;
      let tags = 0;
      while ((et === 0x8100 || et === 0x88a8 || et === 0x9100) && o + 4 <= b.length && tags < 4) {
        et = u16(b, o + 2);
        o += 4;
        tags++;
      }
      if (tags) vlanTagged++;
      if (et <= 1500) et = 0;
    } else if (lt === 0 || lt === 108) {
      if (b.length < 5) return void malformed++;
      o = 4;
      et = b[4] >> 4 === 4 ? 0x0800 : b[4] >> 4 === 6 ? 0x86dd : 0;
    } else if (lt === 101 || lt === 12 || lt === 14) {
      o = 0;
      et = b[0] >> 4 === 4 ? 0x0800 : b[0] >> 4 === 6 ? 0x86dd : 0;
    } else if (lt === 228) {
      o = 0;
      et = 0x0800;
    } else if (lt === 229) {
      o = 0;
      et = 0x86dd;
    } else if (lt === 113) {
      if (b.length < 16) return void malformed++;
      et = u16(b, 14);
      o = 16;
    } else if (lt === 276) {
      if (b.length < 20) return void malformed++;
      et = u16(b, 0);
      o = 20;
    } else {
      unsupportedLink++;
      count(`Link type ${lt} (not decoded)`, origLen);
      return;
    }

    let src;
    let dst;
    let proto;
    let l4;
    let end;
    let firstFragment = true;
    let mcast = false;
    if (et === 0x0800) {
      if (b.length < o + 20 || b[o] >> 4 !== 4) return void malformed++;
      const ihl = (b[o] & 15) * 4;
      const tot = u16(b, o + 2);
      const frag = u16(b, o + 6);
      if (frag & 0x3fff) {
        fragments++;
        if (frag & 0x1fff) firstFragment = false;
      }
      proto = b[o + 9];
      src = v4(b, o + 12);
      dst = v4(b, o + 16);
      l4 = o + ihl;
      mcast = b[o + 16] >= 224 || b[o + 19] === 255;
      end = Math.min(b.length, tot >= ihl ? o + tot : b.length);
      count("IPv4", origLen);
    } else if (et === 0x86dd) {
      if (b.length < o + 40) return void malformed++;
      proto = b[o + 6];
      src = formatIPv6(b, o + 8);
      dst = formatIPv6(b, o + 24);
      end = Math.min(b.length, o + 40 + u16(b, o + 4));
      l4 = o + 40;
      mcast = b[o + 24] === 0xff;
      // skip common extension headers
      for (let i = 0; i < 8 && l4 + 8 <= end; i++) {
        if (proto === 0 || proto === 43 || proto === 60) {
          const nl = (b[l4 + 1] + 1) * 8;
          proto = b[l4];
          l4 += nl;
        } else if (proto === 44) {
          fragments++;
          if (u16(b, l4 + 2) & 0xfff8) firstFragment = false;
          proto = b[l4];
          l4 += 8;
        } else if (proto === 51) {
          const nl = (b[l4 + 1] + 2) * 4;
          proto = b[l4];
          l4 += nl;
        } else break;
      }
      count("IPv6", origLen);
    } else if (et === 0x0806) {
      count("ARP", origLen);
      return;
    } else {
      count(et ? `EtherType 0x${et.toString(16).padStart(4, "0")}` : "Other link-layer", origLen);
      return;
    }
    ipPackets++;
    touchEndpoint(src, true, origLen, ts);
    touchEndpoint(dst, false, origLen, ts);

    const ctx = { ts, src, dst, sport: null, dport: null, mcast };
    let sport = null;
    let dport = null;
    let pname;
    if (proto === 6) pname = "TCP";
    else if (proto === 17) pname = "UDP";
    else if (proto === 1) pname = "ICMP";
    else if (proto === 58) pname = "ICMPv6";
    else if (proto === 47) pname = "GRE";
    else if (proto === 50) pname = "ESP";
    else pname = `IP proto ${proto}`;
    count(pname, origLen);
    if (firstFragment && (proto === 6 || proto === 17) && l4 + 4 <= end) {
      sport = u16(b, l4);
      dport = u16(b, l4 + 2);
    }

    // conversation (A = side that opened it when we can tell)
    const ea = endpoint(src, sport);
    const eb = endpoint(dst, dport);
    const key = ea < eb ? `${pname}|${ea}|${eb}` : `${pname}|${eb}|${ea}`;
    let conv = conversations.get(key);
    if (!conv) {
      if (conversations.size < MAX_CONVERSATIONS) {
        let swap = false;
        if (proto === 6 && l4 + 14 <= end) swap = (b[l4 + 13] & 18) === 18; // first packet seen is a SYN-ACK
        else if (sport !== null && sport < 1024 && dport >= 1024) swap = true;
        conv = swap
          ? { proto: pname, a: eb, b: ea, aIp: dst, bIp: src, aPort: dport, bPort: sport, pktsAB: 0, bytesAB: 0, pktsBA: 0, bytesBA: 0, first: ts, last: ts, app: "" }
          : { proto: pname, a: ea, b: eb, aIp: src, bIp: dst, aPort: sport, bPort: dport, pktsAB: 0, bytesAB: 0, pktsBA: 0, bytesBA: 0, first: ts, last: ts, app: "" };
        conversations.set(key, conv);
      } else droppedConversations++;
    }
    if (conv) {
      if (conv.a === ea) {
        conv.pktsAB++;
        conv.bytesAB += origLen;
      } else {
        conv.pktsBA++;
        conv.bytesBA += origLen;
      }
      if (ts < conv.first) conv.first = ts;
      if (ts > conv.last) conv.last = ts;
    }

    if (!firstFragment) return;
    if (proto === 6) handleTcp(b, l4, end, ctx, origLen, conv);
    else if (proto === 17) handleUdp(b, l4, end, ctx, origLen, conv);
  }

  const meta = readCapture(bytes, onPacket, maxPackets);
  if (meta.packets === 0) meta.warnings.push("No packets in this file.");
  if (unsupportedLink) meta.warnings.push(`${unsupportedLink.toLocaleString("en-GB")} packet(s) use a link type this tool does not decode (supported: Ethernet, raw IP, Linux SLL/SLL2, NULL/loopback).`);
  if (droppedConversations) meta.warnings.push(`More than ${MAX_CONVERSATIONS.toLocaleString("en-GB")} conversations; packets of later ones are counted but not tracked.`);
  if (malformed) meta.warnings.push(`${malformed.toLocaleString("en-GB")} packet(s) were too short to decode.`);

  return finish({
    meta,
    bytes: bytes.length,
    ipPackets,
    totalBytes,
    capturedBytes,
    first,
    last,
    fragments,
    vlanTagged,
    protocols,
    conversations,
    endpoints,
    dnsNames,
    dnsStats,
    nxByClient,
    http,
    httpTotal,
    tlsAgg,
    tlsTotal,
    creds,
    transfers,
    beaconTimes,
    scans,
  });
}

/* ------------------------------------------------------------------ post-processing */

const iso = (ts) => (Number.isFinite(ts) && Math.abs(ts) < 8.64e12 ? new Date(ts * 1000).toISOString() : "");
const round = (x, d = 2) => Math.round(x * 10 ** d) / 10 ** d;

function parentDomain(name) {
  const parts = name.split(".").filter(Boolean);
  return parts.slice(-2).join(".");
}

function longestLabel(name) {
  const labels = name.split(".");
  const parent = labels.length > 2 ? labels.slice(0, -2) : labels.slice(0, -1);
  return parent.reduce((a, l) => (l.length > a.length ? l : a), "");
}

const NON_ROUTABLE_NAME = /(\.arpa|\.local|\.lan|\.internal|\.localdomain|\.home|\.corp)$/i;

function finish(s) {
  const findings = [];
  const out = {
    format: s.meta.label,
    linktypes: s.meta.linktypes.map((lt) => `${LINKTYPES[lt] ?? "Unsupported"} (${lt})`),
    fileBytes: s.bytes,
    packets: s.meta.packets,
    ipPackets: s.ipPackets,
    truncated: s.meta.truncated,
    warnings: s.meta.warnings,
    totalBytes: s.totalBytes,
    capturedBytes: s.capturedBytes,
    start: iso(s.first),
    end: iso(s.last),
    duration: Number.isFinite(s.first) && Number.isFinite(s.last) ? s.last - s.first : 0,
    fragments: s.fragments,
    vlanTagged: s.vlanTagged,
  };
  if (out.truncated) out.warnings.unshift(`Stopped after ${MAX_PACKETS.toLocaleString("en-GB")} packets; the rest of the file was not read.`);

  out.protocols = [...s.protocols.values()].sort((a, b) => b.packets - a.packets);

  out.conversations = [...s.conversations.values()]
    .map((c) => ({ ...c, packets: c.pktsAB + c.pktsBA, bytes: c.bytesAB + c.bytesBA, start: iso(c.first), end: iso(c.last), duration: round(c.last - c.first, 3) }))
    .sort((a, b) => b.bytes - a.bytes || b.packets - a.packets);
  out.conversationCount = out.conversations.length;

  out.endpoints = [...s.endpoints.values()]
    .map((e) => ({ ip: e.ip, kind: ipKind(e.ip), packetsSent: e.packetsSent, packetsReceived: e.packetsReceived, bytesSent: e.bytesSent, bytesReceived: e.bytesReceived, bytes: e.bytesSent + e.bytesReceived, packets: e.packetsSent + e.packetsReceived, start: iso(e.first), end: iso(e.last) }))
    .sort((a, b) => b.bytes - a.bytes);

  /* DNS */
  const dnsList = [...s.dnsNames.values()]
    .map((n) => {
      const label = longestLabel(n.name);
      const entropy = shannonEntropy(label);
      const longLabel = label.length >= 40 || (label.length >= 24 && entropy >= 3.5) || n.name.length >= 100;
      return { name: n.name, types: [...n.types].join(", "), queries: n.queries, responses: n.responses, rcodes: Object.entries(n.rcodes).map(([k, v]) => `${k}×${v}`).join(", "), nx: n.rcodes.NXDOMAIN ?? 0, answers: [...n.answers], clients: [...n.clients], first: iso(n.first), longLabel, labelLength: label.length, entropy: round(entropy) };
    })
    .sort((a, b) => b.queries + b.responses - (a.queries + a.responses) || a.name.localeCompare(b.name));
  out.dns = { ...s.dnsStats, names: dnsList, uniqueNames: dnsList.length };

  const longNames = dnsList.filter((d) => d.longLabel);
  const tunnelParents = new Map();
  for (const d of longNames) {
    const p = parentDomain(d.name);
    tunnelParents.set(p, (tunnelParents.get(p) ?? 0) + 1);
  }
  for (const [p, n] of tunnelParents) {
    if (n >= 10)
      findings.push({ severity: "high", title: `Possible DNS tunnelling: ${n} long, random-looking subdomains of ${p}`, detail: "Many unique high-entropy labels under one domain is how data is smuggled out (or commands brought in) over DNS. Check the client and the TXT/NULL record answers.", attack: "T1071.004, T1048" });
  }
  const otherLong = longNames.filter((d) => (tunnelParents.get(parentDomain(d.name)) ?? 0) < 10);
  if (otherLong.length)
    findings.push({ severity: "low", title: `${otherLong.length} DNS name(s) with long or high-entropy labels`, detail: otherLong.slice(0, 5).map((d) => d.name).join(", ") + (otherLong.length > 5 ? " …" : ""), attack: "T1071.004" });

  const txtByParent = new Map();
  for (const d of dnsList) if (/\bTXT\b/.test(d.types)) txtByParent.set(parentDomain(d.name), (txtByParent.get(parentDomain(d.name)) ?? 0) + d.queries);
  const topTxt = [...txtByParent.entries()].sort((a, b) => b[1] - a[1])[0];
  if (s.dnsStats.txt >= 20 || (topTxt && topTxt[1] >= 10))
    findings.push({ severity: "medium", title: `${s.dnsStats.txt} TXT queries${topTxt ? ` (most to ${topTxt[0]}: ${topTxt[1]})` : ""}`, detail: "Normal clients make few TXT lookups. A steady stream of them is a common DNS C2 and tunnelling pattern.", attack: "T1071.004" });

  for (const [client, times] of s.nxByClient) {
    times.sort((a, b) => a - b);
    let best = 0;
    for (let i = 0, j = 0; i < times.length; i++) {
      while (times[i] - times[j] > 60) j++;
      best = Math.max(best, i - j + 1);
    }
    if (best >= 10) findings.push({ severity: best >= 25 ? "high" : "medium", title: `NXDOMAIN burst: ${client} got ${best} non-existent-domain answers within 60 s`, detail: "Bursts of failed lookups are typical of DGA malware trying generated domains until one resolves. Look at the names it asked for.", attack: "T1568.002" });
  }

  const parents = new Map();
  for (const d of dnsList) {
    if (NON_ROUTABLE_NAME.test(d.name)) continue;
    const reg = registrableLabel(d.name);
    if (!parents.has(reg) && reg.length >= 8) parents.set(reg, { reg, nx: 0, names: [] });
    const p = parents.get(reg);
    if (p) {
      p.nx += d.nx;
      if (p.names.length < 3) p.names.push(d.name);
    }
  }
  // random-looking registrable label: score ≥ 70 on its own, or ≥ 45 when the name also failed to resolve
  const dga = [...parents.values()].filter((p) => {
    const sc = scoreLabel(p.reg).score;
    return sc >= 70 || (sc >= 45 && p.nx > 0);
  });
  if (dga.length) {
    const nx = dga.reduce((n, p) => n + p.nx, 0);
    findings.push({ severity: dga.length >= 5 || nx >= 5 ? "medium" : "low", title: `${dga.length} domain(s) look machine-generated (DGA-like)`, detail: dga.slice(0, 6).map((p) => p.names[0]).join(", ") + (dga.length > 6 ? " …" : "") + (nx ? ` (${nx} NXDOMAIN answer(s) among them)` : ""), attack: "T1568.002" });
  }

  /* HTTP */
  for (const r of s.http) {
    r.time = iso(r.ts);
    const path = (r.uri.split(/[?#]/)[0] ?? "").toLowerCase();
    r.flags = [];
    if (EXEC_EXT_RE.test(path)) r.flags.push("executable/script by extension");
    if (r.mz) r.flags.push("MZ (Windows executable) in body");
    if (EXEC_CT_RE.test(r.contentType)) r.flags.push(`content type ${r.contentType}`);
    if (SUSPICIOUS_UA_RE.test(r.ua)) r.flags.push("scripting/tool user-agent");
    if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(r.host)) r.flags.push("Host is a raw IP");
  }
  out.http = { total: s.httpTotal, requests: s.http.filter((r) => r.method).map(({ ts, ...r }) => r) };
  const downloads = s.http.filter((r) => r.flags.some((f) => /executable|MZ|content type/.test(f)));
  for (const r of downloads.slice(0, 20))
    findings.push({ severity: r.mz || r.status === 200 ? "high" : "medium", title: `Executable or script fetched over HTTP: ${r.url ?? r.uri}`, detail: `${r.client} → ${r.server}, status ${r.status ?? "?"}${r.ua ? `, UA "${r.ua}"` : ""}. ${r.flags.join("; ")}.`, attack: "T1105" });
  const uaHits = new Map();
  for (const r of s.http) if (SUSPICIOUS_UA_RE.test(r.ua)) uaHits.set(r.ua, (uaHits.get(r.ua) ?? 0) + 1);
  for (const [ua, n] of uaHits)
    findings.push({ severity: "medium", title: `Scripting or download-tool user-agent: ${ua.length > 90 ? `${ua.slice(0, 90)}…` : ua}`, detail: `${n} request(s). Browsers do not send this; it points at a script, LOLBin or tool making the request.`, attack: "T1071.001" });

  /* TLS */
  out.tls = {
    total: s.tlsTotal,
    hellos: [...s.tlsAgg.values()]
      .map((t) => ({ ...t, clients: [...t.clients], kind: ipKind(t.serverIp), start: iso(t.first), end: iso(t.last) }))
      .sort((a, b) => b.count - a.count),
  };
  const noSni = out.tls.hellos.filter((t) => !t.sni && isExternal(t.kind));
  if (noSni.length)
    findings.push({ severity: "medium", title: `TLS to ${noSni.length} internet IP(s) with no SNI`, detail: `${noSni.slice(0, 5).map((t) => endpoint(t.serverIp, t.port)).join(", ")}${noSni.length > 5 ? " …" : ""}. Browsers always send a server name; malware and tools often connect straight to an IP.`, attack: "T1573.002" });
  const oddPort = out.tls.hellos.filter((t) => t.sni && !TLS_PORTS.has(t.port));
  if (oddPort.length)
    findings.push({ severity: "low", title: `TLS with SNI on non-standard port(s): ${[...new Set(oddPort.map((t) => `${t.sni}:${t.port}`))].slice(0, 5).join(", ")}`, detail: "Legitimate apps do this too, but C2 often uses odd ports to dodge proxy inspection.", attack: "T1571" });

  /* credentials */
  out.credentials = s.creds.map((c) => ({ ...c, time: iso(c.ts) }));
  const realCreds = out.credentials.filter((c) => c.password !== null);
  if (realCreds.length)
    findings.push({ severity: "high", title: `${realCreds.length} clear-text credential(s) on the wire (${[...new Set(realCreds.map((c) => c.proto))].join(", ")})`, detail: "Anyone on the path could read these. Treat the accounts as exposed and reset them; move the service to an encrypted protocol.", attack: "T1040, T1552" });
  const telnet = out.credentials.filter((c) => c.proto === "Telnet");
  if (telnet.length) findings.push({ severity: "medium", title: `${telnet.length} Telnet session(s)`, detail: "Telnet sends logins and commands unencrypted.", attack: "T1040" });

  /* PE transfers */
  out.transfers = s.transfers.map((t) => ({ ...t, time: iso(t.ts) }));
  for (const t of out.transfers.filter((t) => !t.url).slice(0, 10))
    findings.push({ severity: "high", title: `Windows executable sent over TCP: ${t.from} → ${t.to}`, detail: t.why, attack: "T1105" });

  /* beaconing */
  const beacons = [];
  for (const b of s.beaconTimes.values()) {
    if (b.times.length < 8) continue;
    const t = b.times.slice().sort((x, y) => x - y);
    const iv = [];
    for (let i = 1; i < t.length; i++) iv.push(t[i] - t[i - 1]);
    const mean = iv.reduce((a, x) => a + x, 0) / iv.length;
    if (mean <= 0) continue;
    const sd = Math.sqrt(iv.reduce((a, x) => a + (x - mean) ** 2, 0) / iv.length);
    const jitter = (sd / mean) * 100;
    const kind = ipKind(b.dst);
    const regular = mean >= 1 && jitter <= 20;
    beacons.push({ proto: b.proto, src: b.src, dst: b.dst, port: b.port, kind, starts: t.length, mean: round(mean), stdev: round(sd), jitter: round(jitter, 1), start: iso(t[0]), end: iso(t[t.length - 1]), regular });
  }
  beacons.sort((a, b) => Number(b.regular) - Number(a.regular) || a.jitter - b.jitter);
  out.beacons = beacons;
  for (const b of beacons.filter((x) => x.regular).slice(0, 10)) {
    const tls = out.tls.hellos.find((t) => t.serverIp === b.dst && t.port === b.port && t.sni);
    findings.push({
      severity: isExternal(b.kind) && b.jitter <= 10 ? "high" : "medium",
      title: `Regular connections (beacon?): ${b.src} → ${endpoint(b.dst, b.port)}/${b.proto} every ${b.mean} s (jitter ${b.jitter}%)`,
      detail: `${b.starts} connection starts${tls ? `, SNI ${tls.sni}` : ""}. Clock-like timing to one destination is typical of C2 check-ins, but also of update and monitoring agents.`,
      attack: b.port === 80 || b.port === 443 || b.port === 8080 ? "T1071.001" : "T1095",
    });
  }

  /* port scans */
  const scanOut = [];
  for (const sc of s.scans.values()) {
    let maxPorts = 0;
    let maxHost = "";
    for (const [h, ports] of sc.targets)
      if (ports.size > maxPorts) {
        maxPorts = ports.size;
        maxHost = h;
      }
    let maxHosts = 0;
    let sweepPort = null;
    for (const [p, hosts] of sc.byPort)
      if (hosts.size > maxHosts) {
        maxHosts = hosts.size;
        sweepPort = p;
      }
    const replyRatio = sc.syns ? sc.synAcks / sc.syns : 0;
    if ((maxPorts >= 20 || maxHosts >= 20) && replyRatio < 0.5)
      scanOut.push({ src: sc.src, syns: sc.syns, synAcks: sc.synAcks, rsts: sc.rsts, hosts: sc.targets.size, maxPorts, maxHost, maxHosts, sweepPort, replyRatio: round(replyRatio, 3) });
  }
  scanOut.sort((a, b) => b.syns - a.syns);
  out.scans = scanOut;
  for (const sc of scanOut.slice(0, 10)) {
    const what = sc.maxPorts >= 20 ? `${sc.maxPorts} ports on ${sc.maxHost}` : `port ${sc.sweepPort} on ${sc.maxHosts} hosts`;
    findings.push({ severity: sc.maxPorts >= 100 || sc.maxHosts >= 100 ? "high" : "medium", title: `Port scan from ${sc.src}: ${what}`, detail: `${sc.syns} SYNs, ${sc.synAcks} SYN-ACKs back, ${sc.rsts} resets. Few answers to many SYNs is a scan pattern.`, attack: "T1046" });
  }

  /* IOCs */
  const ips = out.endpoints.filter((e) => isExternal(e.kind)).map((e) => e.ip);
  const domains = new Set();
  const addDomain = (d) => {
    const x = String(d || "").toLowerCase().replace(/\.$/, "").replace(/:\d+$/, "");
    if (x.includes(".") && /^[a-z0-9_.-]+$/.test(x) && !/^\d+(\.\d+){3}$/.test(x) && !NON_ROUTABLE_NAME.test(x) && domains.size < 5000) domains.add(x);
  };
  for (const d of dnsList) addDomain(d.name);
  for (const r of out.http.requests) addDomain(r.host);
  for (const t of out.tls.hellos) addDomain(t.sni);
  const urls = [...new Set(out.http.requests.map((r) => r.url).filter(Boolean))].slice(0, 2000);
  out.iocs = { ips, domains: [...domains].sort(), urls };

  if (out.fragments) findings.push({ severity: "info", title: `${out.fragments} IP fragment(s) counted (not reassembled)`, detail: "Payload checks only see the first fragment of each datagram." });
  out.findings = findings;
  return out;
}

/* ------------------------------------------------------------------ exports for the page */

export const maskSecret = (p) => (p ? `${p[0]}***` : "");

export function conversationsCsv(r) {
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  return ["proto,a,b,app,packets_a_to_b,bytes_a_to_b,packets_b_to_a,bytes_b_to_a,start,end,duration_s"]
    .concat(r.conversations.map((c) => [c.proto, c.a, c.b, c.app, c.pktsAB, c.bytesAB, c.pktsBA, c.bytesBA, c.start, c.end, c.duration].map(q).join(",")))
    .join("\n");
}

/** A JSON-friendly summary. Passwords are masked. */
export function summaryJson(r, fileName = "") {
  const pick = (o, keys) => Object.fromEntries(keys.map((k) => [k, o[k]]));
  return {
    tool: "SOCkit PCAP Analyzer",
    file: fileName,
    overview: pick(r, ["format", "linktypes", "fileBytes", "packets", "ipPackets", "totalBytes", "start", "end", "duration", "fragments", "vlanTagged", "truncated", "warnings"]),
    protocols: r.protocols,
    findings: r.findings,
    conversations: r.conversations.slice(0, 300).map((c) => pick(c, ["proto", "a", "b", "app", "pktsAB", "bytesAB", "pktsBA", "bytesBA", "start", "end", "duration"])),
    endpoints: r.endpoints.slice(0, 300),
    dns: { queries: r.dns.queries, responses: r.dns.responses, txt: r.dns.txt, nxdomain: r.dns.nx, names: r.dns.names.slice(0, 500) },
    http: r.http.requests.slice(0, 500),
    tls: r.tls.hellos.slice(0, 500),
    credentials: r.credentials.map(({ ts, password, ...c }) => ({ ...c, password: password === null ? null : maskSecret(password) })),
    transfers: r.transfers.map(({ ts, ...t }) => t),
    beacons: r.beacons.slice(0, 100),
    scans: r.scans,
    iocs: r.iocs,
  };
}
