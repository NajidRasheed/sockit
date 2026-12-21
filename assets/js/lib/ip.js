// IPv4 parsing, CIDR maths and address classification.

export function parseIPv4(text) {
  const parts = String(text).trim().split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255 || (p.length > 1 && p[0] === "0")) return null;
    n = n * 256 + Number(p);
  }
  return n >>> 0;
}

export function formatIPv4(n) {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".");
}

function maskFor(prefix) {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

/** Parse "10.0.0.0/8" (or a bare IP, treated as /32). Returns null if invalid. */
export function parseCidr(text) {
  const [ipText, prefixText = "32", extra] = String(text).trim().split("/");
  if (extra !== undefined || !/^\d{1,2}$/.test(prefixText)) return null;
  const ip = parseIPv4(ipText);
  const prefix = Number(prefixText);
  if (ip === null || prefix > 32) return null;
  const mask = maskFor(prefix);
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const total = 2 ** (32 - prefix);
  const usable = prefix >= 31 ? total : total - 2; // /31 point-to-point and /32 host have no network/broadcast
  return {
    ip,
    prefix,
    mask,
    network,
    broadcast,
    total,
    usable,
    firstHost: prefix >= 31 ? network : network + 1,
    lastHost: prefix >= 31 ? broadcast : broadcast - 1,
    wildcard: ~mask >>> 0,
  };
}

export function cidrContains(cidr, ipText) {
  const c = typeof cidr === "string" ? parseCidr(cidr) : cidr;
  const ip = parseIPv4(ipText);
  return !!c && ip !== null && ((ip & c.mask) >>> 0) === c.network;
}

const RANGES = [
  ["0.0.0.0/8", "This network", "reserved"],
  ["10.0.0.0/8", "Private (RFC 1918)", "private"],
  ["100.64.0.0/10", "Carrier-grade NAT (RFC 6598)", "private"],
  ["127.0.0.0/8", "Loopback", "loopback"],
  ["169.254.0.0/16", "Link-local / APIPA", "link-local"],
  ["172.16.0.0/12", "Private (RFC 1918)", "private"],
  ["192.0.0.0/24", "IETF protocol assignments", "reserved"],
  ["192.0.2.0/24", "Documentation (TEST-NET-1)", "documentation"],
  ["192.168.0.0/16", "Private (RFC 1918)", "private"],
  ["198.18.0.0/15", "Benchmarking", "reserved"],
  ["198.51.100.0/24", "Documentation (TEST-NET-2)", "documentation"],
  ["203.0.113.0/24", "Documentation (TEST-NET-3)", "documentation"],
  ["224.0.0.0/4", "Multicast", "multicast"],
  ["240.0.0.0/4", "Reserved", "reserved"],
  ["255.255.255.255/32", "Broadcast", "reserved"],
].map(([cidr, label, kind]) => ({ cidr, label, kind, parsed: parseCidr(cidr) }));

/** { kind: "public"|"private"|..., label, range } or null for an invalid address. */
export function classifyIPv4(ipText) {
  if (parseIPv4(ipText) === null) return null;
  // the most specific matching range wins (e.g. 255.255.255.255/32 inside 240.0.0.0/4)
  const hits = RANGES.filter((r) => cidrContains(r.parsed, ipText)).sort((a, b) => b.parsed.prefix - a.parsed.prefix);
  if (!hits.length) return { kind: "public", label: "Public (internet-routable)", range: null };
  return { kind: hits[0].kind, label: hits[0].label, range: hits[0].cidr };
}
