// Reputation "pivot" links for an indicator. SOCkit never sends data anywhere itself (CSP connect-src 'none');
// these are ordinary links the analyst chooses to open, which hands that one indicator to that site.

const enc = encodeURIComponent;

const SERVICES = {
  ip: [
    { name: "VirusTotal", url: (v) => `https://www.virustotal.com/gui/ip-address/${enc(v)}` },
    { name: "AbuseIPDB", url: (v) => `https://www.abuseipdb.com/check/${enc(v)}` },
    { name: "Shodan", url: (v) => `https://www.shodan.io/host/${enc(v)}` },
    { name: "GreyNoise", url: (v) => `https://viz.greynoise.io/ip/${enc(v)}` },
  ],
  domain: [
    { name: "VirusTotal", url: (v) => `https://www.virustotal.com/gui/domain/${enc(v)}` },
    { name: "urlscan", url: (v) => `https://urlscan.io/domain/${enc(v)}` },
    { name: "crt.sh", url: (v) => `https://crt.sh/?q=${enc(v)}` },
  ],
  url: [
    { name: "VirusTotal", url: (v) => `https://www.virustotal.com/gui/search/${enc(enc(v))}` },
    { name: "urlscan", url: (v) => `https://urlscan.io/domain/${enc(new URL(v).hostname)}` },
  ],
  hash: [
    { name: "VirusTotal", url: (v) => `https://www.virustotal.com/gui/file/${enc(v)}` },
    { name: "MalwareBazaar", url: (v, alg) => `https://bazaar.abuse.ch/browse.php?search=${enc(`${alg}:${v}`)}` },
    { name: "Hybrid Analysis", url: (v) => `https://www.hybrid-analysis.com/search?query=${enc(v)}` },
  ],
  cve: [
    { name: "NVD", url: (v) => `https://nvd.nist.gov/vuln/detail/${enc(v.toUpperCase())}` },
    { name: "CISA KEV", url: (v) => `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${enc(v.toUpperCase())}` },
  ],
};

const KIND = { ipv4: "ip", ipv6: "ip", ip: "ip", domain: "domain", url: "url", md5: "hash", sha1: "hash", sha256: "hash", cve: "cve" };
const HASH_ALG = { 32: "md5", 40: "sha1", 64: "sha256" };

/** Pivot links [{ name, url }] for one indicator. `type` uses extractIocs keys (ipv4, domain, url, sha256, cve...). */
export function pivotsFor(value, type) {
  const v = String(value ?? "").trim();
  const kind = KIND[type];
  if (!v || !kind) return [];
  if (kind === "url" && !/^https?:\/\//i.test(v)) return [];
  if (kind === "hash" && !HASH_ALG[v.length]) return [];
  const alg = HASH_ALG[v.length];
  try {
    return SERVICES[kind].map((s) => ({ name: s.name, url: s.url(v, alg) }));
  } catch {
    return [];
  }
}
