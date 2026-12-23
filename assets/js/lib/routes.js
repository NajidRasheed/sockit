// Which tools an indicator can be sent to, keyed by the indicator types extractIocs() produces.
// Pure data + lookup so pages and tests share one list.

const TO = {
  hunt: { slug: "hunt-query-generator", label: "Hunt query" },
  defang: { slug: "defang", label: "Defang" },
  unwrap: { slug: "url-unwrapper", label: "Analyze URL" },
  homoglyph: { slug: "homoglyph-checker", label: "Homoglyph check" },
  lookalike: { slug: "lookalike-domains", label: "Look-alikes" },
  ipconv: { slug: "ip-obfuscation-converter", label: "IP formats" },
  subnet: { slug: "subnet-calculator", label: "Subnet" },
  dga: { slug: "dga-domain-scorer", label: "DGA score" },
  cvss: { slug: "cvss-calculator", label: "CVSS" },
  attack: { slug: "mitre-attack-lookup", label: "ATT&CK" },
  ps: { slug: "powershell-decoder", label: "PowerShell decoder" },
  decode: { slug: "decoder", label: "Decoder" },
  lolbin: { slug: "lolbin-explainer", label: "LOLBin explainer" },
  iocs: { slug: "ioc-extractor", label: "Extract IOCs" },
  timeline: { slug: "timeline-builder", label: "Timeline" },
  note: { slug: "incident-note-builder", label: "Incident note" },
  ua: { slug: "user-agent-parser", label: "User-agent" },
  ts: { slug: "timestamp-converter", label: "Timestamp" },
};

const BY_TYPE = {
  ipv4: ["hunt", "defang", "ipconv", "subnet"],
  ipv6: ["hunt", "defang"],
  domain: ["hunt", "defang", "dga", "homoglyph", "lookalike"],
  url: ["unwrap", "hunt", "defang"],
  email: ["hunt", "defang"],
  md5: ["hunt"],
  sha1: ["hunt"],
  sha256: ["hunt"],
  cve: [],
  technique: ["attack"],
  command: ["ps", "lolbin", "decode", "iocs"],
  text: ["iocs", "hunt", "timeline", "note"],
};

/** Tools a value of `type` can be sent to, minus the page you are on: [{ slug, label }]. */
export function routesFor(type, currentSlug = "") {
  return (BY_TYPE[type] ?? []).map((k) => TO[k]).filter((r) => r.slug !== currentSlug);
}

export const ROUTE_TYPES = Object.keys(BY_TYPE);
