// The single list of tools. The home page, navigation search, page colours and "related tools" all read from it.

export const CATEGORIES = [
  { id: "triage", color: "coral", name: "Phishing & triage", blurb: "Pull indicators out of alerts and emails, unmask links and spot look-alike domains." },
  { id: "decode", color: "lavender", name: "Decode & parse", blurb: "Peel back encoded payloads, tokens, timestamps and raw log events." },
  { id: "reference", color: "sky", name: "Reference & network", blurb: "Event IDs, ports, subnets and CVSS scores, without leaving the console." },
  { id: "files", color: "mint", name: "Files, web & secrets", blurb: "Inspect suspicious files, grade web headers, hash and generate secrets." },
];

export const TOOLS = [
  // ---- Phishing & triage
  { slug: "ioc-extractor", icon: "IO", name: "IOC Extractor", category: "triage", featured: true,
    description: "Pull IPs (v4 and v6), domains, URLs, hashes, emails and CVEs out of any text. Defanged input works, defanged output for tickets." },
  { slug: "email-header-analyzer", icon: "@", name: "Email Header Analyzer", category: "triage", featured: true,
    description: "Trace the delivery path, read SPF / DKIM / DMARC, and spot Reply-To and display-name spoofing." },
  { slug: "url-unwrapper", icon: "↗", name: "URL Unwrapper & Analyzer", category: "triage",
    description: "Decode Microsoft Safe Links and Proofpoint URL Defense links, then flag risky URL traits." },
  { slug: "homoglyph-checker", icon: "xn", name: "Punycode & Homoglyph Checker", category: "triage",
    description: "Decode xn-- domains and catch Cyrillic or Greek letters pretending to be Latin, like аpple.com." },
  { slug: "lookalike-domains", icon: "Aa", name: "Look-alike Domain Generator", category: "triage",
    description: "Typos, homoglyphs, TLD swaps and keyword combos of your domain, ready for brand-monitoring watchlists." },
  { slug: "defang", icon: "[.]", name: "Defang / Refang", category: "triage",
    description: "Make URLs, IPs, domains and emails unclickable for reports, or turn them back for your tools." },
  // ---- Decode & parse
  { slug: "powershell-decoder", icon: "PS", name: "PowerShell Decoder", category: "decode", featured: true,
    description: "Decode -EncodedCommand, nested FromBase64String and gzip/deflate stages, and flag what the script does." },
  { slug: "log-parser", icon: "{ }", name: "Log Event Parser", category: "decode", featured: true,
    description: "Paste a JSON, Windows Event XML, CEF or key=value/syslog event and get a clean, searchable field table." },
  { slug: "decoder", icon: "⇄", name: "Decoder Workbench", category: "decode",
    description: "Chain Base64, hex, URL, HTML entity, char code and ROT13 steps. Suggests the next step for you." },
  { slug: "jwt-decoder", icon: "JW", name: "JWT Decoder", category: "decode",
    description: "Read a token's header and claims, check expiry, and catch alg:none and other red flags." },
  { slug: "timestamp-converter", icon: "TS", name: "Timestamp Converter", category: "decode",
    description: "Unix, milliseconds, Windows FILETIME / LDAP, Chrome/WebKit and Cocoa times, all at once." },
  { slug: "user-agent-parser", icon: "UA", name: "User-Agent Parser", category: "decode",
    description: "Browser, OS and device from a User-Agent, and flags scanners, scripts and PowerShell clients." },
  { slug: "regex-tester", icon: ".*", name: "Regex Tester", category: "decode",
    description: "Test patterns for SIEM searches and parsers with live highlighting and capture groups." },
  // ---- Reference & network
  { slug: "windows-event-lookup", icon: "EV", name: "Windows Event & Code Lookup", category: "reference", featured: true,
    description: "Security, System, Sysmon and PowerShell event IDs, logon types, 4625 failure codes and Kerberos codes." },
  { slug: "port-reference", icon: ":80", name: "Port Reference", category: "reference",
    description: "What runs on a port and why it matters: RDP, SMB, WinRM, Cobalt Strike defaults and more." },
  { slug: "cvss-calculator", icon: "9.8", name: "CVSS 3.1 Calculator", category: "reference",
    description: "Score a vulnerability from its metrics or vector string, with FIRST-exact rounding." },
  { slug: "subnet-calculator", icon: "/24", name: "Subnet & IP Calculator", category: "reference",
    description: "Network, broadcast and host range for a CIDR, and whether an IP is private, public or reserved." },
  // ---- Files, web & secrets
  { slug: "file-inspector", icon: "MZ", name: "File Inspector", category: "files", featured: true,
    description: "True file type from magic bytes, fake extensions, PE details, entropy and embedded strings and IOCs." },
  { slug: "security-headers", icon: "HD", name: "Security Headers Checker", category: "files",
    description: "Paste HTTP response headers and get a grade for HSTS, CSP, clickjacking, cookies and version leaks." },
  { slug: "hash-generator", icon: "#", name: "Hash Generator", category: "files",
    description: "MD5, SHA-1, SHA-256 and SHA-512 of text or any file, ready for VirusTotal-style lookups." },
  { slug: "password-generator", icon: "**", name: "Password Generator", category: "files",
    description: "Strong random passwords from your browser's secure random generator, with entropy shown." },
];

export const toolBySlug = (slug) => TOOLS.find((t) => t.slug === slug);
export const categoryOf = (tool) => CATEGORIES.find((c) => c.id === tool.category);
