// The single list of tools. The home page, navigation search and "related tools" all read from it.

export const CATEGORIES = [
  { id: "triage", name: "Alert triage", blurb: "Pull indicators out of alerts and emails, and make them safe to share." },
  { id: "decode", name: "Decode & deobfuscate", blurb: "Peel back Base64, encoded PowerShell, tokens and odd timestamps." },
  { id: "reference", name: "Reference & network", blurb: "Event IDs, failure codes and subnet maths, without leaving the console." },
  { id: "crypto", name: "Hashes & secrets", blurb: "Fingerprint files for threat intel lookups and generate strong secrets." },
];

export const TOOLS = [
  { slug: "ioc-extractor", name: "IOC Extractor", category: "triage", featured: true,
    description: "Pull IPs, domains, URLs, hashes, emails and CVEs out of any text. Defanged input works, defanged output for tickets." },
  { slug: "email-header-analyzer", name: "Email Header Analyzer", category: "triage", featured: true,
    description: "Trace the delivery path, read SPF / DKIM / DMARC, and spot Reply-To and display-name spoofing." },
  { slug: "url-unwrapper", name: "URL Unwrapper & Analyzer", category: "triage",
    description: "Decode Microsoft Safe Links and Proofpoint URL Defense links, then flag risky URL traits." },
  { slug: "defang", name: "Defang / Refang", category: "triage",
    description: "Make URLs, IPs, domains and emails unclickable for reports, or turn them back for your tools." },
  { slug: "powershell-decoder", name: "PowerShell Decoder", category: "decode", featured: true,
    description: "Decode -EncodedCommand, nested FromBase64String and gzip/deflate stages, and flag what the script does." },
  { slug: "decoder", name: "Decoder Workbench", category: "decode",
    description: "Chain Base64, hex, URL, HTML entity, char code and ROT13 steps. Suggests the next step for you." },
  { slug: "jwt-decoder", name: "JWT Decoder", category: "decode",
    description: "Read a token's header and claims, check expiry, and catch alg:none and other red flags." },
  { slug: "timestamp-converter", name: "Timestamp Converter", category: "decode",
    description: "Unix, milliseconds, Windows FILETIME / LDAP, Chrome/WebKit and Cocoa times, all at once." },
  { slug: "windows-event-lookup", name: "Windows Event & Code Lookup", category: "reference", featured: true,
    description: "Security, System, Sysmon and PowerShell event IDs, logon types, 4625 failure codes and Kerberos codes." },
  { slug: "subnet-calculator", name: "Subnet & IP Calculator", category: "reference",
    description: "Network, broadcast and host range for a CIDR, and whether an IP is private, public or reserved." },
  { slug: "hash-generator", name: "Hash Generator", category: "crypto",
    description: "MD5, SHA-1, SHA-256 and SHA-512 of text or any file, ready for VirusTotal-style lookups." },
  { slug: "password-generator", name: "Password Generator", category: "crypto",
    description: "Strong random passwords from your browser's secure random generator, with entropy shown." },
];

export const toolBySlug = (slug) => TOOLS.find((t) => t.slug === slug);
