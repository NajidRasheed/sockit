# SOCkit

**Free browser tools for SOC analysts.** Extract IOCs, decode obfuscated PowerShell, analyse phishing email headers, unwrap Safe Links, and look up Windows event codes. Everything runs in your browser, so logs, emails and payloads never leave your machine.

[![CI](https://github.com/NajidRasheed/sockit/actions/workflows/deploy.yml/badge.svg)](https://github.com/NajidRasheed/sockit/actions/workflows/deploy.yml)
![No dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Live site:** https://najidrasheed.github.io/sockit/

## Tools

| Tool | What it does |
|---|---|
| **IOC Extractor** | Pulls IPv4 and IPv6 addresses, domains, URLs, MD5/SHA-1/SHA-256, emails and CVEs from any text. Accepts defanged input and filters out file names and version strings. Exports defanged CSV / JSON |
| **Email Header Analyzer** | SPF / DKIM / DMARC, Reply-To hijacking, display-name spoofing, From / Return-Path mismatch, and the full delivery path with hop delays and the originating IP |
| **URL Unwrapper & Analyzer** | Decodes Microsoft Safe Links, Proofpoint URL Defense v1/v2/v3 and Google/LinkedIn/Facebook redirects offline, then flags phishing traits |
| **Punycode & Homoglyph Checker** | Decodes `xn--` domains (own RFC 3492 decoder), labels every character's script, flags mixed scripts and shows what the domain visually reads as |
| **Look-alike Domain Generator** | Omission, repetition, transposition, keyboard-typo, homoglyph, hyphen, keyword and TLD-swap permutations for brand watchlists, with CSV export |
| **Defang / Refang** | Makes indicators unclickable for tickets and chat, and back again |
| **PowerShell Decoder** | Decodes `-EncodedCommand` in any spelling, nested `FromBase64String` and gzip/deflate stages, and flags IEX, downloads, AMSI bypass, Defender tampering and in-memory loading |
| **Log Event Parser** | Flattens JSON, Windows Event XML (System fields and every `<Data Name>`), CEF (with escaped `\|` and `\=`) and key=value / syslog events into one filterable table |
| **Decoder Workbench** | Chains Base64, hex, URL, HTML entity, char code, ROT13 and PowerShell de-obfuscation steps, and suggests the next step |
| **JWT Decoder** | Header, claims and expiry, plus alg:none, missing exp and jku/x5u warnings |
| **Timestamp Converter** | Unix s/ms/µs/ns, Windows FILETIME / LDAP (decimal and hex), Chrome/WebKit and Cocoa |
| **User-Agent Parser** | Browser, OS, device and engine, and flags for scanners (sqlmap, Nikto), scripting clients (curl, python-requests, PowerShell) and out-of-date browsers |
| **Regex Tester** | Live highlighting and capture-group table, with one-click patterns for IPs, hashes, URLs, `-enc` and CVEs |
| **Windows Event & Code Lookup** | 96 entries: Security, System, Sysmon, PowerShell and Defender events, logon types, 4625 status codes and Kerberos codes, each with what to check next |
| **Port Reference** | About 70 ports with what normally runs there and why an analyst should care: RDP, SMB, WinRM, Cobalt Strike, Tor and more |
| **CVSS 3.1 Calculator** | Exact FIRST v3.1 base score including the Roundup function, from a vector string or metric buttons |
| **Subnet & IP Calculator** | CIDR maths, plus public / private / CGNAT / documentation classification |
| **File Inspector** | True type from magic bytes, fake and double extensions, right-to-left override names, PE architecture and compile time, entropy, ASCII / UTF-16 strings and the IOCs inside them |
| **Security Headers Checker** | Grades pasted response headers: HSTS, CSP weaknesses, clickjacking, nosniff, Referrer- and Permissions-Policy, version banners and cookie flags |
| **Hash Generator** | MD5, SHA-1, SHA-256 and SHA-512 of text or files, with a compare box |
| **Password Generator** | Unbiased `crypto.getRandomValues` generation with an entropy estimate |
| **LOLBin Command Explainer** | Paste a suspicious command line and see which living-off-the-land binaries and switches are being abused, and why. |
| **SPF, DKIM & DMARC Record Checker** | Paste a TXT record to break down its mechanisms and policy, count SPF DNS lookups and flag weak settings. |
| **Hidden Character Detector** | Reveal zero-width, bidi-override, tag and look-alike characters hidden in emails, filenames and prompts. |
| **IP Obfuscation Converter** | Decode decimal, hex, octal and short-form IPs used to hide phishing URLs, and show every equivalent form. |
| **DGA Domain Scorer** | Score domains for algorithmically generated randomness by entropy, digits and consonant runs. Bulk input. |
| **XOR Brute-forcer** | Try every single-byte XOR key, or apply your own key, and rank results by readable output and known markers. |
| **JSON / CSV Converter** | Flatten JSON or NDJSON log exports to CSV for spreadsheets, or turn CSV back into JSON. |
| **MITRE ATT&CK Lookup** | Find common ATT&CK techniques by ID, name or keyword, with tactics and what to look for in your logs. |
| **Windows SID Decoder** | Name well-known SIDs and RIDs (Domain Admins, krbtgt, SYSTEM) and convert hex objectSid values. |
| **UserAccountControl Decoder** | Decode AD userAccountControl values and flag risky bits like no pre-auth and unconstrained delegation. |
| **Access Mask Decoder** | Decode file and process access masks from events 4656/4663 and Sysmon 10, including LSASS dumping masks. |
| **Certificate Decoder** | Read a PEM certificate: subject, issuer, validity, SANs, key size and fingerprints, with weak-setting flags. |
| **Hex Viewer** | A classic offset / hex / ASCII dump of any file or text, with byte search and jump-to-offset. |
| **Incident Note Builder** | Fill in the facts and get a clean, consistent ticket note with defanged IOCs, ready to paste. |
| **Timeline Builder** | Paste log lines in any timestamp format and get one sorted, UTC-normalised timeline you can export. |
| **YARA Rule Builder** | Turn strings and byte patterns from an investigation into a valid, escaped YARA rule. |
| **IOC List Compare** | Compare two indicator lists: what is only in A, only in B, or in both. Refangs and de-duplicates first. |

## Privacy is enforced, not promised

Every page ships a Content-Security-Policy with `connect-src 'none'`. The browser itself blocks `fetch`, XHR, WebSockets and beacons, so even a bug could not upload what you paste. There are no cookies, analytics or third-party scripts or fonts, and the referrer policy is `no-referrer`.

## Design

- **No framework and no runtime dependencies.** Plain ES modules and one CSS file: a bright "field kit" look built around the CIA triad, with light and dark themes (a header switch, defaulting to the OS setting), a colour per division and a slide-out side index of every tool.
- **Logic is separate from UI.** `assets/js/lib/` holds pure functions with unit tests. `assets/js/pages/` wires each tool's page.
- **One source of truth.** `assets/js/tools.js` lists the tools. The home page, search, related-tools links, page titles, meta descriptions and sitemap are all generated from it by `build.mjs`.
- **Accessible.** Semantic HTML, labelled controls, keyboard search (`/` to focus, arrows, Enter), live regions for results, skip link, and reduced-motion support.

## Run locally

Requires Node.js 18+ (build and tests only).

```bash
npm test                         # unit tests for every tool's logic
node build.mjs                   # writes the site to dist/
python -m http.server -d dist    # then open http://localhost:8000
```

ES modules don't load from `file://`, so serve the folder rather than double-clicking `index.html`.

## Project layout

```text
assets/js/lib/     tool logic: ioc, email, url, powershell, decoder, hash, jwt, time, ip, password, winref
assets/js/pages/   one small UI script per tool
assets/js/tools.js tool registry
assets/css/        single stylesheet
src/               page template, tool page bodies, privacy page
tests/             node:test unit tests
build.mjs          static site generator (no dependencies)
```

## Adding a tool

1. Add an entry to `assets/js/tools.js`.
2. Put the logic in `assets/js/lib/<name>.js` and test it in `tests/`.
3. Add `src/tools/<slug>.html` (the page body) and `assets/js/pages/<slug>.js`.
4. Run `npm test && node build.mjs`.

## Related

[DetectLab](https://github.com/NajidRasheed/detectlab), a detection-as-code toolkit: tested Sigma rules, incident correlation and Splunk SPL.

## License

MIT © Najid Rasheed
