# SOCkit

**Free browser tools for SOC analysts.** Extract IOCs, decode obfuscated PowerShell, analyse phishing email headers, unwrap Safe Links, and look up Windows event codes. Everything runs in your browser, so logs, emails and payloads never leave your machine.

[![CI](https://github.com/NajidRasheed/sockit/actions/workflows/deploy.yml/badge.svg)](https://github.com/NajidRasheed/sockit/actions/workflows/deploy.yml)
![No dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Live site:** https://najidrasheed.github.io/sockit/

## Tools

| Tool | What it does |
|---|---|
| **IOC Extractor** | Pulls IPs, domains, URLs, MD5/SHA-1/SHA-256, emails and CVEs from any text. Accepts defanged input and filters out file names and version strings. Exports defanged CSV / JSON |
| **Email Header Analyzer** | SPF / DKIM / DMARC, Reply-To hijacking, display-name spoofing, From / Return-Path mismatch, and the full delivery path with hop delays and the originating IP |
| **URL Unwrapper & Analyzer** | Decodes Microsoft Safe Links, Proofpoint URL Defense v1/v2/v3 and Google/LinkedIn/Facebook redirects offline, then flags phishing traits |
| **Defang / Refang** | Makes indicators unclickable for tickets and chat, and back again |
| **PowerShell Decoder** | Decodes `-EncodedCommand` in any spelling, nested `FromBase64String` and gzip/deflate stages, and flags IEX, downloads, AMSI bypass, Defender tampering and in-memory loading |
| **Decoder Workbench** | Chains Base64, hex, URL, HTML entity, char code, ROT13 and PowerShell de-obfuscation steps, and suggests the next step |
| **JWT Decoder** | Header, claims and expiry, plus alg:none, missing exp and jku/x5u warnings |
| **Timestamp Converter** | Unix s/ms/µs/ns, Windows FILETIME / LDAP (decimal and hex), Chrome/WebKit and Cocoa |
| **Windows Event & Code Lookup** | 96 entries: Security, System, Sysmon, PowerShell and Defender events, logon types, 4625 status codes and Kerberos codes, each with what to check next |
| **Subnet & IP Calculator** | CIDR maths, plus public / private / CGNAT / documentation classification |
| **Hash Generator** | MD5, SHA-1, SHA-256 and SHA-512 of text or files, with a compare box |
| **Password Generator** | Unbiased `crypto.getRandomValues` generation with an entropy estimate |

## Privacy is enforced, not promised

Every page ships a Content-Security-Policy with `connect-src 'none'`. The browser itself blocks `fetch`, XHR, WebSockets and beacons, so even a bug could not upload what you paste. There are no cookies, analytics or third-party scripts or fonts, and the referrer policy is `no-referrer`.

## Design

- **No framework and no runtime dependencies.** Plain ES modules and one CSS file, with light and dark themes from the OS setting.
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
