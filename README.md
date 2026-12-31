<div align="center">

<img src="assets/icon.svg" width="96" alt="SOCkit logo: a triangle for the CIA triad">

# SOCkit

**The SOC analyst's field kit.** 57 free tools for alert triage that run entirely in your browser,<br>
so the emails, logs and payloads you paste **never leave your machine**.

### [▶ Open SOCkit](https://najidrasheed.github.io/sockit/)

[![Build and deploy](https://github.com/NajidRasheed/sockit/actions/workflows/deploy.yml/badge.svg)](https://github.com/NajidRasheed/sockit/actions/workflows/deploy.yml)
![Tools](https://img.shields.io/badge/tools-57-ff7a59)
![Tests](https://img.shields.io/badge/tests-405%20passing-2fd3a0)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-4b9bff)
![Uploads](https://img.shields.io/badge/uploads-0%20(CSP--enforced)-9b7bff)
![Offline](https://img.shields.io/badge/works-offline%20(PWA)-1d2b4f)
[![License: MIT](https://img.shields.io/badge/license-MIT-ffd23f)](LICENSE)

<img src="docs/screenshots/demo.gif" alt="Demo: pasting email headers into SOCkit, opening the suggested Email Header Analyzer, adding findings to the case notebook and sending the case to the Incident Note Builder" width="100%">

<sub>Paste → right tool → + Case → ticket note. All in the browser.</sub>

</div>

---

## Why SOCkit?

A SOC shift is full of small, urgent jobs: unwrap a Safe Links URL, decode an `-EncodedCommand` blob, read a phishing email's headers, look up what a 4625 `0xC000006A` means. The usual answer is a dozen random websites, and many of them log whatever you paste. That might be a customer's email, an internal hostname or a live credential.

SOCkit puts those jobs in one place that **can't** see your data, and joins them into one workflow:

- 🔒 **Paste-safe by design.** Every page ships `Content-Security-Policy: connect-src 'none'`, so the browser itself blocks every network request. It's enforced, not just promised.
- 📋 **Paste anything.** Drop in an alert, raw headers, a `.eml`, a log line, a hash or an obfuscated command. SOCkit recognises it and opens the right tool with the text already filled in.
- 🔗 **Tools that talk to each other.** Every indicator has **Send to** (hunt query, defang, decoder…) and **+ Case**. The case notebook collects findings from every tool and becomes one plain-text ticket note for ServiceNow or Jira, or goes straight into the Incident Note Builder.
- 📒 **Playbooks for the alerts you actually get.** 19 step-by-step runbooks (phishing, ransomware, insider threat, impossible travel, password spray, MFA fatigue, OAuth consent, credential dumping, lateral movement, C2 beaconing, leaked cloud keys and more) with KQL/SPL examples, true-vs-false-positive signs and escalation criteria.
- 🎣 **One verdict for a reported email.** The Phishing Triage Report takes a `.eml` and scores it out of 100 from SPF/DKIM/DMARC, look-alike senders, unwrapped links, risky attachments and pressure language. Every point is explained, and you get IOCs, KQL hunts and purge steps.
- 🌳 **Process trees from raw events.** Paste Sysmon 1, 4688 or EDR JSON and see the parent→child tree, with Office-spawns-shell, web shells, PsExec/WMI, LSASS dumps and masquerading flagged.
- 📡 **PCAPs and beacons without Wireshark.** Open a `.pcap`/`.pcapng` in the browser for DNS, HTTP, TLS SNI + JA3, clear-text logins and scan hints, or score proxy/Zeek/DNS logs for machine-regular C2 callbacks.
- 🔐 **Sign-in attacks at a glance.** Entra ID, Windows 4624/4625 and SSH logs → password spray, brute force, MFA fatigue, impossible travel and legacy auth.
- 🎓 **Practise on fictional alerts.** The SOC Alert Training Lab has 16 short investigations (phishing, identity, endpoint, network, cloud) where you pick the verdict and next steps, then get scored with a full debrief.
- 🖨️ **Case report to PDF.** The case notebook prints a clean incident report: findings by severity, ATT&CK techniques, defanged indicators and notes.
- Σ **Sigma → KQL / SPL / Elastic.** Paste a Sigma rule and get Defender, Sentinel, Splunk and Elastic queries, with honest warnings for fields a backend can't express.
- 🧩 **ATT&CK on every finding.** Encoded PowerShell, password spray, MFA fatigue, double extensions, log clearing and more are tagged with their technique ID, one click from the ATT&CK lookup.
- ✈️ **Works offline.** Install it as an app; a service worker keeps every tool working on an air-gapped jump box.
- 📡 **Feels like an ops room.** A radar sweeps around the CIA triad, a demo alert queue routes fictional alerts to the right tool. Type `night` (or use the footer switch) for a green-phosphor CRT night shift. Motion switches off when your OS asks for reduced motion.
- 🧭 **A workspace, not a list.** A top bar of icon tabs (with a live case-notebook count) and a three-column desk: your shift stats and a daily checklist on the left, the paste box and tool feed in the centre, and new tools, suggestions and shortcuts on the right. Every tool page opens with a header card and a side rail of related tools.
- ⌨️ **Keyboard first.** `Ctrl K` jumps to any tool, `/` searches, `C` opens the case, `Backspace` goes back.
- 🎯 **Built for triage, not general dev work.** LOLBins, Safe Links, DMARC, AADSTS sign-in errors, 4625 codes, LSASS access masks, YARA, ATT&CK: the things that actually show up in an analyst's queue.
- 🎙️ **Voice input.** Speak into the tool search, cheat sheets, flashcards or your interview answers. It uses on-device speech recognition where the browser supports it, and asks before falling back to the browser's online speech service.
- 📚 **Study for the job.** SOC Flashcards (337 spaced-repetition cards: event IDs, logon types, ports, ATT&CK, email auth, IR), SOC Interview Prep (85 questions with key points, model answers, timed practice and mock interviews) and SOC Cheat Sheets (17 searchable, printable one-page references, from Sysmon IDs to SPL ↔ KQL).
- 🕹️ **Practise a real L1 shift.** The full-screen shift simulator has seven levels, from an animated tutorial through easy, intermediate and hard. Fictional alerts drop into a queue on a clock with SLAs, and you investigate each one in a SIEM-style log search (an SPL subset with `stats`, `top`, `timechart`, field sidebar and timeline) before you make the call. Easy levels give four options, free hints and highlighted indicators. Harder levels take those aids away: you fill the full ticket, hints cost points and then disappear, the evidence cards go, and SLAs tighten. Each shift ends with a scored review and a shift handover.
- 🔎 **One click from indicator to reputation.** IPs, domains, URLs, hashes and CVEs get VirusTotal, AbuseIPDB, urlscan, MalwareBazaar and NVD links. They're plain links, so an indicator only leaves your machine when you click one.
- 📨 **Built for the phishing queue.** Open a reported `.eml`, hash its attachments, expose lying links in the HTML, then turn the IOCs into Sentinel, Splunk and Elastic hunt queries.
- 🧭 **Find the tool by what's on your desk.** Pick *an email*, *a file*, *a command*… and SOCkit shows only the tools for it.
- 🧪 **Tested against reference implementations.** 405 unit tests. The CVSS scores match FIRST's published examples, and the certificate parser is checked field by field against Node's own X.509 parser.
- 🪶 **Zero install, zero accounts, zero runtime dependencies.** Static files, plain JavaScript, light and dark themes.

## Screenshots

| L1 shift simulator: queue, SPL-style log search, ticket | Phishing header analysis |
|---|---|
| <img src="docs/screenshots/shift-simulator.jpg" alt="SOC L1 Shift Simulator on a hard level: alert queue, a stats count by EventCode, src_ip search table and the ticket form"> | <img src="docs/screenshots/email-header-analyzer.jpg" alt="Email Header Analyzer flagging SPF and DMARC failures, a Reply-To mismatch and display-name spoofing"> |
| **Dark mode, CIA-triad home** | **Light mode** |
| <img src="docs/screenshots/home-dark.jpg" alt="SOCkit home page in dark mode"> | <img src="docs/screenshots/home-light.jpg" alt="SOCkit home page in light mode"> |

Every tool is one click from anywhere: the **All tools** button on every tool page slides out an index, `/` focuses search and `Ctrl K` opens the command palette.

## The tools

<!-- tables:start -->
### What are you holding?

| You have… | Reach for |
|---|---|
| **An email** | [IOC Extractor](https://najidrasheed.github.io/sockit/tools/ioc-extractor/) · [Email Header Analyzer](https://najidrasheed.github.io/sockit/tools/email-header-analyzer/) · [URL Unwrapper & Analyzer](https://najidrasheed.github.io/sockit/tools/url-unwrapper/) · [Punycode & Homoglyph Checker](https://najidrasheed.github.io/sockit/tools/homoglyph-checker/) · [Look-alike Domain Generator](https://najidrasheed.github.io/sockit/tools/lookalike-domains/) · [SPF, DKIM & DMARC Record Checker](https://najidrasheed.github.io/sockit/tools/spf-dmarc-checker/) · [Hidden Character Detector](https://najidrasheed.github.io/sockit/tools/hidden-character-detector/) · [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) · [Phishing HTML Link Inspector](https://najidrasheed.github.io/sockit/tools/html-link-inspector/) · [EML Attachment Extractor](https://najidrasheed.github.io/sockit/tools/eml-attachment-extractor/) · [Alert Triage Playbooks](https://najidrasheed.github.io/sockit/tools/triage-playbooks/) · [Phishing Triage Report](https://najidrasheed.github.io/sockit/tools/phishing-triage/) · [SOC Alert Training Lab](https://najidrasheed.github.io/sockit/tools/soc-training-lab/) · [SOC L1 Shift Simulator](https://najidrasheed.github.io/sockit/tools/soc-shift-simulator/) |
| **A URL or domain** | [IOC Extractor](https://najidrasheed.github.io/sockit/tools/ioc-extractor/) · [URL Unwrapper & Analyzer](https://najidrasheed.github.io/sockit/tools/url-unwrapper/) · [Punycode & Homoglyph Checker](https://najidrasheed.github.io/sockit/tools/homoglyph-checker/) · [Look-alike Domain Generator](https://najidrasheed.github.io/sockit/tools/lookalike-domains/) · [Defang / Refang](https://najidrasheed.github.io/sockit/tools/defang/) · [Security Headers Checker](https://najidrasheed.github.io/sockit/tools/security-headers/) · [IP Obfuscation Converter](https://najidrasheed.github.io/sockit/tools/ip-obfuscation-converter/) · [DGA Domain Scorer](https://najidrasheed.github.io/sockit/tools/dga-domain-scorer/) · [Certificate Decoder](https://najidrasheed.github.io/sockit/tools/certificate-decoder/) · [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) · [Phishing HTML Link Inspector](https://najidrasheed.github.io/sockit/tools/html-link-inspector/) · [Web Access Log Analyzer](https://najidrasheed.github.io/sockit/tools/web-log-analyzer/) · [C2 Beacon Detector](https://najidrasheed.github.io/sockit/tools/beacon-detector/) · [PCAP Analyzer](https://najidrasheed.github.io/sockit/tools/pcap-analyzer/) · [Phishing Triage Report](https://najidrasheed.github.io/sockit/tools/phishing-triage/) |
| **An IP address** | [IOC Extractor](https://najidrasheed.github.io/sockit/tools/ioc-extractor/) · [Defang / Refang](https://najidrasheed.github.io/sockit/tools/defang/) · [Port Reference](https://najidrasheed.github.io/sockit/tools/port-reference/) · [Subnet & IP Calculator](https://najidrasheed.github.io/sockit/tools/subnet-calculator/) · [IP Obfuscation Converter](https://najidrasheed.github.io/sockit/tools/ip-obfuscation-converter/) · [IOC List Compare](https://najidrasheed.github.io/sockit/tools/list-compare/) · [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) · [Web Access Log Analyzer](https://najidrasheed.github.io/sockit/tools/web-log-analyzer/) · [C2 Beacon Detector](https://najidrasheed.github.io/sockit/tools/beacon-detector/) · [Sign-in Log Analyzer](https://najidrasheed.github.io/sockit/tools/signin-log-analyzer/) · [PCAP Analyzer](https://najidrasheed.github.io/sockit/tools/pcap-analyzer/) · [SOC Cheat Sheets](https://najidrasheed.github.io/sockit/tools/soc-cheat-sheets/) |
| **A file** | [File Inspector](https://najidrasheed.github.io/sockit/tools/file-inspector/) · [Hash Generator](https://najidrasheed.github.io/sockit/tools/hash-generator/) · [XOR Brute-forcer](https://najidrasheed.github.io/sockit/tools/xor-bruteforcer/) · [Certificate Decoder](https://najidrasheed.github.io/sockit/tools/certificate-decoder/) · [Hex Viewer](https://najidrasheed.github.io/sockit/tools/hex-viewer/) · [YARA Rule Builder](https://najidrasheed.github.io/sockit/tools/yara-rule-builder/) · [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) · [EML Attachment Extractor](https://najidrasheed.github.io/sockit/tools/eml-attachment-extractor/) · [PCAP Analyzer](https://najidrasheed.github.io/sockit/tools/pcap-analyzer/) · [Phishing Triage Report](https://najidrasheed.github.io/sockit/tools/phishing-triage/) |
| **A command or script** | [PowerShell Decoder](https://najidrasheed.github.io/sockit/tools/powershell-decoder/) · [Decoder Workbench](https://najidrasheed.github.io/sockit/tools/decoder/) · [Regex Tester](https://najidrasheed.github.io/sockit/tools/regex-tester/) · [LOLBin Command Explainer](https://najidrasheed.github.io/sockit/tools/lolbin-explainer/) · [Hidden Character Detector](https://najidrasheed.github.io/sockit/tools/hidden-character-detector/) · [XOR Brute-forcer](https://najidrasheed.github.io/sockit/tools/xor-bruteforcer/) · [CMD De-obfuscator](https://najidrasheed.github.io/sockit/tools/cmd-deobfuscator/) · [Linux Command Explainer](https://najidrasheed.github.io/sockit/tools/linux-command-explainer/) · [Process Tree Builder](https://najidrasheed.github.io/sockit/tools/process-tree/) · [SOC Alert Training Lab](https://najidrasheed.github.io/sockit/tools/soc-training-lab/) · [SOC L1 Shift Simulator](https://najidrasheed.github.io/sockit/tools/soc-shift-simulator/) · [SOC Cheat Sheets](https://najidrasheed.github.io/sockit/tools/soc-cheat-sheets/) |
| **A log or event** | [IOC Extractor](https://najidrasheed.github.io/sockit/tools/ioc-extractor/) · [Log Event Parser](https://najidrasheed.github.io/sockit/tools/log-parser/) · [Timestamp Converter](https://najidrasheed.github.io/sockit/tools/timestamp-converter/) · [User-Agent Parser](https://najidrasheed.github.io/sockit/tools/user-agent-parser/) · [Regex Tester](https://najidrasheed.github.io/sockit/tools/regex-tester/) · [Windows Event & Code Lookup](https://najidrasheed.github.io/sockit/tools/windows-event-lookup/) · [Port Reference](https://najidrasheed.github.io/sockit/tools/port-reference/) · [LOLBin Command Explainer](https://najidrasheed.github.io/sockit/tools/lolbin-explainer/) · [DGA Domain Scorer](https://najidrasheed.github.io/sockit/tools/dga-domain-scorer/) · [JSON / CSV Converter](https://najidrasheed.github.io/sockit/tools/json-csv-converter/) · [MITRE ATT&CK Lookup](https://najidrasheed.github.io/sockit/tools/mitre-attack-lookup/) · [Windows SID Decoder](https://najidrasheed.github.io/sockit/tools/sid-lookup/) · [UserAccountControl Decoder](https://najidrasheed.github.io/sockit/tools/uac-decoder/) · [Access Mask Decoder](https://najidrasheed.github.io/sockit/tools/access-mask-decoder/) · [Timeline Builder](https://najidrasheed.github.io/sockit/tools/timeline-builder/) · [Entra ID Sign-in Error Lookup](https://najidrasheed.github.io/sockit/tools/entra-signin-errors/) · [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) · [Web Access Log Analyzer](https://najidrasheed.github.io/sockit/tools/web-log-analyzer/) · [Linux Command Explainer](https://najidrasheed.github.io/sockit/tools/linux-command-explainer/) · [Alert Triage Playbooks](https://najidrasheed.github.io/sockit/tools/triage-playbooks/) · [Sigma Rule Converter](https://najidrasheed.github.io/sockit/tools/sigma-converter/) · [C2 Beacon Detector](https://najidrasheed.github.io/sockit/tools/beacon-detector/) · [Sign-in Log Analyzer](https://najidrasheed.github.io/sockit/tools/signin-log-analyzer/) · [Process Tree Builder](https://najidrasheed.github.io/sockit/tools/process-tree/) · [SOC Alert Training Lab](https://najidrasheed.github.io/sockit/tools/soc-training-lab/) · [SOC L1 Shift Simulator](https://najidrasheed.github.io/sockit/tools/soc-shift-simulator/) · [SOC Flashcards](https://najidrasheed.github.io/sockit/tools/soc-flashcards/) · [SOC Cheat Sheets](https://najidrasheed.github.io/sockit/tools/soc-cheat-sheets/) |
| **A token, hash or secret** | [Decoder Workbench](https://najidrasheed.github.io/sockit/tools/decoder/) · [JWT Decoder](https://najidrasheed.github.io/sockit/tools/jwt-decoder/) · [Timestamp Converter](https://najidrasheed.github.io/sockit/tools/timestamp-converter/) · [Hash Generator](https://najidrasheed.github.io/sockit/tools/hash-generator/) · [Password Generator](https://najidrasheed.github.io/sockit/tools/password-generator/) · [PCAP Analyzer](https://najidrasheed.github.io/sockit/tools/pcap-analyzer/) |
| **A report to write** | [IOC Extractor](https://najidrasheed.github.io/sockit/tools/ioc-extractor/) · [Defang / Refang](https://najidrasheed.github.io/sockit/tools/defang/) · [CVSS 3.1 Calculator](https://najidrasheed.github.io/sockit/tools/cvss-calculator/) · [JSON / CSV Converter](https://najidrasheed.github.io/sockit/tools/json-csv-converter/) · [MITRE ATT&CK Lookup](https://najidrasheed.github.io/sockit/tools/mitre-attack-lookup/) · [Incident Note Builder](https://najidrasheed.github.io/sockit/tools/incident-note-builder/) · [Timeline Builder](https://najidrasheed.github.io/sockit/tools/timeline-builder/) · [YARA Rule Builder](https://najidrasheed.github.io/sockit/tools/yara-rule-builder/) · [IOC List Compare](https://najidrasheed.github.io/sockit/tools/list-compare/) · [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) · [Alert Triage Playbooks](https://najidrasheed.github.io/sockit/tools/triage-playbooks/) · [Sigma Rule Converter](https://najidrasheed.github.io/sockit/tools/sigma-converter/) · [SOC Alert Training Lab](https://najidrasheed.github.io/sockit/tools/soc-training-lab/) · [SOC L1 Shift Simulator](https://najidrasheed.github.io/sockit/tools/soc-shift-simulator/) · [SOC Flashcards](https://najidrasheed.github.io/sockit/tools/soc-flashcards/) · [SOC Interview Prep](https://najidrasheed.github.io/sockit/tools/soc-interview-prep/) |

### DIV A · Phishing & triage (16)

Pull indicators out of alerts and emails, unmask links and spot look-alike domains.

| Tool | In → out | What it does |
|---|---|---|
| [IOC Extractor](https://najidrasheed.github.io/sockit/tools/ioc-extractor/) | `Any text → IPs, domains, hashes` | Pull IPs (v4 and v6), domains, URLs, hashes, emails and CVEs out of any text. Defanged input works, defanged output for tickets. |
| [Email Header Analyzer](https://najidrasheed.github.io/sockit/tools/email-header-analyzer/) | `Raw headers → spoofing verdict` | Trace the delivery path, read SPF / DKIM / DMARC, and spot Reply-To and display-name spoofing. |
| [URL Unwrapper & Analyzer](https://najidrasheed.github.io/sockit/tools/url-unwrapper/) | `Wrapped link → real destination` | Decode Microsoft Safe Links and Proofpoint URL Defense links, then flag risky URL traits. |
| [Punycode & Homoglyph Checker](https://najidrasheed.github.io/sockit/tools/homoglyph-checker/) | `xn-- domain → fake letters exposed` | Decode xn-- domains and catch Cyrillic or Greek letters pretending to be Latin, like аpple.com. |
| [Look-alike Domain Generator](https://najidrasheed.github.io/sockit/tools/lookalike-domains/) | `Your domain → typosquat watchlist` | Typos, homoglyphs, TLD swaps and keyword combos of your domain, ready for brand-monitoring watchlists. |
| [Defang / Refang](https://najidrasheed.github.io/sockit/tools/defang/) | `Live IOC ⇄ safe-to-share IOC` | Make URLs, IPs, domains and emails unclickable for reports, or turn them back for your tools. |
| [LOLBin Command Explainer](https://najidrasheed.github.io/sockit/tools/lolbin-explainer/) | `Command line → abused binaries` | Paste a suspicious command line and see which living-off-the-land binaries and switches are being abused, and why. |
| [SPF, DKIM & DMARC Record Checker](https://najidrasheed.github.io/sockit/tools/spf-dmarc-checker/) | `TXT record → email auth verdict` | Paste a TXT record to break down its mechanisms and policy, count SPF DNS lookups and flag weak settings. |
| [Hidden Character Detector](https://najidrasheed.github.io/sockit/tools/hidden-character-detector/) | `Text → invisible characters revealed` | Reveal zero-width, bidi-override, tag and look-alike characters hidden in emails, filenames and prompts. |
| [IP Obfuscation Converter](https://najidrasheed.github.io/sockit/tools/ip-obfuscation-converter/) | `Weird IP → real address` | Decode decimal, hex, octal and short-form IPs used to hide phishing URLs, and show every equivalent form. |
| [DGA Domain Scorer](https://najidrasheed.github.io/sockit/tools/dga-domain-scorer/) | `Domains → randomness score` | Score domains for algorithmically generated randomness by entropy, digits and consonant runs. Bulk input. |
| [Phishing HTML Link Inspector](https://najidrasheed.github.io/sockit/tools/html-link-inspector/) | `Email HTML → real link destinations` | Lists every link in email or page HTML with its real destination and flags lying links and credential forms. |
| [Linux Command Explainer](https://najidrasheed.github.io/sockit/tools/linux-command-explainer/) | `Bash / auditd → what it does` | Explain bash one-liners and auditd EXECVE records part by part, and flag reverse shells, curl \| sh, Base64 payloads and persistence. |
| [Sign-in Log Analyzer](https://najidrasheed.github.io/sockit/tools/signin-log-analyzer/) | `Sign-in log → spray, brute force & MFA fatigue` | Paste or open an Entra ID, Windows 4624/4625, Linux auth.log or generic CSV sign-in log to find password spraying, brute force, MFA fatigue, impossible travel and legacy-auth abuse, with per-user and per-IP tables. |
| [Process Tree Builder](https://najidrasheed.github.io/sockit/tools/process-tree/) | `Process events → parent/child tree` | Paste Sysmon 1, Security 4688, EDR JSON or CSV process events and get a parent→child process tree. Suspicious lineage such as Office spawning shells, web shells, PsExec/WMI execution, LSASS dumps and masquerading is flagged with ATT&CK IDs. |
| [Phishing Triage Report](https://najidrasheed.github.io/sockit/tools/phishing-triage/) | `Reported email → scored phishing verdict` | Drop a reported .eml or paste the raw source for one explainable verdict: SPF/DKIM/DMARC, look-alike senders, unwrapped links, risky attachments and pressure language, with a scored breakdown, IOCs, hunt queries and purge steps. |

### DIV B · Decode & parse (12)

Peel back encoded payloads, tokens, timestamps and raw log events.

| Tool | In → out | What it does |
|---|---|---|
| [PowerShell Decoder](https://najidrasheed.github.io/sockit/tools/powershell-decoder/) | `-enc blob → readable script` | Decode -EncodedCommand, nested FromBase64String and gzip/deflate stages, and flag what the script does. |
| [Log Event Parser](https://najidrasheed.github.io/sockit/tools/log-parser/) | `Raw event → field table` | Paste a JSON, Windows Event XML, CEF or key=value/syslog event and get a clean, searchable field table. |
| [Decoder Workbench](https://najidrasheed.github.io/sockit/tools/decoder/) | `Encoded text → step-by-step decode` | Chain Base64, hex, URL, HTML entity, char code and ROT13 steps. Suggests the next step for you. |
| [JWT Decoder](https://najidrasheed.github.io/sockit/tools/jwt-decoder/) | `Token → claims and red flags` | Read a token's header and claims, check expiry, and catch alg:none and other red flags. |
| [Timestamp Converter](https://najidrasheed.github.io/sockit/tools/timestamp-converter/) | `Any timestamp → UTC date` | Unix, milliseconds, Windows FILETIME / LDAP, Chrome/WebKit and Cocoa times, all at once. |
| [User-Agent Parser](https://najidrasheed.github.io/sockit/tools/user-agent-parser/) | `User-Agent → browser, OS, bots` | Browser, OS and device from a User-Agent, and flags scanners, scripts and PowerShell clients. |
| [Regex Tester](https://najidrasheed.github.io/sockit/tools/regex-tester/) | `Pattern + text → live matches` | Test patterns for SIEM searches and parsers with live highlighting and capture groups. |
| [XOR Brute-forcer](https://najidrasheed.github.io/sockit/tools/xor-bruteforcer/) | `XOR'd bytes → recovered key` | Try every single-byte XOR key, or apply your own key, and rank results by readable output and known markers. |
| [JSON / CSV Converter](https://najidrasheed.github.io/sockit/tools/json-csv-converter/) | `JSON ⇄ CSV` | Flatten JSON or NDJSON log exports to CSV for spreadsheets, or turn CSV back into JSON. |
| [Web Access Log Analyzer](https://najidrasheed.github.io/sockit/tools/web-log-analyzer/) | `Access log → attacks & top talkers` | Paste Apache, Nginx or IIS access logs to flag SQLi, XSS, traversal and web shell hits, scanners, brute force and error bursts. |
| [CMD De-obfuscator](https://najidrasheed.github.io/sockit/tools/cmd-deobfuscator/) | `Obfuscated cmd → clean command` | Undo cmd.exe carets, quote splitting, set-variable and %var:~x,y% substring tricks, then flag what the clean command does. |
| [C2 Beacon Detector](https://najidrasheed.github.io/sockit/tools/beacon-detector/) | `Connection logs → regular C2 callbacks` | Find machine-regular callbacks in proxy, firewall, DNS or Zeek logs. Scores each source → destination pair on interval regularity, jitter and data size, and explains the score. |

### DIV C · Reference & network (10)

Event IDs, ports, subnets and CVSS scores, without leaving the console.

| Tool | In → out | What it does |
|---|---|---|
| [Windows Event & Code Lookup](https://najidrasheed.github.io/sockit/tools/windows-event-lookup/) | `Event ID → meaning & next step` | 670 Windows event IDs across Security, Sysmon, Defender, RDP, Task Scheduler, WinRM and more, plus logon types and failure codes. |
| [Port Reference](https://najidrasheed.github.io/sockit/tools/port-reference/) | `Port number → service & risk` | What runs on a port and why it matters: RDP, SMB, WinRM, Cobalt Strike defaults and more. |
| [CVSS 3.1 Calculator](https://najidrasheed.github.io/sockit/tools/cvss-calculator/) | `Metrics → severity score` | Score a vulnerability from its metrics or vector string, with FIRST-exact rounding. |
| [Subnet & IP Calculator](https://najidrasheed.github.io/sockit/tools/subnet-calculator/) | `CIDR → range & IP type` | Network, broadcast and host range for a CIDR, and whether an IP is private, public or reserved. |
| [MITRE ATT&CK Lookup](https://najidrasheed.github.io/sockit/tools/mitre-attack-lookup/) | `Technique → tactic & detection` | Find common ATT&CK techniques by ID, name or keyword, with tactics and what to look for in your logs. |
| [Windows SID Decoder](https://najidrasheed.github.io/sockit/tools/sid-lookup/) | `SID → account or group` | Name well-known SIDs and RIDs (Domain Admins, krbtgt, SYSTEM) and convert hex objectSid values. |
| [UserAccountControl Decoder](https://najidrasheed.github.io/sockit/tools/uac-decoder/) | `UAC number → account flags` | Decode AD userAccountControl values and flag risky bits like no pre-auth and unconstrained delegation. |
| [Access Mask Decoder](https://najidrasheed.github.io/sockit/tools/access-mask-decoder/) | `Access mask → rights granted` | Decode file and process access masks from events 4656/4663 and Sysmon 10, including LSASS dumping masks. |
| [Entra ID Sign-in Error Lookup](https://najidrasheed.github.io/sockit/tools/entra-signin-errors/) | `AADSTS code → meaning & verdict` | Explain AADSTS sign-in error codes, flag ones that mean the password was right, and spot spray or MFA fatigue. |
| [SOC Cheat Sheets](https://najidrasheed.github.io/sockit/tools/soc-cheat-sheets/) | `Topic → printable quick reference` | Searchable, printable quick references: Windows and Sysmon event IDs, logon types, Kerberos codes, Linux log locations, common ports, HTTP status codes, SPL vs KQL, NIST incident response and a triage checklist. |

### DIV D · Files, web & secrets (8)

Inspect suspicious files, grade web headers, hash and generate secrets.

| Tool | In → out | What it does |
|---|---|---|
| [File Inspector](https://najidrasheed.github.io/sockit/tools/file-inspector/) | `Suspicious file → true type` | True file type from magic bytes, fake extensions, PE details, entropy and embedded strings and IOCs. |
| [Security Headers Checker](https://najidrasheed.github.io/sockit/tools/security-headers/) | `Response headers → A–F grade` | Paste HTTP response headers and get a grade for HSTS, CSP, clickjacking, cookies and version leaks. |
| [Hash Generator](https://najidrasheed.github.io/sockit/tools/hash-generator/) | `Text or file → MD5 / SHA hashes` | MD5, SHA-1, SHA-256 and SHA-512 of text or any file, ready for VirusTotal-style lookups. |
| [Password Generator](https://najidrasheed.github.io/sockit/tools/password-generator/) | `One click → strong password` | Strong random passwords from your browser's secure random generator, with entropy shown. |
| [Certificate Decoder](https://najidrasheed.github.io/sockit/tools/certificate-decoder/) | `PEM cert → issuer, expiry, flags` | Read a PEM certificate: subject, issuer, validity, SANs, key size and fingerprints, with weak-setting flags. |
| [Hex Viewer](https://najidrasheed.github.io/sockit/tools/hex-viewer/) | `Any file → hex dump` | A classic offset / hex / ASCII dump of any file or text, with byte search and jump-to-offset. |
| [EML Attachment Extractor](https://najidrasheed.github.io/sockit/tools/eml-attachment-extractor/) | `.eml → attachments, hashes, risks` | Opens a reported .eml: decoded headers, MIME tree, attachment hashes and risk flags, and link checks on HTML bodies. |
| [PCAP Analyzer](https://najidrasheed.github.io/sockit/tools/pcap-analyzer/) | `Packet capture → conversations, DNS, TLS & creds` | Open a .pcap or .pcapng in your browser and get conversations, top talkers, DNS, HTTP, TLS SNI with JA3, clear-text logins, beaconing and port-scan hints, plus the IOCs. |

### DIV E · Response & reporting (11)

Turn findings into tickets, timelines, detection rules and clean IOC lists.

| Tool | In → out | What it does |
|---|---|---|
| [Incident Note Builder](https://najidrasheed.github.io/sockit/tools/incident-note-builder/) | `Findings → ticket note` | Fill in the facts and get a clean, consistent ticket note with defanged IOCs, ready to paste. |
| [Timeline Builder](https://najidrasheed.github.io/sockit/tools/timeline-builder/) | `Mixed logs → sorted UTC timeline` | Paste log lines in any timestamp format and get one sorted, UTC-normalised timeline you can export. |
| [YARA Rule Builder](https://najidrasheed.github.io/sockit/tools/yara-rule-builder/) | `Strings → YARA rule` | Turn strings and byte patterns from an investigation into a valid, escaped YARA rule. |
| [IOC List Compare](https://najidrasheed.github.io/sockit/tools/list-compare/) | `Two IOC lists → differences` | Compare two indicator lists: what is only in A, only in B, or in both. Refangs and de-duplicates first. |
| [Hunt Query Generator](https://najidrasheed.github.io/sockit/tools/hunt-query-generator/) | `IOCs → SIEM hunt queries` | Turn pasted IOCs into ready-to-run Sentinel/Defender KQL, Splunk SPL and Elastic hunting queries. |
| [Alert Triage Playbooks](https://najidrasheed.github.io/sockit/tools/triage-playbooks/) | `Alert type → step-by-step runbook` | Interactive runbooks for 19 alerts juniors see most, from phishing and ransomware to insider threat and leaked cloud keys: checklists, KQL/SPL queries, true vs false positive signs and when to escalate. |
| [Sigma Rule Converter](https://najidrasheed.github.io/sockit/tools/sigma-converter/) | `Sigma YAML → KQL / SPL / Elastic` | Convert a Sigma detection rule into Microsoft Defender XDR / Sentinel KQL, Splunk SPL and Elastic queries, with ATT&CK tags and warnings for anything that does not convert exactly. |
| [SOC Alert Training Lab](https://najidrasheed.github.io/sockit/tools/soc-training-lab/) | `Fictional alert → verdict practice` | Work 16 short, fictional alerts (phishing, identity, endpoint, network, cloud): read the evidence, choose a verdict and next steps, then get scored with explanations and a full debrief. |
| [SOC L1 Shift Simulator](https://najidrasheed.github.io/sockit/tools/soc-shift-simulator/) | `Live alert queue → shift review` | Run a simulated L1 shift: fictional alerts arrive on a clock with SLAs. Investigate the evidence, classify, close or escalate, write ticket notes, then get a scored review and a shift handover. |
| [SOC Flashcards](https://najidrasheed.github.io/sockit/tools/soc-flashcards/) | `Study deck → spaced repetition` | Spaced-repetition flashcards for SOC L1 knowledge: Windows event IDs, ports, logon types, ATT&CK tactics, email authentication, malware types, incident response phases and more. Progress stays in your browser. |
| [SOC Interview Prep](https://najidrasheed.github.io/sockit/tools/soc-interview-prep/) | `Interview question → model answer` | Practise SOC analyst interview questions: fundamentals, networking, Windows, Linux, phishing, incident scenarios and behavioural questions, each with the key points a strong answer covers. Self-rate and drill the weak ones. |
<!-- tables:end -->

## 🔒 Privacy is enforced, not promised

- **No server.** SOCkit is static files on GitHub Pages. Every tool is JavaScript running in your tab.
- **The browser blocks uploads.** Each page's CSP sets `connect-src 'none'`, so `fetch`, XHR, WebSockets and beacons all fail. Even a bug couldn't send what you paste. No inline scripts are allowed either (`script-src 'self'`).
- **Nothing to track you.** No cookies, analytics, ads or third-party scripts and fonts, and `referrer: no-referrer` on every page.
- **Reputation links are opt-in.** The VirusTotal / AbuseIPDB / urlscan chips are ordinary links that open in a new tab. Nothing is sent unless you click one, and then only that one indicator.
- **Hardly anything stored.** Your light/dark choice lives in `localStorage`. *Send to* and the case notebook use `sessionStorage`: it belongs to that one tab and is wiped when you close it. Nothing else you paste is stored.
- **Offline cache is SOCkit's own files only.** The service worker caches the site's pages and scripts so it works offline; it never sees what you type.

Don't take my word for it: open DevTools → Network while you use any tool.

## 🚀 Run it locally

You need Node.js 18+, and only for building and testing. The site itself has no dependencies.

```bash
git clone https://github.com/NajidRasheed/sockit.git
cd sockit
npm test                          # 405 unit tests for every tool's logic
node build.mjs                    # writes the site to dist/
python -m http.server -d dist     # open http://localhost:8000
```

ES modules don't load from `file://`, so serve the `dist/` folder rather than double-clicking `index.html`. Pushing to `main` runs the tests and deploys to GitHub Pages (`.github/workflows/deploy.yml`).

## 🧱 How it's built

```text
assets/js/tools.js   the registry: one entry per tool (name, division, one-liner, finder tags)
assets/js/lib/       pure tool logic, no DOM, unit-tested in Node
assets/js/pages/     one small UI script per tool
assets/css/site.css  one stylesheet, light and dark themes
src/                 page template, tool page bodies, icons, About and Privacy pages
tests/               node:test suites
build.mjs            dependency-free static site generator
```

- **One source of truth.** The home page, side index, finder, search, related tools, sitemap, page titles and the tables in this README are all generated from `tools.js`.
- **Logic is separate from UI**, so every parser and decoder is tested without a browser.
- **Accessible.** Labelled controls, keyboard search (`/`, arrows, Enter), live regions for results, a skip link and reduced-motion support.

## 🤝 Add a tool

1. Add an entry to `assets/js/tools.js`: slug, name, division, a one-line `job` ("input → output") and `finds` tags.
2. Write the logic in `assets/js/lib/<name>.js`, with tests in `tests/`.
3. Add the page body `src/tools/<slug>.html`, the UI script `assets/js/pages/<slug>.js` and an icon in `src/icons.mjs`.
4. Run `npm test && node build.mjs`, and `node scripts/readme-tables.mjs` to refresh the README tables.

Tool ideas and bug reports are welcome as [issues](https://github.com/NajidRasheed/sockit/issues). If SOCkit saves you time on shift, a ⭐ helps other analysts find it.

## Related

[**DetectLab**](https://github.com/NajidRasheed/detectlab): a detection-as-code toolkit with tested Sigma rules, incident correlation and Splunk SPL.

## License

[MIT](LICENSE) © Najid Rasheed

> SOCkit helps with analysis. It doesn't replace your organisation's processes, sandboxes or threat intelligence, so confirm findings before acting on them.
