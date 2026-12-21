// Living-off-the-land binary (LOLBin) command-line explainer. Pure logic, no DOM.

import { extractIocs } from "./ioc.js";

const B = (name) => `\\b${name}(?:\\.exe)?\\b`;

// Each rule: binary label, regex tested against one (caret-stripped) command line, severity, title,
// plain-English explanation and an ATT&CK technique where the mapping is well established.
const RULES = [
  // certutil
  { bin: "certutil", re: new RegExp(`${B("certutil")}.*?[-/]urlcache\\b.*`, "i"), severity: "high", title: "certutil downloads a file", explain: "certutil -urlcache -f fetches a remote file and writes it to disk. Legitimate admins almost never do this; it is a classic malware download cradle.", attack: "T1105" },
  { bin: "certutil", re: new RegExp(`${B("certutil")}.*?[-/]decode(?:hex)?\\b.*`, "i"), severity: "high", title: "certutil decodes a file", explain: "certutil -decode turns Base64 (or hex) text back into a binary. Attackers smuggle payloads as text, then rebuild the executable on the host.", attack: "T1140" },
  { bin: "certutil", re: new RegExp(`${B("certutil")}.*?[-/]encode(?:hex)?\\b.*`, "i"), severity: "medium", title: "certutil encodes a file", explain: "certutil -encode converts a file to Base64 text, which can be used to stage data for exfiltration or hide it from content filters." },
  // mshta
  { bin: "mshta", re: new RegExp(`${B("mshta")}.*?(?:https?|ftp)://\\S+`, "i"), severity: "high", title: "mshta runs a remote HTA", explain: "mshta executes HTML Application (HTA) script fetched straight from a URL, running VBScript/JScript outside the browser sandbox.", attack: "T1218.005" },
  { bin: "mshta", re: new RegExp(`${B("mshta")}.*?\\b(?:javascript|vbscript):.*`, "i"), severity: "high", title: "mshta runs inline script", explain: "mshta with a javascript: or vbscript: argument executes script code given directly on the command line, with no file on disk.", attack: "T1218.005" },
  { bin: "mshta", re: new RegExp(`${B("mshta")}.*?\\S+\\.hta\\b`, "i"), severity: "medium", title: "mshta runs an HTA file", explain: "HTA files run script with full user privileges. Check where the .hta came from (email attachment, download, temp folder).", attack: "T1218.005" },
  // rundll32
  { bin: "rundll32", re: new RegExp(`${B("rundll32")}.*?\\bjavascript:.*`, "i"), severity: "high", title: "rundll32 runs JavaScript", explain: "rundll32 abusing mshtml (RunHTMLApplication) with a javascript: argument executes script, often to download and run a second stage.", attack: "T1218.011" },
  { bin: "rundll32", re: new RegExp(`${B("rundll32")}.*?comsvcs(?:\\.dll)?\\W+#?\\s*(?:MiniDump|24)\\b.*`, "i"), severity: "high", title: "rundll32 comsvcs.dll MiniDump (credential dumping)", explain: "Calling MiniDump in comsvcs.dll writes a memory dump of a process, almost always LSASS, so passwords and hashes can be extracted offline.", attack: "T1003.001" },
  { bin: "rundll32", re: new RegExp(`${B("rundll32")}\\s+"?[^,"\\s]*?(?:\\\\AppData\\\\|\\\\Temp\\\\|\\\\Users\\\\Public\\\\|\\\\ProgramData\\\\|%temp%|%appdata%|%localappdata%|%public%|%programdata%)[^,\\s"]*`, "i"), severity: "high", title: "rundll32 loads a DLL from a user-writable folder", explain: "Legitimate DLLs live in Program Files or System32. A DLL launched from AppData, Temp, Public or ProgramData is a common way to run a malware loader.", attack: "T1218.011" },
  { bin: "rundll32", re: new RegExp(`${B("rundll32")}\\s+\\S+`, "i"), severity: "low", title: "rundll32 executes a DLL export", explain: "rundll32 runs an exported function from a DLL. Common in normal Windows activity; check the DLL path, its signature and the parent process.", attack: "T1218.011", fallback: true },
  // regsvr32
  { bin: "regsvr32", re: new RegExp(`${B("regsvr32")}.*?(?:/i:\\s*\\S*(?:https?|ftp)://\\S+|scrobj\\.dll).*`, "i"), severity: "high", title: "regsvr32 \"Squiblydoo\" remote scriptlet", explain: "regsvr32 /i:<URL> scrobj.dll downloads and runs a COM scriptlet (.sct). It bypasses application allow-listing and leaves nothing registered.", attack: "T1218.010" },
  { bin: "regsvr32", re: new RegExp(`${B("regsvr32")}(?=.*\\s/s\\b)(?=.*\\s/[nu]\\b).*`, "i"), severity: "medium", title: "regsvr32 silent /s with /n or /u", explain: "/s suppresses dialogs, /n skips DllRegisterServer and /u calls the unregister path. Together with /i they let regsvr32 run arbitrary DLL or scriptlet code quietly.", attack: "T1218.010" },
  // bitsadmin
  { bin: "bitsadmin", re: new RegExp(`${B("bitsadmin")}.*?/(?:transfer|addfile|setnotifycmdline)\\b.*`, "i"), severity: "high", title: "bitsadmin transfer job", explain: "BITS jobs download files in the background and can run a command when done. They survive reboots and blend in with Windows Update traffic.", attack: "T1197" },
  // wmic
  { bin: "wmic", re: new RegExp(`${B("wmic")}.*?\\bshadowcopy\\s+delete\\b.*`, "i"), severity: "high", title: "wmic deletes shadow copies", explain: "Deleting Volume Shadow Copies removes local restore points. This is a near-certain ransomware precursor.", attack: "T1490" },
  { bin: "wmic", re: new RegExp(`${B("wmic")}.*?\\bprocess\\s+call\\s+create\\b.*`, "i"), severity: "high", title: "wmic starts a process", explain: "wmic process call create spawns a process through WMI, so the parent becomes WmiPrvSE.exe and breaks simple parent-child detections.", attack: "T1047" },
  { bin: "wmic", re: new RegExp(`${B("wmic")}.*?/node:\\s*\\S+`, "i"), severity: "medium", title: "wmic targets a remote host", explain: "/node: runs the WMI command on another machine: a common lateral-movement and remote-discovery technique.", attack: "T1047" },
  // PowerShell
  { bin: "powershell", re: /\s[-/\u2013\u2014](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)\s+["']?[A-Za-z0-9+/=]{8,}/i, severity: "high", title: "PowerShell encoded command", explain: "-EncodedCommand (any prefix such as -e, -en, -enc, -ec) runs Base64-encoded UTF-16LE script, hiding the real command from casual review and simple logging.", attack: "T1027", ps: true, encoded: true },
  { bin: "powershell", re: /\s[-/\u2013\u2014]w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?)?\s+(?:h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?|1)\b/i, severity: "medium", title: "PowerShell hidden window", explain: "-WindowStyle Hidden (-w hidden) stops the user from seeing the console window.", attack: "T1564.003", ps: true },
  { bin: "powershell", re: /\s[-/\u2013\u2014](?:ep|ex(?:e(?:c(?:u(?:t(?:i(?:o(?:n(?:p(?:o(?:l(?:i(?:c(?:y)?)?)?)?)?)?)?)?)?)?)?)?)?)\s+(?:bypass|unrestricted)\b/i, severity: "medium", title: "PowerShell execution policy bypass", explain: "-ExecutionPolicy Bypass skips script-signing rules for this session. Not a security boundary, but rarely needed by legitimate interactive users.", ps: true },
  { bin: "powershell", re: /\s[-/\u2013\u2014]nop(?:rofile)?\b/i, severity: "low", title: "PowerShell -NoProfile", explain: "-NoProfile skips the user's profile scripts. Common in both admin scripts and malware launchers; meaningful when combined with other flags.", ps: true },
  { bin: "powershell", re: /\s[-/\u2013\u2014]noni(?:nteractive)?\b/i, severity: "low", title: "PowerShell -NonInteractive", explain: "-NonInteractive means nobody is expected to type anything: typical of automated or malicious launches.", ps: true },
  { bin: "powershell", re: /\b(?:iex|invoke-expression)\b.*/i, severity: "high", title: "Invoke-Expression (IEX)", explain: "IEX executes a string as code. Combined with a download it runs remote script entirely in memory (a \"download cradle\").", attack: "T1059.001", ps: true },
  { bin: "powershell", re: /\.download(?:string|file|data)\s*\(.*/i, severity: "high", title: "WebClient download", explain: "System.Net.WebClient DownloadString/DownloadFile/DownloadData pulls content from the internet, the most common PowerShell download cradle.", attack: "T1105", ps: true },
  { bin: "powershell", re: /\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)\b.*/i, severity: "medium", title: "PowerShell web request", explain: "Fetches content over HTTP(S). Check the URL and what is done with the response (saved, executed, piped to IEX).", attack: "T1105", ps: true },
  { bin: "powershell", re: /frombase64string\s*\(.*/i, severity: "medium", title: "Base64 decoding in PowerShell", explain: "[Convert]::FromBase64String rebuilds hidden bytes, often a payload, shellcode or a second-stage script.", attack: "T1140", ps: true },
  // cmd
  { bin: "cmd", re: new RegExp(`${B("cmd")}\\s+/[ck]\\b.*?(?:&&|\\|\\||&|\\|).*`, "i"), severity: "medium", title: "cmd /c command chain", explain: "Several commands are chained in one cmd /c call. Malware launchers do this to download, run and clean up in a single process creation event.", attack: "T1059.003" },
  { bin: "cmd", re: new RegExp(`${B("cmd")}\\s+/[ck]\\b.*`, "i"), severity: "low", title: "cmd /c runs a command", explain: "cmd /c runs the command that follows and exits. Look at what is being run and by which parent process.", attack: "T1059.003", fallback: true },
  // persistence
  { bin: "schtasks", re: new RegExp(`${B("schtasks")}.*?/create\\b.*`, "i"), severity: "medium", title: "Scheduled task created", explain: "schtasks /create gives a program persistence or delayed execution. Check the /tr action, the trigger (/sc) and the account (/ru SYSTEM is a red flag).", attack: "T1053.005" },
  { bin: "reg", re: new RegExp(`${B("reg")}\\s+add\\s+.*?\\\\CurrentVersion\\\\Run(?:Once)?\\b.*`, "i"), severity: "high", title: "Run key persistence", explain: "A value under ...\\CurrentVersion\\Run or RunOnce starts the program at every logon.", attack: "T1547.001" },
  { bin: "reg", re: new RegExp(`${B("reg")}\\s+save\\s+hklm\\\\(?:sam|system|security)\\b.*`, "i"), severity: "high", title: "Registry hive saved (credential theft)", explain: "Saving the SAM, SYSTEM or SECURITY hive lets an attacker extract local password hashes and secrets offline.", attack: "T1003.002" },
  { bin: "sc", re: new RegExp(`${B("sc")}\\s+(?:\\\\\\\\\\S+\\s+)?(?:create|config)\\b.*?binpath\\s*=.*`, "i"), severity: "medium", title: "Service created or changed", explain: "sc create/config with binPath= installs or repoints a Windows service, giving SYSTEM-level persistence or remote execution.", attack: "T1543.003" },
  // recovery inhibition and anti-forensics
  { bin: "vssadmin", re: new RegExp(`${B("vssadmin")}.*?\\b(?:delete\\s+shadows|resize\\s+shadowstorage)\\b.*`, "i"), severity: "high", title: "Shadow copies deleted", explain: "Removing shadow copies prevents file recovery. Seen right before ransomware encryption.", attack: "T1490" },
  { bin: "wbadmin", re: new RegExp(`${B("wbadmin")}.*?\\bdelete\\s+(?:catalog|systemstatebackup|backup)\\b.*`, "i"), severity: "high", title: "Windows backup catalog deleted", explain: "Deleting the backup catalog stops Windows Server Backup restores. A ransomware playbook step.", attack: "T1490" },
  { bin: "bcdedit", re: new RegExp(`${B("bcdedit")}.*?\\b(?:recoveryenabled\\s+no|bootstatuspolicy\\s+ignoreallfailures)\\b.*`, "i"), severity: "high", title: "Boot recovery disabled", explain: "Turning off Windows Recovery stops the victim from booting into repair mode. A ransomware playbook step.", attack: "T1490" },
  { bin: "wevtutil", re: new RegExp(`${B("wevtutil")}\\s+(?:cl|clear-log)\\b.*`, "i"), severity: "high", title: "Event log cleared", explain: "wevtutil cl wipes an event log. Attackers do this to destroy evidence; it also generates Security event 1102 / System event 104.", attack: "T1070.001" },
  { bin: "netsh", re: new RegExp(`${B("netsh")}.*?(?:advfirewall\\s+set\\s+.*?\\bstate\\s+off|firewall\\s+set\\s+opmode\\s+(?:mode=)?disable)\\b.*`, "i"), severity: "high", title: "Windows Firewall disabled", explain: "Turning the firewall off opens the host to inbound connections and C2 traffic.", attack: "T1562.004" },
  { bin: "attrib", re: new RegExp(`${B("attrib")}.*?\\+h\\b.*`, "i"), severity: "low", title: "File hidden with attrib +h", explain: "Sets the hidden attribute so the file disappears from a default Explorer view.", attack: "T1564.001" },
  // accounts
  { bin: "net", re: new RegExp(`${B("net1?")}\\s+user\\s+\\S+.*?/add\\b.*`, "i"), severity: "high", title: "Local user account created", explain: "net user <name> <password> /add creates an account the attacker controls, for persistence or re-entry.", attack: "T1136.001" },
  { bin: "net", re: new RegExp(`${B("net1?")}\\s+localgroup\\s+"?administrators"?\\s+.*?/add\\b.*`, "i"), severity: "high", title: "Account added to local Administrators", explain: "Granting admin rights to an account is privilege escalation and persistence in one step.", attack: "T1098" },
  // proxy execution
  { bin: "msiexec", re: new RegExp(`${B("msiexec")}.*?/(?:i|package)\\s*["']?(?:https?|ftp)://\\S+.*`, "i"), severity: "high", title: "msiexec installs a remote MSI", explain: "msiexec can install a package straight from a URL. Malicious MSIs run custom actions as the installing user or SYSTEM.", attack: "T1218.007" },
  { bin: "installutil", re: new RegExp(`${B("installutil")}.*`, "i"), severity: "medium", title: "InstallUtil proxy execution", explain: "InstallUtil runs installer classes inside a .NET assembly. Attackers use it to run code through a Microsoft-signed binary and dodge allow-listing.", attack: "T1218.004" },
  { bin: "msbuild", re: new RegExp(`${B("msbuild")}.*`, "i"), severity: "medium", title: "MSBuild inline task execution", explain: "MSBuild compiles and runs inline C# tasks from a project file. Outside developer machines it usually means code execution through a trusted binary.", attack: "T1127.001" },
  { bin: "odbcconf", re: new RegExp(`${B("odbcconf")}.*`, "i"), severity: "medium", title: "odbcconf proxy execution", explain: "odbcconf /a {REGSVR ...} or a response file can load an arbitrary DLL through a signed Windows binary.", attack: "T1218.008" },
  { bin: "mavinject", re: new RegExp(`${B("mavinject")}.*`, "i"), severity: "high", title: "mavinject DLL injection", explain: "mavinject <PID> /INJECTRUNNING <dll> injects a DLL into a running process using a Microsoft-signed tool.", attack: "T1218.013" },
  { bin: "forfiles", re: new RegExp(`${B("forfiles")}.*?/c\\b.*`, "i"), severity: "medium", title: "forfiles indirect command execution", explain: "forfiles /c runs a command for matched files. It can launch programs without cmd.exe as the direct parent.", attack: "T1202" },
  { bin: "certreq", re: new RegExp(`${B("certreq")}.*?-post\\b.*`, "i"), severity: "high", title: "certreq sends or fetches data over HTTP", explain: "certreq -Post sends a file to a URL and saves the response, so it can upload data or download a payload.", attack: "T1105" },
  // scripts
  { bin: "wscript/cscript", re: /\b[cw]script(?:\.exe)?\b.*?\S+\.(?:js|jse)\b.*/i, severity: "medium", title: "Windows Script Host runs JScript", explain: "A .js/.jse file run by wscript or cscript is plain JScript with full user rights. A frequent phishing attachment payload.", attack: "T1059.007" },
  { bin: "wscript/cscript", re: /\b[cw]script(?:\.exe)?\b.*?\S+\.(?:vbs|vbe)\b.*/i, severity: "medium", title: "Windows Script Host runs VBScript", explain: "A .vbs/.vbe file run by wscript or cscript executes VBScript with full user rights. .vbe is encoded to hide its source.", attack: "T1059.005" },
  // downloads
  { bin: "curl/wget", re: /\b(?:curl|wget)(?:\.exe)?\b.*?\s(?:-o|-O|--output|--output-document)(?:\s|=).*/, severity: "medium", title: "File downloaded with curl/wget", explain: "curl and wget ship with Windows 10+ and many servers. Saving a remote file to disk is a common staging step.", attack: "T1105" },
  // discovery
  { bin: "nltest", re: new RegExp(`${B("nltest")}.*?/(?:domain_trusts|all_trusts|trusted_domains)\\b.*`, "i"), severity: "medium", title: "Domain trust discovery", explain: "nltest /domain_trusts maps Active Directory trust relationships. Ransomware operators run it early to plan lateral movement.", attack: "T1482" },
  { bin: "nltest", re: new RegExp(`${B("nltest")}.*?/dclist\\b.*`, "i"), severity: "low", title: "Domain controller discovery", explain: "nltest /dclist lists domain controllers.", attack: "T1018" },
  { bin: "whoami", re: new RegExp(`${B("whoami")}.*?/(?:all|priv|groups)\\b.*`, "i"), severity: "low", title: "User and privilege discovery", explain: "whoami /all, /priv or /groups shows the current account's groups and privileges. Normal for admins; a typical first command after initial access.", attack: "T1033" },
  // credential access
  { bin: "ntdsutil", re: new RegExp(`${B("ntdsutil")}.*?\\bifm\\b.*`, "i"), severity: "high", title: "ntdsutil IFM copy of NTDS.dit", explain: "Install From Media creates a copy of the Active Directory database, which holds the password hashes of every domain account.", attack: "T1003.003" },
  { bin: "procdump", re: /\bprocdump(?:64)?(?:\.exe)?\b.*?-ma\b.*?\blsass\b.*/i, severity: "high", title: "LSASS memory dump with procdump", explain: "A full memory dump of lsass.exe contains credentials that tools like Mimikatz can read offline.", attack: "T1003.001" },
  { bin: "esentutl", re: new RegExp(`${B("esentutl")}.*?\\bntds(?:\\.dit)?\\b.*`, "i"), severity: "high", title: "esentutl copies NTDS.dit", explain: "esentutl /y with /vss can copy the locked Active Directory database for offline hash extraction.", attack: "T1003.003" },
  { bin: "esentutl", re: new RegExp(`${B("esentutl")}.*?/y\\b.*`, "i"), severity: "medium", title: "esentutl file copy", explain: "esentutl /y copies files, including locked ones with /vss. Attackers use it to grab browser databases, registry hives or to stage tools." },
];

const KNOWN_BINS = [...new Set(RULES.map((r) => r.bin))];
const PS_RE = /\b(?:powershell|pwsh)(?:_ise)?(?:\.exe)?\b/i;
const WRITABLE_RE = /[^\s"'|&<>,]*(?:\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\|%temp%|%tmp%|%appdata%|%localappdata%|%public%|%programdata%)[^\s"'|&<>,]*/gi;
const EXEC_EXT = /\.(?:exe|dll|ps1|bat|cmd|vbs|vbe|js|jse|hta|scr|msi|sct|wsf|lnk|cpl)\b/i;

/** Try to decode a PowerShell -EncodedCommand payload (Base64 of UTF-16LE). Returns null on failure. */
export function decodeEncodedCommand(b64) {
  try {
    const bin = atob(b64.replace(/[^A-Za-z0-9+/=]/g, ""));
    if (bin.length < 2) return null;
    let s = "";
    for (let i = 0; i + 1 < bin.length; i += 2) s += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
    return /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(s) ? s : null;
  } catch {
    return null;
  }
}

function binaryOf(rule, line) {
  if (rule.ps) {
    const m = line.match(PS_RE);
    return m ? m[0].replace(/\.exe$/i, "").toLowerCase() : "powershell";
  }
  return rule.bin;
}

/** Explain one command line. Returns { line, findings: [{severity, binary, match, title, explanation, attack}], encoded }. */
export function explainLine(raw) {
  const line = String(raw).trim();
  const carets = (line.match(/\^/g) || []).length;
  const text = line.replace(/\^/g, "");
  const findings = [];
  const seenBins = new Set();
  const isPs = PS_RE.test(text);
  let encoded = null;
  for (const rule of RULES) {
    if (rule.ps && !isPs && !/\b(?:iex|invoke-expression|frombase64string|downloadstring|downloadfile|invoke-webrequest)\b/i.test(text)) continue;
    if (rule.fallback && seenBins.has(rule.bin)) continue;
    if (rule.encoded && !isPs) continue;
    const m = text.match(rule.re);
    if (!m) continue;
    seenBins.add(rule.bin);
    const f = { severity: rule.severity, binary: binaryOf(rule, text), match: m[0].trim(), title: rule.title, explanation: rule.explain, attack: rule.attack ?? null };
    if (rule.encoded) {
      const payload = m[0].trim().split(/\s+/).pop().replace(/^["']/, "");
      encoded = { payload, decoded: decodeEncodedCommand(payload) };
      f.match = m[0].trim();
    }
    findings.push(f);
  }
  if (carets >= 2) findings.push({ severity: "medium", binary: "cmd", match: line, title: "Caret obfuscation", explanation: `${carets} caret (^) characters break up keywords so simple string matching misses them; cmd.exe strips them before running. Findings above were matched on the de-obfuscated text.`, attack: "T1027" });
  for (const m of text.matchAll(WRITABLE_RE)) {
    const exec = EXEC_EXT.test(m[0]);
    findings.push({ severity: exec ? "medium" : "low", binary: "path", match: m[0], title: exec ? "Executable content in a user-writable folder" : "User-writable folder referenced", explanation: "AppData, Temp, Users\\Public and ProgramData are writable without admin rights, so malware stages and runs its files there. Legitimate software normally runs from Program Files or System32.", attack: null });
  }
  const iocs = extractIocs(text);
  for (const url of iocs.url) findings.push({ severity: "medium", binary: "network", match: url, title: "URL in command line", explanation: "A command that reaches out to a URL. Check the reputation of the host and whether the file it serves is still live.", attack: null });
  const inUrl = (ip) => iocs.url.some((u) => u.includes(ip));
  for (const ip of iocs.ipv4) if (!inUrl(ip)) findings.push({ severity: "low", binary: "network", match: ip, title: "IP address in command line", explanation: "A raw IP address, often used for C2 or remote targets (wmic /node:, UNC paths). Check it against threat intel and your asset inventory.", attack: null });
  return { line, findings, encoded };
}

/** Explain every non-empty line. Returns { lines, findings (flattened), counts, encodedPresent }. */
export function explainCommands(text) {
  const lines = String(text).split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map(explainLine);
  const findings = lines.flatMap((l) => l.findings);
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return { lines, findings, counts, encodedPresent: lines.some((l) => l.encoded) };
}

export { KNOWN_BINS };
