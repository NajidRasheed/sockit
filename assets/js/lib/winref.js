// Windows event IDs, logon types and failure codes a SOC analyst looks up every day.
// Each entry: { kind, code, source, name, detail, check, attack? }
// The core list is below; the larger per-log packs live in ./winev/*.js.
import securityAccounts from "./winev/security-accounts.js";
import securitySystem from "./winev/security-system.js";
import sysmonDefender from "./winev/sysmon-defender.js";
import channels from "./winev/channels.js";

const ev = (code, source, name, detail, check = "") => ({ kind: "Event ID", code: String(code), source, name, detail, check });
const code = (kind, value, name, detail, check = "") => ({ kind, code: value, source: "", name, detail, check });

export const ENTRIES = [
  // ---- Security log: logons and accounts
  ev(4624, "Security", "Successful logon", "An account logged on. LogonType says how (interactive, network, RDP…).", "LogonType, IpAddress, WorkstationName, AuthenticationPackageName. Type 10 from a public IP is a red flag."),
  ev(4625, "Security", "Failed logon", "A logon attempt failed. Status/SubStatus say why.", "Many from one IP = brute force; one IP against many users = password spray. Look up the SubStatus code."),
  ev(4634, "Security", "Logoff", "A logon session ended.", "Pair with 4624 by TargetLogonId to get session length."),
  ev(4647, "Security", "User-initiated logoff", "The user logged off interactively.", ""),
  ev(4648, "Security", "Logon with explicit credentials", "A process used different credentials (RunAs, net use /user).", "Common in lateral movement. Check the process and target server."),
  ev(4672, "Security", "Special privileges assigned to new logon", "An admin-equivalent logon (SeDebugPrivilege etc.).", "Follows 4624 for privileged accounts. Unexpected accounts here deserve a look."),
  ev(4720, "Security", "User account created", "A new user account was created.", "Who created it (SubjectUserName)? Is there a change ticket? Was it added to a privileged group next?"),
  ev(4722, "Security", "User account enabled", "A disabled account was enabled.", "Re-enabled dormant accounts are a persistence trick."),
  ev(4723, "Security", "Password change attempt", "A user tried to change their own password.", ""),
  ev(4724, "Security", "Password reset attempt", "An account's password was reset by someone else.", "Who reset it? Helpdesk or an attacker taking over an account?"),
  ev(4725, "Security", "User account disabled", "An account was disabled.", ""),
  ev(4726, "Security", "User account deleted", "An account was deleted.", "Attackers delete accounts they created to cover tracks."),
  ev(4728, "Security", "Member added to global security group", "A member was added to a domain global group (e.g. Domain Admins).", "Domain Admins / Enterprise Admins additions are critical."),
  ev(4732, "Security", "Member added to local security group", "A member was added to a local or domain-local group (e.g. Administrators, SID S-1-5-32-544).", "Check MemberName and TargetSid. Approved change?"),
  ev(4756, "Security", "Member added to universal security group", "A member was added to a universal group.", ""),
  ev(4738, "Security", "User account changed", "Account attributes changed (e.g. password never expires, UAC flags).", "Watch for DONT_REQ_PREAUTH (AS-REP roasting) and PASSWD_NOTREQD."),
  ev(4740, "Security", "Account locked out", "An account hit the lockout threshold.", "CallerComputerName shows where the bad attempts came from."),
  ev(4767, "Security", "Account unlocked", "A locked account was unlocked.", ""),
  ev(4768, "Security", "Kerberos TGT requested", "A Kerberos authentication ticket (TGT) was requested (domain controller).", "Result code 0x6 = unknown user, 0x18 = bad password. PreAuthType 0 = AS-REP roastable."),
  ev(4769, "Security", "Kerberos service ticket requested", "A service ticket (TGS) was requested.", "TicketEncryptionType 0x17 (RC4) for many SPNs from one user = Kerberoasting."),
  ev(4771, "Security", "Kerberos pre-authentication failed", "Kerberos pre-auth failed (domain controller).", "Failure code 0x18 = wrong password. Many = spray against Kerberos."),
  ev(4776, "Security", "NTLM credential validation", "A domain controller validated NTLM credentials.", "Error 0xC000006A = bad password, 0xC0000064 = unknown user."),
  ev(4778, "Security", "Session reconnected", "An RDP/console session was reconnected.", "ClientAddress shows where from."),
  ev(4779, "Security", "Session disconnected", "An RDP/console session was disconnected.", ""),
  // ---- Security log: system and objects
  ev(4688, "Security", "Process created", "A new process started (needs Audit Process Creation; command line needs a separate policy).", "NewProcessName, CommandLine, ParentProcessName. Office spawning cmd/powershell is suspicious."),
  ev(4689, "Security", "Process exited", "A process ended.", ""),
  ev(4697, "Security", "Service installed", "A service was installed (Security log).", "ServiceFileName from Temp/AppData or with cmd /c is suspicious. See also System 7045."),
  ev(4698, "Security", "Scheduled task created", "A scheduled task was registered. TaskContent holds the XML.", "Read the <Command> and <Arguments>. Shells, scripts and user-writable paths are red flags."),
  ev(4699, "Security", "Scheduled task deleted", "A scheduled task was deleted.", "Deletion right after execution can be cleanup."),
  ev(4700, "Security", "Scheduled task enabled", "", ""),
  ev(4702, "Security", "Scheduled task updated", "A scheduled task was changed.", "An attacker can hijack an existing task by changing its action."),
  ev(4719, "Security", "Audit policy changed", "System audit policy was changed.", "Disabling auditing is defence evasion."),
  ev(4657, "Security", "Registry value modified", "A registry value changed (needs SACL auditing).", "Run keys, services, IFEO and LSA settings are persistence spots."),
  ev(4663, "Security", "Object access attempt", "An object (file, key) was accessed (needs SACL auditing).", ""),
  ev(5140, "Security", "Network share accessed", "A network share was accessed.", "Access to ADMIN$ / C$ from workstations suggests lateral movement."),
  ev(5145, "Security", "Network share object checked", "Detailed file share access.", "PsExec drops into ADMIN$; look for .exe writes."),
  ev(5156, "Security", "Windows Filtering Platform allowed connection", "A network connection was allowed by WFP.", "Noisy, but useful for process-to-IP mapping."),
  ev(1102, "Security", "Audit log cleared", "The Security log was cleared.", "Rarely legitimate. Who cleared it? Check forwarded copies in the SIEM."),
  // ---- System log
  ev(7045, "System", "Service installed", "A new service was installed.", "ImagePath with cmd.exe /c, powershell, or a random name = PsExec-style execution or persistence."),
  ev(7036, "System", "Service state changed", "A service started or stopped.", "Security services stopping is a red flag."),
  ev(7040, "System", "Service start type changed", "", "Defender or EDR set to Disabled is defence evasion."),
  ev(104, "System", "Event log cleared", "A log other than Security was cleared.", "Treat like 1102."),
  ev(6005, "System", "Event log service started", "Logged at boot.", "Useful to find reboots."),
  ev(6006, "System", "Event log service stopped", "Logged at clean shutdown.", ""),
  // ---- PowerShell and Defender
  ev(4103, "PowerShell/Operational", "Module logging", "Pipeline execution details (module logging).", ""),
  ev(4104, "PowerShell/Operational", "Script block logged", "The actual script text that ran, after de-obfuscation layers.", "The best PowerShell evidence. Search for IEX, DownloadString, FromBase64String."),
  ev(400, "Windows PowerShell", "Engine started", "A PowerShell host started. HostApplication shows the command line.", "Version 2 engine starts can mean a downgrade attack to dodge logging."),
  ev(1116, "Defender/Operational", "Malware detected", "Microsoft Defender detected malware.", "Check the action taken (1117) and the file path."),
  ev(1117, "Defender/Operational", "Malware action taken", "Defender acted on malware (quarantine, remove).", ""),
  ev(5001, "Defender/Operational", "Real-time protection disabled", "", "Who disabled it, and what ran right after?"),
  ev(5007, "Defender/Operational", "Defender configuration changed", "", "New exclusions are a common attacker step."),
  // ---- Sysmon
  ev(1, "Sysmon", "Process creation", "Full command line, hashes, parent process.", "The core event for hunting. Check parent-child pairs."),
  ev(3, "Sysmon", "Network connection", "A process made a TCP/UDP connection.", "Unexpected processes (rundll32, regsvr32) talking to the internet."),
  ev(5, "Sysmon", "Process terminated", "", ""),
  ev(6, "Sysmon", "Driver loaded", "", "Unsigned or vulnerable drivers (BYOVD)."),
  ev(7, "Sysmon", "Image loaded", "A DLL was loaded.", "DLL side-loading from user-writable folders."),
  ev(8, "Sysmon", "CreateRemoteThread", "A process created a thread in another process.", "Classic process injection."),
  ev(10, "Sysmon", "Process access", "A process opened another process.", "TargetImage lsass.exe with GrantedAccess 0x1010/0x1410/0x1fffff = credential dumping."),
  ev(11, "Sysmon", "File created", "", "Executables or scripts dropped in Temp, Public, Startup."),
  ev(12, "Sysmon", "Registry object created/deleted", "", ""),
  ev(13, "Sysmon", "Registry value set", "", "Run keys and services for persistence."),
  ev(15, "Sysmon", "File stream created", "Alternate data stream, incl. Zone.Identifier (Mark of the Web).", "Shows where a downloaded file came from (HostUrl)."),
  ev(22, "Sysmon", "DNS query", "A process made a DNS query.", "Which process resolved the suspicious domain."),
  ev(23, "Sysmon", "File deleted (archived)", "", ""),
  ev(25, "Sysmon", "Process tampering", "Process hollowing or herpaderping detected.", ""),
  // ---- Logon types
  code("Logon type", "2", "Interactive", "Keyboard logon at the console.", ""),
  code("Logon type", "3", "Network", "Access to a share or service over the network (SMB, WinRM). Most common type.", ""),
  code("Logon type", "4", "Batch", "Scheduled task.", ""),
  code("Logon type", "5", "Service", "A service started under the account.", ""),
  code("Logon type", "7", "Unlock", "Workstation unlock.", ""),
  code("Logon type", "8", "NetworkCleartext", "Network logon with a clear-text password (IIS basic auth, some PowerShell).", "Credentials crossed the network in clear text."),
  code("Logon type", "9", "NewCredentials", "RunAs /netonly. Local identity stays, new credentials for the network.", "Used by some lateral movement tools (e.g. pass-the-hash with mimikatz)."),
  code("Logon type", "10", "RemoteInteractive", "Remote Desktop (RDP).", "Check IpAddress. Public IPs should never appear."),
  code("Logon type", "11", "CachedInteractive", "Logon with cached domain credentials (no DC reachable).", ""),
  // ---- 4625 / 4776 status codes
  code("Failure code", "0xC0000064", "User does not exist", "The username is unknown.", "Many of these = username enumeration or a spray with a bad list."),
  code("Failure code", "0xC000006A", "Wrong password", "The username exists but the password is wrong.", "Many for one account = brute force."),
  code("Failure code", "0xC000006D", "Bad username or authentication information", "Generic failure; SubStatus has the detail.", ""),
  code("Failure code", "0xC000006E", "Account restriction", "e.g. blank passwords not allowed.", ""),
  code("Failure code", "0xC000006F", "Outside allowed logon hours", "", ""),
  code("Failure code", "0xC0000070", "Workstation restriction", "Not allowed to log on from this computer.", ""),
  code("Failure code", "0xC0000071", "Password expired", "", ""),
  code("Failure code", "0xC0000072", "Account disabled", "", "Attempts against disabled accounts can mean old credentials in use, or an attacker with a stale list."),
  code("Failure code", "0xC0000193", "Account expired", "", ""),
  code("Failure code", "0xC0000224", "Password must change at next logon", "", ""),
  code("Failure code", "0xC0000234", "Account locked out", "", ""),
  code("Failure code", "0xC000015B", "Logon type not granted", "The user lacks the right for this logon type (e.g. RDP).", ""),
  code("Failure code", "0xC0000133", "Clock skew too great", "Time difference between client and DC.", ""),
  code("Failure code", "0xC0000413", "Authentication firewall", "Selective authentication blocked the logon.", ""),
  // ---- Kerberos
  code("Kerberos code", "0x6", "Client not found (KDC_ERR_C_PRINCIPAL_UNKNOWN)", "Unknown username.", "Username enumeration."),
  code("Kerberos code", "0x12", "Client credentials revoked", "Account disabled, expired or locked.", ""),
  code("Kerberos code", "0x17", "Password expired", "", ""),
  code("Kerberos code", "0x18", "Pre-authentication failed", "Wrong password.", "Many = password guessing against Kerberos."),
  code("Kerberos code", "0x25", "Clock skew too great", "", ""),
  code("Kerberos encryption", "0x17", "RC4-HMAC", "Ticket encrypted with RC4 (NTLM hash).", "RC4 service tickets in an AES environment = likely Kerberoasting."),
  code("Kerberos encryption", "0x12", "AES256-CTS-HMAC-SHA1-96", "Modern default.", ""),
  code("Kerberos encryption", "0x11", "AES128-CTS-HMAC-SHA1-96", "", ""),
];

// Merge the packs; the core list wins when a pack repeats a source + code.
{
  const seen = new Set(ENTRIES.map((e) => `${e.kind}|${e.source}|${e.code}`));
  for (const [id, source, name, detail = "", check = "", attack] of [...securityAccounts, ...securitySystem, ...sysmonDefender, ...channels]) {
    const e = ev(id, source, name, detail, check);
    const key = `${e.kind}|${e.source}|${e.code}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (attack) e.attack = attack;
    ENTRIES.push(e);
  }
}

/** Logs that have event IDs, for the page's log filter, most-used first. */
export const SOURCES = [...new Set(ENTRIES.filter((e) => e.kind === "Event ID").map((e) => e.source))];

// ATT&CK techniques an entry most often points to, keyed by "source|code" (or "kind|code" for reference codes).
const ATTACK = {
  "Security|4625": "T1110",
  "Security|4720": "T1136",
  "Security|4728": "T1098",
  "Security|4732": "T1098",
  "Security|4756": "T1098",
  "Security|4769": "T1558.003",
  "Security|4771": "T1110",
  "Security|4697": "T1543.003",
  "Security|4698": "T1053.005",
  "Security|4702": "T1053.005",
  "Security|4719": "T1562.002",
  "Security|5140": "T1021.002",
  "Security|5145": "T1021.002",
  "Security|1102": "T1070.001",
  "System|7045": "T1543.003",
  "System|104": "T1070.001",
  "PowerShell/Operational|4104": "T1059.001",
  "Windows PowerShell|400": "T1059.001",
  "Defender/Operational|5001": "T1562.001",
  "Defender/Operational|5007": "T1562.001",
  "Sysmon|8": "T1055",
  "Sysmon|10": "T1003.001",
  "Kerberos code|0x18": "T1110",
  "Kerberos encryption|0x17": "T1558.003",
};
for (const e of ENTRIES) {
  const id = ATTACK[`${e.source || e.kind}|${e.code}`];
  if (id) e.attack = id;
}

// Words people type around an ID that say nothing about which event they mean.
const FILLER = new Set(["event", "events", "id", "ids", "eventid", "code", "codes", "windows", "log", "logs"]);

/**
 * Case-insensitive search over code, name, detail, source, check and ATT&CK id.
 * Each word must match somewhere ("1100 shutdown", "event 4625", "rdp logon");
 * entries whose code equals one of the words come first.
 */
export function searchEntries(query, kind = "", source = "") {
  const words = String(query).toLowerCase().split(/[\s,]+/).filter(Boolean);
  const terms = words.filter((w) => !FILLER.has(w));
  const wanted = terms.length ? terms : words;
  const exact = (e) => Number(wanted.includes(e.code.toLowerCase()));
  return ENTRIES.filter((e) => {
    if (kind && e.kind !== kind) return false;
    if (source && e.source !== source) return false;
    if (!wanted.length) return true;
    const text = [e.code, e.name, e.detail, e.source, e.check, e.attack ?? ""].join(" ").toLowerCase();
    return wanted.every((w) => w === e.code.toLowerCase() || text.includes(w));
  }).sort((a, b) => exact(b) - exact(a));
}
