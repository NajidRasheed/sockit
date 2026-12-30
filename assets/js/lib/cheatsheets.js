// SOC Cheat Sheets: data + pure search / Markdown export. No DOM here, so tests can import it directly.
// Section shapes: { title, columns, rows } | { title, items } | { title, code }.
// Sample addresses only: 192.0.2.x / 198.51.100.x / 203.0.113.x; domains *.example.

/** IOC regex snippets (source strings). The regex sheet and the unit tests both use these. */
export const IOC_REGEX = {
  ipv4: { pattern: String.raw`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`, flags: "" },
  ipv4Defanged: { pattern: String.raw`\b\d{1,3}(?:\[\.\]\d{1,3}){3}\b`, flags: "" },
  domain: { pattern: String.raw`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`, flags: "i" },
  url: { pattern: String.raw`\bh(?:tt|xx)ps?://[^\s"'<>]+`, flags: "i" },
  email: { pattern: String.raw`\b[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}\b`, flags: "i" },
  md5: { pattern: String.raw`\b[a-f0-9]{32}\b`, flags: "i" },
  sha1: { pattern: String.raw`\b[a-f0-9]{40}\b`, flags: "i" },
  sha256: { pattern: String.raw`\b[a-f0-9]{64}\b`, flags: "i" },
  base64: { pattern: String.raw`(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])`, flags: "" },
  cve: { pattern: String.raw`\bCVE-\d{4}-\d{4,7}\b`, flags: "i" },
};

const re = (k) => `/${IOC_REGEX[k].pattern}/${IOC_REGEX[k].flags}`;

export const SHEETS = [
  {
    id: "windows-security-events",
    title: "Windows Security event IDs",
    blurb: "The Security-log events an L1 analyst sees most, and why each one matters.",
    color: "sky",
    link: "windows-event-lookup",
    sections: [
      {
        title: "Logon & authentication",
        columns: ["ID", "Event", "Why you care"],
        rows: [
          ["4624", "An account was successfully logged on", "Baseline of who logged in where; check Logon Type, source IP and workstation"],
          ["4625", "An account failed to log on", "Brute force / password spraying; read Status + Sub Status for the reason"],
          ["4634", "An account was logged off", "Session end; pair with 4624 by Logon ID to get session length"],
          ["4647", "User initiated logoff", "Interactive logoff (types 2/10); 4634 may follow"],
          ["4648", "Logon attempted using explicit credentials", "runas / alternate creds; common in lateral movement and credential misuse"],
          ["4672", "Special privileges assigned to new logon", "Admin-equivalent logon; watch for unexpected accounts"],
          ["4740", "A user account was locked out", "Spraying or a stale saved password; Caller Computer shows the source"],
          ["4767", "A user account was unlocked", "Who unlocked it and when"],
          ["4778", "A session was reconnected to a Window Station", "RDP / fast-user-switch reconnect, includes client name and IP"],
          ["4779", "A session was disconnected from a Window Station", "RDP disconnect"],
        ],
      },
      {
        title: "Kerberos & NTLM (domain controllers)",
        columns: ["ID", "Event", "Why you care"],
        rows: [
          ["4768", "A Kerberos authentication ticket (TGT) was requested", "Domain logon start; failures carry a Kerberos result code; no pre-auth = AS-REP roasting risk"],
          ["4769", "A Kerberos service ticket was requested", "Kerberoasting shows as many requests with RC4 (0x17) encryption"],
          ["4771", "Kerberos pre-authentication failed", "Wrong password over Kerberos (code 0x18); spraying shows here, not 4625, on DCs"],
          ["4776", "The computer attempted to validate the credentials for an account", "NTLM validation; error code 0xC000006A = bad password"],
        ],
      },
      {
        title: "Accounts & groups",
        columns: ["ID", "Event", "Why you care"],
        rows: [
          ["4720", "A user account was created", "Persistence via new account; was it a ticketed change?"],
          ["4722", "A user account was enabled", "Dormant account brought back"],
          ["4723", "An attempt was made to change an account's password", "User changing own password"],
          ["4724", "An attempt was made to reset an account's password", "Someone reset another account's password: takeover path"],
          ["4725", "A user account was disabled", "Containment action, or sabotage"],
          ["4726", "A user account was deleted", "Cover tracks / impact"],
          ["4728", "A member was added to a security-enabled global group", "e.g. Domain Admins additions: high priority"],
          ["4732", "A member was added to a security-enabled local group", "e.g. local Administrators additions"],
          ["4738", "A user account was changed", "Attribute changes (e.g. password never expires, SPN tricks)"],
          ["4756", "A member was added to a security-enabled universal group", "e.g. Enterprise Admins additions"],
          ["4798", "A user's local group membership was enumerated", "Discovery; noisy, judge by the calling process"],
          ["4799", "A security-enabled local group membership was enumerated", "Discovery of local Administrators etc."],
        ],
      },
      {
        title: "Processes, services & tasks",
        columns: ["ID", "Event", "Why you care"],
        rows: [
          ["4688", "A new process has been created", "Process execution; command line only if the policy to include it is on"],
          ["4689", "A process has exited", "Process lifetime"],
          ["4697", "A service was installed in the system", "Persistence / remote execution tools (PsExec-style) in the Security log"],
          ["4698", "A scheduled task was created", "Persistence; read the task XML for the action"],
          ["4699", "A scheduled task was deleted", "Clean-up after execution"],
          ["4700", "A scheduled task was enabled", "Re-activated persistence"],
          ["4702", "A scheduled task was updated", "Hijacked existing task"],
        ],
      },
      {
        title: "Objects, shares & policy",
        columns: ["ID", "Event", "Why you care"],
        rows: [
          ["4656", "A handle to an object was requested", "Object access attempt (needs SACL auditing)"],
          ["4663", "An attempt was made to access an object", "File / registry access, e.g. mass reads before exfiltration"],
          ["4670", "Permissions on an object were changed", "ACL tampering"],
          ["4719", "System audit policy was changed", "Defence evasion: auditing turned off"],
          ["5140", "A network share object was accessed", "SMB share access (ADMIN$, C$ = admin activity or lateral movement)"],
          ["5145", "A network share object was checked to see whether client can be granted desired access", "Detailed per-file share access; very noisy"],
          ["5156", "The Windows Filtering Platform has permitted a connection", "Firewall-allowed connections with process name"],
        ],
      },
      {
        title: "Log integrity & other logs",
        columns: ["ID", "Event", "Why you care"],
        rows: [
          ["1102", "The audit log was cleared (Security)", "Almost always worth an escalation outside of a known change"],
          ["1100", "The event logging service has shut down", "Logging stopped; check for tampering"],
          ["4616", "The system time was changed", "Timestamp manipulation"],
          ["4608", "Windows is starting up", "Reboot marker in the timeline"],
          ["7045", "A service was installed in the system (System log)", "Same idea as 4697; classic PsExec / remote-exec artefact"],
          ["7036", "Service entered running/stopped state (System log)", "Security tools being stopped"],
          ["4104", "PowerShell script block logging (PowerShell/Operational)", "Decoded script content, even for encoded commands"],
          ["4103", "PowerShell module logging (PowerShell/Operational)", "Pipeline / cmdlet execution details"],
        ],
      },
    ],
  },
  {
    id: "logon-types",
    title: "Windows logon types",
    blurb: "The Logon Type field in 4624 / 4625 / 4634 tells you how someone logged on.",
    color: "sky",
    link: "windows-event-lookup",
    sections: [
      {
        title: "Logon Type values",
        columns: ["Type", "Name", "Typical cause", "Triage note"],
        rows: [
          ["0", "System", "Only used by the SYSTEM account at boot", "Rarely relevant"],
          ["2", "Interactive", "Keyboard at the console, or runas", "Physical/console access; unusual on servers"],
          ["3", "Network", "SMB share, mapped drive, many remote tools", "Most common; type 3 with NTLM from odd hosts can mean lateral movement"],
          ["4", "Batch", "Scheduled tasks", "New task accounts = check persistence"],
          ["5", "Service", "Service started under an account", "Failures often = changed service password"],
          ["7", "Unlock", "Workstation unlocked", "Normal user activity"],
          ["8", "NetworkCleartext", "Credentials sent in clear (IIS basic auth, some scripts)", "Credential exposure risk"],
          ["9", "NewCredentials", "runas /netonly, some pass-the-hash tooling", "Local identity unchanged, new creds used for network; suspicious on workstations"],
          ["10", "RemoteInteractive", "RDP / Terminal Services / Remote Assistance", "Check source IP: external or unexpected RDP is a priority"],
          ["11", "CachedInteractive", "Logon with cached domain creds (DC unreachable)", "Laptops off-network"],
          ["12", "CachedRemoteInteractive", "RDP using cached credentials", "Same as 10, internal use"],
          ["13", "CachedUnlock", "Unlock with cached credentials", "Laptops off-network"],
        ],
      },
      {
        title: "Quick reads",
        items: [
          "Many 4625 type 3 from one IP against many accounts = password spraying.",
          "4625 type 10 from an internet IP = RDP brute force; is RDP exposed?",
          "4624 type 3 + 4672 + 7045 on the same host within seconds = remote service execution.",
          "4624 type 9 with seclogo logon process is a known pass-the-hash pattern.",
          "Logon Type 3 is also produced by normal file servers and DCs: judge by source and account.",
        ],
      },
    ],
  },
  {
    id: "ntstatus-kerberos",
    title: "Logon failure & Kerberos codes",
    blurb: "Decode 4625 Status / Sub Status, 4776 error codes and 4768 / 4771 Kerberos result codes.",
    color: "sky",
    link: "windows-event-lookup",
    sections: [
      {
        title: "NTSTATUS (4625 Status / Sub Status, 4776)",
        columns: ["Code", "Meaning", "Read it as"],
        rows: [
          ["0xC0000064", "User name does not exist", "Guessing usernames / spraying with a list"],
          ["0xC000006A", "User name correct, password wrong", "Bad password for a real account"],
          ["0xC000006D", "Bad user name or authentication information", "Generic Status; read Sub Status for detail"],
          ["0xC000006E", "Account restriction", "Policy blocked the logon"],
          ["0xC000006F", "Logon outside allowed hours", "Time-of-day restriction"],
          ["0xC0000070", "Unauthorised workstation", "Account limited to certain computers"],
          ["0xC0000071", "Password expired", "Often stale service or saved credentials"],
          ["0xC0000072", "Account disabled", "Attempts on disabled accounts deserve a look"],
          ["0xC0000133", "Clocks out of sync (DC vs client)", "Time issue, not an attack"],
          ["0xC000015B", "Logon type not granted", "User lacks the right for that logon type (e.g. RDP)"],
          ["0xC0000193", "Account expired", "Old contractor account in use?"],
          ["0xC0000224", "Must change password at next logon", "Expected after a reset"],
          ["0xC0000234", "Account locked out", "Lockout already in effect; find the source"],
          ["0xC0000413", "Authentication firewall: machine not allowed", "Selective authentication blocked it"],
        ],
      },
      {
        title: "Kerberos result codes (4768, 4769, 4771)",
        columns: ["Code", "Name", "Meaning"],
        rows: [
          ["0x6", "KDC_ERR_C_PRINCIPAL_UNKNOWN", "Client (username) not found"],
          ["0x7", "KDC_ERR_S_PRINCIPAL_UNKNOWN", "Service principal not found"],
          ["0xE", "KDC_ERR_ETYPE_NOSUPP", "Encryption type not supported"],
          ["0x12", "KDC_ERR_CLIENT_REVOKED", "Account disabled, expired or locked out"],
          ["0x17", "KDC_ERR_KEY_EXPIRED", "Password has expired"],
          ["0x18", "KDC_ERR_PREAUTH_FAILED", "Wrong password (the Kerberos 'bad password')"],
          ["0x19", "KDC_ERR_PREAUTH_REQUIRED", "Pre-auth needed: normal first step of a logon"],
          ["0x1F", "KRB_AP_ERR_BAD_INTEGRITY", "Integrity check on decrypted field failed"],
          ["0x20", "KRB_AP_ERR_TKT_EXPIRED", "Ticket expired"],
          ["0x25", "KRB_AP_ERR_SKEW", "Clock skew too great"],
        ],
      },
      {
        title: "Ticket encryption types (4768 / 4769)",
        columns: ["Value", "Type", "Note"],
        rows: [
          ["0x11", "AES128-CTS-HMAC-SHA1-96", "Normal in modern domains"],
          ["0x12", "AES256-CTS-HMAC-SHA1-96", "Normal in modern domains"],
          ["0x17", "RC4-HMAC", "Bursts of 4769 with RC4 for many SPNs = Kerberoasting"],
          ["0x18", "RC4-HMAC-EXP", "Legacy, should not appear"],
        ],
      },
    ],
  },
  {
    id: "sysmon-events",
    title: "Sysmon event IDs",
    blurb: "Microsoft-Windows-Sysmon/Operational: what each event records.",
    color: "sky",
    link: "windows-event-lookup",
    sections: [
      {
        title: "Event IDs",
        columns: ["ID", "Event", "Use it for"],
        rows: [
          ["1", "Process creation", "Command line, hashes, parent process: the workhorse"],
          ["2", "A process changed a file creation time", "Timestomping"],
          ["3", "Network connection", "Which process talked to which IP/port"],
          ["4", "Sysmon service state changed", "Sysmon stopped/started"],
          ["5", "Process terminated", "Process lifetime"],
          ["6", "Driver loaded", "Malicious / vulnerable drivers"],
          ["7", "Image loaded", "DLL loads, side-loading (noisy, usually filtered)"],
          ["8", "CreateRemoteThread", "Process injection"],
          ["9", "RawAccessRead", "Raw disk reads (e.g. copying locked files like NTDS.dit)"],
          ["10", "ProcessAccess", "Handles to LSASS = credential dumping"],
          ["11", "FileCreate", "Dropped files, payloads in temp / startup paths"],
          ["12", "RegistryEvent (object create and delete)", "Registry key persistence"],
          ["13", "RegistryEvent (value set)", "Run keys and other value changes"],
          ["14", "RegistryEvent (key and value rename)", "Registry tampering"],
          ["15", "FileCreateStreamHash", "Alternate data streams, Mark-of-the-Web (Zone.Identifier)"],
          ["16", "Sysmon config state changed", "Config tampering"],
          ["17", "Pipe created", "Named pipes used by C2 frameworks"],
          ["18", "Pipe connected", "Named pipe connections"],
          ["19", "WmiEventFilter activity detected", "WMI persistence (filter)"],
          ["20", "WmiEventConsumer activity detected", "WMI persistence (consumer)"],
          ["21", "WmiEventConsumerToFilter activity detected", "WMI persistence (binding)"],
          ["22", "DNSEvent (DNS query)", "Which process resolved which domain"],
          ["23", "FileDelete (archived)", "Deleted files saved to the archive folder"],
          ["24", "ClipboardChange", "Clipboard contents (if enabled)"],
          ["25", "ProcessTampering", "Process hollowing / herpaderping"],
          ["26", "FileDeleteDetected", "File deletions logged without archiving"],
          ["27", "FileBlockExecutable", "Blocked creation of executables"],
          ["28", "FileBlockShredding", "Blocked file shredding"],
          ["29", "FileExecutableDetected", "New executable file detected"],
          ["255", "Error", "Sysmon internal error"],
        ],
      },
      {
        title: "Fields to pivot on",
        items: [
          "ProcessGuid / ParentProcessGuid: unique per process, links events 1, 3, 11, 22 together.",
          "Image, CommandLine, ParentImage, ParentCommandLine, User, IntegrityLevel.",
          "Hashes (MD5/SHA256/IMPHASH): look them up in your threat intel.",
          "Event 10 with TargetImage lsass.exe and GrantedAccess like 0x1010 / 0x1410 deserves a look.",
        ],
      },
    ],
  },
  {
    id: "process-red-flags",
    title: "PowerShell & process red flags",
    blurb: "Command-line patterns and parent/child pairs worth a second look. Patterns only: no working payloads.",
    color: "coral",
    link: "lolbin-explainer",
    sections: [
      {
        title: "PowerShell switches & patterns",
        columns: ["Pattern", "Why it is suspicious"],
        rows: [
          ["-EncodedCommand / -enc / -e followed by Base64", "Hides the real command; decode it (UTF-16LE Base64)"],
          ["-NoProfile / -nop", "Skips profile scripts; common in scripted attacks"],
          ["-WindowStyle Hidden / -w hidden", "Hides the window from the user"],
          ["-ExecutionPolicy Bypass / -ep bypass", "Ignores script policy"],
          ["-NonInteractive / -noni", "No prompts: run by a script, not a person"],
          ["Net.WebClient + DownloadString / DownloadFile", "Download cradle: fetch content from the web"],
          ["Invoke-WebRequest / iwr / curl alias / Start-BitsTransfer", "Downloads; check the URL and where the file lands"],
          ["Invoke-Expression / IEX piped from a download", "Runs fetched text as code in memory (fileless)"],
          ["[Convert]::FromBase64String, -bxor, char arrays, string reversal", "Obfuscation layers"],
          ["Reflection.Assembly Load of bytes", "Loading a .NET assembly in memory"],
          ["Set-MpPreference -DisableRealtimeMonitoring / exclusion paths", "Turning off or blinding Defender"],
          ["Backticks, odd casing, string concatenation in cmdlet names", "Signature evasion (e.g. I`nv`oke)"],
        ],
      },
      {
        title: "Suspicious parent → child",
        columns: ["Parent", "Child", "Story"],
        rows: [
          ["winword.exe / excel.exe / powerpnt.exe", "powershell.exe, cmd.exe, wscript.exe, mshta.exe", "Malicious macro or document exploit"],
          ["outlook.exe", "wscript.exe, cscript.exe, mshta.exe", "User opened a script attachment"],
          ["explorer.exe", "mshta.exe / powershell.exe with a URL", "Fake CAPTCHA 'paste into Run' (ClickFix-style) lure"],
          ["w3wp.exe / httpd / tomcat", "cmd.exe, powershell.exe, whoami.exe", "Web shell on the server"],
          ["wmiprvse.exe", "powershell.exe, cmd.exe", "Remote WMI execution"],
          ["services.exe", "cmd.exe /c … or random-named exe", "Service-based remote execution (PsExec-style)"],
          ["sqlservr.exe", "cmd.exe", "xp_cmdshell abuse"],
          ["any", "lsass.exe child processes", "Should never happen"],
        ],
      },
      {
        title: "LOLBins: what they get abused for",
        columns: ["Binary", "What it abuses"],
        rows: [
          ["certutil.exe", "-urlcache to download files, -decode to unpack Base64"],
          ["mshta.exe", "Runs HTA / script content, including from a remote URL"],
          ["rundll32.exe", "Runs DLL exports; with comsvcs.dll MiniDump it dumps LSASS"],
          ["regsvr32.exe", "/i with a remote scriptlet (scrobj.dll) to run code: 'Squiblydoo'"],
          ["bitsadmin.exe", "/transfer jobs to download payloads"],
          ["wmic.exe", "process call create for local/remote execution; shadowcopy delete"],
          ["msiexec.exe", "Quiet install of an MSI from a URL"],
          ["wscript.exe / cscript.exe", "Runs .vbs / .js droppers"],
          ["msbuild.exe", "Compiles and runs inline C# tasks from a project file"],
          ["installutil.exe", "Runs code in a .NET assembly's uninstall routine"],
          ["schtasks.exe", "/create for persistence or remote execution"],
          ["reg.exe", "save HKLM\\SAM / SYSTEM to grab hashes; Run-key persistence"],
          ["vssadmin.exe", "delete shadows: classic pre-ransomware step"],
          ["wbadmin.exe / bcdedit.exe", "Delete backups / disable recovery before ransomware"],
          ["wevtutil.exe", "cl to clear event logs"],
          ["net.exe / net1.exe, nltest.exe, whoami.exe", "Account, group and domain-trust discovery"],
        ],
      },
    ],
  },
  {
    id: "linux-logs",
    title: "Linux logs & triage commands",
    blurb: "Where Linux keeps its logs and the one-liners to read them.",
    color: "mint",
    link: "linux-command-explainer",
    sections: [
      {
        title: "Log locations",
        columns: ["Path", "Contents"],
        rows: [
          ["/var/log/auth.log", "Authentication, sshd, sudo (Debian / Ubuntu)"],
          ["/var/log/secure", "Authentication, sshd, sudo (RHEL / CentOS / Fedora)"],
          ["/var/log/syslog", "General system messages (Debian / Ubuntu)"],
          ["/var/log/messages", "General system messages (RHEL family)"],
          ["/var/log/kern.log", "Kernel messages"],
          ["/var/log/cron (RHEL) or syslog (Debian)", "Cron job runs"],
          ["/var/log/wtmp", "Login history (binary): read with last"],
          ["/var/log/btmp", "Failed logins (binary): read with lastb"],
          ["/var/log/lastlog", "Last login per user: read with lastlog"],
          ["/var/log/audit/audit.log", "auditd records: read with ausearch / aureport"],
          ["/var/log/apache2/ or /var/log/httpd/", "Apache access and error logs"],
          ["/var/log/nginx/", "Nginx access and error logs"],
          ["/var/log/journal/", "systemd journal (binary): read with journalctl"],
          ["~/.bash_history", "Per-user shell history (easily cleared)"],
        ],
      },
      {
        title: "Auth log one-liners",
        code: `# failed SSH passwords, top source IPs
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head

# successful SSH logins (password or key)
grep "Accepted" /var/log/auth.log

# attempts on usernames that do not exist
grep "Invalid user" /var/log/auth.log | awk '{print $8}' | sort | uniq -c | sort -nr | head

# sudo usage
grep "sudo:" /var/log/auth.log | grep "COMMAND="`,
      },
      {
        title: "Logins, journal, network, processes",
        code: `last -a | head -20          # recent logins with source host
lastb | head -20            # failed logins (root needed)
lastlog                     # last login per account
who ; w                     # who is on right now

journalctl -u ssh --since "1 hour ago"   # unit is sshd on RHEL
journalctl _COMM=sudo --since today
journalctl -p err -b                     # errors since boot

ss -tulpn                   # listening sockets + owning process
ss -tanp state established  # live TCP connections
netstat -antp               # older equivalent

ps auxf                     # process tree
ps -eo pid,ppid,user,lstart,cmd --sort=start_time | tail
ls -l /proc/<PID>/exe       # real binary behind a process`,
      },
      {
        title: "Persistence checks",
        code: `crontab -l ; sudo ls -la /etc/cron.* /var/spool/cron
systemctl list-timers --all
systemctl list-unit-files --state=enabled
cat ~/.ssh/authorized_keys
grep -v nologin /etc/passwd     # accounts with a shell
find / -xdev -type f -mtime -1 2>/dev/null | head   # changed in last 24h`,
      },
    ],
  },
  {
    id: "common-ports",
    title: "Common ports & services",
    blurb: "Ports that show up in firewall, proxy and EDR alerts, with what to watch for.",
    color: "lemon",
    link: "port-reference",
    sections: [
      {
        title: "Ports",
        columns: ["Port", "Proto", "Service", "Watch for"],
        rows: [
          ["20/21", "TCP", "FTP", "Cleartext creds, data exfiltration"],
          ["22", "TCP", "SSH / SFTP", "Brute force, tunnels, unexpected outbound SSH"],
          ["23", "TCP", "Telnet", "Cleartext; IoT botnets scan it"],
          ["25", "TCP", "SMTP", "Workstations sending mail directly = spam bot"],
          ["53", "UDP/TCP", "DNS", "Tunnelling, DGA, resolvers other than yours"],
          ["67/68", "UDP", "DHCP", "Rogue DHCP servers"],
          ["69", "UDP", "TFTP", "Config/firmware pulls, no auth"],
          ["80", "TCP", "HTTP", "Cleartext web, C2 over plain HTTP"],
          ["88", "TCP/UDP", "Kerberos", "Kerberoasting, AS-REP roasting (DC traffic)"],
          ["110 / 995", "TCP", "POP3 / POP3S", "Legacy mail auth, spraying"],
          ["123", "UDP", "NTP", "Amplification; time skew breaks Kerberos"],
          ["135", "TCP", "MS-RPC endpoint mapper", "WMI / DCOM lateral movement"],
          ["137-139", "UDP/TCP", "NetBIOS", "Legacy name/session; LLMNR/NBT-NS poisoning"],
          ["143 / 993", "TCP", "IMAP / IMAPS", "Mailbox access, legacy-auth spraying"],
          ["161/162", "UDP", "SNMP", "Default community strings"],
          ["389 / 636", "TCP", "LDAP / LDAPS", "AD enumeration (BloodHound-style queries)"],
          ["443", "TCP", "HTTPS", "Most C2 hides here; check SNI, JA3/JA4, beaconing"],
          ["445", "TCP", "SMB", "Lateral movement, ransomware spread, never expose to internet"],
          ["465 / 587", "TCP", "SMTPS / Submission", "Authenticated mail sending"],
          ["514", "UDP", "Syslog", "Log forwarding"],
          ["1433", "TCP", "Microsoft SQL Server", "Brute force, xp_cmdshell"],
          ["1521", "TCP", "Oracle DB", "Exposed databases"],
          ["3268/3269", "TCP", "AD Global Catalog", "Forest-wide LDAP queries"],
          ["3306", "TCP", "MySQL / MariaDB", "Exposed databases"],
          ["3389", "TCP/UDP", "RDP", "Brute force, exposed RDP, lateral movement"],
          ["4444", "TCP", "Metasploit default listener", "Reverse shells using defaults"],
          ["5432", "TCP", "PostgreSQL", "Exposed databases"],
          ["5900", "TCP", "VNC", "Weak/no auth remote control"],
          ["5985 / 5986", "TCP", "WinRM HTTP / HTTPS", "PowerShell remoting lateral movement"],
          ["6379", "TCP", "Redis", "Unauthenticated instances get hijacked"],
          ["8080 / 8443", "TCP", "HTTP / HTTPS alternate", "Proxies, admin panels, C2"],
          ["9200", "TCP", "Elasticsearch", "Exposed unauthenticated data"],
        ],
      },
    ],
  },
  {
    id: "http-web-logs",
    title: "HTTP status codes & web log triage",
    blurb: "Read access logs fast: methods, status codes and the attack patterns they reveal.",
    color: "mint",
    link: "web-log-analyzer",
    sections: [
      {
        title: "Methods",
        columns: ["Method", "Normal use", "Suspicious when"],
        rows: [
          ["GET", "Fetch a resource", "Long query strings with SQL / script / ../ content"],
          ["POST", "Submit data, logins, uploads", "Bursts to login pages; POSTs to upload dirs or odd .php files"],
          ["PUT", "Upload / replace a resource", "On servers that should not accept uploads"],
          ["DELETE", "Remove a resource", "From unexpected clients"],
          ["HEAD", "Headers only", "Scanners checking what exists"],
          ["OPTIONS", "Ask allowed methods / CORS preflight", "Recon when not from browsers"],
          ["PATCH", "Partial update (APIs)", "Unexpected API changes"],
          ["CONNECT", "Open a tunnel through a proxy", "Seen at web servers = open proxy probing"],
          ["TRACE", "Echo the request", "Should be disabled; probing"],
        ],
      },
      {
        title: "Status codes",
        columns: ["Code", "Meaning", "Triage note"],
        rows: [
          ["200", "OK", "Request worked: a 200 on an attack URL means it may have succeeded"],
          ["201", "Created", "Something was written (upload, API object)"],
          ["204", "No Content", "Success with empty body (beacons often use it)"],
          ["301 / 302", "Moved permanently / found (redirect)", "Open-redirect abuse in phishing links"],
          ["304", "Not Modified", "Cached content, normal"],
          ["400", "Bad Request", "Malformed requests from fuzzers"],
          ["401", "Unauthorized (authentication needed)", "Bursts = credential brute force"],
          ["403", "Forbidden", "Blocked by permissions or WAF; repeated = probing"],
          ["404", "Not Found", "Many from one IP = content discovery / scanning"],
          ["405", "Method Not Allowed", "Method probing"],
          ["408", "Request Timeout", "Slow clients, slowloris-style attacks"],
          ["429", "Too Many Requests", "Rate limiting kicked in"],
          ["500", "Internal Server Error", "Injection attempts breaking the app"],
          ["502 / 503 / 504", "Bad gateway / unavailable / gateway timeout", "Back end down or overloaded (DoS?)"],
        ],
      },
      {
        title: "Patterns to grep for",
        items: [
          "Path traversal: ../ or %2e%2e%2f, /etc/passwd, win.ini",
          "SQL injection: ' OR 1=1, UNION SELECT, SLEEP(, information_schema",
          "XSS: <script, onerror=, javascript:",
          "Recon probes: /.env, /.git/, /wp-login.php, /phpmyadmin, /server-status",
          "Scanner user agents: sqlmap, nikto, nmap, masscan, python-requests, curl, Go-http-client",
          "Web shell: POST to an uploads path, then GET of a new .php/.aspx/.jsp returning 200",
          "Response size: a sudden huge response from one endpoint can mean data dumped",
        ],
      },
    ],
  },
  {
    id: "dns",
    title: "DNS records & suspicious DNS",
    blurb: "Record types you meet in DNS logs and the patterns that point to tunnelling, DGA or C2.",
    color: "lemon",
    link: "dga-domain-scorer",
    sections: [
      {
        title: "Record types",
        columns: ["Type", "Holds", "Triage note"],
        rows: [
          ["A", "IPv4 address", "The answer most C2 lookups want"],
          ["AAAA", "IPv6 address", "Watch IPv6 egress too"],
          ["CNAME", "Alias to another name", "Chains to CDNs; dangling CNAMEs allow subdomain takeover"],
          ["MX", "Mail servers for a domain", "Checked when investigating spoofed senders"],
          ["NS", "Authoritative name servers", "Recently changed NS = possible hijack"],
          ["PTR", "Reverse lookup (IP → name)", "Scanning tools make lots of these"],
          ["SOA", "Zone authority & serial", "Zone transfer recon"],
          ["TXT", "Free text (SPF, DKIM, verification)", "High volumes of TXT queries = possible tunnelling"],
          ["SRV", "Service location (_ldap._tcp etc.)", "AD discovery"],
          ["CAA", "Which CAs may issue certificates", "Cert issuance policy"],
          ["NULL / ANY", "Raw data / everything", "Rare; used by tunnelling tools and amplification"],
        ],
      },
      {
        title: "Response codes",
        columns: ["RCODE", "Name", "Meaning"],
        rows: [
          ["0", "NOERROR", "Query answered"],
          ["2", "SERVFAIL", "Server failed to answer"],
          ["3", "NXDOMAIN", "Name does not exist: spikes suggest DGA malware"],
          ["5", "REFUSED", "Server refused the query"],
        ],
      },
      {
        title: "Suspicious patterns",
        items: [
          "Long, random-looking labels (e.g. a8f3k2q9zx7.example) = DGA or encoded data.",
          "Many unique subdomains of one domain from one host = DNS tunnelling / exfiltration.",
          "Query names near the 253-character limit, or labels near 63 characters.",
          "Regular, timed queries to the same domain = beaconing.",
          "Very low TTLs with constantly changing IPs = fast flux.",
          "Newly registered or rare domains, odd TLDs.",
          "Clients querying external resolvers directly on 53, or DoH to unknown servers, bypassing your DNS logging.",
        ],
      },
    ],
  },
  {
    id: "spl-kql",
    title: "SPL ↔ KQL ↔ ES|QL",
    blurb: "The same search in Splunk SPL, Microsoft KQL (Sentinel / Defender) and Elastic ES|QL.",
    color: "lavender",
    link: "hunt-query-generator",
    sections: [
      {
        title: "Equivalents",
        columns: ["Task", "Splunk SPL", "KQL", "Elastic ES|QL"],
        rows: [
          ["Pick the data", "index=wineventlog sourcetype=WinEventLog:Security", "SecurityEvent", "FROM logs-*"],
          ["Filter on a field", "EventCode=4625", "| where EventID == 4625", "| WHERE event.code == \"4625\""],
          ["Time range", "earliest=-24h latest=now", "| where TimeGenerated > ago(24h)", "| WHERE @timestamp > NOW() - 24 hours"],
          ["Contains / wildcard", "CommandLine=\"*-enc*\"", "| where CommandLine contains \"-enc\"", "| WHERE process.command_line LIKE \"*-enc*\""],
          ["Count by field", "| stats count by Account", "| summarize count() by Account", "| STATS c = COUNT(*) BY user.name"],
          ["Distinct count", "| stats dc(Computer) as hosts by Account", "| summarize hosts = dcount(Computer) by Account", "| STATS hosts = COUNT_DISTINCT(host.name) BY user.name"],
          ["List of values", "| stats values(dest) by src", "| summarize make_set(dest) by src", "| STATS dests = VALUES(destination.ip) BY source.ip"],
          ["Top N", "| top limit=10 IpAddress", "| summarize c = count() by IpAddress | top 10 by c", "| STATS c = COUNT(*) BY source.ip | SORT c DESC | LIMIT 10"],
          ["Time buckets", "| timechart span=1h count", "| summarize count() by bin(TimeGenerated, 1h)", "| STATS c = COUNT(*) BY t = DATE_TRUNC(1 hour, @timestamp)"],
          ["Filter after stats", "| where count > 10", "| where count_ > 10", "| WHERE c > 10"],
          ["Sort", "| sort - count", "| sort by count_ desc", "| SORT c DESC"],
          ["Rename", "| rename IpAddress as src_ip", "| project-rename src_ip = IpAddress", "| RENAME source.ip AS src_ip"],
          ["Choose columns", "| table _time Account IpAddress", "| project TimeGenerated, Account, IpAddress", "| KEEP @timestamp, user.name, source.ip"],
          ["New field", "| eval mb = bytes/1024/1024", "| extend mb = bytes/1024/1024", "| EVAL mb = bytes/1024/1024"],
          ["Regex extract", "| rex field=_raw \"user=(?<user>\\w+)\"", "| extend user = extract(@\"user=(\\w+)\", 1, RawData)", "| GROK message \"user=%{WORD:user}\""],
          ["Regex match", "| regex CommandLine=\"(?i)-enc\"", "| where CommandLine matches regex @\"(?i)-enc\"", "| WHERE process.command_line RLIKE \".*-enc.*\""],
          ["Latest per key", "| dedup Account", "| summarize arg_max(TimeGenerated, *) by Account", "| STATS last = MAX(@timestamp) BY user.name"],
          ["Join", "| join type=inner Account [search index=hr]", "| join kind=inner (HRTable) on Account", "| LOOKUP JOIN hr_lookup ON user.name (newer versions)"],
          ["Limit rows", "| head 20", "| take 20", "| LIMIT 20"],
        ],
      },
      {
        title: "Example: failed-logon burst, SPL",
        code: `index=wineventlog EventCode=4625 earliest=-1h
| stats count AS attempts dc(TargetUserName) AS users BY IpAddress
| where attempts > 20
| sort - attempts`,
      },
      {
        title: "Same thing, KQL",
        code: `SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4625
| summarize attempts = count(), users = dcount(TargetUserName) by IpAddress
| where attempts > 20
| sort by attempts desc`,
      },
      {
        title: "Same thing, ES|QL",
        code: `FROM logs-system.security-*
| WHERE event.code == "4625" AND @timestamp > NOW() - 1 hour
| STATS attempts = COUNT(*), users = COUNT_DISTINCT(user.name) BY source.ip
| WHERE attempts > 20
| SORT attempts DESC`,
      },
      {
        title: "Gotchas",
        items: [
          "SPL field names are case-sensitive; search terms are not. KQL == is case-sensitive, =~ is not.",
          "KQL 'contains' is case-insensitive but slower than 'has' (whole-term match).",
          "KQL summarize count() names the column count_ unless you name it.",
          "Field names differ per data source and parser: check your schema (ECS in Elastic, ASIM in Sentinel, CIM in Splunk).",
        ],
      },
    ],
  },
  {
    id: "email-auth",
    title: "Email authentication & header triage",
    blurb: "SPF, DKIM and DMARC results, the headers to read and the red flags of a phish.",
    color: "coral",
    link: "email-header-analyzer",
    sections: [
      {
        title: "Authentication results",
        columns: ["Check", "Result", "Meaning"],
        rows: [
          ["SPF", "pass", "Sending IP is allowed by the envelope (Return-Path) domain"],
          ["SPF", "fail", "IP not allowed and the record ends -all (hard fail)"],
          ["SPF", "softfail", "IP not allowed, record ends ~all: 'probably not'"],
          ["SPF", "neutral / none", "?all, or no SPF record at all"],
          ["SPF", "permerror / temperror", "Broken record (e.g. >10 DNS lookups) / DNS timeout"],
          ["DKIM", "pass", "Signature valid: the signing domain (d=) vouches for the message, body unchanged"],
          ["DKIM", "fail", "Signature broken: modified in transit, or forged"],
          ["DKIM", "none", "Message not signed"],
          ["DMARC", "pass", "SPF or DKIM passed AND that domain aligns with the From: domain"],
          ["DMARC", "fail", "Neither aligned check passed: the From: domain is likely spoofed"],
          ["DMARC policy", "p=none / quarantine / reject", "What the domain owner asks receivers to do on fail"],
          ["ARC", "pass", "Earlier auth results preserved across forwarding / mailing lists"],
        ],
      },
      {
        title: "Headers to check",
        items: [
          "From (display name and address) vs Return-Path vs Reply-To: mismatches are classic.",
          "Received: read bottom-up; the lowest one is the origin. Find the first hop outside the sender's domain.",
          "Authentication-Results: added by your mail gateway; trust the one from your own server.",
          "Message-ID domain: does it match the sending domain?",
          "Date vs Received times: big gaps or future dates are odd.",
          "X-Originating-IP / X-Mailer: client details when present.",
          "List-Unsubscribe, bulk-mail headers: marketing, not targeted phishing.",
        ],
      },
      {
        title: "Phishing red flags",
        items: [
          "Lookalike sender domain (rn vs m, extra hyphen, different TLD) or a free-mail account claiming to be a company.",
          "Urgency, payment change requests, gift cards, 'your account will be closed'.",
          "Link text differs from the real URL; URL shorteners; credential pages on odd hosting.",
          "Attachments: .html, .htm, .iso, .img, .zip with scripts, .one, macro-enabled Office (.docm/.xlsm), password-protected archives.",
          "QR codes asking you to log in (quishing).",
          "Generic greeting, mismatched signature, reply chain the user never took part in.",
        ],
      },
      {
        title: "L1 actions",
        items: [
          "Pull headers and URLs/attachments; detonate in a sandbox, never on your workstation.",
          "Search the mail logs for other recipients of the same sender / subject / URL.",
          "Check whether anyone clicked (proxy logs) or entered credentials (sign-in logs).",
          "Purge from mailboxes and block sender / URL / hash per your playbook.",
        ],
      },
    ],
  },
  {
    id: "incident-response",
    title: "Incident response lifecycle",
    blurb: "NIST SP 800-61 phases with what an L1 analyst does in each, plus an example priority matrix.",
    color: "coral",
    link: "incident-note-builder",
    sections: [
      {
        title: "NIST SP 800-61 Rev. 2 phases",
        columns: ["Phase", "Goal", "L1 actions"],
        rows: [
          ["1. Preparation", "Be ready before anything happens", "Know the playbooks, escalation contacts, tools access and log sources"],
          ["2. Detection & Analysis", "Spot and confirm an incident", "Triage alerts, enrich IOCs, scope, set severity, document, escalate"],
          ["3. Containment, Eradication & Recovery", "Stop the spread, remove it, restore", "Isolate host, disable account, block IOCs (as authorised); hand over to L2/IR"],
          ["4. Post-Incident Activity", "Learn and improve", "Contribute timeline and notes; suggest detection tuning"],
        ],
      },
      {
        title: "Note on Rev. 3",
        items: [
          "NIST SP 800-61 Rev. 3 (2025) maps incident response onto the CSF 2.0 functions: Govern, Identify, Protect, Detect, Respond, Recover.",
          "Many SOCs and exams still use the four-phase Rev. 2 model above; SANS uses six steps (PICERL: Preparation, Identification, Containment, Eradication, Recovery, Lessons learned).",
        ],
      },
      {
        title: "Example priority matrix (impact × urgency)",
        columns: ["", "Urgency high", "Urgency medium", "Urgency low"],
        rows: [
          ["Impact high", "P1 Critical", "P2 High", "P3 Medium"],
          ["Impact medium", "P2 High", "P3 Medium", "P4 Low"],
          ["Impact low", "P3 Medium", "P4 Low", "P4 Low"],
        ],
      },
      {
        title: "Example priorities",
        columns: ["Priority", "Example", "Example response target"],
        rows: [
          ["P1 Critical", "Active ransomware, domain admin compromise, data exfiltration in progress", "Engage now, 15 min"],
          ["P2 High", "Confirmed malware on a host, compromised user account", "1 hour"],
          ["P3 Medium", "Phishing reported with no click, single blocked exploit attempt", "4–8 hours"],
          ["P4 Low", "Policy violation, informational scan", "Next business day"],
        ],
      },
      {
        title: "Always",
        items: [
          "Preserve evidence before you change anything (screenshots, logs, hashes).",
          "Write down times in UTC.",
          "Do not tip off a suspected insider; follow the escalation path.",
        ],
      },
    ],
  },
  {
    id: "triage-checklist",
    title: "L1 alert triage checklist",
    blurb: "A repeatable flow from alert to verdict to escalation note.",
    color: "coral",
    link: "triage-playbooks",
    sections: [
      {
        title: "The 5 Ws",
        columns: ["Question", "Find out"],
        rows: [
          ["Who", "User and host involved; are they privileged, VIP, a service account?"],
          ["What", "What happened exactly: process, command line, file, URL, sign-in"],
          ["When", "First and last seen (UTC); is it still happening?"],
          ["Where", "Host, IP, location, network segment, cloud tenant"],
          ["Why / How", "How did it start (email, download, exposed service)? Business reason?"],
        ],
      },
      {
        title: "Scope & enrich",
        items: [
          "Read the rule logic: what exactly fired it?",
          "Pivot on each IOC across the SIEM: other hosts, users, time ranges.",
          "Reputation: IP / domain / hash in threat intel; domain age; geo of IPs.",
          "Process tree: parent, children, network connections, files written.",
          "User context: recent sign-ins, MFA, impossible travel, HR status.",
          "Asset context: owner, criticality, is it a known scanner / admin box?",
          "Check history: has this alert fired before for this entity and how was it closed?",
        ],
      },
      {
        title: "Verdict",
        columns: ["Verdict", "Means", "Then"],
        rows: [
          ["True positive (TP)", "Malicious activity is real", "Contain per playbook, escalate"],
          ["Benign true positive (BTP)", "Rule fired correctly on real but authorised activity (pen test, admin script)", "Document proof of authorisation, close, consider tuning"],
          ["False positive (FP)", "Rule fired on activity that does not match its intent", "Close with evidence, raise a tuning request"],
          ["Undetermined", "Not enough data to decide", "Escalate with what you checked and what is missing"],
        ],
      },
      {
        title: "Escalation note template",
        code: `Summary: <one line: what, who, where>
Alert: <rule name / ID>   Severity: <P1-P4>   Time (UTC): <first> – <last>
Entities: user <account>, host <hostname>, IPs <203.0.113.10>
What happened:
  - <fact 1 with timestamp>
  - <fact 2>
Evidence checked: <queries run, intel lookups, process tree>
IOCs: <hashes / domains / IPs, defanged>
Verdict: <TP / BTP / FP / undetermined> because <reason>
Actions taken: <isolated host / disabled account / none>
Ask for L2: <what you need them to decide or do>`,
      },
    ],
  },
  {
    id: "mitre-tactics",
    title: "MITRE ATT&CK enterprise tactics",
    blurb: "The 14 tactics (the attacker's 'why'), with IDs and where you usually see them.",
    color: "lavender",
    link: "mitre-attack-lookup",
    sections: [
      {
        title: "Tactics",
        columns: ["ID", "Tactic", "Attacker goal", "Typical log source"],
        rows: [
          ["TA0043", "Reconnaissance", "Gather information to plan the attack", "Web/WAF logs, perimeter scans"],
          ["TA0042", "Resource Development", "Set up infrastructure, accounts, tools", "Threat intel (new domains, certs)"],
          ["TA0001", "Initial Access", "Get into the network", "Email gateway, VPN, web server, sign-in logs"],
          ["TA0002", "Execution", "Run malicious code", "Sysmon 1 / 4688, EDR, PowerShell 4104"],
          ["TA0003", "Persistence", "Keep access across reboots and resets", "4698, 7045, Sysmon 13 (Run keys), 4720"],
          ["TA0004", "Privilege Escalation", "Gain higher permissions", "4672, 4728/4732, EDR"],
          ["TA0005", "Defense Evasion", "Avoid being detected", "1102, 4719, Defender events, Sysmon 2/25"],
          ["TA0006", "Credential Access", "Steal account names and passwords", "Sysmon 10 on LSASS, 4769 RC4, 4625 bursts"],
          ["TA0007", "Discovery", "Learn the environment", "4798/4799, LDAP queries, net/nltest commands"],
          ["TA0008", "Lateral Movement", "Move through the environment", "4624 type 3/10, 5140 ADMIN$, WinRM, RDP"],
          ["TA0009", "Collection", "Gather data of interest", "4663 file access, archive tools (7z/rar)"],
          ["TA0011", "Command and Control", "Communicate with compromised systems", "Proxy, DNS, firewall, Sysmon 3/22"],
          ["TA0010", "Exfiltration", "Steal data", "Proxy upload volume, cloud storage, DNS"],
          ["TA0040", "Impact", "Manipulate, interrupt or destroy systems and data", "vssadmin/wbadmin, mass file renames, EDR"],
        ],
      },
      {
        title: "Remember",
        items: [
          "Tactic = why (goal). Technique (T1xxx) = how. Sub-technique (T1xxx.yyy) = a specific variant.",
          "One technique can serve several tactics (e.g. Valid Accounts T1078 covers four).",
          "Mobile and ICS have their own matrices with different tactic IDs.",
        ],
      },
    ],
  },
  {
    id: "wireshark-filters",
    title: "Wireshark display filters",
    blurb: "Filters for quick PCAP triage. Display filter syntax, not capture (BPF) syntax.",
    color: "lemon",
    link: "pcap-analyzer",
    sections: [
      {
        title: "Display filters",
        columns: ["Filter", "Shows"],
        rows: [
          ["ip.addr == 192.0.2.10", "Traffic to or from a host"],
          ["ip.src == 192.0.2.10 && ip.dst == 203.0.113.5", "One direction between two hosts"],
          ["ip.addr == 192.0.2.0/24", "A whole subnet"],
          ["tcp.port == 445", "SMB (either side of the port)"],
          ["udp.port == 53 || tcp.port == 53", "DNS on port 53"],
          ["dns", "Parsed DNS traffic on any port"],
          ["dns.qry.name contains \"example\"", "Queries for names containing a string"],
          ["dns.flags.rcode == 3", "NXDOMAIN responses"],
          ["http.request", "HTTP requests only"],
          ["http.request.method == \"POST\"", "HTTP POSTs (uploads, logins, exfil)"],
          ["http.response.code == 404", "HTTP 404 responses"],
          ["http.user_agent contains \"curl\"", "Requests with a given user agent"],
          ["http.host == \"files.example\"", "Requests to one virtual host"],
          ["tls.handshake.type == 1", "TLS Client Hello (see the SNI)"],
          ["tls.handshake.extensions_server_name contains \"example\"", "TLS by server name (SNI)"],
          ["tcp.flags.syn == 1 && tcp.flags.ack == 0", "Connection attempts (SYN scans stand out)"],
          ["tcp.flags.reset == 1", "Resets: refused connections, scans"],
          ["tcp.analysis.retransmission", "Retransmissions (network problems)"],
          ["icmp.type == 8", "Ping requests"],
          ["arp.duplicate-address-detected", "Possible ARP spoofing"],
          ["smb2", "SMB2/3 traffic"],
          ["kerberos", "Kerberos traffic"],
          ["ntlmssp", "NTLM authentication exchanges"],
          ["ftp.request.command == \"USER\" || ftp.request.command == \"PASS\"", "FTP credentials in clear"],
          ["frame contains \"password\"", "Any frame with a string (case-sensitive)"],
          ["!(arp || dns || icmp)", "Hide common noise"],
        ],
      },
      {
        title: "Capture filters (BPF), for comparison",
        code: `host 192.0.2.10
net 192.0.2.0/24
port 53
tcp port 443 and not host 198.51.100.7
src host 203.0.113.5`,
      },
      {
        title: "Handy menus",
        items: [
          "Statistics → Conversations: top talkers by bytes.",
          "Statistics → Protocol Hierarchy: what is in the capture.",
          "Follow → TCP/HTTP Stream: read one conversation end to end.",
          "File → Export Objects → HTTP/SMB: carve transferred files (handle as malware).",
        ],
      },
    ],
  },
  {
    id: "ioc-regex",
    title: "Regex snippets for IOCs",
    blurb: "Patterns for pulling indicators out of logs and text. Tested against samples; expect some false positives.",
    color: "lavender",
    link: "regex-tester",
    sections: [
      {
        title: "Patterns",
        columns: ["IOC", "Regex", "Notes"],
        rows: [
          ["IPv4", re("ipv4"), "Each octet 0–255; also matches inside version strings"],
          ["IPv4 (defanged)", re("ipv4Defanged"), "203[.]0[.]113[.]5 style"],
          ["Domain", re("domain"), "Also matches file names like report.pdf: filter by TLD list"],
          ["URL", re("url"), "http/https and defanged hxxp/hxxps"],
          ["Email", re("email"), "Practical, not RFC-complete"],
          ["MD5", re("md5"), "32 hex characters"],
          ["SHA-1", re("sha1"), "40 hex characters"],
          ["SHA-256", re("sha256"), "64 hex characters"],
          ["Base64 blob", re("base64"), "20+ chars of Base64 alphabet; check by decoding"],
          ["CVE ID", re("cve"), "CVE-2024-12345 style"],
        ],
      },
      {
        title: "Using them",
        code: `# grep (PCRE) for IPv4 addresses in a log
grep -oP '\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b' access.log | sort | uniq -c | sort -nr

# Splunk: pull SHA-256 hashes into a field
| rex field=_raw "(?<sha256>\\b[a-fA-F0-9]{64}\\b)"

# KQL
| extend sha256 = extract(@"\\b([a-fA-F0-9]{64})\\b", 1, RawData)`,
      },
      {
        title: "Tips",
        items: [
          "Defang IOCs before pasting in tickets or chat: hxxps://evil[.]example, 203[.]0[.]113[.]5.",
          "\\b word boundaries stop an MD5 matching inside a SHA-256.",
          "Add a TLD allowlist to the domain pattern to cut false positives on file names.",
        ],
      },
    ],
  },
  {
    id: "windows-persistence",
    title: "Windows persistence & live triage",
    blurb: "Where Windows malware hides to survive a reboot, and built-in commands to check a live host.",
    color: "mint",
    link: "windows-event-lookup",
    sections: [
      {
        title: "Persistence locations",
        columns: ["Where", "Look for", "Logged by"],
        rows: [
          ["HKCU / HKLM \\Software\\Microsoft\\Windows\\CurrentVersion\\Run and RunOnce", "Entries pointing to AppData, Temp, scripts", "Sysmon 13"],
          ["Startup folder (shell:startup, shell:common startup)", "New .lnk, .bat, .vbs files", "Sysmon 11"],
          ["Scheduled tasks", "Tasks running PowerShell, odd names, SYSTEM tasks created by users", "4698, TaskScheduler/Operational 106"],
          ["Services", "New services with binaries in user-writable paths", "7045, 4697"],
          ["WMI event subscriptions", "Filter + consumer + binding", "Sysmon 19/20/21, WMI-Activity 5861"],
          ["Winlogon Shell / Userinit values", "Extra programs after the normal value", "Sysmon 13"],
          ["Image File Execution Options (Debugger)", "Debugger set for accessibility tools (sethc, utilman)", "Sysmon 13"],
          ["New local / domain accounts", "Unexpected admins", "4720, 4732"],
        ],
      },
      {
        title: "Live triage (built-in tools)",
        code: `whoami /all                        # current user, groups, privileges
query user                         # logged-on sessions
tasklist /v                        # processes with users
netstat -ano                       # connections + owning PID
schtasks /query /fo LIST /v        # scheduled tasks in detail
sc query type= service state= all  # services
reg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
net localgroup administrators
ipconfig /displaydns               # recently resolved names`,
      },
      {
        title: "PowerShell equivalents",
        code: `Get-Process | Sort-Object StartTime -Descending | Select-Object -First 20 Name,Id,Path,StartTime
Get-NetTCPConnection -State Established | Select-Object LocalAddress,RemoteAddress,RemotePort,OwningProcess
Get-ScheduledTask | Where-Object State -ne 'Disabled' | Select-Object TaskName,TaskPath
Get-CimInstance Win32_Service | Select-Object Name,State,PathName
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-1)}`,
      },
    ],
  },
];

/* ---------------- search ---------------- */

const terms = (q) => String(q ?? "").toLowerCase().split(/\s+/).filter(Boolean);
const has = (hay, ts) => ts.every((t) => hay.includes(t));

/**
 * Search every sheet. Returns [{ sheet, sheetMatch, hits, sections: [{ index, rows?, items?, code? }] }].
 * A sheet whose title/blurb matches every term is returned whole (sheetMatch: true).
 * Otherwise a row / item / code block matches when every term appears in it or in its section/sheet title.
 * An empty query returns every sheet whole.
 */
export function searchSheets(query, sheets = SHEETS) {
  const ts = terms(query);
  const out = [];
  for (const sheet of sheets) {
    const head = `${sheet.title} ${sheet.blurb}`.toLowerCase();
    if (!ts.length || has(head, ts)) {
      out.push({ sheet, sheetMatch: true, hits: ts.length ? 1 : 0, sections: sheet.sections.map((_, index) => ({ index, all: true })) });
      continue;
    }
    const sections = [];
    let hits = 0;
    sheet.sections.forEach((s, index) => {
      const ctx = `${sheet.title} ${s.title}`.toLowerCase();
      if (has(ctx, ts)) { sections.push({ index, all: true }); hits++; return; }
      if (s.rows) {
        const rows = [];
        s.rows.forEach((r, i) => { if (has(`${ctx} ${r.join(" ")}`.toLowerCase(), ts)) rows.push(i); });
        if (rows.length) { sections.push({ index, rows }); hits += rows.length; }
      } else if (s.items) {
        const items = [];
        s.items.forEach((t, i) => { if (has(`${ctx} ${t}`.toLowerCase(), ts)) items.push(i); });
        if (items.length) { sections.push({ index, items }); hits += items.length; }
      } else if (s.code != null && has(`${ctx} ${s.code}`.toLowerCase(), ts)) {
        sections.push({ index, code: true }); hits++;
      }
    });
    if (sections.length) out.push({ sheet, sheetMatch: false, hits, sections });
  }
  return out;
}

/** Split text into [{ text, mark }] parts for highlighting the query terms (case-insensitive). */
export function highlightParts(text, query) {
  const ts = terms(query).map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const s = String(text);
  if (!ts.length) return [{ text: s, mark: false }];
  const rx = new RegExp(`(${ts.sort((a, b) => b.length - a.length).join("|")})`, "gi");
  const parts = [];
  let last = 0;
  for (const m of s.matchAll(rx)) {
    if (!m[0]) continue;
    if (m.index > last) parts.push({ text: s.slice(last, m.index), mark: false });
    parts.push({ text: m[0], mark: true });
    last = m.index + m[0].length;
  }
  if (last < s.length) parts.push({ text: s.slice(last), mark: false });
  return parts;
}

/* ---------------- markdown ---------------- */

const cell = (v) => String(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\n/g, " ");

/** Markdown for one section. */
export function sectionToMarkdown(s) {
  const out = [`## ${s.title}`, ""];
  if (s.rows) {
    out.push(`| ${s.columns.map((c) => cell(c || " ")).join(" | ")} |`);
    out.push(`| ${s.columns.map(() => "---").join(" | ")} |`);
    for (const r of s.rows) out.push(`| ${r.map(cell).join(" | ")} |`);
  } else if (s.items) {
    for (const t of s.items) out.push(`- ${t}`);
  } else if (s.code != null) {
    out.push("```text", s.code, "```");
  }
  return out.join("\n");
}

/** Markdown for a whole sheet: title, blurb, then each section as a table, list or code block. */
export function toMarkdown(sheet) {
  return [`# ${sheet.title}`, "", sheet.blurb, "", ...sheet.sections.map((s) => sectionToMarkdown(s) + "\n")].join("\n").trimEnd() + "\n";
}

export const sheetById = (id) => SHEETS.find((s) => s.id === id);
