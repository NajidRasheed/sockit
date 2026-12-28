// A hand-picked slice of MITRE ATT&CK Enterprise: the techniques SOC analysts meet most often,
// each with a one-line "look for" hint pointing at concrete telemetry.
// Entry: { id, name, tactics: [..], hint }

const CA = "Credential Access";
const EX = "Execution";
const IA = "Initial Access";
const PE = "Persistence";
const PR = "Privilege Escalation";
const DE = "Defense Evasion";
const DI = "Discovery";
const LM = "Lateral Movement";
const CO = "Collection";
const C2 = "Command and Control";
const EF = "Exfiltration";
const IM = "Impact";
const RE = "Reconnaissance";
const RD = "Resource Development";

export const TACTICS = [RE, RD, IA, EX, PE, PR, DE, CA, DI, LM, CO, C2, EF, IM];

const t = (id, name, tactics, hint) => ({ id, name, tactics, hint });

export const TECHNIQUES = [
  // ---- Credential access
  t("T1003", "OS Credential Dumping", [CA], "Access to LSASS, SAM/SECURITY hives or ntds.dit; tools like mimikatz, procdump, comsvcs.dll MiniDump."),
  t("T1003.001", "LSASS Memory", [CA], "Sysmon 10 with TargetImage lsass.exe and GrantedAccess 0x1010/0x1410/0x1FFFFF; rundll32 comsvcs.dll MiniDump; .dmp files written."),
  t("T1003.002", "Security Account Manager", [CA], "reg save HKLM\\SAM / HKLM\\SYSTEM in 4688 command lines; hive copies from Volume Shadow Copies."),
  t("T1003.003", "NTDS", [CA], "ntdsutil \"ac i ntds\" ifm, vssadmin create shadow on a DC, ntds.dit copied off a domain controller."),
  t("T1003.006", "DCSync", [CA], "4662 on a DC with replication GUIDs (1131f6aa-…, 1131f6ad-…) from an account that is not a domain controller."),
  t("T1110", "Brute Force", [CA], "Bursts of 4625 / 4771 / 4776 failures; Entra ID sign-in errors 50126."),
  t("T1110.001", "Password Guessing", [CA], "Many 4625 failures for one account from one source, often followed by a 4624 success."),
  t("T1110.003", "Password Spraying", [CA], "One source failing against many accounts with a few attempts each (4625 SubStatus 0xC000006A, 4771 code 0x18)."),
  t("T1110.004", "Credential Stuffing", [CA], "Logins for many accounts from proxy / hosting IPs using leaked pairs; high failure ratio with scattered successes."),
  t("T1558", "Steal or Forge Kerberos Tickets", [CA], "Unusual 4768/4769 patterns: RC4 tickets, odd lifetimes, tickets for accounts that never logged on."),
  t("T1558.001", "Golden Ticket", [CA], "Kerberos service use (4769/4624) without a matching 4768 TGT request; krbtgt hash exposure after DCSync or NTDS theft."),
  t("T1558.003", "Kerberoasting", [CA], "4769 with TicketEncryptionType 0x17 (RC4) for many service SPNs from a single user in a short window."),
  t("T1558.004", "AS-REP Roasting", [CA], "4768 with PreAuthType 0 for accounts flagged DONT_REQ_PREAUTH (userAccountControl 0x400000)."),
  t("T1555.003", "Credentials from Web Browsers", [CA], "Non-browser processes reading Login Data / Cookies / Local State files under the browser profile."),
  t("T1552.001", "Credentials In Files", [CA], "findstr /si password, searches for *.config, unattend.xml, .kdbx or scripts containing passwords."),
  t("T1539", "Steal Web Session Cookie", [CA], "Same session token used from a new IP / device; AiTM phishing proxies; cookie file access by non-browser processes."),
  t("T1621", "Multi-Factor Authentication Request Generation", [CA], "Burst of MFA push requests / denials for one user (MFA fatigue), then an approval from an unfamiliar location."),

  // ---- Execution
  t("T1059", "Command and Scripting Interpreter", [EX], "Script hosts spawned by Office, browsers or services; 4688 / Sysmon 1 command lines."),
  t("T1059.001", "PowerShell", [EX], "4104 script block logging; -enc / -EncodedCommand, IEX, DownloadString, -w hidden, -nop in command lines."),
  t("T1059.003", "Windows Command Shell", [EX], "cmd.exe /c children of Office, w3wp.exe or sqlservr.exe; long chained commands with & and ^ obfuscation."),
  t("T1059.005", "Visual Basic", [EX], "wscript.exe / cscript.exe running .vbs or .vbe from user Temp or Downloads; VBA macros spawning processes."),
  t("T1059.007", "JavaScript", [EX], "wscript.exe running .js / .jse from Downloads or ZIP extraction paths; mshta with javascript:."),
  t("T1047", "Windows Management Instrumentation", [EX], "wmic process call create; WmiPrvSE.exe spawning cmd / powershell; remote WMI over DCOM (135 + high ports)."),
  t("T1053.005", "Scheduled Task", [EX, PE, PR], "4698 task created, schtasks /create in 4688, new XML under C:\\Windows\\System32\\Tasks; tasks running from user-writable paths."),
  t("T1569.002", "Service Execution", [EX], "7045 / 4697 new service with cmd, powershell or a random name; PsExec PSEXESVC; sc create binPath= in command lines."),
  t("T1204.001", "Malicious Link", [EX], "Browser download followed by execution from Downloads; proxy logs showing the click just before."),
  t("T1204.002", "Malicious File", [EX], "Office, PDF reader or archive tool spawning script hosts; ISO / LNK / ZIP execution from Downloads."),

  // ---- Initial access
  t("T1566", "Phishing", [IA], "Mail gateway hits, user-reported mails, links or attachments delivered just before suspicious execution."),
  t("T1566.001", "Spearphishing Attachment", [IA], "Attachments with macros, ISO/IMG/LNK, HTML smuggling; Outlook as parent of the first suspicious process."),
  t("T1566.002", "Spearphishing Link", [IA], "Clicked URLs to newly registered or lookalike domains; credential-harvesting pages; Safe Links click logs."),
  t("T1190", "Exploit Public-Facing Application", [IA], "Web/WAF logs with exploit strings, w3wp.exe / java / httpd spawning shells, new files in web roots."),
  t("T1133", "External Remote Services", [IA, PE], "VPN, Citrix or RDP gateway logins from unusual countries or hosting providers, off-hours sessions."),
  t("T1078", "Valid Accounts", [DE, PE, PR, IA], "Successful logons (4624) at odd times or from new hosts; impossible travel; dormant accounts suddenly active."),
  t("T1078.002", "Domain Accounts", [DE, PE, PR, IA], "Domain account logons to systems it never used before; service accounts logging on interactively (type 2/10)."),
  t("T1078.004", "Cloud Accounts", [DE, PE, PR, IA], "Entra ID / cloud sign-ins from new IPs, legacy-auth protocols, new MFA method registrations."),
  t("T1189", "Drive-by Compromise", [IA], "Browser process spawning unexpected children after visiting a compromised or malvertising site."),
  t("T1195", "Supply Chain Compromise", [IA], "Signed vendor software or updates behaving oddly: new network destinations, unexpected child processes."),
  t("T1199", "Trusted Relationship", [IA], "Activity from MSP / vendor accounts or connections outside agreed windows or scope."),

  // ---- Persistence and privilege escalation
  t("T1543.003", "Windows Service", [PE, PR], "7045 / 4697 new service; ImagePath changes under HKLM\\SYSTEM\\CurrentControlSet\\Services (Sysmon 13)."),
  t("T1547.001", "Registry Run Keys / Startup Folder", [PE, PR], "Sysmon 13 on ...\\CurrentVersion\\Run and RunOnce; files dropped in the Startup folder (Sysmon 11)."),
  t("T1546.003", "Windows Management Instrumentation Event Subscription", [PE, PR], "Sysmon 19/20/21 (WMI filter, consumer, binding); WMI-Activity 5861; scrcons.exe running."),
  t("T1136.001", "Local Account", [PE], "4720 on a member server or workstation; net user /add in command lines."),
  t("T1136.002", "Domain Account", [PE], "4720 on a domain controller by an unexpected account, often followed by 4728 / 4732 group adds."),
  t("T1098", "Account Manipulation", [PE, PR], "4738 attribute changes, 4728/4732/4756 privileged group adds, new credentials or roles on cloud apps."),
  t("T1548.002", "Bypass User Account Control", [PR, DE], "High-integrity process with fodhelper.exe, eventvwr.exe or computerdefaults.exe as parent; HKCU ms-settings / mscfile shell keys (Sysmon 13)."),
  t("T1055", "Process Injection", [DE, PR], "Sysmon 8 CreateRemoteThread; Sysmon 10 with VM_WRITE + CREATE_THREAD rights; rundll32 / svchost making odd network calls."),
  t("T1134", "Access Token Manipulation", [DE, PR], "4624 logon type 9 (NewCredentials); processes running as SYSTEM with a user parent; runas /netonly."),
  t("T1574.001", "DLL", [PE, PR, DE], "DLL search-order hijacking and side-loading: a signed executable in a user-writable folder loading an unsigned DLL beside it (Sysmon 7). Since ATT&CK v17 this covers the old T1574.002 DLL Side-Loading."),
  t("T1197", "BITS Jobs", [DE, PE], "bitsadmin /transfer or Start-BitsTransfer in command lines; Bits-Client 59/60 to unusual URLs."),
  t("T1505.003", "Web Shell", [PE], "New .aspx / .jsp / .php files in web roots (Sysmon 11); w3wp.exe spawning cmd.exe or powershell.exe."),
  t("T1137", "Office Application Startup", [PE], "New add-ins, Outlook rules / forms / home page, or Normal.dotm template changes; Office persistence keys."),

  // ---- Defense evasion
  t("T1027", "Obfuscated Files or Information", [DE], "Base64 / XOR blobs in command lines or scripts, high-entropy files, string concatenation and backtick tricks."),
  t("T1140", "Deobfuscate/Decode Files or Information", [DE], "certutil -decode / -urlcache, FromBase64String in 4104, expand or tar unpacking payloads."),
  t("T1070.001", "Clear Windows Event Logs", [DE], "1102 (Security log cleared), 104 (System log cleared), wevtutil cl in command lines."),
  t("T1070.004", "File Deletion", [DE], "del / Remove-Item of tools after use, sdelete, Sysmon 23 / 26 file delete events."),
  t("T1562.001", "Disable or Modify Tools", [DE], "Defender 5001 (real-time protection off), Set-MpPreference -DisableRealtimeMonitoring, exclusions added, EDR services stopped."),
  t("T1562.002", "Disable Windows Event Logging", [DE], "auditpol /clear or /set ... /success:disable, 4719 audit policy changed, EventLog service stopped."),
  t("T1218.005", "Mshta", [DE], "mshta.exe running remote URLs, javascript: or vbscript: inline code, or .hta from Downloads."),
  t("T1218.010", "Regsvr32", [DE], "regsvr32 /s /n /u /i:http... scrobj.dll (Squiblydoo); regsvr32 making network connections."),
  t("T1218.011", "Rundll32", [DE], "rundll32 with DLLs in user paths, no export name, javascript:, or comsvcs.dll MiniDump."),
  t("T1036", "Masquerading", [DE], "System binary names (svchost.exe, lsass.exe) running from the wrong path or with the wrong parent; renamed tools."),
  t("T1112", "Modify Registry", [DE], "Sysmon 12/13/14 on security-relevant keys; reg add in command lines disabling protections."),
  t("T1564.008", "Email Hiding Rules", [DE], "Inbox rules that move or delete mail mentioning invoice, payment, phishing or security; New-InboxRule in audit logs."),

  // ---- Discovery
  t("T1082", "System Information Discovery", [DI], "systeminfo, hostname, ver, wmic os get, Get-ComputerInfo early in a session."),
  t("T1083", "File and Directory Discovery", [DI], "dir /s, tree, Get-ChildItem -Recurse over shares or user profiles."),
  t("T1087.002", "Domain Account", [DI], "net user /domain, net group \"domain admins\" /domain, AdFind, BloodHound / SharpHound LDAP bursts."),
  t("T1069", "Permission Groups Discovery", [DI], "net localgroup administrators, net group /domain, whoami /groups, Get-ADGroupMember."),
  t("T1018", "Remote System Discovery", [DI], "net view, ping sweeps, nltest /dclist, arp -a, LDAP queries for computer objects."),
  t("T1046", "Network Service Discovery", [DI], "One host connecting to many hosts on many ports (Sysmon 3, firewall logs); nmap, masscan, Advanced IP Scanner."),
  t("T1057", "Process Discovery", [DI], "tasklist, Get-Process, wmic process list, often checking for security products."),
  t("T1016", "System Network Configuration Discovery", [DI], "ipconfig /all, route print, netsh interface show, arp -a."),
  t("T1033", "System Owner/User Discovery", [DI], "whoami, whoami /all, query user, quser right after initial execution."),
  t("T1482", "Domain Trust Discovery", [DI], "nltest /domain_trusts, nltest /all_trusts, Get-ADTrust, AdFind trustdmp."),

  // ---- Lateral movement
  t("T1021.001", "Remote Desktop Protocol", [LM], "4624 logon type 10, TerminalServices 1149 / 21 / 22 / 25, RDP between workstations."),
  t("T1021.002", "SMB/Windows Admin Shares", [LM], "5140 / 5145 on ADMIN$, C$, IPC$; 4624 type 3 followed by a new service (7045)."),
  t("T1021.006", "Windows Remote Management", [LM], "wsmprovhost.exe children, port 5985/5986 connections, WinRM Operational 6 / 91, Enter-PSSession."),
  t("T1550.002", "Pass the Hash", [DE, LM], "4624 type 3 with NTLM from workstations to many hosts; type 9 logons with seclogo process (sekurlsa::pth)."),
  t("T1550.003", "Pass the Ticket", [DE, LM], "Kerberos tickets used from hosts that never requested them (4769/4624 without matching 4768); klist / Rubeus ptt."),
  t("T1570", "Lateral Tool Transfer", [LM], "Executables written to ADMIN$ / C$ (5145 with WriteData), copy \\\\host\\c$ in command lines."),

  // ---- Collection
  t("T1560", "Archive Collected Data", [CO], "7z, rar, makecab or Compress-Archive creating large archives, often password protected, in staging folders."),
  t("T1005", "Data from Local System", [CO], "Bulk reads of documents, databases or mail stores by an unusual process."),
  t("T1039", "Data from Network Shared Drive", [CO], "One account reading many files across file shares (5145 bursts), often followed by archiving."),
  t("T1114", "Email Collection", [CO], "Mailbox exports, MailItemsAccessed bursts, EWS / Graph access by unfamiliar apps."),
  t("T1114.003", "Email Forwarding Rule", [CO], "New-InboxRule / Set-Mailbox with ForwardTo / ForwardingSmtpAddress to external addresses."),

  // ---- Command and control
  t("T1071.001", "Web Protocols", [C2], "Regular-interval HTTP(S) beacons, odd user agents, JA3/JA4 outliers, rare domains with low traffic volume."),
  t("T1071.004", "DNS", [C2], "Long random subdomains, high TXT query volume, many unique subdomains under one domain from one host."),
  t("T1105", "Ingress Tool Transfer", [C2], "certutil -urlcache, bitsadmin, Invoke-WebRequest, curl or wget fetching executables; Sysmon 11 exe in Temp."),
  t("T1572", "Protocol Tunneling", [C2], "SSH, ngrok, chisel or DNS tunnels; long-lived connections with steady small packets."),
  t("T1090", "Proxy", [C2], "Internal hosts acting as SOCKS / port-forwarding relays (netsh portproxy), Tor or residential proxy egress."),
  t("T1219", "Remote Access Tools", [C2], "AnyDesk, TeamViewer, ScreenConnect, Atera or similar installed without a ticket; connections to their relay domains."),
  t("T1568.002", "Domain Generation Algorithms", [C2], "Many NXDOMAIN answers for random-looking names from one host; high-entropy second-level domains."),
  t("T1102", "Web Service", [C2], "Beacons to Pastebin, GitHub, Discord, Telegram or cloud storage from processes that should not use them."),

  // ---- Exfiltration
  t("T1041", "Exfiltration Over C2 Channel", [EF], "Large outbound byte counts to the same destination as a known beacon; upload/download ratio flips."),
  t("T1048", "Exfiltration Over Alternative Protocol", [EF], "Outbound FTP, SMTP, DNS or raw TCP from hosts that never use them; large transfers off-hours."),
  t("T1567.002", "Exfiltration to Cloud Storage", [EF], "rclone, MEGAsync or uploads to Mega, Dropbox, Google Drive from servers; large POSTs to storage APIs."),

  // ---- Impact
  t("T1486", "Data Encrypted for Impact", [IM], "Mass file renames / new extensions (Sysmon 11 bursts), ransom notes in many folders, high-entropy writes."),
  t("T1490", "Inhibit System Recovery", [IM], "vssadmin delete shadows, wmic shadowcopy delete, bcdedit /set recoveryenabled no, wbadmin delete catalog."),
  t("T1489", "Service Stop", [IM], "net stop / sc stop / taskkill against backup, database and security services (7036 / 7040 bursts)."),
  t("T1485", "Data Destruction", [IM], "Mass deletes, wiper tools, cipher /w, overwriting disks or backups."),
  // ---- Reconnaissance & resource development
  t("T1595", "Active Scanning", [RE], "Bursts of 404s, many ports or paths from one source; scanner user-agents in web and firewall logs."),
  t("T1595.002", "Vulnerability Scanning", [RE], "Requests for known-vulnerable paths (/.env, /wp-admin, /cgi-bin) and scanner UAs like nuclei, sqlmap, nikto."),
  t("T1595.003", "Wordlist Scanning", [RE], "Hundreds of 404s for guessed directories and files from one IP in minutes (dirbuster, gobuster, ffuf)."),
  t("T1583.001", "Domains", [RD], "Newly registered look-alike, typosquat or punycode domains used for phishing or C2."),
  // ---- Execution & persistence (Linux and cloud)
  t("T1059.004", "Unix Shell", [EX], "bash -c / sh -c one-liners, /dev/tcp reverse shells, curl | sh in auditd EXECVE or EDR."),
  t("T1059.006", "Python", [EX], "python -c with socket/subprocess/pty, base64 exec payloads."),
  t("T1053.002", "At", [EX, PE, PR], "at / atd jobs (Linux) or at.exe (legacy Windows) scheduling a command."),
  t("T1053.003", "Cron", [EX, PE, PR], "crontab -e / edits to /etc/crontab, /etc/cron.d, /var/spool/cron with download or shell commands."),
  t("T1037.004", "RC Scripts", [PE, PR], "Changes to /etc/rc.local or rc.d scripts that run at boot."),
  t("T1543.002", "Systemd Service", [PE, PR], "New or modified .service units in /etc/systemd/system; systemctl enable of unknown services."),
  t("T1546.004", "Unix Shell Configuration Modification", [PE, PR], "Writes to .bashrc, .profile, /etc/profile.d adding commands that run at login."),
  t("T1547.006", "Kernel Modules and Extensions", [PE, PR], "insmod / modprobe of unknown modules; rootkit loading."),
  t("T1098.003", "Additional Cloud Roles", [PE, PR], "AuditLogs 'Add member to role' for Global Admin or other privileged roles, especially from unusual actors."),
  t("T1098.004", "SSH Authorized Keys", [PE, PR], "Writes to ~/.ssh/authorized_keys outside of config management."),
  t("T1098.005", "Device Registration", [PE, PR], "Attacker registers their own MFA method or device right after a suspicious sign-in (AuditLogs: User registered security info)."),
  t("T1136", "Create Account", [PE], "Event 4720 (local or domain user created), Entra 'Add user', useradd on Linux."),
  // ---- Privilege escalation
  t("T1548.001", "Setuid and Setgid", [PE, PR, DE], "chmod u+s / find -perm -4000 searches for SUID binaries."),
  t("T1548.003", "Sudo and Sudo Caching", [PE, PR, DE], "Edits to /etc/sudoers, sudo -l enumeration, NOPASSWD entries."),
  t("T1574.006", "Dynamic Linker Hijacking", [PE, PR, DE], "LD_PRELOAD set in commands or /etc/ld.so.preload modified."),
  t("T1611", "Escape to Host", [PR], "Containers run --privileged, mounting the host root or docker.sock, nsenter into PID 1."),
  // ---- Defense evasion
  t("T1027.002", "Software Packing", [DE], "High-entropy executables, UPX or other packer sections, small import tables."),
  t("T1027.006", "HTML Smuggling", [DE], "HTML attachments that build a file in JavaScript (Blob, data: URLs, msSaveBlob) and trigger a download."),
  t("T1027.010", "Command Obfuscation", [DE], "Carets, quotes, %var:~x,y% substrings, string concatenation and env-var tricks in command lines."),
  t("T1027.013", "Encrypted/Encoded File", [DE], "Password-protected ZIPs or encoded payloads that scanners cannot open."),
  t("T1036.002", "Right-to-Left Override", [DE], "U+202E (right-to-left override) in file names, so invoice[RLO]fdp.exe displays as invoiceexe.pdf."),
  t("T1036.007", "Double File Extension", [DE], "invoice.pdf.exe, scan.docx.js: the real extension is the last one."),
  t("T1036.008", "Masquerade File Type", [DE], "File content (magic bytes) does not match its extension, e.g. an MZ executable named .jpg."),
  t("T1070.002", "Clear Linux or Mac System Logs", [DE], "Truncating or deleting /var/log files, journalctl --vacuum, rm of auth.log."),
  t("T1070.003", "Clear Command History", [DE], "history -c, unset HISTFILE, rm ~/.bash_history, Clear-History."),
  t("T1070.006", "Timestomp", [DE], "touch -r / -t on dropped files, or $STANDARD_INFORMATION times older than $FILE_NAME times."),
  t("T1127.001", "MSBuild", [DE], "MSBuild.exe running inline-task .xml/.csproj files from user folders."),
  t("T1202", "Indirect Command Execution", [DE], "forfiles, pcalua or conhost used to launch other programs."),
  t("T1218.004", "InstallUtil", [DE], "InstallUtil.exe /U on a DLL from Temp or user folders."),
  t("T1218.007", "Msiexec", [DE], "msiexec /q /i http://… installing a remote package."),
  t("T1218.008", "Odbcconf", [DE], "odbcconf.exe /a {REGSVR …} loading a DLL."),
  t("T1218.013", "Mavinject", [DE], "mavinject.exe /INJECTRUNNING injecting a DLL into a process."),
  t("T1222.002", "Linux and Mac File and Directory Permissions Modification", [DE], "chmod 777 / chmod +x on files in /tmp or /dev/shm, chattr +i to lock files."),
  t("T1562.004", "Disable or Modify System Firewall", [DE], "netsh advfirewall set allprofiles state off, iptables -F, ufw disable."),
  t("T1564.001", "Hidden Files and Directories", [DE], "attrib +h +s on dropped files; dot-directories in /tmp or home folders."),
  t("T1564.003", "Hidden Window", [DE], "powershell -WindowStyle Hidden / -w hidden, start /min, VBS Run with window style 0."),
  t("T1620", "Reflective Code Loading", [DE], "[Reflection.Assembly]::Load of byte arrays; .NET assemblies loaded with no file on disk."),
  t("T1656", "Impersonation", [DE], "Display-name or Reply-To spoofing and executive/vendor impersonation in BEC emails."),
  t("T1550.004", "Web Session Cookie", [DE, LM], "Session replayed from a new IP or device with no new sign-in (token theft after AiTM phishing)."),
  // ---- Credential access & collection
  t("T1003.008", "/etc/passwd and /etc/shadow", [CA], "Reads or copies of /etc/shadow, unshadow, cat /etc/passwd by non-admin processes."),
  t("T1056.003", "Web Portal Capture", [CA, CO], "Fake login pages and HTML forms posting credentials to attacker domains."),
  t("T1552.004", "Private Keys", [CA], "find / -name id_rsa, reads of *.pem / *.key files, copying ~/.ssh."),
  t("T1557", "Adversary-in-the-Middle", [CA, CO], "AiTM phishing proxies (sign-in from a hosting IP right after the user's, then a session from elsewhere)."),
  t("T1074.001", "Local Data Staging", [CO], "Large archives or copied documents collected in Temp, ProgramData or a single folder before exfiltration."),
  t("T1114.002", "Remote Email Collection", [CO], "MailItemsAccessed from unfamiliar IPs or apps; Graph / EWS bulk mailbox reads."),
  t("T1530", "Data from Cloud Storage", [CO], "Mass FileDownloaded / FileAccessed in SharePoint or OneDrive; storage-account reads from new IPs."),
  t("T1560.001", "Archive via Utility", [CO], "7z / rar / zip / tar of document folders, often with a password (-p)."),
  // ---- Lateral movement, C2, impact
  t("T1534", "Internal Spearphishing", [LM], "A compromised mailbox sending phishing links or attachments to colleagues."),
  t("T1571", "Non-Standard Port", [C2], "HTTP or TLS on a port that does not match the protocol (e.g. HTTPS to 8081 or 4444); compare protocol detected in proxy or Zeek logs with the destination port."),
  t("T1040", "Network Sniffing", [CA, DI], "Packet capture tools on endpoints (Wireshark, tcpdump, pktmon, netsh trace start) and NICs switched to promiscuous mode."),
  t("T1552", "Unsecured Credentials", [CA], "Passwords in clear text: files, registry, scripts, or unencrypted network protocols such as FTP, Telnet, HTTP Basic auth and POP3/IMAP without TLS."),
  t("T1095", "Non-Application Layer Protocol", [C2], "Raw TCP/UDP sockets (System.Net.Sockets.TCPClient, /dev/tcp, nc) to uncommon ports."),
  t("T1573.002", "Asymmetric Cryptography", [C2], "openssl s_client or TLS-wrapped reverse shells to non-standard hosts and ports."),
  t("T1496", "Resource Hijacking", [IM], "Cryptominers: xmrig, stratum+tcp:// pools, sustained high CPU."),
  t("T1499", "Endpoint Denial of Service", [IM], "Floods of requests to one endpoint, 5xx bursts, exhausted worker pools."),

  // ---- Added for the ransomware, insider, OAuth and cloud playbooks
  t("T1484.001", "Group Policy Modification", [DE, PR], "5136 on groupPolicyContainer objects, new scheduled tasks or scripts in SYSVOL Policies folders, GPO edits outside a change window (ransomware deployment)."),
  t("T1213.002", "Sharepoint", [CO], "FileDownloaded / FileSyncDownloadedFull bursts in OfficeActivity, many sites or libraries touched by one user, searches for sensitive keywords."),
  t("T1052.001", "Exfiltration over USB", [EF], "DeviceEvents UsbDriveMounted followed by DeviceFileEvents writes to the removable drive letter; Device Control and DLP removable-storage events."),
  t("T1528", "Steal Application Access Token", [CA], "AuditLogs \"Consent to application\" for an unverified multi-tenant app asking for Mail.Read, Files.ReadWrite.All or offline_access; illicit consent-grant phishing."),
  t("T1550.001", "Application Access Token", [DE, LM], "Graph or Exchange activity by an OAuth app's AppId (MicrosoftGraphActivityLogs, non-interactive sign-ins) without interactive user sign-ins; tokens replayed from new IPs."),
  t("T1098.001", "Additional Cloud Credentials", [PE, PR], "AWS CreateAccessKey / CreateLoginProfile for another user; Entra \"Add service principal credentials\" or new app secrets and certificates."),
  t("T1578.002", "Create Cloud Instance", [DE], "CloudTrail RunInstances or Azure virtualMachines/write from an unusual identity, region or IP, often large GPU instance types (cryptomining)."),
  t("T1580", "Cloud Infrastructure Discovery", [DI], "Bursts of Describe* / List* / Get* calls (DescribeInstances, ListBuckets, GetCallerIdentity) from a new IP or access key."),
  t("T1555.006", "Cloud Secrets Management Stores", [CA], "CloudTrail GetSecretValue / ssm GetParameter with decryption, or Key Vault SecretGet, by an identity that does not normally read secrets."),
  t("T1535", "Unused/Unsupported Cloud Regions", [DE], "Resources created or API calls made in AWS regions or Azure locations the organisation never uses."),
  t("T1562.008", "Disable or Modify Cloud Logs", [DE], "CloudTrail StopLogging / DeleteTrail / PutEventSelectors, Azure diagnostic settings deleted, audit log retention changed."),
];

/** "T1003.001" -> https://attack.mitre.org/techniques/T1003/001/ */
export function techniqueUrl(id) {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

/**
 * Search by ID prefix (t1003 also returns its sub-techniques), or by words that all
 * appear in the ID, name, tactics or hint. Optional tactic filter.
 */
export function searchTechniques(query = "", tactic = "") {
  const q = String(query).trim().toLowerCase();
  let list = tactic ? TECHNIQUES.filter((x) => x.tactics.includes(tactic)) : TECHNIQUES;
  if (!q) return list;
  if (/^t\d/.test(q)) {
    const prefix = q.toUpperCase();
    return list.filter((x) => x.id.startsWith(prefix));
  }
  const words = q.split(/\s+/).filter(Boolean);
  return list.filter((x) => {
    const hay = `${x.id} ${x.name} ${x.tactics.join(" ")} ${x.hint}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}
