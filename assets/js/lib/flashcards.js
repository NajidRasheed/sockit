// SOC Flashcards: card data plus pure spaced-repetition logic (Leitner boxes 1–5).
// The page script (pages/soc-flashcards.js) owns the DOM and localStorage.

export const PROGRESS_KEY = "sockit-flashcards";
export const DAY_MS = 86_400_000;
/** Days until the next review once a card lands in a box. Box 1 is "review again now". */
export const INTERVALS = { 1: 0, 2: 1, 3: 3, 4: 7, 5: 16 };
export const MAX_BOX = 5;
export const RATINGS = ["again", "hard", "good", "easy"];
export const NEW_LIMITS = [10, 20, 50];

// Each deck: [key, front, back, extra?]. Card id = `${deck}-${key}` (stable, do not rename).
const RAW = {
  "win-events": {
    name: "Windows Security event IDs",
    short: "Windows events",
    cards: [
      ["4624", "Windows event ID 4624", "An account was successfully logged on.", "Check Logon Type, source IP / workstation name and the account. Type 10 from an unusual IP or type 3 at odd hours are worth a look."],
      ["4625", "Windows event ID 4625", "An account failed to log on.", "Read Status and Sub Status (e.g. 0xC000006A wrong password, 0xC0000064 unknown user). Many accounts from one IP = spraying; one account, many tries = brute force."],
      ["4634", "Windows event ID 4634", "An account was logged off (the logon session ended).", "Pair with 4624 using the Logon ID to work out session length."],
      ["4647", "Windows event ID 4647", "User-initiated logoff (the user clicked sign out).", "Interactive/RDP sessions often log 4647; network logons usually only 4634."],
      ["4648", "Windows event ID 4648", "A logon was attempted using explicit credentials (e.g. runas, or connecting with different credentials).", "Common in lateral movement: an account using another account's credentials to reach a remote host."],
      ["4672", "Windows event ID 4672", "Special privileges assigned to new logon (an admin-equivalent logon).", "Logged right after 4624 for privileged accounts. A normal user suddenly getting 4672 is a red flag."],
      ["4688", "Windows event ID 4688", "A new process has been created.", "Enable \"Include command line in process creation events\" so the Process Command Line field is filled. Check the parent process too."],
      ["4689", "Windows event ID 4689", "A process has exited.", "Use with 4688 (same Process ID) to see how long a process ran."],
      ["4697", "Windows event ID 4697", "A service was installed in the system (Security log).", "Look at the service file name: services running from Temp, user folders or with encoded PowerShell are suspicious. System-log twin: 7045."],
      ["4698", "Windows event ID 4698", "A scheduled task was created.", "The event holds the task XML: check the command, arguments, trigger and the account it runs as."],
      ["4699", "Windows event ID 4699", "A scheduled task was deleted.", "A task created and deleted within minutes can be an attacker running something once remotely."],
      ["4702", "Windows event ID 4702", "A scheduled task was updated.", "An existing legitimate task changed to run a new command is a quiet persistence trick."],
      ["4719", "Windows event ID 4719", "System audit policy was changed.", "Attackers disable auditing to hide. Check who changed it and which categories were turned off."],
      ["4720", "Windows event ID 4720", "A user account was created.", "Check who created it (Subject) and whether a ticket/change exists. Follow up with 4722 and group-add events."],
      ["4722", "Windows event ID 4722", "A user account was enabled.", "Re-enabled dormant or disabled accounts are a known persistence method."],
      ["4723", "Windows event ID 4723", "An attempt was made to change an account's password (by the user themselves).", "Compare with 4724, which is someone resetting another account's password."],
      ["4724", "Windows event ID 4724", "An attempt was made to reset another account's password.", "Check the Subject account: helpdesk staff are expected; a random user or service account is not."],
      ["4725", "Windows event ID 4725", "A user account was disabled.", "Expected during offboarding or containment; unexpected disables can be sabotage."],
      ["4726", "Windows event ID 4726", "A user account was deleted.", "Account created then deleted soon after can hide attacker activity."],
      ["4728", "Windows event ID 4728", "A member was added to a security-enabled global group.", "Watch additions to Domain Admins and other privileged groups."],
      ["4732", "Windows event ID 4732", "A member was added to a security-enabled local group.", "Additions to the local Administrators group on a host are a common escalation step."],
      ["4756", "Windows event ID 4756", "A member was added to a security-enabled universal group.", "Enterprise Admins is a universal group: any addition is high priority."],
      ["4738", "Windows event ID 4738", "A user account was changed.", "Look at which attributes changed, e.g. \"Don't require preauth\" being set (AS-REP roasting setup)."],
      ["4740", "Windows event ID 4740", "A user account was locked out.", "Logged on the domain controller; the Caller Computer Name shows where the bad attempts came from."],
      ["4767", "Windows event ID 4767", "A user account was unlocked.", "Check who unlocked it and whether failures resumed straight after."],
      ["4768", "Windows event ID 4768", "A Kerberos authentication ticket (TGT) was requested.", "Failures carry a Kerberos result code (e.g. 0x6 unknown user, 0x12 revoked). Pre-auth type 0 can mean AS-REP roasting."],
      ["4769", "Windows event ID 4769", "A Kerberos service ticket (TGS) was requested.", "Many service tickets with encryption type 0x17 (RC4) from one user in a short time suggests Kerberoasting."],
      ["4771", "Windows event ID 4771", "Kerberos pre-authentication failed.", "Failure code 0x18 = bad password. Lots of 0x18 across many accounts = password spraying over Kerberos."],
      ["4776", "Windows event ID 4776", "The computer attempted to validate the credentials for an account (NTLM authentication).", "Error code 0xC000006A = bad password, 0xC0000064 = unknown user. NTLM use where Kerberos is expected is worth noting."],
      ["4798", "Windows event ID 4798", "A user's local group membership was enumerated.", "Bursts from unusual processes can indicate discovery tooling."],
      ["4799", "Windows event ID 4799", "A security-enabled local group membership was enumerated.", "E.g. something listing the local Administrators group: a discovery step."],
      ["5140", "Windows event ID 5140", "A network share object was accessed.", "Access to ADMIN$ or C$ from a workstation is a lateral-movement clue."],
      ["5145", "Windows event ID 5145", "A network share object was checked to see whether the client can be granted access (detailed file share).", "Very noisy; useful to see exact files touched over SMB (e.g. files dropped into ADMIN$)."],
      ["4663", "Windows event ID 4663", "An attempt was made to access an object (file, folder, registry key) — needs object auditing (SACL).", "Mass 4663 write/delete on file shares can be an early ransomware signal."],
      ["1102", "Windows event ID 1102", "The audit (Security) log was cleared.", "Almost always worth escalating unless it is a documented admin action. Check who did it and what happened just before."],
      ["104", "Windows System log event ID 104", "An event log was cleared (logged in the System log).", "Pairs with 1102; attackers often clear System and Security together."],
      ["7045", "Windows System log event ID 7045", "A new service was installed in the system.", "Random service names or image paths with cmd.exe /c, PowerShell or Temp folders are classic remote execution artifacts."],
      ["7036", "Windows System log event ID 7036", "A service entered the running or stopped state.", "Security tools' services stopping unexpectedly can be defense evasion."],
      ["4104", "PowerShell event ID 4104 (Microsoft-Windows-PowerShell/Operational)", "Script block logging: the de-obfuscated text of PowerShell code that was run.", "Search for IEX, DownloadString, -enc, FromBase64String, AMSI bypass strings. Long scripts are split over several 4104 events."],
      ["4103", "PowerShell event ID 4103", "Module logging: pipeline execution details (commands and parameters).", "Complements 4104; shows the cmdlets invoked and their bound parameters."],
      ["5156", "Windows event ID 5156", "The Windows Filtering Platform allowed a connection.", "Gives process, source and destination for network connections when WFP auditing is on (very noisy)."],
    ],
  },
  "logon-types": {
    name: "Logon types",
    short: "Logon types",
    cards: [
      ["2", "Logon type 2", "Interactive — someone logged on at the keyboard/console.", "Interactive logons on servers by non-admins are unusual."],
      ["3", "Logon type 3", "Network — access over the network (SMB share, many remote tools).", "The most common type. Bursts of type 3 failures from one host = spraying or brute force."],
      ["4", "Logon type 4", "Batch — used by scheduled tasks.", "A new account suddenly logging type 4 may mean a new scheduled task."],
      ["5", "Logon type 5", "Service — a service started under a configured account.", "Failures (4625 type 5) often mean a service account password changed."],
      ["7", "Logon type 7", "Unlock — the workstation was unlocked.", "Normal user activity; useful for building a user's timeline."],
      ["8", "Logon type 8", "NetworkCleartext — the password was sent in clear text over the network (e.g. basic auth to IIS).", "Means credentials could be sniffed; find the application doing it."],
      ["9", "Logon type 9", "NewCredentials — runas /netonly: local identity unchanged, new credentials used for network connections.", "Seen with some credential-theft and pass-the-hash tooling."],
      ["10", "Logon type 10", "RemoteInteractive — Remote Desktop (RDP) logon.", "Check the source IP: RDP from the internet or from an unexpected workstation is a priority."],
      ["11", "Logon type 11", "CachedInteractive — logon with cached domain credentials (no DC contacted).", "Typical for laptops off the network."],
      ["12", "Logon type 12", "CachedRemoteInteractive — RDP using cached credentials.", "Same idea as type 11, but over Remote Desktop."],
      ["13", "Logon type 13", "CachedUnlock — unlock using cached credentials.", "Seen on machines that can't reach a domain controller."],
      ["where", "Where do you find the logon type?", "In the Logon Type field of 4624 (success) and 4625 (failure) events.", "Always read it before judging a logon: type 3 and type 10 tell very different stories."],
    ],
  },
  sysmon: {
    name: "Sysmon event IDs",
    short: "Sysmon",
    cards: [
      ["1", "Sysmon event ID 1", "Process creation (with full command line, hashes, parent process).", "The key event for triage: check ParentImage, CommandLine, user and hashes."],
      ["2", "Sysmon event ID 2", "A process changed a file creation time (timestomping).", "Attackers backdate dropped files so they blend in."],
      ["3", "Sysmon event ID 3", "Network connection (process, source/destination IP and port).", "Unusual processes making outbound connections (e.g. a document reader talking to the internet)."],
      ["4", "Sysmon event ID 4", "Sysmon service state changed (started/stopped).", "Sysmon stopping unexpectedly is possible tampering."],
      ["5", "Sysmon event ID 5", "Process terminated.", "Gives process lifetime together with event 1."],
      ["6", "Sysmon event ID 6", "Driver loaded.", "Check signature: unsigned or vulnerable drivers are used to kill security tools."],
      ["7", "Sysmon event ID 7", "Image loaded (a DLL loaded into a process).", "Used to catch DLL sideloading: a signed app loading a DLL from its own odd folder."],
      ["8", "Sysmon event ID 8", "CreateRemoteThread — a process created a thread in another process.", "Classic process-injection signal."],
      ["9", "Sysmon event ID 9", "RawAccessRead — raw read of a drive (\\\\.\\ device).", "Can indicate reading locked files such as NTDS.dit directly from disk."],
      ["10", "Sysmon event ID 10", "ProcessAccess — one process opened another.", "TargetImage lsass.exe with suspicious GrantedAccess (e.g. 0x1010) = possible credential dumping."],
      ["11", "Sysmon event ID 11", "FileCreate — a file was created or overwritten.", "Watch Startup folders, Temp, and executables written by browsers or office apps."],
      ["12", "Sysmon event ID 12", "Registry object (key) created or deleted.", "Part of the registry trio 12/13/14."],
      ["13", "Sysmon event ID 13", "Registry value set.", "Run / RunOnce keys and service ImagePath changes = persistence."],
      ["14", "Sysmon event ID 14", "Registry key or value renamed.", "Rare; can be used to hide persistence."],
      ["15", "Sysmon event ID 15", "FileCreateStreamHash — a named file stream (alternate data stream) was created.", "Zone.Identifier streams show a file came from the internet; other ADS can hide payloads."],
      ["16", "Sysmon event ID 16", "Sysmon configuration changed.", "Unexpected config changes can blind monitoring."],
      ["17", "Sysmon event ID 17", "Named pipe created.", "Some C2 frameworks use well-known default pipe names."],
      ["18", "Sysmon event ID 18", "Named pipe connected.", "Pipes between hosts can indicate SMB-based C2 or lateral movement."],
      ["19-21", "Sysmon event IDs 19, 20, 21", "WMI event filter, consumer and filter-to-consumer binding activity.", "WMI subscriptions are a stealthy persistence method; any new consumer is worth reviewing."],
      ["22", "Sysmon event ID 22", "DNS query (process and name queried).", "Ties domains to the process that looked them up — great for C2 and DGA hunting."],
      ["23", "Sysmon event ID 23", "FileDelete — file deleted and archived.", "Recovers tools attackers delete to cover tracks."],
      ["24", "Sysmon event ID 24", "Clipboard change.", "Rarely enabled; can catch clipboard theft."],
      ["25", "Sysmon event ID 25", "Process tampering (e.g. process hollowing or herpaderping detected).", "High-value signal of injection techniques."],
      ["26", "Sysmon event ID 26", "FileDeleteDetected — file deletion logged without archiving.", "Lighter-weight alternative to event 23."],
      ["27", "Sysmon event ID 27", "FileBlockExecutable — Sysmon blocked an executable file from being written.", "Requires a blocking rule in the config."],
      ["28", "Sysmon event ID 28", "FileBlockShredding — Sysmon blocked file shredding.", "Stops tools from securely wiping evidence."],
      ["29", "Sysmon event ID 29", "FileExecutableDetected — an executable (PE) file was created.", "Useful to spot new binaries dropped to disk."],
    ],
  },
  ports: {
    name: "Common ports & protocols",
    short: "Ports",
    cards: [
      ["20-21", "TCP 20 / 21", "FTP (21 control, 20 data in active mode). Clear-text credentials.", "FTP to the internet from a server can be exfiltration."],
      ["22", "TCP 22", "SSH (also SFTP / SCP).", "Many failures from one source = brute force; outbound SSH from workstations is unusual."],
      ["23", "TCP 23", "Telnet — clear-text remote shell.", "Should not be exposed; common target for IoT botnets."],
      ["25", "TCP 25", "SMTP (server-to-server mail relay).", "Workstations sending on 25 directly can mean a spam bot."],
      ["53", "Port 53 (UDP and TCP)", "DNS. UDP for normal queries; TCP for large responses and zone transfers.", "Huge volumes or long random subdomains can be DNS tunnelling."],
      ["67-68", "UDP 67 / 68", "DHCP (67 server, 68 client).", "DHCP logs map an IP to a MAC/hostname at a point in time."],
      ["69", "UDP 69", "TFTP — trivial file transfer, no authentication.", "Used by network devices; also abused to move files."],
      ["80", "TCP 80", "HTTP (unencrypted web).", "Proxy logs show the full URL, user agent and response size."],
      ["88", "Port 88", "Kerberos authentication (domain controllers).", "Kerberos traffic to something that is not a DC is odd."],
      ["110", "TCP 110", "POP3 (mail retrieval, clear text).", "Secure version is 995."],
      ["123", "UDP 123", "NTP — time synchronisation.", "Wrong time breaks Kerberos and log correlation."],
      ["135", "TCP 135", "Microsoft RPC endpoint mapper (DCOM, WMI, many admin tools).", "Remote WMI/DCOM lateral movement starts here, then moves to high ports."],
      ["137-139", "Ports 137–139", "NetBIOS (name service 137, datagram 138, session 139).", "Legacy; should not be reachable from the internet."],
      ["143", "TCP 143", "IMAP (mail retrieval).", "Secure version is 993. Legacy IMAP auth is often used in password spraying."],
      ["161-162", "UDP 161 / 162", "SNMP (161 queries, 162 traps).", "Default community strings like \"public\" leak device info."],
      ["389", "Port 389", "LDAP (directory queries).", "Large LDAP query bursts from a workstation can be AD enumeration."],
      ["443", "TCP 443", "HTTPS (HTTP over TLS).", "Most C2 hides here; look at SNI, certificate, JA3 and beacon timing rather than the port."],
      ["445", "TCP 445", "SMB (file sharing, admin shares, remote service creation).", "Workstation-to-workstation SMB is a lateral-movement and worm signal."],
      ["465", "TCP 465", "SMTP over implicit TLS (SMTPS).", "Mail submission with TLS from the start."],
      ["514", "UDP 514", "Syslog (traditional, unencrypted).", "TLS syslog usually uses TCP 6514."],
      ["587", "TCP 587", "SMTP submission (clients sending mail, usually with STARTTLS).", "Normal for mail clients; odd from servers that shouldn't send mail."],
      ["636", "TCP 636", "LDAPS (LDAP over TLS).", "Global Catalog uses 3268 (3269 with TLS)."],
      ["993", "TCP 993", "IMAPS (IMAP over TLS).", ""],
      ["995", "TCP 995", "POP3S (POP3 over TLS).", ""],
      ["1433", "TCP 1433", "MSSQL (SQL Server database).", "Database ports exposed to the internet get brute forced constantly."],
      ["3306", "TCP 3306", "MySQL / MariaDB database.", ""],
      ["3389", "TCP 3389", "RDP — Remote Desktop Protocol.", "RDP exposed to the internet is a top ransomware entry point."],
      ["5985", "TCP 5985 / 5986", "WinRM — Windows Remote Management (5985 HTTP, 5986 HTTPS). Used by PowerShell remoting.", "wsmprovhost.exe spawning processes = remote PowerShell on that host."],
      ["5900", "TCP 5900", "VNC remote desktop.", "Unapproved remote-access tools are a common finding."],
      ["8080", "TCP 8080", "HTTP alternative — often web proxies or app servers.", "Also 8443 for alternative HTTPS."],
      ["500-4500", "UDP 500 / 4500", "IPsec VPN: IKE (500) and NAT traversal (4500).", ""],
      ["1812", "UDP 1812 / 1813", "RADIUS authentication / accounting.", "Network device and VPN logins often authenticate through RADIUS."],
      ["4444", "TCP 4444", "No official service; a common default listener port for exploit frameworks and reverse shells.", "Any port can be used, but 4444 outbound is a classic lab indicator."],
    ],
  },
  "auth-codes": {
    name: "Logon status & Kerberos failure codes",
    short: "Failure codes",
    cards: [
      ["c000006a", "Status / Sub Status 0xC000006A", "Correct user name, wrong password.", "Many 0xC000006A for one account = brute force; across many accounts = spraying."],
      ["c0000064", "Status / Sub Status 0xC0000064", "User name does not exist.", "Lots of these suggest username enumeration or a list-based attack."],
      ["c000006d", "Status 0xC000006D", "Generic logon failure — bad user name or authentication info. Read the Sub Status for the real reason.", "Usually paired with sub status 0xC000006A or 0xC0000064."],
      ["c000006e", "Sub Status 0xC000006E", "Account restriction (e.g. blank passwords not allowed, or other policy restriction).", ""],
      ["c000006f", "Sub Status 0xC000006F", "Logon outside the account's allowed hours.", ""],
      ["c0000070", "Sub Status 0xC0000070", "Logon from a workstation the account is not allowed to use.", ""],
      ["c0000071", "Sub Status 0xC0000071", "The password has expired.", "Often an old saved credential on a device or service."],
      ["c0000072", "Sub Status 0xC0000072", "The account is disabled.", "Attempts on disabled accounts (e.g. ex-employees) deserve a look."],
      ["c0000193", "Sub Status 0xC0000193", "The account has expired.", ""],
      ["c0000224", "Sub Status 0xC0000224", "User must change password at next logon.", ""],
      ["c0000234", "Status 0xC0000234", "The account is locked out.", "Pair with 4740 on the DC to find the source of the bad attempts."],
      ["c000015b", "Sub Status 0xC000015B", "The user has not been granted the requested logon type (logon right) on this machine.", "E.g. an account denied RDP trying type 10."],
      ["c0000133", "Status 0xC0000133", "Clock out of sync between the client and the domain controller.", ""],
      ["krb-6", "Kerberos failure code 0x6", "KDC_ERR_C_PRINCIPAL_UNKNOWN — the user name does not exist in the domain.", "In 4768 events; many of these = username enumeration."],
      ["krb-7", "Kerberos failure code 0x7", "KDC_ERR_S_PRINCIPAL_UNKNOWN — the requested service (SPN) was not found.", ""],
      ["krb-12", "Kerberos failure code 0x12", "KDC_ERR_CLIENT_REVOKED — account disabled, expired or locked out.", ""],
      ["krb-17", "Kerberos failure code 0x17", "KDC_ERR_KEY_EXPIRED — the password has expired.", "Don't confuse with ticket encryption type 0x17 (RC4) in 4769."],
      ["krb-18", "Kerberos failure code 0x18", "KDC_ERR_PREAUTH_FAILED — wrong password.", "Seen in 4771 (and 4768 failures). Spraying over Kerberos shows as many 0x18 across accounts."],
      ["krb-19", "Kerberos code 0x19", "KDC_ERR_PREAUTH_REQUIRED — pre-authentication is required (normal first step).", "Usually harmless; the client retries with pre-auth."],
      ["krb-20", "Kerberos failure code 0x20", "KRB_AP_ERR_TKT_EXPIRED — the ticket has expired.", "Normal noise; clients request a new ticket."],
      ["krb-25", "Kerberos failure code 0x25", "KRB_AP_ERR_SKEW — clock skew too great (default tolerance 5 minutes).", "Fix time sync (NTP)."],
      ["etype-17", "Ticket encryption type 0x17 in a 4769 event", "RC4-HMAC — a weak encryption type. Requests for RC4 service tickets are a Kerberoasting indicator.", "Modern clients normally use 0x12 (AES256-CTS-HMAC-SHA1-96)."],
      ["etype-12", "Ticket encryption type 0x12", "AES256-CTS-HMAC-SHA1-96 — the normal modern Kerberos encryption type.", "0x11 is AES128."],
      ["preauth-0", "4768 with Pre-Authentication Type 0", "The TGT was issued without pre-authentication — the account has \"Do not require Kerberos preauthentication\" set.", "These accounts can be AS-REP roasted; check why the flag is set."],
    ],
  },
  attack: {
    name: "MITRE ATT&CK tactics & techniques",
    short: "ATT&CK",
    cards: [
      ["ta0043", "TA0043", "Reconnaissance — gathering information to plan the attack.", ""],
      ["ta0042", "TA0042", "Resource Development — setting up infrastructure, accounts and tools (domains, servers, malware).", ""],
      ["ta0001", "TA0001", "Initial Access — getting a first foothold (phishing, exploiting public apps, valid accounts).", ""],
      ["ta0002", "TA0002", "Execution — running attacker-controlled code.", ""],
      ["ta0003", "TA0003", "Persistence — keeping access across restarts and credential changes.", ""],
      ["ta0004", "TA0004", "Privilege Escalation — gaining higher permissions (admin, SYSTEM, root).", ""],
      ["ta0005", "TA0005", "Defense Evasion — avoiding detection (obfuscation, disabling tools, clearing logs).", ""],
      ["ta0006", "TA0006", "Credential Access — stealing account names and passwords/hashes/tickets.", ""],
      ["ta0007", "TA0007", "Discovery — learning about the environment (accounts, hosts, network).", ""],
      ["ta0008", "TA0008", "Lateral Movement — moving to other systems.", ""],
      ["ta0009", "TA0009", "Collection — gathering data of interest before taking it.", ""],
      ["ta0011", "TA0011", "Command and Control — communicating with compromised systems.", ""],
      ["ta0010", "TA0010", "Exfiltration — stealing data out of the network.", ""],
      ["ta0040", "TA0040", "Impact — disrupting, destroying or encrypting systems and data.", ""],
      ["count", "How many tactics are in the ATT&CK Enterprise matrix?", "14 — from Reconnaissance (TA0043) to Impact (TA0040).", ""],
      ["t1566", "T1566", "Phishing (sub-techniques: .001 attachment, .002 link, .003 via service, .004 voice).", "Tactic: Initial Access."],
      ["t1059-001", "T1059.001", "Command and Scripting Interpreter: PowerShell.", "Tactic: Execution. Check 4104 script block logs."],
      ["t1059-003", "T1059.003", "Command and Scripting Interpreter: Windows Command Shell (cmd.exe).", ""],
      ["t1078", "T1078", "Valid Accounts — using legitimate credentials.", "Spans Initial Access, Persistence, Privilege Escalation and Defense Evasion."],
      ["t1110-001", "T1110.001", "Brute Force: Password Guessing.", "Many passwords against one account."],
      ["t1110-003", "T1110.003", "Brute Force: Password Spraying.", "One or a few common passwords against many accounts, slowly, to avoid lockout."],
      ["t1003-001", "T1003.001", "OS Credential Dumping: LSASS Memory.", "Sysmon 10 with TargetImage lsass.exe; comsvcs.dll MiniDump in a command line."],
      ["t1558-003", "T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting.", "4769 with RC4 (0x17) tickets for many SPNs."],
      ["t1021-001", "T1021.001", "Remote Services: Remote Desktop Protocol.", "Tactic: Lateral Movement. 4624 logon type 10."],
      ["t1021-002", "T1021.002", "Remote Services: SMB/Windows Admin Shares.", "ADMIN$/C$ access (5140) plus remote service creation."],
      ["t1053-005", "T1053.005", "Scheduled Task/Job: Scheduled Task.", "4698 events; schtasks.exe /create in command lines."],
      ["t1547-001", "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder.", "Sysmon 13 on ...\\CurrentVersion\\Run; files in the Startup folder."],
      ["t1543-003", "T1543.003", "Create or Modify System Process: Windows Service.", "7045 / 4697 events."],
      ["t1071", "T1071", "Application Layer Protocol — C2 over web, DNS, mail, etc. (.001 Web, .004 DNS).", "Tactic: Command and Control."],
      ["t1105", "T1105", "Ingress Tool Transfer — downloading tools into the environment.", "certutil -urlcache, curl, PowerShell downloads."],
      ["t1486", "T1486", "Data Encrypted for Impact (ransomware).", "Tactic: Impact."],
      ["t1490", "T1490", "Inhibit System Recovery — deleting shadow copies or backups.", "vssadmin delete shadows, wbadmin delete catalog."],
      ["t1048", "T1048", "Exfiltration Over Alternative Protocol (e.g. FTP, DNS, other non-C2 protocols).", ""],
      ["t1041", "T1041", "Exfiltration Over C2 Channel.", ""],
      ["t1190", "T1190", "Exploit Public-Facing Application.", "Tactic: Initial Access. Check web/WAF logs and child processes of the web server."],
      ["t1204-002", "T1204.002", "User Execution: Malicious File (the user opens the attachment).", ""],
      ["t1218", "T1218", "System Binary Proxy Execution — abusing signed Windows binaries (rundll32, mshta, regsvr32…).", "Tactic: Defense Evasion."],
      ["t1027", "T1027", "Obfuscated Files or Information.", "Base64 -enc PowerShell, packed binaries, string concatenation."],
      ["t1055", "T1055", "Process Injection.", "Sysmon 8 (CreateRemoteThread), 10 and 25."],
      ["t1070-001", "T1070.001", "Indicator Removal: Clear Windows Event Logs.", "1102 / 104 events; wevtutil cl."],
      ["t1562-001", "T1562.001", "Impair Defenses: Disable or Modify Tools.", "Security service stopped, exclusions added, tamper alerts."],
      ["t1046", "T1046", "Network Service Discovery (port scanning).", ""],
      ["t1087", "T1087", "Account Discovery.", "net user /domain, net group \"Domain Admins\" /domain."],
      ["t1133", "T1133", "External Remote Services (VPN, RDP gateways, etc.).", "Tactic: Initial Access and Persistence."],
    ],
  },
  email: {
    name: "Email security",
    short: "Email",
    cards: [
      ["spf", "SPF", "Sender Policy Framework — a DNS TXT record listing which servers may send mail for a domain. Checked against the envelope sender (Return-Path).", "SPF pass alone doesn't prove the visible From address is genuine."],
      ["spf-all", "SPF ~all vs -all", "~all = softfail (accept but mark), -all = hard fail (reject unauthorised senders).", "?all is neutral; +all allows anyone (misconfiguration)."],
      ["spf-limit", "SPF lookup limit", "An SPF check may use at most 10 DNS lookups; more gives a permerror.", ""],
      ["dkim", "DKIM", "DomainKeys Identified Mail — a cryptographic signature over headers/body; the public key is in DNS at selector._domainkey.domain.", "d= is the signing domain, s= the selector."],
      ["dmarc", "DMARC", "Domain-based Message Authentication, Reporting and Conformance — passes if SPF or DKIM passes AND is aligned with the From domain; the policy says what to do on failure.", "Record lives at _dmarc.domain."],
      ["dmarc-p", "DMARC policies", "p=none (monitor only), p=quarantine (spam/junk), p=reject (refuse the message).", ""],
      ["alignment", "DMARC alignment", "The domain that passed SPF (Return-Path) or DKIM (d=) must match the visible From domain — relaxed allows subdomains, strict needs an exact match.", "A message can pass SPF for an attacker domain yet fail DMARC for the spoofed From."],
      ["auth-results", "Authentication-Results header", "Added by the receiving server; records the spf=, dkim= and dmarc= verdicts.", "Trust the one added by your own mail gateway, not ones higher up that the sender could forge."],
      ["received", "How do you read the Received chain?", "Bottom to top: the lowest Received header is the first hop (closest to the sender); each server adds a line on top.", "Look for the first external hop and its IP; headers below it can be forged."],
      ["return-path", "Return-Path (envelope from)", "The address bounces go to; the one SPF checks. Can differ from the visible From.", ""],
      ["reply-to", "Reply-To mismatch", "Replies go to a different address than the From — a classic BEC and phishing sign.", "E.g. From ceo@corp.example, Reply-To ceo.office@freemail.example."],
      ["message-id", "Message-ID", "A unique ID set by the sending system; its domain usually matches the sender's infrastructure.", "Useful for searching the mail gateway for every copy of a message."],
      ["bec", "BEC", "Business Email Compromise — fraud via email impersonating executives, vendors or staff, usually to redirect payments or steal data. Often no malware or links.", "Check bank-detail change requests by phone using a known number."],
      ["typosquat", "Typosquatting", "Registering misspelled domains (e.g. examp1e.example, exampel.example) to fool users.", ""],
      ["homoglyph", "Homoglyph / IDN spoofing", "Using look-alike characters (e.g. Cyrillic а for Latin a) in a domain; shown as punycode xn--… underneath.", ""],
      ["display-name", "Display-name spoofing", "The From display name says a trusted person but the actual address is unrelated.", "Mobile mail apps often hide the address — check the header."],
      ["lookalike", "Lookalike / cousin domain", "A domain resembling the real one, e.g. corp-example.example or corp.example-support.example.", "Check the domain's registration age; newly registered domains are high risk."],
      ["arc", "ARC", "Authenticated Received Chain — lets forwarders/lists record the original authentication results so DMARC can be evaluated after the message is changed.", ""],
      ["quishing", "Quishing", "Phishing with a QR code (often an image or PDF) so the link escapes URL scanning and is opened on a phone.", ""],
      ["thread-hijack", "Thread hijacking", "The attacker replies inside a real, stolen email conversation to make a malicious link or attachment look expected.", ""],
      ["html-smuggling", "HTML smuggling", "An HTML attachment that builds and downloads the payload in the browser with JavaScript, bypassing gateway file scanning.", ""],
      ["cred-harvest", "Credential-harvesting page", "A fake sign-in page that captures usernames and passwords (sometimes MFA codes via adversary-in-the-middle).", "Check who submitted credentials (proxy POSTs) and reset those accounts plus revoke sessions."],
      ["containment", "First steps after a phishing click is confirmed", "Find all recipients and remove the message, block sender/URL/domain, check who clicked or entered credentials, reset passwords and revoke sessions, scan the endpoint.", ""],
    ],
  },
  malware: {
    name: "Malware & attack types",
    short: "Malware",
    cards: [
      ["ransomware", "Ransomware", "Malware that encrypts files (and often steals them first) to demand payment.", "Early signs: shadow copy deletion, mass file renames, ransom notes, many SMB writes."],
      ["double-extortion", "Double extortion", "Ransomware groups steal data before encrypting, then threaten to leak it.", "Look for large outbound transfers before the encryption."],
      ["rat", "RAT", "Remote Access Trojan — gives the attacker full remote control (shell, files, screen, keylogging).", ""],
      ["infostealer", "Infostealer", "Malware that steals saved browser passwords, cookies, session tokens and crypto wallets.", "Stolen session cookies can bypass MFA — revoke sessions, not just passwords."],
      ["worm", "Worm", "Self-propagating malware that spreads across networks without user action.", ""],
      ["trojan", "Trojan", "Malware disguised as legitimate software.", ""],
      ["rootkit", "Rootkit", "Malware that hides itself (and other malware) by hooking the OS, often at kernel level.", "Bootkits go further and load before the OS."],
      ["loader", "Loader / dropper", "First-stage malware whose job is to download or unpack the next payload.", ""],
      ["keylogger", "Keylogger", "Records keystrokes to capture credentials and messages.", ""],
      ["botnet", "Botnet", "A network of infected machines controlled together (spam, DDoS, credential stuffing).", ""],
      ["wiper", "Wiper", "Destructive malware that erases data or disks with no real recovery option.", ""],
      ["cryptominer", "Cryptominer / cryptojacking", "Malware that uses victim CPU/GPU to mine cryptocurrency.", "Signs: high CPU, connections to mining pools."],
      ["webshell", "Web shell", "A script uploaded to a web server that gives remote command execution through HTTP.", "Web server processes (w3wp, httpd) spawning cmd/sh is a key alert."],
      ["lolbins", "LOLBins", "Living-off-the-land binaries — legitimate system tools (certutil, mshta, rundll32, regsvr32, bitsadmin) abused by attackers.", "Judge by command line and parent process, not the binary name."],
      ["fileless", "Fileless malware", "Malware that runs mostly in memory or through scripts/registry without dropping a normal executable.", "Script block logs (4104) and memory analysis matter here."],
      ["c2", "C2", "Command and control — the channel compromised hosts use to receive instructions and send data.", ""],
      ["beaconing", "Beaconing", "Regular check-ins from an infected host to C2, often with jitter (random variation) to look less regular.", "Look for many connections to one destination with similar size and timing."],
      ["dga", "DGA", "Domain Generation Algorithm — malware generates many pseudo-random domains; the attacker registers a few.", "Many NXDOMAIN responses for random-looking names."],
      ["fast-flux", "Fast flux", "Rapidly changing the IPs behind a domain (short TTLs, many A records) to keep C2 or phishing online.", ""],
      ["sideloading", "DLL sideloading", "Placing a malicious DLL next to a legitimate signed program that loads it by name.", "Signed binary running from an unusual folder with a DLL beside it."],
      ["hollowing", "Process hollowing", "Starting a legitimate process suspended, replacing its memory with malicious code, then resuming it.", ""],
      ["macro", "Macro malware", "Office documents with VBA macros that run code when enabled.", "Office apps spawning PowerShell/cmd is a top alert."],
      ["supply-chain", "Supply-chain attack", "Compromising software or a vendor that many victims trust, so the malware arrives through a legitimate update.", ""],
      ["credential-stuffing", "Credential stuffing", "Trying username/password pairs leaked from other breaches against your logins.", "Differs from spraying: real pairs, many different passwords."],
    ],
  },
  ir: {
    name: "Incident response",
    short: "IR",
    cards: [
      ["nist-phases", "NIST SP 800-61 (Rev. 2) incident response phases", "1. Preparation  2. Detection & Analysis  3. Containment, Eradication & Recovery  4. Post-Incident Activity.", "Rev. 3 (2025) maps IR to the CSF 2.0 functions (Govern, Identify, Protect, Detect, Respond, Recover), but the Rev. 2 phases are still widely asked."],
      ["picerl", "PICERL", "SANS IR steps: Preparation, Identification, Containment, Eradication, Recovery, Lessons learned.", ""],
      ["contain-vs-erad", "Containment vs eradication", "Containment stops the spread (isolate host, disable account). Eradication removes the cause (malware, persistence, attacker access).", "Contain first, then eradicate — otherwise the attacker can react."],
      ["short-long", "Short-term vs long-term containment", "Short-term: immediate stop (network isolation). Long-term: temporary fixes that keep business running while you prepare a clean rebuild.", ""],
      ["recovery", "Recovery", "Restoring systems to normal operation and monitoring them closely for signs of reinfection.", ""],
      ["lessons", "Lessons learned", "A review after the incident: what happened, what worked, what to improve (detections, playbooks, controls).", ""],
      ["coc", "Chain of custody", "A documented record of who collected, handled and stored evidence, when and how — so it stays trustworthy.", "Hash evidence (e.g. SHA-256) at collection and record each transfer."],
      ["volatility", "Order of volatility", "Collect the most volatile evidence first: memory, network connections, running processes, then disk, then logs/backups.", "Described in RFC 3227."],
      ["tp", "True positive (TP)", "The alert fired and the malicious activity really happened.", ""],
      ["fp", "False positive (FP)", "The alert fired but the suspected activity did not happen (wrong detection).", "Tune the rule; document why it was wrong."],
      ["btp", "Benign true positive (BTP)", "The rule matched real activity correctly, but it was authorised/expected (e.g. a pentest or admin script).", ""],
      ["fn", "False negative (FN)", "Malicious activity happened but no alert fired.", "The most dangerous outcome; found through hunting or incidents."],
      ["event-incident", "Event vs incident", "An event is any observable occurrence. An incident is an event (or set) that violates security policy or threatens CIA.", ""],
      ["mttd", "MTTD", "Mean Time To Detect — average time from an incident starting to it being detected.", ""],
      ["mttr", "MTTR", "Mean Time To Respond (or Resolve/Recover) — average time from detection to containment/resolution.", "Always check how a team defines it."],
      ["mtta", "MTTA", "Mean Time To Acknowledge — how quickly an analyst picks up an alert.", ""],
      ["sev-pri", "Severity vs priority", "Severity = how bad the impact is. Priority = how urgently to handle it (severity plus asset value, scope, business context).", "A medium-severity alert on a domain controller can be top priority."],
      ["sla", "SLA", "Service Level Agreement — agreed response/resolution times, usually per priority (e.g. P1 acknowledged within 15 minutes).", ""],
      ["escalation", "When should an L1 escalate?", "When there is confirmed or likely compromise, privileged accounts or critical assets are involved, scope is unclear, or it is beyond your playbook/authority.", "Escalate early with a clear note: what, where, when, evidence, actions taken."],
      ["playbook", "Playbook vs runbook", "Playbook: the overall response workflow for a scenario (decisions and roles). Runbook: step-by-step technical instructions for a specific task.", ""],
      ["scoping", "Scoping an incident", "Finding every affected user, host and account by pivoting on IOCs (hashes, domains, IPs, accounts) across logs.", ""],
      ["ticket-note", "What should a good ticket note include?", "Summary, timeline (UTC), affected assets/users, evidence and IOCs, verdict with reasoning, actions taken, next steps / escalation.", ""],
      ["utc", "Why use UTC in incident timelines?", "Logs from different systems and time zones line up without daylight-saving confusion.", ""],
      ["legal-hold", "Legal hold", "An instruction to preserve relevant data (no deletion) because of possible legal action.", ""],
      ["triage", "Alert triage", "Quickly deciding if an alert is real, how severe and urgent it is, and what happens next (close, investigate, escalate).", ""],
    ],
  },
  network: {
    name: "Networking & web",
    short: "Networking",
    cards: [
      ["handshake", "TCP three-way handshake", "SYN → SYN-ACK → ACK.", "Many SYNs without ACKs = scan or SYN flood."],
      ["fin-rst", "TCP FIN vs RST", "FIN = graceful close. RST = abrupt reset (port closed or connection refused/aborted).", "A SYN answered by RST means the port is closed."],
      ["tcp-udp", "TCP vs UDP", "TCP is connection-based and reliable (ordered, retransmits). UDP is connectionless and faster with no delivery guarantee.", ""],
      ["icmp", "ICMP", "Control messages such as ping (echo request/reply) and destination unreachable.", "Large or constant ICMP payloads can be tunnelling."],
      ["arp", "ARP", "Maps IPv4 addresses to MAC addresses on a local network.", "ARP spoofing enables man-in-the-middle on a LAN."],
      ["dns-a", "DNS A / AAAA records", "A maps a name to an IPv4 address; AAAA maps it to IPv6.", ""],
      ["dns-cname", "DNS CNAME record", "An alias pointing one name to another name.", ""],
      ["dns-mx", "DNS MX record", "The mail servers for a domain.", ""],
      ["dns-txt", "DNS TXT record", "Free text; holds SPF, DKIM, DMARC and domain verification values.", "Also abused for DNS tunnelling and C2."],
      ["dns-ns", "DNS NS record", "The authoritative name servers for a zone.", ""],
      ["dns-ptr", "DNS PTR record", "Reverse lookup: IP address to name.", ""],
      ["dns-soa", "DNS SOA record", "Start of Authority — the zone's primary server, admin contact, serial and timers.", ""],
      ["nxdomain", "NXDOMAIN", "DNS response meaning the name does not exist.", "Many NXDOMAINs from one host suggest DGA malware."],
      ["http-200", "HTTP 200", "OK — the request succeeded.", ""],
      ["http-301-302", "HTTP 301 vs 302", "301 = moved permanently; 302 = found (temporary redirect).", "Phishing often chains several redirects."],
      ["http-401-403", "HTTP 401 vs 403", "401 = authentication required/failed. 403 = authenticated (or not) but forbidden.", ""],
      ["http-404", "HTTP 404", "Not found.", "Bursts of 404 from one IP = directory/file brute forcing."],
      ["http-500", "HTTP 500", "Internal server error.", "Spikes during attacks can show injection attempts breaking the app."],
      ["http-503", "HTTP 503", "Service unavailable (overloaded or down).", ""],
      ["http-methods", "Common HTTP methods", "GET (fetch), POST (send data), PUT (upload/replace), DELETE, HEAD (headers only), OPTIONS (allowed methods).", "A POST to a login page right after a phishing click = credentials submitted."],
      ["tls", "TLS", "Transport Layer Security — encrypts traffic (HTTPS). The handshake negotiates a version and cipher and the server presents a certificate.", ""],
      ["sni", "SNI", "Server Name Indication — the hostname the client asks for in the TLS ClientHello, visible to proxies without decryption.", ""],
      ["ja3", "JA3 / JA4 fingerprint", "A hash of TLS ClientHello properties that fingerprints the client software, useful for spotting malware TLS stacks.", ""],
      ["nat", "NAT", "Network Address Translation — many internal hosts share one public IP.", "To find the real host behind a public IP you need firewall/NAT logs for that exact time."],
      ["rfc1918", "Private IPv4 ranges (RFC 1918)", "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.", ""],
      ["cidr-24", "How many addresses are in a /24?", "256 (254 usable hosts).", "/32 = one address; /16 = 65,536."],
      ["cidr-math", "CIDR: how many addresses in a /n network?", "2^(32 − n). E.g. /28 = 16, /27 = 32, /26 = 64.", ""],
      ["doc-ranges", "IPv4 documentation ranges (RFC 5737)", "192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 — reserved for examples, never routed.", ""],
      ["fw-ids-ips", "Firewall vs IDS vs IPS", "Firewall allows/blocks by rules (IP, port, app). IDS detects and alerts. IPS sits inline and can block in real time.", ""],
      ["proxy", "Forward proxy", "Sits between users and the internet, making web requests on their behalf; logs URLs, users and categories.", ""],
      ["waf", "WAF", "Web Application Firewall — inspects HTTP to block attacks like SQL injection and XSS in front of a web app.", ""],
      ["sqli", "SQL injection", "Inserting SQL into input so the database runs attacker queries (e.g. ' OR 1=1--).", ""],
      ["xss", "XSS", "Cross-site scripting — injecting script into a page that other users' browsers run.", ""],
      ["vpn", "VPN", "An encrypted tunnel between a device and a network.", "Impossible-travel alerts often involve VPN egress IPs — check before escalating."],
    ],
  },
  linux: {
    name: "Linux & logs",
    short: "Linux",
    cards: [
      ["auth-log", "/var/log/auth.log", "Authentication log on Debian/Ubuntu (SSH logins, sudo, su).", ""],
      ["secure", "/var/log/secure", "Authentication log on RHEL/CentOS/Fedora-style systems.", ""],
      ["syslog-messages", "/var/log/syslog vs /var/log/messages", "General system log: syslog on Debian/Ubuntu, messages on RHEL-style systems.", ""],
      ["ssh-fail", "\"Failed password for invalid user admin from 203.0.113.7\"", "An SSH login attempt for a user that does not exist — typical brute-force noise.", "Check for a later \"Accepted\" line from the same IP."],
      ["ssh-accept", "\"Accepted publickey for deploy from 198.51.100.4\"", "A successful SSH login with a key.", "Verify the source IP and key fingerprint are expected."],
      ["facilities", "Syslog facilities", "Categories of message source: kern, user, mail, daemon, auth, authpriv, syslog, cron, local0–local7, etc.", "Network devices often log to local0–local7."],
      ["severities", "Syslog severity levels", "0 Emergency, 1 Alert, 2 Critical, 3 Error, 4 Warning, 5 Notice, 6 Informational, 7 Debug.", "Lower number = more severe."],
      ["journalctl-u", "journalctl -u sshd", "Show systemd journal entries for one unit (here the SSH service).", "Add --since \"1 hour ago\" or -f to follow."],
      ["journalctl-since", "journalctl --since \"2026-01-01 10:00\" --until \"2026-01-01 11:00\"", "Show journal entries in a time window.", ""],
      ["wtmp", "last / lastb", "last reads /var/log/wtmp (successful logins); lastb reads /var/log/btmp (failed logins).", ""],
      ["lastlog", "lastlog", "Shows each account's most recent login.", ""],
      ["cron", "Cron persistence locations", "/etc/crontab, /etc/cron.d/, /etc/cron.{hourly,daily,weekly,monthly}/ and per-user crontabs (/var/spool/cron, crontab -l).", "Look for curl/wget piped to sh, or base64 commands."],
      ["systemd", "systemd service persistence", "Malicious unit files in /etc/systemd/system/ or ~/.config/systemd/user/ enabled to start at boot.", ""],
      ["authorized-keys", "~/.ssh/authorized_keys", "Public keys allowed to log in as that user — attackers add their own key for persistence.", ""],
      ["bash-history", "~/.bash_history", "The user's shell command history (written when the shell exits).", "Empty or missing history, unset HISTFILE or history -c are anti-forensics signs."],
      ["passwd-shadow", "/etc/passwd vs /etc/shadow", "passwd lists accounts (readable by all); shadow holds password hashes (root only).", "A new UID 0 account in /etc/passwd = backdoor root account."],
      ["sudo", "Where do sudo commands get logged?", "In the auth log (auth.log / secure) or the journal, with user, TTY, working directory and command.", ""],
      ["tmp-exec", "Executables in /tmp or /dev/shm", "World-writable directories often used to drop and run malware.", ""],
      ["suid", "find / -perm -4000 -type f", "Lists SUID binaries (run as their owner, often root) — used to hunt privilege-escalation paths.", ""],
      ["ld-preload", "LD_PRELOAD / /etc/ld.so.preload", "Forces a shared library into every process — used by userland rootkits.", ""],
      ["ss", "ss -tunap", "Lists TCP/UDP sockets with owning processes (modern replacement for netstat).", ""],
      ["auditd", "auditd", "The Linux audit framework; logs syscalls, file watches and command execution to /var/log/audit/audit.log.", "Search with ausearch, summarise with aureport."],
      ["ps", "ps auxf", "Shows all processes as a tree (forest) with users and command lines.", ""],
    ],
  },
  "soc-concepts": {
    name: "SOC tooling & concepts",
    short: "SOC concepts",
    cards: [
      ["siem", "SIEM", "Security Information and Event Management — collects, normalises and correlates logs and raises alerts.", ""],
      ["soar", "SOAR", "Security Orchestration, Automation and Response — automates playbook steps (enrichment, blocking, ticketing).", ""],
      ["edr", "EDR", "Endpoint Detection and Response — agent on hosts that records process/file/network activity, detects threats and can isolate hosts.", ""],
      ["xdr", "XDR", "Extended Detection and Response — correlates detections across endpoint, network, email, identity and cloud.", ""],
      ["ndr", "NDR", "Network Detection and Response — analyses network traffic for threats.", ""],
      ["ueba", "UEBA", "User and Entity Behaviour Analytics — baselines normal behaviour and flags anomalies (odd logon times, impossible travel).", ""],
      ["dlp", "DLP", "Data Loss Prevention — detects or blocks sensitive data leaving (email, upload, USB).", ""],
      ["ti", "Threat intelligence levels", "Strategic (trends for leaders), operational (campaigns, actors), tactical (TTPs and IOCs for defenders).", ""],
      ["ioc-ioa", "IOC vs IOA", "IOC = evidence something bad happened (hash, IP, domain). IOA = behaviour showing an attack in progress (e.g. Office spawning PowerShell).", "IOAs survive infrastructure changes; IOCs go stale quickly."],
      ["pyramid", "Pyramid of Pain (bottom to top)", "Hash values, IP addresses, domain names, network/host artifacts, tools, TTPs.", "The higher you detect, the more it costs the attacker to change."],
      ["kill-chain", "Cyber Kill Chain (7 steps)", "Reconnaissance, Weaponization, Delivery, Exploitation, Installation, Command & Control, Actions on Objectives.", ""],
      ["diamond", "Diamond Model", "Describes an intrusion event by four linked features: adversary, capability, infrastructure, victim.", ""],
      ["fp-tuning", "False-positive tuning", "Adjusting a rule (narrow conditions, exclusions for known-good, thresholds) so it fires less on benign activity without losing true detections.", "Make exclusions specific (host + path + hash), never broad like a whole folder."],
      ["alert-fatigue", "Alert fatigue", "Analysts become desensitised from too many low-value alerts, so real threats get missed.", ""],
      ["correlation", "Correlation rule", "A SIEM rule linking multiple events (e.g. many 4625 then a 4624 from the same IP) into one alert.", ""],
      ["sigma", "Sigma", "A generic, vendor-neutral format for writing log detection rules that convert to SIEM queries.", ""],
      ["yara", "YARA", "Pattern-matching rules for identifying and classifying files/malware by strings and byte patterns.", ""],
      ["stix-taxii", "STIX / TAXII", "STIX = a standard format for threat intel objects. TAXII = the protocol for sharing them.", ""],
      ["tlp", "TLP (Traffic Light Protocol)", "Labels for how intel may be shared: TLP:RED, TLP:AMBER (+STRICT), TLP:GREEN, TLP:CLEAR.", ""],
      ["sandbox", "Sandbox", "An isolated environment to detonate suspicious files/URLs and watch behaviour.", "Some malware detects sandboxes and stays quiet — no detonation result is not proof of safe."],
      ["cve-cvss", "CVE vs CVSS", "CVE = an identifier for a known vulnerability. CVSS = a 0–10 score for its severity.", ""],
      ["vuln-threat-risk", "Vulnerability vs threat vs risk", "Vulnerability = weakness. Threat = something that could exploit it. Risk = likelihood × impact of that happening.", ""],
      ["cia", "CIA triad", "Confidentiality, Integrity, Availability.", ""],
      ["honeypot", "Honeypot / honeytoken", "A decoy system or credential with no legitimate use, so any interaction is suspicious.", ""],
      ["threat-hunt", "Threat hunting", "Proactively searching for threats that evaded detections, usually starting from a hypothesis.", ""],
      ["defense-depth", "Defense in depth", "Layering multiple independent security controls so one failure doesn't mean compromise.", ""],
      ["least-priv", "Principle of least privilege", "Give users and services only the access they need, nothing more.", ""],
    ],
  },
};

export const DECKS = Object.entries(RAW).map(([id, d]) => ({ id, name: d.name, short: d.short, count: d.cards.length }));

export const CARDS = Object.entries(RAW).flatMap(([deck, d]) =>
  d.cards.map(([key, front, back, extra]) => {
    const card = { id: `${deck}-${key}`, deck, front, back };
    if (extra) card.extra = extra;
    return card;
  }),
);

const BY_ID = new Map(CARDS.map((c) => [c.id, c]));
export const cardById = (id) => BY_ID.get(id) ?? null;
export const deckById = (id) => DECKS.find((d) => d.id === id) ?? null;
export const cardsInDecks = (deckIds) => {
  const set = new Set(deckIds);
  return CARDS.filter((c) => set.has(c.deck));
};

// ------------------------------------------------------------------ progress & scheduling

export const emptyProgress = () => ({ v: 1, cards: {} });

/** Parse stored progress: { v:1, cards: { [id]: { box, due, reviews, lapses, last } } }. Unknown ids and bad values are dropped. */
export function parseProgress(raw) {
  let data;
  try {
    data = typeof raw === "string" ? JSON.parse(raw) : raw;
  } catch {
    data = null;
  }
  const out = emptyProgress();
  const src = data && typeof data === "object" && data.cards && typeof data.cards === "object" && !Array.isArray(data.cards) ? data.cards : {};
  for (const [id, v] of Object.entries(src)) {
    if (!BY_ID.has(id) || !v || typeof v !== "object") continue;
    const box = Number(v.box);
    const due = Number(v.due);
    if (!Number.isInteger(box) || box < 1 || box > MAX_BOX || !Number.isFinite(due) || due < 0) continue;
    const int = (x) => (Number.isInteger(Number(x)) && Number(x) >= 0 ? Number(x) : 0);
    out.cards[id] = { box, due, reviews: int(v.reviews), lapses: int(v.lapses), last: Number.isFinite(Number(v.last)) ? Number(v.last) : 0 };
  }
  return out;
}

/** Return new progress after rating a card. again → box 1 (due now); hard → same box, short wait; good → +1 box; easy → +2 boxes. */
export function grade(progress, cardId, rating, now = Date.now()) {
  if (!BY_ID.has(cardId) || !RATINGS.includes(rating)) return progress;
  const prev = progress?.cards?.[cardId];
  const box0 = prev?.box ?? 0; // 0 = new
  let box;
  let due;
  if (rating === "again") {
    box = 1;
    due = now;
  } else if (rating === "hard") {
    box = Math.max(1, box0);
    due = now + Math.max(DAY_MS / 6, (INTERVALS[box] * DAY_MS) / 2); // at least 4 hours
  } else {
    box = Math.min(MAX_BOX, Math.max(1, box0) + (rating === "good" ? 1 : 2));
    due = now + INTERVALS[box] * DAY_MS * (rating === "easy" && box0 === MAX_BOX ? 2 : 1);
  }
  const entry = {
    box,
    due,
    reviews: (prev?.reviews ?? 0) + 1,
    lapses: (prev?.lapses ?? 0) + (rating === "again" && prev ? 1 : 0),
    last: now,
  };
  return { v: 1, cards: { ...(progress?.cards ?? {}), [cardId]: entry } };
}

/** Seen cards in the given decks that are due now, most overdue first. */
export function dueCards(progress, deckIds, now = Date.now()) {
  const p = progress?.cards ?? {};
  return cardsInDecks(deckIds)
    .filter((c) => p[c.id] && p[c.id].due <= now)
    .sort((a, b) => p[a.id].due - p[b.id].due);
}

/** Never-studied cards in the given decks, in deck order. */
export function newCards(progress, deckIds, limit = Infinity) {
  const p = progress?.cards ?? {};
  return cardsInDecks(deckIds).filter((c) => !p[c.id]).slice(0, limit);
}

/** Counts for one deck: new (never seen), due, learning (seen, not due, below the top box), mastered (top box, not due). */
export function deckStats(progress, deck, now = Date.now()) {
  const id = typeof deck === "string" ? deck : deck?.id;
  const p = progress?.cards ?? {};
  const s = { total: 0, new: 0, learning: 0, due: 0, mastered: 0, mastery: 0 };
  let boxes = 0;
  for (const c of CARDS) {
    if (c.deck !== id) continue;
    s.total++;
    const e = p[c.id];
    if (!e) s.new++;
    else if (e.due <= now) s.due++;
    else if (e.box >= MAX_BOX) s.mastered++;
    else s.learning++;
    boxes += e ? e.box : 0;
  }
  s.mastery = s.total ? Math.round((boxes / (s.total * MAX_BOX)) * 100) : 0;
  return s;
}

/** Fisher–Yates shuffle (copy). rng returns [0,1). */
export function shuffle(list, rng = Math.random) {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

/** Card ids for a study session: due cards first, then up to newLimit new ones. */
export function buildSession(progress, deckIds, { newLimit = 20, now = Date.now() } = {}) {
  return [...dueCards(progress, deckIds, now), ...newCards(progress, deckIds, newLimit)].map((c) => c.id);
}

/** Card ids for cram mode: every card in the decks, shuffled. */
export function cramSession(deckIds, rng = Math.random) {
  return shuffle(cardsInDecks(deckIds), rng).map((c) => c.id);
}

/** Summary of a finished session. results: { [cardId]: ratings[] } in order given. */
export function summarize(results) {
  const ids = Object.keys(results);
  const first = ids.map((id) => results[id][0]);
  const goodish = first.filter((r) => r === "good" || r === "easy").length;
  const hardest = ids
    .map((id) => ({ id, again: results[id].filter((r) => r === "again").length, hard: results[id].filter((r) => r === "hard").length }))
    .filter((x) => x.again || x.hard)
    .sort((a, b) => b.again - a.again || b.hard - a.hard);
  return {
    reviewed: ids.length,
    ratings: Object.values(results).reduce((n, r) => n + r.length, 0),
    pctGood: ids.length ? Math.round((goodish / ids.length) * 100) : 0,
    hardest: hardest.map((x) => x.id),
  };
}

/** Case-insensitive search over front/back/extra. */
export function searchCards(query, deckIds = null) {
  const q = String(query ?? "").trim().toLowerCase();
  const pool = deckIds ? cardsInDecks(deckIds) : CARDS;
  if (!q) return pool;
  return pool.filter((c) => `${c.front}\n${c.back}\n${c.extra ?? ""}`.toLowerCase().includes(q));
}
