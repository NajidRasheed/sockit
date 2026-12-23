// Windows event IDs for the Event & Code Lookup (merged by ../winref.js).
// Each row: [code, source, name, detail, check, attack?]
//   code:   the event ID number
//   source: the log, exactly as shown in the tool (e.g. "Security", "System", "Sysmon",
//           "TaskScheduler/Operational", "TerminalServices-LocalSessionManager/Operational")
//   name:   short official-style title
//   detail: one plain sentence on what it means ("" if the name says it all)
//   check:  what a SOC analyst should look at next ("" if nothing notable)
//   attack: optional ATT&CK technique id it most often points to, e.g. "T1053.005"
export default [
  // ---- System: Service Control Manager
  [7000, "System", "Service failed to start", "A service could not start; the message gives the error.", "A new, oddly named service failing right after a 7045 often means a PsExec-style payload that ran and exited."],
  [7001, "System", "Service dependency failed", "A service did not start because a service it depends on failed.", ""],
  [7009, "System", "Service connect timeout", "Timed out waiting for a service to connect to the Service Control Manager.", "A 7045 followed by 7009 is typical of a one-shot service that runs a command and never reports back (remote execution tools)."],
  [7011, "System", "Service transaction timeout", "A service did not respond to a control request in time.", ""],
  [7022, "System", "Service hung on starting", "", ""],
  [7023, "System", "Service terminated with error", "A service stopped and returned an error code.", "Security, backup or logging services erroring out shortly before an incident deserve a look."],
  [7024, "System", "Service terminated with service-specific error", "", ""],
  [7026, "System", "Boot or system driver failed to load", "One or more boot-start or system-start drivers did not load.", "Check which driver; tampered or removed EDR drivers show up here."],
  [7031, "System", "Service terminated unexpectedly (recovery action)", "A service crashed and the SCM will run its recovery action.", "Repeated crashes of lsass-adjacent or security services can mean tampering or exploitation attempts."],
  [7032, "System", "Service recovery action failed", "The SCM tried to take a corrective action after a service failed, and that failed.", ""],
  [7034, "System", "Service terminated unexpectedly", "A service crashed without a clean stop; the message says how many times.", "AV/EDR or logging services dying unexpectedly can be an attacker killing them."],
  [7035, "System", "Service control sent", "A start or stop control was sent to a service (older Windows only; newer builds log 7036 instead).", "On Server 2003/XP-era logs this shows who stopped a service."],

  // ---- System: boot, shutdown and time
  [41, "System", "Kernel-Power: unexpected reboot", "The system rebooted without cleanly shutting down first (crash, power loss, hard reset).", "Pair with 6008. A forced reboot can follow BSOD-causing drivers or a deliberate hard reset."],
  [6008, "System", "Previous shutdown was unexpected", "Logged at boot when the last shutdown was not clean.", "Gives the time of the dirty shutdown. Pair with Kernel-Power 41."],
  [6009, "System", "OS version at boot", "Logged at each boot with the Windows version and build.", "Useful to build a boot timeline."],
  [6013, "System", "System uptime", "Daily record of how long the system has been up.", ""],
  [1074, "System", "Shutdown or restart initiated", "USER32: a process or user started a shutdown or restart; gives process, user and reason.", "Check the process and account. Unexpected restarts by unusual binaries can follow ransomware or safe-mode tricks."],
  [1076, "System", "Shutdown reason recorded", "USER32: the reason a user gave for the last unexpected shutdown.", ""],
  [12, "System", "Kernel-General: operating system started", "Logged at boot with the system start time.", "Use with 13 to bracket uptime windows."],
  [13, "System", "Kernel-General: operating system shutting down", "Logged at shutdown with the shutdown time.", ""],
  [1, "System", "Kernel-General: system time changed", "The system time was changed; old and new times are logged, with the process on newer builds.", "Large jumps not caused by the time service can be timestomping or anti-forensics. Compare with Security 4616.", "T1070.006"],
  [35, "System", "Time service synchronizing", "The time service is now synchronizing with a time source.", "Shows which NTP source the host trusts."],
  [36, "System", "Time service not synchronized", "The time service has not synchronized the clock for a long period.", "Clock drift breaks Kerberos (skew errors) and log correlation."],
  [37, "System", "Time provider receiving valid time data", "NtpClient is receiving valid time data from a source.", ""],
  [129, "System", "NtpClient could not find a domain peer", "NtpClient could not set a domain peer as its time source because of a discovery error.", ""],
  [134, "System", "NtpClient could not resolve manual peer", "NtpClient could not resolve the DNS name of a configured manual time peer.", ""],
  [142, "System", "Time service stopped advertising", "The time service stopped advertising as a time source because its clock is not synchronized.", ""],

  // ---- System: Netlogon (incl. Zerologon CVE-2020-1472)
  [5719, "System", "Netlogon: no domain controller available", "The computer could not set up a secure session with a domain controller.", "Usually network/DC issues; many machines at once can mean a DC outage."],
  [5722, "System", "Netlogon: computer session setup failed to authenticate", "A computer's secure channel setup failed to authenticate on the DC.", "Machine account password mismatch, or someone using a stolen/reset machine account."],
  [5723, "System", "Netlogon: no trust account", "Session setup failed because the security database has no trust account for that computer.", ""],
  [5805, "System", "Netlogon: session setup failed to authenticate", "A machine's secure channel session setup failed to authenticate.", "Bursts from one host can indicate Zerologon-style probing."],
  [5827, "System", "Netlogon: vulnerable secure channel denied (machine account)", "The DC denied a vulnerable Netlogon secure channel connection from a machine account.", "Zerologon (CVE-2020-1472) attempts against a patched DC land here. Check the source machine.", "T1210"],
  [5828, "System", "Netlogon: vulnerable secure channel denied (trust account)", "The DC denied a vulnerable Netlogon secure channel connection from a trust account.", "", "T1210"],
  [5829, "System", "Netlogon: vulnerable secure channel allowed (machine account)", "The DC allowed a vulnerable Netlogon connection (logged before enforcement mode).", "Find and fix the device; on an enforced DC this should never appear.", "T1210"],
  [5830, "System", "Netlogon: vulnerable connection allowed by policy (machine account)", "A vulnerable Netlogon connection was allowed because of the allow-list Group Policy.", "Review the allow-list; every exception is a Zerologon exposure."],
  [5831, "System", "Netlogon: vulnerable connection allowed by policy (trust account)", "", ""],
  [3210, "System", "Netlogon: could not authenticate with DC", "The computer could not authenticate with a domain controller (often a broken machine account password).", ""],

  // ---- System: Kerberos / KDC
  [4, "System", "Kerberos: KRB_AP_ERR_MODIFIED", "A service ticket could not be decrypted, usually a duplicate SPN or a wrong account password.", "Check the target SPN for duplicates (setspn -X). Persistent errors after a password reset can mean a stale or forged ticket."],
  [14, "System", "KDC: no suitable key (AS request)", "The KDC could not issue a TGT because the account has no key for a usable encryption type.", "Encryption-type mismatches; also shows accounts limited to RC4/DES."],
  [16, "System", "KDC: no suitable key (TGS request)", "The KDC could not issue a service ticket because the target account has no key for a usable encryption type.", ""],
  [26, "System", "KDC: requested etypes not supported (AS request)", "An AS request asked for encryption types the account has no keys for.", ""],
  [27, "System", "KDC: requested etypes not supported (TGS request)", "A TGS request asked for encryption types the target account has no keys for.", "A client asking only for RC4 against an AES-only service can be a Kerberoasting tool."],
  [201, "System", "KDC: client offers only RC4 (audit)", "A client offered only RC4 for Kerberos; logged during RC4 deprecation auditing.", "Find the client. Legacy device, or a tool forcing RC4 tickets for cracking."],
  [202, "System", "KDC: service has no AES keys (audit)", "A service account has no AES keys, so RC4 would be used.", "Reset the account password to generate AES keys."],
  [203, "System", "KDC: client offers only RC4 (blocked)", "A request offering only RC4 was blocked by the KDC.", ""],
  [204, "System", "KDC: service has no AES keys (blocked)", "A ticket for a service with no AES keys was blocked.", ""],
  [205, "System", "KDC: insecure ciphers in DefaultDomainSupportedEncTypes", "The domain default encryption types still include insecure ciphers.", ""],

  // ---- System: TLS, updates, disks, networking, policy, devices
  [36871, "System", "Schannel: fatal error creating TLS credential", "Schannel could not create a TLS client or server credential (often a certificate or private key problem).", ""],
  [36874, "System", "Schannel: no common cipher suite", "A TLS connection was refused because client and server share no cipher suite.", "Old clients or scanners using weak protocols."],
  [36887, "System", "Schannel: fatal alert received", "A fatal TLS alert was received from the remote end; the alert code says why.", ""],
  [36888, "System", "Schannel: fatal alert generated", "This host generated and sent a fatal TLS alert.", "Large bursts from one source can be TLS scanning."],
  [19, "System", "Windows Update: installation successful", "An update was installed.", "Use for patch timelines (was the box patched before the exploit date?)."],
  [20, "System", "Windows Update: installation failure", "An update failed to install.", "Repeated failures on security updates leave the host exposed."],
  [43, "System", "Windows Update: installation started", "", ""],
  [44, "System", "Windows Update: download started", "", ""],
  [55, "System", "NTFS: file system corruption", "NTFS found corruption on a volume.", ""],
  [98, "System", "NTFS: volume health status", "Reports a volume's health and whether chkdsk is needed.", ""],
  [153, "System", "Disk: IO operation retried", "An IO to a disk was retried; often an early sign of a failing disk or storage path.", ""],
  [1014, "System", "DNS Client: name resolution timed out", "No configured DNS server answered a lookup for a name.", "Many timeouts for random-looking names can be DGA malware failing to resolve."],
  [1129, "System", "Group Policy: no DC connectivity", "Group Policy processing failed because no domain controller could be reached.", ""],
  [20001, "System", "UserPnp: device driver installed", "Driver Management installed a driver for a newly connected device.", "Gives device ID/serial for USB devices; build a removable-media timeline."],
  [24577, "System", "BitLocker: encryption of volume started", "", "Unexpected BitLocker encryption on servers has been abused by ransomware to lock data."],
  [24580, "System", "BitLocker: decryption of volume started", "", ""],

  // ---- Application: crashes and installs
  [1000, "Application", "Application error (crash)", "An application crashed; names the faulting module and exception code.", "Crashes of browsers, Office or services right before suspicious activity can be failed exploits. lsass crashes are critical."],
  [1001, "Application", "Windows Error Reporting", "WER recorded a fault bucket for a crash or hang.", "Points to the crash dump location; dumps of lsass may hold credentials."],
  [1002, "Application", "Application hang", "An application stopped responding and was closed.", ""],
  [1026, "Application",".NET Runtime: unhandled exception", "A .NET application terminated with an unhandled exception; includes the stack.", "Malicious .NET loaders often crash here; the stack can name the assembly."],
  [1033, "Application", "MsiInstaller: product installed", "Windows Installer completed a product installation; names product and user.", "Unapproved remote-access tools (AnyDesk, ScreenConnect etc.) installed via MSI."],
  [1034, "Application", "MsiInstaller: product removed", "Windows Installer removed a product.", "Security agents being uninstalled is defence evasion."],
  [11707, "Application", "MsiInstaller: installation completed successfully", "", ""],
  [11708, "Application", "MsiInstaller: installation failed", "", ""],
  [11724, "Application", "MsiInstaller: removal completed successfully", "", "Uninstall of AV/EDR products deserves a look."],

  // ---- Application: ESENT (ntds.dit theft)
  [216, "Application", "ESENT: database location change detected", "An ESE database was opened from a different path than before.", "ntds.dit opened from a HarddiskVolumeShadowCopy path = NTDS theft via shadow copy (ntdsutil IFM, vssadmin).", "T1003.003"],
  [325, "Application", "ESENT: new database created", "The database engine created a new database.", "A new ntds.dit outside C:\\Windows\\NTDS on a DC = IFM/backup copy.", "T1003.003"],
  [326, "Application", "ESENT: database attached", "The database engine attached a database.", "ntds.dit attached from a temp or shadow-copy path.", "T1003.003"],
  [327, "Application", "ESENT: database detached", "The database engine detached a database.", "Look at the path; pairs with 326.", "T1003.003"],

  // ---- Application: SQL Server
  [18456, "Application", "MSSQL: login failed", "A SQL Server login failed; the reason and client IP are in the message.", "Many for 'sa' from one IP = brute force against SQL.", "T1110"],
  [18453, "Application", "MSSQL: login succeeded (Windows auth)", "Logged only when successful-login auditing is enabled.", ""],
  [18454, "Application", "MSSQL: login succeeded (SQL auth)", "Logged only when successful-login auditing is enabled.", "Successful 'sa' logins after a burst of 18456 = brute force success."],
  [15457, "Application", "MSSQL: configuration option changed", "An sp_configure option changed (e.g. xp_cmdshell, Ole Automation Procedures).", "xp_cmdshell changed from 0 to 1 = command execution through SQL Server.", "T1505.001"],
  [33205, "Application", "MSSQL: audit event", "A SQL Server Audit record written to the Application log.", "Read the statement and server principal fields."],

  // ---- Microsoft Office Alerts (OAlerts.evtx)
  [300, "Microsoft Office Alerts", "Office alert shown", "An Office application showed a dialog to the user; the text is logged.", "Shows macro / protected view / external content prompts and the document name, useful in phishing timelines."],

  // ---- Task Scheduler
  [100, "TaskScheduler/Operational", "Task started", "", ""],
  [101, "TaskScheduler/Operational", "Task start failed", "", ""],
  [102, "TaskScheduler/Operational", "Task completed", "", ""],
  [103, "TaskScheduler/Operational", "Action start failed", "", ""],
  [106, "TaskScheduler/Operational", "Task registered", "A new scheduled task was registered; names the task and the user.", "Check the task XML (Security 4698 or the Tasks folder). Random names or tasks under the root are suspicious.", "T1053.005"],
  [107, "TaskScheduler/Operational", "Task triggered on schedule", "", ""],
  [108, "TaskScheduler/Operational", "Task triggered on event", "", ""],
  [110, "TaskScheduler/Operational", "Task triggered by user", "A task was run on demand.", "Remote 'schtasks /run' shows up here."],
  [111, "TaskScheduler/Operational", "Task terminated", "", ""],
  [118, "TaskScheduler/Operational", "Task triggered by computer startup", "", "Boot-triggered tasks are a persistence favourite."],
  [119, "TaskScheduler/Operational", "Task triggered on logon", "", ""],
  [129, "TaskScheduler/Operational", "Created task process", "The task launched a process; gives the path and PID.", "The quickest way to see what a task actually ran.", "T1053.005"],
  [140, "TaskScheduler/Operational", "Task updated", "An existing task's definition was changed.", "Hijacking an existing task by changing its action.", "T1053.005"],
  [141, "TaskScheduler/Operational", "Task deleted", "", "Deleting a task right after it ran can be cleanup."],
  [142, "TaskScheduler/Operational", "Task disabled", "", "Disabled update or security tasks can be defence evasion."],
  [200, "TaskScheduler/Operational", "Action started", "A task action began running.", "Read the action path; shells and scripts from user-writable paths are red flags.", "T1053.005"],
  [201, "TaskScheduler/Operational", "Action completed", "", "The result code shows if the payload succeeded."],
  [202, "TaskScheduler/Operational", "Action failed", "", ""],
  [203, "TaskScheduler/Operational", "Action failed to start", "", ""],
  [322, "TaskScheduler/Operational", "Launch request ignored, instance already running", "", ""],
  [325, "TaskScheduler/Operational", "Launch request queued", "", ""],

  // ---- RDP: destination host
  [21, "TerminalServices-LocalSessionManager/Operational", "RDP: session logon succeeded", "A user logged on to a session; gives user, session ID and source address.", "Source Network Address shows where an RDP logon came from ('LOCAL' = console).", "T1021.001"],
  [22, "TerminalServices-LocalSessionManager/Operational", "RDP: shell start notification", "The desktop shell started for a new session.", ""],
  [23, "TerminalServices-LocalSessionManager/Operational", "RDP: session logoff succeeded", "", ""],
  [24, "TerminalServices-LocalSessionManager/Operational", "RDP: session disconnected", "", "Gives the source address; pair with 25."],
  [25, "TerminalServices-LocalSessionManager/Operational", "RDP: session reconnection succeeded", "A user reconnected to an existing session.", "Source address shows where the reconnection came from.", "T1021.001"],
  [39, "TerminalServices-LocalSessionManager/Operational", "RDP: session disconnected by another session", "Session X was disconnected by session Y.", "One user taking over another's session."],
  [40, "TerminalServices-LocalSessionManager/Operational", "RDP: session disconnected (reason code)", "", ""],
  [41, "TerminalServices-LocalSessionManager/Operational", "RDP: begin session arbitration", "", ""],
  [261, "TerminalServices-RemoteConnectionManager/Operational", "RDP: listener received a connection", "The RDP-Tcp listener received a connection (before authentication).", ""],
  [1149, "TerminalServices-RemoteConnectionManager/Operational", "RDP: user authentication succeeded", "A network connection to RDP succeeded; gives user, domain and source IP.", "Despite the name, this is the network connection, not a full logon. Confirm with LSM 21 / Security 4624 type 10.", "T1021.001"],
  [98, "RdpCoreTS/Operational", "RDP: TCP connection established", "", ""],
  [131, "RdpCoreTS/Operational", "RDP: server accepted a new TCP connection", "Gives the client IP and port.", "First trace of an inbound RDP connection; useful when the logon failed."],
  [140, "RdpCoreTS/Operational", "RDP: connection failed (bad user name or password)", "A connection from a client IP failed because the credentials were wrong.", "Many from one IP = RDP brute force.", "T1110"],

  // ---- RDP: source host (outbound)
  [1024, "RDPClient/Operational", "RDP client connecting to server", "The RDP client is trying to connect to a server; names the target.", "Outbound RDP from this host. Pivoting from a workstation to servers is lateral movement.", "T1021.001"],
  [1026, "RDPClient/Operational", "RDP client disconnected", "The RDP client disconnected; gives a reason code.", ""],
  [1027, "RDPClient/Operational", "RDP client connected to domain", "Gives the domain and session ID of the connection.", ""],
  [1029, "RDPClient/Operational", "RDP client username hash", "Logs Base64(SHA256(username)) used for the connection.", "Hash candidate usernames to match which account was used."],
  [1102, "RDPClient/Operational", "RDP client multi-transport connection", "The client started a multi-transport connection; logs the server IP.", "Gives the destination IP when 1024 only has a hostname."],

  // ---- WinRM / PowerShell Remoting
  [6, "WinRM/Operational", "Creating WSMan session (client)", "This host started a WinRM session; the connection string names the destination.", "Outbound PowerShell Remoting / WinRS from this host. Check destination and user.", "T1021.006"],
  [91, "WinRM/Operational", "Creating WSMan shell (server)", "An inbound WinRM shell was created on this host.", "Inbound remote shell. Pair with Security 4624 type 3 and PowerShell 4104 on the same host.", "T1021.006"],
  [142, "WinRM/Operational", "WSMan operation failed", "A WinRM operation failed; gives the operation and error code.", ""],
  [161, "WinRM/Operational", "WinRM authentication or request error", "WinRM could not process a request, often an authentication failure.", "Repeated failures from one source can be credential guessing over WinRM."],
  [169, "WinRM/Operational", "WinRM user authenticated", "A user authenticated to WinRM; gives the user and method (NTLM/Kerberos).", "", "T1021.006"],

  // ---- WMI
  [5857, "WMI-Activity/Operational", "WMI provider started", "A WMI provider DLL was loaded; gives the host process and provider path.", "Providers loading from unusual paths can be a malicious provider."],
  [5858, "WMI-Activity/Operational", "WMI operation error", "A WMI operation failed; gives client machine, user, operation and result code.", "Remote WMI queries that fail show who tried what from where."],
  [5859, "WMI-Activity/Operational", "WMI event provider query registered", "An event notification query was registered with a provider.", ""],
  [5860, "WMI-Activity/Operational", "WMI temporary event consumer registered", "A temporary (session-bound) event subscription was registered.", "Gives the query and process; unusual from scripts or remote clients."],
  [5861, "WMI-Activity/Operational", "WMI permanent event consumer binding", "A permanent event filter-to-consumer binding was created.", "Read the consumer (CommandLine / ActiveScript). Outside SCCM and known tools this is persistence.", "T1546.003"],

  // ---- BITS
  [3, "Bits-Client/Operational", "BITS job created", "A BITS transfer job was created; gives the job name and owner.", "Jobs created by cmd/powershell/bitsadmin are worth reviewing.", "T1197"],
  [4, "Bits-Client/Operational", "BITS job completed", "", ""],
  [5, "Bits-Client/Operational", "BITS job cancelled", "", ""],
  [59, "Bits-Client/Operational", "BITS transfer started", "A BITS job started transferring; gives the URL.", "Look at the URL. Non-Microsoft/vendor domains or raw IPs are suspicious.", "T1197"],
  [60, "Bits-Client/Operational", "BITS transfer stopped", "A BITS job stopped transferring; gives the URL and status code.", "", "T1197"],
  [61, "Bits-Client/Operational", "BITS transfer stopped with error", "", ""],

  // ---- DNS Client (Operational, off by default)
  [3006, "DNS-Client/Operational", "DNS query called", "A process asked for a name to be resolved.", "Gives the queried name; the event's process ID ties it to a process."],
  [3008, "DNS-Client/Operational", "DNS query completed", "A lookup finished, with status.", ""],
  [3020, "DNS-Client/Operational", "DNS query response", "The results returned for a lookup.", "Shows the resolved IPs for a suspicious domain."],

  // ---- DNS Server
  [150, "DNS Server", "Plug-in DLL failed to load", "The DNS server could not load or initialise the plug-in DLL set in ServerLevelPluginDll.", "Any ServerLevelPluginDll on a DC is the DnsAdmins privilege-escalation trick, even when it fails.", "T1574"],
  [541, "DNS Server", "DNS server setting changed (Audit)", "A server-level DNS setting was changed (DNSServer/Audit log).", "ServerLevelPluginDll set to a UNC or unusual path = DnsAdmins abuse.", "T1574"],
  [770, "DNS Server", "Plug-in DLL loaded (Audit)", "The DNS server loaded a plug-in DLL (DNSServer/Audit log).", "Check the DLL path and who changed the setting (541).", "T1574"],
  [256, "DNS Server", "Analytic: query received", "DNS Server analytic log; logs each received query with client IP.", "Off by default and very noisy; the best source for who resolved what on the DNS server."],
  [257, "DNS Server", "Analytic: response success", "", ""],
  [258, "DNS Server", "Analytic: response failure", "", "Many NXDOMAIN responses to one client can point to DGA malware."],
  [259, "DNS Server", "Analytic: ignored query", "", ""],
  [260, "DNS Server", "Analytic: recursive query out", "The server sent a recursive query to another server.", ""],
  [261, "DNS Server", "Analytic: recursive response in", "", ""],
  [262, "DNS Server", "Analytic: recursive query timeout", "", ""],
  [263, "DNS Server", "Analytic: dynamic update received", "", "Unexpected dynamic updates can be record poisoning (e.g. ADIDNS wildcard records)."],
  [264, "DNS Server", "Analytic: dynamic update response", "", ""],

  // ---- SMB
  [551, "SMBServer/Security", "SMB session authentication failure", "An SMB logon to this server failed; gives client name/IP and user.", "Logged even without Security audit policy. Many from one client = spray or brute force against file shares.", "T1110"],
  [1006, "SMBServer/Security", "Share denied access to the client", "A client was denied access to a share by permissions.", "Bursts against many shares from one client = share enumeration."],
  [3000, "SMBServer/Audit", "SMB1 access", "A client accessed the server with SMB1 (needs AuditSmb1Access enabled).", "Find SMB1 clients before disabling it; unexpected SMB1 can also be exploit traffic."],
  [31001, "SMBClient/Security", "SMB client logon to server failed", "This host failed to authenticate to an SMB server.", ""],
  [31017, "SMBClient/Security", "Insecure guest logon rejected", "The SMB client rejected an insecure guest logon to a server.", "Shows connections to shares allowing guest access, sometimes attacker-controlled SMB servers."],

  // ---- NTLM auditing
  [8001, "NTLM/Operational", "NTLM client audit: outgoing NTLM", "Outgoing NTLM authentication from this host to a remote server (audit mode).", "Inventory NTLM use before restricting it; unexpected targets can show relay or coerced authentication."],
  [8002, "NTLM/Operational", "NTLM server audit: incoming NTLM", "Incoming NTLM authentication to this server that would be blocked by policy.", ""],
  [8003, "NTLM/Operational", "NTLM server audit: NTLM in this domain", "NTLM authentication in the domain that would be blocked by policy.", ""],
  [8004, "NTLM/Operational", "NTLM DC audit: NTLM to this domain controller", "A domain controller processed NTLM authentication (audit mode); gives user, client and server.", "The best way to find who still uses NTLM, and where NTLM relays or pass-the-hash came from."],

  // ---- Active Directory (Directory Service log)
  [1644, "Directory Service", "LDAP search details (expensive/inefficient search)", "Logs an LDAP search with client IP, filter and result counts (needs Field Engineering diagnostics).", "Broad filters across all users/groups from a workstation = AD recon (BloodHound/SharpHound, ldapsearch)."],
  [2886, "Directory Service", "LDAP signing not required", "Daily warning that the DC accepts unsigned LDAP binds.", ""],
  [2887, "Directory Service", "Unsigned LDAP binds in last 24h", "Count of SASL binds without signing and simple binds over clear text in the last 24 hours.", "Enable 2889 to find the clients."],
  [2888, "Directory Service", "Unsigned LDAP binds rejected", "Count of binds rejected because they lacked signing (enforcement on).", ""],
  [2889, "Directory Service", "Client made an unsigned LDAP bind", "Names each client IP and account that made an unsigned or clear-text bind (needs LDAP Interface Events logging).", "Clear-text simple binds expose passwords; also used to target LDAP relay."],
  [3039, "Directory Service", "LDAP bind without channel binding token", "A client did not provide a channel binding token over LDAPS (needs logging enabled).", "Identify clients that will break when channel binding is enforced."],
  [3040, "Directory Service", "LDAP channel binding summary", "Count of LDAPS binds without channel binding in the last 24 hours.", ""],
  [3041, "Directory Service", "LDAP channel binding not enforced", "Warning that the DC does not enforce LDAP channel binding.", "Without channel binding, NTLM relay to LDAPS is possible."],

  // ---- Print Spooler (PrintNightmare)
  [808, "PrintService/Admin", "Print spooler failed to load a plug-in module", "The spooler could not load a driver or plug-in DLL; gives the path and error.", "DLLs from spool\\drivers paths failing to load can be a PrintNightmare (CVE-2021-34527) attempt."],
  [316, "PrintService/Operational", "Printer driver added or updated", "A printer driver was added or updated.", "Unexpected driver installs, especially remotely, are PrintNightmare indicators. Check the driver DLL names."],
  [307, "PrintService/Operational", "Document printed", "A document was printed; gives user, document name, printer and size (off by default).", "Useful for data theft by printing."],

  // ---- Run / RunOnce execution
  [9705, "Shell-Core/Operational", "Run/RunOnce enumeration started", "Explorer began processing a Run or RunOnce key at logon.", ""],
  [9707, "Shell-Core/Operational", "Run key command started", "A command from a Run/RunOnce key started; the command line is logged.", "Every autorun command at logon with its full command line. Scripts and LOLBins here = persistence.", "T1547.001"],
  [9708, "Shell-Core/Operational", "Run key command finished", "", ""],

  // ---- Mounted images, USB and devices
  [1, "VHDMP-Operational", "VHD/ISO surfaced as a disk", "A virtual disk (VHD, VHDX or ISO) was mounted and surfaced as a disk.", "ISO/VHD files mounted from Downloads or mail attachments = MOTW-bypass phishing (ISO smuggling).", "T1553.005"],
  [1006, "Partition/Diagnostic", "Disk/partition information (device connected)", "Logged when storage is connected; includes vendor, model, serial and partition table bytes.", "Strong USB forensics source: identifies removable drives even after removal."],
  [400, "Kernel-PnP/Configuration", "Device configured", "A device was configured (driver set up), with device instance ID.", "Shows first and later connections of USB devices."],
  [410, "Kernel-PnP/Configuration", "Device started", "", ""],
  [2003, "DriverFrameworks-UserMode/Operational", "UMDF host asked to load drivers for device", "Logged when a device (e.g. USB storage or phone) is connected (log off by default).", "Pair with 2102 for connect/disconnect times."],
  [2102, "DriverFrameworks-UserMode/Operational", "UMDF forwarded finished PnP/power operation", "Commonly marks device removal.", ""],

  // ---- Group Policy (Operational)
  [4016, "Group Policy/Operational", "Starting extension processing", "A Group Policy client-side extension started processing.", ""],
  [5016, "Group Policy/Operational", "Extension processing completed", "", ""],
  [5312, "Group Policy/Operational", "Applicable GPOs listed", "Lists the GPOs that apply to the computer or user.", "A GPO that appeared recently can be malicious GPO-based deployment (scheduled tasks, scripts)."],
  [5313, "Group Policy/Operational", "Filtered-out GPOs listed", "Lists GPOs that were not applied and why.", ""],
  [7016, "Group Policy/Operational", "Extension processing completed with error", "A client-side extension finished with an error status.", ""],

  // ---- Certificates (CAPI2, off by default)
  [11, "CAPI2/Operational", "Build chain", "A certificate chain was built; errors say why validation failed.", ""],
  [30, "CAPI2/Operational", "Verify chain policy", "A chain was checked against a policy (e.g. SSL, Authenticode).", "Failures for code-signing can show tampered or self-signed binaries."],
  [70, "CAPI2/Operational", "Acquire certificate private key", "A process accessed a certificate's private key.", "Unexpected processes reading private keys can be certificate theft."],
  [90, "CAPI2/Operational", "X509 objects", "Lists the certificates involved in a chain operation.", ""],

  // ---- OpenSSH server
  [4, "OpenSSH/Operational", "sshd message", "OpenSSH server info messages, incl. accepted and failed authentication with user and source IP.", "Read the text: 'Accepted password/publickey for' and 'Failed password for'. SSH into Windows is unusual in many estates.", "T1021.004"],
];
