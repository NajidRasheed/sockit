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
  // ---- Security log service (1100-1108)
  [1100, "Security", "Event logging service shut down", "The Windows Event Log service stopped. Normal at shutdown, suspicious otherwise.", "If there is no 4609 / System 1074 shutdown around it, someone stopped logging on a running host. Look for the gap that follows.", "T1562.002"],
  [1104, "Security", "Security log is full", "The Security log hit its maximum size and retention is set to not overwrite, so new events are lost.", "Events after this are missing until the log is cleared or archived. Check log size settings and whether a flood of events was generated on purpose."],
  [1105, "Security", "Event log automatic backup", "The Security log was archived because it was full and auto-backup is enabled.", "BackupPath shows where the archive went; older events may be there."],
  [1108, "Security", "Event logging service encountered an error", "The logging service failed to process an incoming event.", "Repeated errors can mean lost events or a tampered log. Check the error details and System log at the same time."],

  // ---- System: Security State Change
  [4608, "Security", "Windows is starting up", "Logged when the Local Security Authority starts at boot.", "Marks a reboot. Pair with 4609 / 1100 for the shutdown side; unexpected reboots can follow tampering or driver installs."],
  [4609, "Security", "Windows is shutting down", "", "Pair with System 1074 to see who or what requested the shutdown."],
  [4616, "Security", "System time was changed", "The system clock was changed. PreviousTime and NewTime are shown.", "Ignore small changes by svchost/LOCAL SERVICE (time sync). Large jumps by a user or an unusual process (ProcessName) can be timestomping or log confusion.", "T1070.006"],
  [4621, "Security", "Administrator recovered system from CrashOnAuditFail", "An administrator logged on after the system halted because the Security log was full with CrashOnAuditFail set.", "Find out why the log filled up. See 4906 for changes to the CrashOnAuditFail setting."],

  // ---- System: Security System Extension
  [4610, "Security", "Authentication package loaded by LSA", "An authentication package DLL was loaded by the Local Security Authority at startup.", "Compare AuthenticationPackageName to a known baseline (msv1_0 etc.). An unknown DLL is a persistence/credential theft hook.", "T1547.002"],
  [4611, "Security", "Trusted logon process registered with LSA", "A process registered as a trusted logon process with LSA.", "Normal names: Winlogon, Secondary Logon (seclogo), Kerberos. Unknown LogonProcessName values are worth checking."],
  [4614, "Security", "Notification package loaded by SAM", "A password notification package DLL was loaded by the Security Accounts Manager.", "Password filter DLLs see clear-text passwords on change. Anything outside the baseline (e.g. scecli) needs investigating.", "T1556.002"],
  [4622, "Security", "Security package loaded by LSA", "A security support provider (SSP) DLL was loaded by LSA.", "Compare SecurityPackageName against the baseline (kerberos, msv1_0, schannel, wdigest, tspkg, pku2u, cloudAP, negoexts). A new SSP can capture logon credentials.", "T1547.005"],

  // ---- System: System Integrity
  [4612, "Security", "Audit queue resources exhausted", "Internal resources for queuing audit messages ran out, so some audits were lost.", "Means a gap in Security events. Look for an event flood just before it."],
  [4615, "Security", "Invalid use of LPC port", "A process used a Local Procedure Call port in a way that is not allowed.", "Rare. Note the process and check it with other telemetry."],
  [4618, "Security", "Monitored security event pattern occurred", "A pattern defined by an application or admin was detected; Windows does not generate it on its own.", ""],
  [4816, "Security", "RPC integrity violation", "RPC detected an integrity violation while decrypting an incoming message.", "Can point to tampering on the wire. Check the source address."],
  [5038, "Security", "Code integrity: invalid image hash", "Code Integrity found that a file's image hash is not valid; it may have been modified or is unsigned.", "Read FileName. Files in system or driver paths with bad hashes can be tampered binaries; also seen with legit but broken software."],
  [5056, "Security", "Cryptographic self-test performed", "", ""],
  [5057, "Security", "Cryptographic primitive operation failed", "", "Usually a provider bug. Repeated failures from one module can be worth a look."],
  [5058, "Security", "Key file operation", "A cryptographic key file was read, written or deleted.", "Shows which process touched which key container. Unexpected processes reading machine keys can be key theft."],
  [5059, "Security", "Key migration operation", "A cryptographic key was imported or exported.", "Exports of private keys by unusual processes can mean certificate/key theft.", "T1552.004"],
  [5060, "Security", "Verification operation failed", "A cryptographic signature or verification check failed.", ""],
  [5061, "Security", "Cryptographic operation", "A cryptographic operation (open key, sign, decrypt etc.) used a key.", "High volume. Useful when hunting which process used a specific key."],
  [5062, "Security", "Kernel-mode cryptographic self-test performed", "", ""],
  [6281, "Security", "Code integrity: invalid page hashes", "Code Integrity found page hashes of an image file are not valid.", "Same angle as 5038: possibly a modified or improperly signed file. Check the FileName and whether it was recently dropped."],
  [6410, "Security", "Code integrity: file did not meet security requirements", "A file failed the requirements to load into a process (e.g. unsigned DLL into a protected process).", "Often an attempt to load into LSASS or another protected process. Check the file path and which process tried to load it."],

  // ---- System: Other System Events (firewall service, key operations)
  [5024, "Security", "Windows Firewall service started", "", ""],
  [5025, "Security", "Windows Firewall service stopped", "", "Outside a shutdown, this is someone turning off the host firewall. Who stopped it and what happened next?", "T1562.004"],
  [5027, "Security", "Firewall unable to retrieve policy from local storage", "The firewall service could not read its security policy and kept enforcing the current one.", ""],
  [5028, "Security", "Firewall unable to parse new policy", "", "Can follow a broken or tampered firewall policy change."],
  [5029, "Security", "Firewall service failed to initialize the driver", "", "The host may be running without firewall filtering."],
  [5030, "Security", "Firewall service failed to start", "", "The host may be unprotected. Check System log for the cause.", "T1562.004"],
  [5031, "Security", "Firewall blocked an application from accepting incoming connections", "The firewall blocked an app from listening for inbound connections.", "Check the Application path. A tool in Temp/AppData trying to listen can be a backdoor or C2 listener."],
  [5032, "Security", "Firewall unable to notify user it blocked an app", "", ""],
  [5033, "Security", "Firewall driver started", "", ""],
  [5034, "Security", "Firewall driver stopped", "", "Outside a shutdown, filtering is off. Check who stopped it.", "T1562.004"],
  [5035, "Security", "Firewall driver failed to start", "", "Host may be running without filtering."],
  [5037, "Security", "Firewall driver detected critical runtime error", "The firewall driver hit a critical error and stopped.", "Host may be unprotected until fixed."],

  // ---- Detailed Tracking: DPAPI
  [4692, "Security", "Backup of DPAPI master key attempted", "An attempt was made to back up a data protection master key.", "Normal when a domain user's master key is backed up to a DC. Off-pattern accounts or processes can point to DPAPI secret theft."],
  [4693, "Security", "Recovery of DPAPI master key attempted", "An attempt was made to recover a data protection master key, e.g. after a password reset.", "Unexpected recovery activity can mean someone using the domain backup key to decrypt user secrets.", "T1555"],
  [4694, "Security", "Protection of auditable protected data attempted", "", ""],
  [4695, "Security", "Unprotection of auditable protected data attempted", "", "Shows DPAPI decryption of auditable data; unusual callers can indicate credential theft."],

  // ---- Detailed Tracking: tokens and RPC
  [4696, "Security", "Primary token assigned to process", "A process was given a primary access token, usually to run as another user.", "Compare the subject with the target process's account. A non-system caller handing out a SYSTEM token is token manipulation.", "T1134.002"],
  [4703, "Security", "Token right adjusted", "Privileges in a token were enabled or disabled.", "Very noisy. Useful when hunting a process enabling SeDebugPrivilege or SeTcbPrivilege (EnabledPrivilegeList).", "T1134"],
  [5712, "Security", "RPC attempted", "A remote procedure call was attempted; Microsoft notes this event is rarely if ever generated.", ""],

  // ---- Detailed Tracking: Plug and Play
  [6416, "Security", "New external device recognized", "A new device (USB drive, phone, NIC etc.) was recognised by the system.", "Read DeviceDescription, ClassName and HardwareIds. New USB mass storage on servers or during an incident deserves a look; pair with file activity for data theft.", "T1052.001"],
  [6419, "Security", "Request to disable a device", "", ""],
  [6420, "Security", "Device disabled", "", "Disabling security-relevant devices (e.g. TPM, cameras for monitoring) can be noteworthy."],
  [6421, "Security", "Request to enable a device", "", ""],
  [6422, "Security", "Device enabled", "", ""],
  [6423, "Security", "Device installation forbidden by system policy", "A device install was blocked by policy (e.g. USB storage ban).", "Shows someone attempted to use a blocked device. Note the user and device IDs."],
  [6424, "Security", "Device installation allowed after being forbidden", "A device that was previously blocked by policy was allowed to install.", "Check whether the policy was changed intentionally."],

  // ---- Object Access: handles and files
  [4656, "Security", "Handle to an object requested", "A process asked for a handle to a file, key or other audited object (needs SACL auditing).", "AccessMask and ObjectName show what was wanted. Handles to lsass.exe or sensitive files from odd processes are a red flag. Failures show attempts."],
  [4658, "Security", "Handle to an object closed", "", "Pair with 4656 by HandleId to see how long an object was held open."],
  [4659, "Security", "Handle requested with intent to delete", "A handle was requested to delete an object.", ""],
  [4660, "Security", "Object deleted", "An audited object was deleted. ObjectName is not included; use HandleId to find the matching 4656/4663.", "Mass deletes in data shares can be ransomware or cleanup.", "T1070.004"],
  [4664, "Security", "Attempt to create a hard link", "", "Hard links to protected files can be used to abuse privileged file operations. Check FileName and LinkName."],
  [4670, "Security", "Permissions on an object changed", "The security descriptor (DACL/owner) of an object was changed.", "Compare OldSd and NewSd. Grants like Everyone/Authenticated Users full control on system files, keys or services are suspicious.", "T1222.001"],
  [4671, "Security", "Blocked TBS ordinal access attempted", "An application tried to use a blocked ordinal through the TPM Base Services.", ""],
  [4690, "Security", "Attempt to duplicate a handle", "A process tried to duplicate a handle to an object.", "Duplicating handles to lsass is a known way to dump credentials while avoiding direct opens. Check source and target processes."],
  [4691, "Security", "Indirect access to an object requested", "", ""],
  [4985, "Security", "Transaction state changed", "The state of a transaction (TxF/TxR) changed.", "Transacted file operations are used by some process injection techniques. Usually noise."],
  [5039, "Security", "Registry key virtualized", "A registry write was redirected to a per-user virtual store by UAC virtualization.", ""],
  [5051, "Security", "File virtualized", "A file write was redirected to a per-user virtual store by UAC virtualization.", ""],

  // ---- Object Access: scheduled tasks (others in core list)
  [4701, "Security", "Scheduled task disabled", "", "Disabling security or update tasks can be defence evasion. Check TaskName and who did it."],

  // ---- Object Access: file shares
  [5142, "Security", "Network share added", "A new file share was created.", "New shares on workstations, or shares over root drives, can be staging for lateral movement or exfil. Check ShareName and SharePath."],
  [5143, "Security", "Network share modified", "", "Compare old and new share permissions; widened access is worth checking."],
  [5144, "Security", "Network share deleted", "", "A share removed right after use can be cleanup."],
  [5168, "Security", "SPN check for SMB/SMB2 failed", "An SMB client presented a service principal name that did not match the server.", "Can indicate SMB relay attempts. Check the client address."],

  // ---- Object Access: Windows Filtering Platform
  [5148, "Security", "WFP detected DoS attack, entered defensive mode", "The filtering platform saw a denial of service pattern and began dropping packets.", "Check what traffic preceded it."],
  [5149, "Security", "DoS attack subsided, normal processing resumed", "", ""],
  [5150, "Security", "WFP blocked a packet", "", ""],
  [5151, "Security", "More restrictive WFP filter blocked a packet", "", ""],
  [5152, "Security", "WFP blocked a packet", "A packet was dropped by a Windows Filtering Platform filter.", "Noisy. Useful for spotting scans: many blocked ports from one source address."],
  [5153, "Security", "More restrictive WFP filter blocked a packet", "", ""],
  [5154, "Security", "WFP permitted an application to listen on a port", "", "Shows which process opened a listener. Unexpected listeners can be backdoors."],
  [5155, "Security", "WFP blocked an application from listening on a port", "", ""],
  [5157, "Security", "WFP blocked a connection", "A connection was blocked by a firewall filter.", "Repeated blocks from one process to outside IPs can be blocked C2 beacons. Check Application and DestAddress."],
  [5158, "Security", "WFP permitted a bind to a local port", "", "Very noisy; rarely enabled."],
  [5159, "Security", "WFP blocked a bind to a local port", "", ""],

  // ---- Object Access: COM+ and central access policy
  [5888, "Security", "COM+ catalog object modified", "", "COM object changes can be used for persistence (COM hijacking). Check the object and who changed it."],
  [5889, "Security", "COM+ catalog object deleted", "", ""],
  [5890, "Security", "COM+ catalog object added", "", "A new COM+ application or component; check it against change records."],
  [4818, "Security", "Proposed central access policy differs from current", "A staged central access policy would grant different access than the current one.", "Used to test Dynamic Access Control policies before enforcing them."],

  // ---- Object Access: Certification Services (AD CS)
  [4868, "Security", "Certificate manager denied a pending request", "", ""],
  [4869, "Security", "Certificate Services received a resubmitted request", "", ""],
  [4870, "Security", "Certificate Services revoked a certificate", "", "Note who revoked it and why; revocation can be part of cleanup after compromise."],
  [4871, "Security", "Request to publish the CRL received", "", ""],
  [4872, "Security", "Certificate Services published the CRL", "", ""],
  [4873, "Security", "Certificate request extension changed", "", "Extensions edited before issuance can add SANs or EKUs; check alongside 4887."],
  [4874, "Security", "Certificate request attributes changed", "", "Attribute changes (e.g. SAN) on a pending request are worth checking.", "T1649"],
  [4875, "Security", "Certificate Services received request to shut down", "", ""],
  [4876, "Security", "Certificate Services backup started", "", "A CA backup includes the CA private key. Unplanned backups can be theft of the CA key.", "T1649"],
  [4877, "Security", "Certificate Services backup completed", "", "See 4876."],
  [4878, "Security", "Certificate Services restore started", "", ""],
  [4879, "Security", "Certificate Services restore completed", "", ""],
  [4880, "Security", "Certificate Services started", "", ""],
  [4881, "Security", "Certificate Services stopped", "", ""],
  [4882, "Security", "Security permissions for Certificate Services changed", "The permissions on the CA itself were changed.", "Granting Manage CA or Manage Certificates to new principals opens AD CS abuse (ESC7).", "T1649"],
  [4883, "Security", "Certificate Services retrieved an archived key", "A private key archived on the CA was recovered.", "Key recovery lets someone decrypt a user's data. Check who requested it."],
  [4884, "Security", "Certificate Services imported a certificate into its database", "", ""],
  [4885, "Security", "Certificate Services audit filter changed", "", "Reducing CA auditing hides later abuse.", "T1562.002"],
  [4886, "Security", "Certificate Services received a certificate request", "", "Check Requester and the requested template and attributes. Requests with a SAN for another user (e.g. an admin) are ESC1-style abuse.", "T1649"],
  [4887, "Security", "Certificate Services approved request and issued certificate", "A certificate was issued.", "Compare Requester with Subject/SAN. A low-privilege user getting a cert for an admin or DC is certificate-based privilege escalation.", "T1649"],
  [4888, "Security", "Certificate Services denied a certificate request", "", "Many denials for one user can be someone probing templates."],
  [4889, "Security", "Certificate Services set request status to pending", "", ""],
  [4890, "Security", "Certificate manager settings changed", "", "Changes to certificate manager restrictions affect who can approve certs."],
  [4891, "Security", "Certificate Services configuration entry changed", "", "Flags like EDITF_ATTRIBUTESUBJECTALTNAME2 let any requester set a SAN (ESC6).", "T1649"],
  [4892, "Security", "Certificate Services property changed", "", ""],
  [4893, "Security", "Certificate Services archived a key", "", ""],
  [4894, "Security", "Certificate Services imported and archived a key", "", ""],
  [4895, "Security", "CA certificate published to Active Directory", "", ""],
  [4896, "Security", "Rows deleted from the certificate database", "One or more rows were removed from the CA database.", "Deleting issuance records can hide malicious certificates.", "T1070"],
  [4897, "Security", "Role separation enabled", "", ""],
  [4898, "Security", "Certificate Services loaded a template", "", "Shows template settings in use; read alongside 4899/4900 after changes."],
  [4899, "Security", "Certificate template updated", "A certificate template's settings were changed.", "Enabling 'supply in request', adding Client Authentication EKU or removing manager approval makes a template abusable (ESC4).", "T1649"],
  [4900, "Security", "Certificate template security updated", "The permissions on a certificate template were changed.", "New Enroll or Write rights for broad groups (Domain Users, Authenticated Users) can make a template abusable.", "T1649"],

  // ---- Policy Change: Audit Policy Change
  [4715, "Security", "Audit policy (SACL) on an object changed", "", "Removing auditing from sensitive objects hides later access.", "T1562.002"],
  [4817, "Security", "Auditing settings on an object changed", "Global object access auditing (file system or registry) settings were changed.", "Reducing global SACLs hides later access.", "T1562.002"],
  [4902, "Security", "Per-user audit policy table created", "", ""],
  [4904, "Security", "Attempt to register a security event source", "A process registered itself as a source that can write to the Security log.", "Unexpected sources can be used to inject fake Security events. Check ProcessName."],
  [4905, "Security", "Attempt to unregister a security event source", "", ""],
  [4906, "Security", "CrashOnAuditFail value changed", "The setting that halts the system when the Security log cannot record events was changed.", ""],
  [4907, "Security", "Auditing settings on an object changed", "The SACL of a file, key or other object was changed.", "Check ObjectName and old/new SACL. Removing auditing from sensitive paths hides access.", "T1562.002"],
  [4908, "Security", "Special Groups logon table modified", "The list of special groups that trigger 4964 on logon was changed.", ""],
  [4912, "Security", "Per-user audit policy changed", "Audit policy for a specific user was changed.", "Excluding an account from auditing hides its activity.", "T1562.002"],

  // ---- Policy Change: Authorization Policy Change
  [4704, "Security", "User right assigned", "A user right (privilege) was given to an account.", "Watch for SeDebugPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeImpersonatePrivilege, SeRemoteInteractiveLogonRight going to unexpected accounts."],
  [4705, "Security", "User right removed", "", ""],
  [4714, "Security", "Encrypted data recovery policy changed", "The EFS data recovery agent policy was changed.", ""],
  [4717, "Security", "System security access granted to an account", "A logon right (e.g. log on locally, via RDP, as a service) was granted.", "Granting RDP or service logon rights to new accounts can prepare persistence."],
  [4718, "Security", "System security access removed from an account", "", ""],
  [4826, "Security", "Boot Configuration Data loaded", "Logged at boot with the BCD settings in effect (debugging, test signing, integrity checks, etc.).", "Values like testsigning or kernel debugging enabled, or integrity checks disabled, let unsigned drivers load."],

  // ---- Policy Change: Windows Firewall rules (MPSSVC Rule-Level)
  [4944, "Security", "Policy active when Windows Firewall started", "", "Baseline of firewall profile settings at startup."],
  [4945, "Security", "Rule listed when Windows Firewall started", "", "Noisy; one event per rule at startup."],
  [4946, "Security", "Firewall exception list changed: rule added", "A new Windows Firewall rule was added.", "Inbound allow rules for RDP, SMB, WinRM or unknown programs added by unusual processes (netsh, PowerShell) can open a path for remote access.", "T1562.004"],
  [4947, "Security", "Firewall exception list changed: rule modified", "", "Rules widened to any address or any port are worth checking.", "T1562.004"],
  [4948, "Security", "Firewall exception list changed: rule deleted", "", "Deleted block rules can be defence evasion.", "T1562.004"],
  [4949, "Security", "Firewall settings restored to defaults", "", "", "T1562.004"],
  [4950, "Security", "Firewall setting changed", "A Windows Firewall profile setting was changed (e.g. firewall turned off for a profile).", "EnableFirewall set to No on Domain/Private/Public is disabling the firewall.", "T1562.004"],
  [4951, "Security", "Firewall rule ignored: major version not recognized", "", ""],
  [4952, "Security", "Parts of a firewall rule ignored: minor version not recognized", "", ""],
  [4953, "Security", "Firewall rule ignored: could not parse", "", ""],
  [4954, "Security", "Firewall Group Policy settings changed and applied", "", ""],
  [4956, "Security", "Windows Firewall active profile changed", "The active network profile (Domain/Private/Public) changed.", "A domain host dropping to Public profile may mean it left the corporate network."],
  [4957, "Security", "Windows Firewall did not apply a rule", "", ""],
  [4958, "Security", "Firewall rule not applied: referenced items not configured", "", ""],

  // ---- Policy Change: Filtering Platform Policy Change
  [5440, "Security", "WFP callout present at BFE start", "", ""],
  [5441, "Security", "WFP filter present at BFE start", "", "Noisy baseline of filters at Base Filtering Engine start."],
  [5442, "Security", "WFP provider present at BFE start", "", ""],
  [5443, "Security", "WFP provider context present at BFE start", "", ""],
  [5444, "Security", "WFP sub-layer present at BFE start", "", ""],
  [5446, "Security", "WFP callout changed", "", ""],
  [5447, "Security", "WFP filter changed", "A Windows Filtering Platform filter was added, changed or removed.", "Filters added by unexpected processes can block EDR or security tool traffic.", "T1562.004"],
  [5448, "Security", "WFP provider changed", "", ""],
  [5449, "Security", "WFP provider context changed", "", ""],
  [5450, "Security", "WFP sub-layer changed", "", ""],

  // ---- Policy Change: Other
  [6144, "Security", "Security policy in GPOs applied", "Security settings from Group Policy were applied successfully.", ""],
  [6145, "Security", "Errors processing security policy in GPOs", "One or more errors happened while applying security settings from Group Policy.", "Security settings may not be in force on this host."],

  // ---- Privilege Use
  [4673, "Security", "Privileged service called", "A process used a sensitive privilege to call a privileged service.", "Check PrivilegeList and ProcessName. SeTcbPrivilege or SeDebugPrivilege used by an unexpected process can be token or credential abuse.", "T1134"],
  [4674, "Security", "Operation attempted on a privileged object", "", "Noisy. Look for SeTakeOwnershipPrivilege, SeSecurityPrivilege or SeBackupPrivilege used by unusual processes."],

  // ---- IPsec Driver
  [4960, "Security", "IPsec dropped packet that failed integrity check", "", "Can be tampering or a misconfiguration. Check the remote address."],
  [4961, "Security", "IPsec dropped packet that failed replay check", "", "Can indicate a replay attack."],
  [4962, "Security", "IPsec dropped packet that failed replay check (low sequence number)", "", ""],
  [4963, "Security", "IPsec dropped clear text packet that should have been secured", "", "A peer is sending unprotected traffic where IPsec is required."],
  [4965, "Security", "IPsec received packet with incorrect SPI", "", "Usually a peer or NAT issue; repeated from one host can be probing."],
  [5478, "Security", "IPsec Services started", "", ""],
  [5479, "Security", "IPsec Services shut down", "", "Outside a reboot, IPsec protection is off."],
  [5480, "Security", "IPsec Services failed to get network interface list", "", ""],
  [5483, "Security", "IPsec Services failed to initialize RPC server", "", "IPsec Services could not start, so IPsec protection may be off."],
  [5484, "Security", "IPsec Services critical failure, shut down", "", "IPsec protection is off. Check System log for the cause."],
  [5485, "Security", "IPsec Services failed to process PnP events", "", ""],
];
