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
  // ---- Account Logon: Credential Validation
  [4774, "Security", "Account mapped for logon", "An account was mapped to a logon identity (e.g. a certificate or external identity mapped to an AD account).", "Rare in most environments. Check the mapped account name and the client it came from."],
  [4775, "Security", "Account could not be mapped for logon", "A logon identity could not be mapped to an account.", "Repeated failures can mean a misconfigured certificate mapping or someone probing with forged identities."],
  [4777, "Security", "DC failed to validate credentials", "The domain controller failed to validate NTLM credentials for an account.", "Rarely logged; NTLM failures normally show up as 4776 with an error code. Read the Error Code field."],

  // ---- Account Logon: Kerberos Authentication Service
  [4772, "Security", "Kerberos authentication ticket request failed", "A TGT request failed.", "Rarely seen on modern DCs; TGT failures are normally logged as 4768 with a Result Code or 4771."],

  // ---- Account Logon: Kerberos Service Ticket Operations
  [4770, "Security", "Kerberos service ticket renewed", "A service ticket (TGS) was renewed on the domain controller.", "Mostly noise. Renewals for an account long after it was disabled can point to a forged or stolen ticket."],
  [4773, "Security", "Kerberos service ticket request failed", "A service ticket request failed.", "Rarely seen; service ticket failures are normally logged as 4769 with a Failure Code."],

  // ---- Account Management: User Account Management
  [4765, "Security", "SID History added to an account", "SID History was added to an account, giving it the permissions of another SID.", "Outside a domain migration this is a serious red flag. Check which SID was added: a privileged SID (e.g. -512 Domain Admins, -519 Enterprise Admins) means silent privilege escalation.", "T1134.005"],
  [4766, "Security", "Attempt to add SID History failed", "An attempt to add SID History to an account failed.", "Failed SID History injection outside a migration is suspicious; find who tried and from where.", "T1134.005"],
  [4780, "Security", "ACL set on admin group member accounts", "SDProp (AdminSDHolder) reset the permissions on accounts that are members of protected admin groups.", "Logged every hour for protected accounts. Useful to spot unexpected accounts that became members of protected groups; AdminSDHolder ACL changes themselves show in 5136."],
  [4781, "Security", "Account name changed", "The name (sAMAccountName) of an account was changed.", "Compare OldTargetUserName and NewTargetUserName. Renaming a computer account to look like a DC (no trailing $) was part of the sAMAccountName spoofing (noPac) attack."],
  [4782, "Security", "Password hash of an account accessed", "The password hash of an account was read, normally by the Active Directory Migration Tool.", "Outside a planned ADMT migration, treat as credential access and find the subject account."],
  [4793, "Security", "Password Policy Checking API called", "An application checked a password against the domain password policy.", "Usually password-reset tools. Bursts from an unusual workstation can mean someone testing candidate passwords."],
  [4794, "Security", "Attempt to set DSRM administrator password", "Someone tried to set the Directory Services Restore Mode administrator password on a DC.", "DSRM is a known DC persistence trick (DSRM logon via DsrmAdminLogonBehavior). Rarely legitimate; confirm with the DC admins.", "T1098"],
  [4797, "Security", "Query for blank password on an account", "An attempt was made to check whether an account has a blank password.", "Unusual on most hosts; check the subject account and the calling workstation."],
  [4798, "Security", "User's local group membership enumerated", "A process listed the local groups a user belongs to.", "Very noisy from normal tools. Look at CallerProcessName: net.exe, PowerShell or unknown binaries enumerating many users in a short time is discovery.", "T1087.001"],

  // ---- Account Management: Computer Account Management
  [4741, "Security", "Computer account created", "A computer account was added to the domain.", "Normal when IT joins machines. A regular user creating it (MachineAccountQuota abuse) is often step one of RBCD or noPac attacks.", "T1136.002"],
  [4742, "Security", "Computer account changed", "A computer account's attributes changed.", "Watch AllowedToDelegateTo, ServicePrincipalNames and UserAccountControl (TrustedForDelegation). RBCD changes appear in 5136 (msDS-AllowedToActOnBehalfOfOtherIdentity)."],
  [4743, "Security", "Computer account deleted", "A computer account was removed from the domain.", "Attackers may delete computer accounts they created; check whether a 4741 from the same subject preceded it."],

  // ---- Account Management: Security Group Management
  [4727, "Security", "Security-enabled global group created", "", "Who created it? A new group later nested into a privileged group is a stealthy persistence path."],
  [4729, "Security", "Member removed from global security group", "", "Removals from admin groups can be cleanup after an attack, or an attacker locking defenders out."],
  [4730, "Security", "Security-enabled global group deleted", "", ""],
  [4731, "Security", "Security-enabled local group created", "", "Check the subject; unexpected local groups on servers are unusual."],
  [4733, "Security", "Member removed from local security group", "", "Removal right after a 4732 add can mean temporary privilege use then cleanup."],
  [4734, "Security", "Security-enabled local group deleted", "", ""],
  [4735, "Security", "Security-enabled local group changed", "A local or domain-local group's attributes changed (not membership).", "Check what attribute changed, e.g. SamAccountName or SidHistory."],
  [4737, "Security", "Security-enabled global group changed", "A global group's attributes changed (not membership).", "SidHistory changes on a group are suspicious."],
  [4754, "Security", "Security-enabled universal group created", "", ""],
  [4755, "Security", "Security-enabled universal group changed", "A universal group's attributes changed (not membership).", ""],
  [4757, "Security", "Member removed from universal security group", "", ""],
  [4758, "Security", "Security-enabled universal group deleted", "", ""],
  [4764, "Security", "Group type changed", "A group's type or scope changed (e.g. distribution to security).", "Turning a distribution group into a security group can quietly grant its members access."],
  [4799, "Security", "Security-enabled local group membership enumerated", "A process listed the members of a local security group.", "Noisy. Focus on Administrators (S-1-5-32-544) or Remote Desktop Users enumerated by net.exe, PowerShell or unknown tools.", "T1069.001"],

  // ---- Account Management: Distribution Group Management
  [4744, "Security", "Security-disabled local group created", "A local distribution group was created.", ""],
  [4745, "Security", "Security-disabled local group changed", "", ""],
  [4746, "Security", "Member added to security-disabled local group", "", ""],
  [4747, "Security", "Member removed from security-disabled local group", "", ""],
  [4748, "Security", "Security-disabled local group deleted", "", ""],
  [4749, "Security", "Security-disabled global group created", "A global distribution group was created.", ""],
  [4750, "Security", "Security-disabled global group changed", "", ""],
  [4751, "Security", "Member added to security-disabled global group", "", ""],
  [4752, "Security", "Member removed from security-disabled global group", "", ""],
  [4753, "Security", "Security-disabled global group deleted", "", ""],
  [4759, "Security", "Security-disabled universal group created", "A universal distribution group was created.", ""],
  [4760, "Security", "Security-disabled universal group changed", "", ""],
  [4761, "Security", "Member added to security-disabled universal group", "", "An external address added to a mail distribution list can leak internal email."],
  [4762, "Security", "Member removed from security-disabled universal group", "", ""],
  [4763, "Security", "Security-disabled universal group deleted", "", ""],

  // ---- Account Management: Application Group Management (Authorization Manager)
  [4783, "Security", "Basic application group created", "", ""],
  [4784, "Security", "Basic application group changed", "", ""],
  [4785, "Security", "Member added to basic application group", "", ""],
  [4786, "Security", "Member removed from basic application group", "", ""],
  [4787, "Security", "Non-member added to basic application group", "An account was added to the group's exclusion list.", ""],
  [4788, "Security", "Non-member removed from basic application group", "", ""],
  [4789, "Security", "Basic application group deleted", "", ""],
  [4790, "Security", "LDAP query group created", "", ""],
  [4791, "Security", "Application group changed", "An Authorization Manager application group was changed (Microsoft titles it \"basic application group\").", ""],
  [4792, "Security", "LDAP query group deleted", "", ""],

  // ---- Logon/Logoff: Logon, Group Membership, Special Logon
  [4626, "Security", "User/Device claims information", "Lists the user and device claims attached to a new logon session.", "Logged with 4624 when claims (Dynamic Access Control) are in use. Join on LogonId."],
  [4627, "Security", "Group membership information", "Lists the groups in the token of a new logon session.", "Join to 4624 by TargetLogonId to see exactly which privileged groups a session had."],
  [4964, "Security", "Special groups assigned to a new logon", "A logon matched one of the groups configured in the Special Groups audit setting.", "Only appears if you configured Special Groups; when it fires, a watched (usually high-privilege) group logged on. Check host and source IP."],
  [4675, "Security", "SIDs were filtered", "SIDs were removed from a token at a trust boundary (SID filtering).", "Can mean someone tried to use SID History or forged SIDs across a trust. Check the TargetDomain and filtered SIDs.", "T1134.005"],

  // ---- Logon/Logoff: Other Logon/Logoff Events
  [4649, "Security", "Replay attack detected", "A Kerberos request carried an authenticator that was already seen (possible replay).", "Often caused by clock skew or network devices, but investigate if it comes from one client repeatedly."],
  [4800, "Security", "Workstation locked", "", "Useful for building a user's activity timeline."],
  [4801, "Security", "Workstation unlocked", "", "Unlock events (LogonType 7 on 4624) show when the user was actually at the keyboard."],
  [4802, "Security", "Screen saver invoked", "", ""],
  [4803, "Security", "Screen saver dismissed", "", ""],
  [5378, "Security", "Credential delegation disallowed by policy", "A requested credential delegation (CredSSP, e.g. RDP or WinRM) was blocked by policy.", "Shows which user and target server tried to delegate credentials; repeated attempts can show lateral movement tooling."],
  [5632, "Security", "Request to authenticate to a wireless network", "", "Check the SSID, user and EAP reason code; failures in bulk can be rogue access points or credential guessing."],
  [5633, "Security", "Request to authenticate to a wired network", "802.1X authentication on a wired network.", ""],

  // ---- Logon/Logoff: IPsec Main Mode / Quick Mode / Extended Mode
  [4976, "Security", "IPsec invalid packet in Main Mode", "During Main Mode negotiation IPsec received an invalid negotiation packet.", "Repeated from one peer can mean misconfiguration or tampering."],
  [4977, "Security", "IPsec invalid packet in Quick Mode", "During Quick Mode negotiation IPsec received an invalid negotiation packet.", ""],
  [4978, "Security", "IPsec invalid packet in Extended Mode", "During Extended Mode negotiation IPsec received an invalid negotiation packet.", ""],
  [4979, "Security", "IPsec Main Mode and Extended Mode SAs established", "", ""],

  // ---- Logon/Logoff: Network Policy Server (RADIUS / VPN / Wi-Fi)
  [6272, "Security", "NPS granted access to a user", "Network Policy Server allowed a user onto the network (VPN, Wi-Fi, 802.1X).", "Check Calling Station ID, NAS IP and the policy matched. VPN access from unusual locations or at odd hours is worth a look."],
  [6273, "Security", "NPS denied access to a user", "Network Policy Server refused a connection request.", "Reason Code explains why (e.g. 16 = bad credentials). Many denials for many users = password spray against VPN/RADIUS.", "T1110"],
  [6274, "Security", "NPS discarded a request", "", "Usually a configuration or shared-secret problem."],
  [6275, "Security", "NPS discarded an accounting request", "", ""],
  [6276, "Security", "NPS quarantined a user", "", ""],
  [6277, "Security", "NPS granted access but put user on probation", "Access was granted even though the host failed the health policy.", ""],
  [6278, "Security", "NPS granted full access (host met health policy)", "", ""],
  [6279, "Security", "NPS locked the user account", "NPS locked an account after repeated failed authentication attempts (remote access lockout).", "Treat like 4740 for VPN: check where the failed attempts came from."],
  [6280, "Security", "NPS unlocked the user account", "", ""],

  // ---- DS Access: Directory Service Access
  [4661, "Security", "Handle to an object requested", "A handle to an AD or SAM object was requested.", "SAM handles (ObjectType SAM_DOMAIN, SAM_USER, SAM_GROUP) from non-admin hosts in bulk can show account and group enumeration (BloodHound-style)."],
  [4662, "Security", "Operation performed on an object", "An operation was performed on an AD object (needs a SACL).", "DCSync: Properties contain replication rights 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 or 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 and the account is not a DC. Also watch reads of LAPS or gMSA password attributes.", "T1003.006"],

  // ---- DS Access: Directory Service Changes
  [5136, "Security", "Directory service object modified", "An attribute of an AD object changed; old and new values are logged.", "High-value attributes: gPCFileSysPath / versionNumber on GPOs, msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD), servicePrincipalName, nTSecurityDescriptor on AdminSDHolder or the domain root, msDS-KeyCredentialLink (shadow credentials).", "T1484.001"],
  [5137, "Security", "Directory service object created", "A new AD object was created.", "New GPOs (groupPolicyContainer), computer objects or certificate templates are the interesting ones."],
  [5138, "Security", "Directory service object undeleted", "A deleted AD object was restored.", ""],
  [5139, "Security", "Directory service object moved", "An AD object was moved to another container or OU.", "Moving an account out of a monitored or restricted OU can bypass GPOs."],
  [5141, "Security", "Directory service object deleted", "An AD object was deleted.", "Deleted GPOs, OUs or accounts; check the subject and compare with change records."],

  // ---- DS Access: Directory Service Replication
  [4928, "Security", "AD replica source naming context established", "", ""],
  [4929, "Security", "AD replica source naming context removed", "", ""],
  [4930, "Security", "AD replica source naming context modified", "", ""],
  [4931, "Security", "AD replica destination naming context modified", "", ""],
  [4932, "Security", "Replication of an AD naming context began", "", "A replication partner that is not a known DC can point to DCShadow; correlate with new server/nTDSDSA objects in 5137.", "T1207"],
  [4933, "Security", "Replication of an AD naming context ended", "", ""],
  [4934, "Security", "Attributes of an AD object were replicated", "", "Detailed Directory Service Replication; very noisy."],
  [4935, "Security", "Replication failure began", "", ""],
  [4936, "Security", "Replication failure ended", "", ""],
  [4937, "Security", "Lingering object removed from a replica", "", ""],

  // ---- Policy Change: Authentication Policy Change (trusts, domain and Kerberos policy)
  [4706, "Security", "New trust created to a domain", "", "New trusts are rare and high impact. Confirm with AD admins; an attacker-made trust is a backdoor into the domain.", "T1484.002"],
  [4707, "Security", "Trust to a domain removed", "", ""],
  [4713, "Security", "Kerberos policy changed", "The domain Kerberos policy (ticket lifetimes, clock skew) changed.", "Very long ticket lifetimes make stolen tickets useful for longer."],
  [4716, "Security", "Trusted domain information modified", "Trust attributes changed (direction, type, SID filtering).", "Disabling SID filtering (quarantine) on a trust allows SID History abuse across it.", "T1484.002"],
  [4739, "Security", "Domain policy changed", "Domain account or password policy changed (lockout threshold, password length, etc.).", "Lowering lockout thresholds or password length weakens defences; check the subject and the changed values."],
  [4865, "Security", "Trusted forest information entry added", "", "", "T1484.002"],
  [4866, "Security", "Trusted forest information entry removed", "", ""],
  [4867, "Security", "Trusted forest information entry modified", "", "", "T1484.002"],
];
