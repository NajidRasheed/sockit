// Alert triage playbooks: step-by-step runbooks for the alerts a junior SOC analyst sees most.
// Pure data + small helpers (no DOM), so the page and the tests share one source.
//
// Playbook: { id, name, alert, summary, attack[], tp[], fp[], escalate[], phases: [{ id, name, steps: [Step] }] }
// Step:     { id, text, why?, tool?, attack?[], kql?, spl? }
//   `tool` is a SOCkit tool slug (assets/js/tools.js); `kql` targets Microsoft Sentinel / Defender XDR advanced hunting,
//   `spl` targets Splunk. Index and sourcetype names differ between environments, so SPL uses common defaults.
// All sample values are fictional (RFC 5737 IPs, *.example domains).

export const PHASES = [
  { id: "scope", name: "Scope", blurb: "What exactly fired, for whom, and since when?" },
  { id: "investigate", name: "Investigate", blurb: "Collect the evidence that decides it." },
  { id: "decide", name: "Decide", blurb: "True positive, benign, or escalate?" },
  { id: "contain", name: "Contain", blurb: "Stop the damage (true positives only)." },
  { id: "close", name: "Close", blurb: "Document, hand over, tune." },
];

// Steps that close almost every playbook. Spread in, then given playbook-local ids by the builder below.
const CLOSE_NOTE = { id: "note", text: "Write the ticket note: verdict, evidence, actions taken, and anything still open.", why: "The next shift and any later review rely on this. Use \"Copy ticket note\" on this page or the Incident Note Builder.", tool: "incident-note-builder" };
const CLOSE_TUNE = (what) => ({ id: "tune", text: `If benign, record why and propose a tuning change (${what}) instead of closing silently.`, why: "Repeat false positives burn analyst time and hide real alerts. A tuning request with evidence is part of the job." });

export const PLAYBOOKS = [
  // ------------------------------------------------------------------ 1
  {
    id: "phishing",
    name: "Reported phishing email",
    alert: "A user clicked \"Report phishing\", or a mail filter flagged a delivered message.",
    summary: "Most reports are spam, marketing or a legitimate but unusual email. The ones that matter carry a credential-harvesting link or a malicious attachment, and the real question is whether anyone clicked, opened or typed a password.",
    attack: ["T1566.001", "T1566.002", "T1204.001", "T1204.002"],
    tp: [
      "Sender domain fails SPF/DKIM/DMARC or is a look-alike of a real partner (e.g. contoso-billing.example).",
      "Link lands on a login page that is not your identity provider, or on a freshly registered domain.",
      "Attachment is an HTML file, ISO/IMG, password-protected archive, OneNote or macro-enabled document.",
      "Urgency + money or credentials: invoice change, payroll update, \"your mailbox is full\", MFA reset.",
      "Same message delivered to many users, or Reply-To differs from From.",
    ],
    fp: [
      "Legitimate bulk sender (newsletter, HR platform, e-signature service) that passes SPF/DKIM/DMARC for its own domain.",
      "Internal phishing-simulation campaign (check with whoever runs it before acting).",
      "Spam with no link to a credential page and no attachment: delete, but no incident.",
    ],
    escalate: [
      "Any user entered credentials on the phishing page, or a sign-in from an unfamiliar IP follows the click.",
      "An attachment was opened and the EDR shows a child process (script host, PowerShell, rundll32) from Office or the browser.",
      "The email targets executives, finance or payroll and asks for a payment or bank-detail change (possible BEC).",
      "More than a handful of recipients clicked.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "get-original", text: "Get the original message as an attachment (.eml or .msg), not a forward.", why: "Forwarding rewrites headers and links; you need the original Received chain and the raw HTML." },
        { id: "headers", text: "Analyze the headers: Return-Path vs From vs Reply-To, SPF/DKIM/DMARC results, first external Received hop.", tool: "email-header-analyzer", attack: ["T1566"] },
        { id: "recipients", text: "Find every recipient of the same message (same sender + subject, or same NetworkMessageId).", why: "Users who did not report it may still have clicked.",
          kql: `EmailEvents
| where Timestamp > ago(7d)
| where SenderFromAddress =~ "billing@contoso-billing.example" or Subject has "Invoice overdue"
| project Timestamp, NetworkMessageId, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation
| order by Timestamp desc`,
          spl: `index=email (src_user="billing@contoso-billing.example" OR subject="*Invoice overdue*") earliest=-7d
| stats count values(recipient) as recipients by src_user, subject, message_id` },
      ] },
      { id: "investigate", steps: [
        { id: "links", text: "Extract every link from the HTML body and unwrap Safe Links / URL-defense wrappers to the real destination.", tool: "html-link-inspector", attack: ["T1566.002"] },
        { id: "unwrap", text: "Check each destination domain: age, look-alike of your brand, punycode, redirect chain.", tool: "url-unwrapper", why: "A newly registered look-alike domain is a strong phishing signal on its own." },
        { id: "attachments", text: "Extract attachments and hash them; note the true file type, not the extension.", tool: "eml-attachment-extractor", attack: ["T1566.001"], why: "Look up the SHA-256 in your sandbox or threat-intel platform; never open it on your workstation." },
        { id: "clicks", text: "Check who clicked the link (and whether the click was allowed or blocked).", attack: ["T1204.001"],
          kql: `UrlClickEvents
| where Timestamp > ago(7d)
| where Url has "contoso-billing.example"
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, IPAddress, NetworkMessageId`,
          spl: `index=proxy url="*contoso-billing.example*" earliest=-7d
| stats count min(_time) as first max(_time) as last by user, src, url, action` },
        { id: "signins-after", text: "For every user who clicked: look for sign-ins from new IPs or countries in the hours after the click.", tool: "entra-signin-errors",
          why: "A successful sign-in or an MFA prompt from an unfamiliar IP right after the click means the password was captured.",
          kql: `SigninLogs
| where TimeGenerated > ago(2d)
| where UserPrincipalName in~ ("j.doe@contoso.example")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ResultDescription, AuthenticationRequirement, UserAgent
| order by TimeGenerated asc` },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: malicious (credential phish / malware / BEC), spam, simulation, or legitimate. Use the indicators below.", why: "If you are unsure whether a credential was entered, assume it was and reset; a reset is cheap, a missed takeover is not." },
      ] },
      { id: "contain", steps: [
        { id: "purge", text: "Remove the message from all mailboxes (soft delete / purge via your mail platform) and block the sender and domain." },
        { id: "block-iocs", text: "Block the URLs, domains and file hashes on proxy, mail filter and EDR. Share them defanged.", tool: "ioc-extractor" },
        { id: "reset", text: "For users who entered credentials: reset password, revoke sessions / refresh tokens, review MFA methods registered since the click.", attack: ["T1078.004"] },
      ] },
      { id: "close", steps: [
        { id: "reply", text: "Thank the reporter and tell them the outcome in one line; it keeps people reporting." },
        CLOSE_NOTE,
      ] },
    ],
  },

  // ------------------------------------------------------------------ 2
  {
    id: "impossible-travel",
    name: "Impossible travel / unfamiliar sign-in",
    alert: "Entra ID Protection, Defender for Cloud Apps or a SIEM rule flagged sign-ins from two distant locations, or from an unfamiliar location / IP.",
    summary: "Usually a VPN, mobile carrier, travel or a cloud proxy that makes a real user appear in two places. The dangerous version is a stolen password or session token (often from an adversary-in-the-middle phishing page) used from attacker infrastructure.",
    attack: ["T1078.004", "T1539", "T1557"],
    tp: [
      "Successful sign-in from a hosting / VPS / anonymiser IP the user has never used, with a different OS or browser than usual.",
      "MFA satisfied by \"claim in token\" or a previously satisfied claim from a new IP, shortly after a phishing click (possible token theft).",
      "New MFA method registered, new inbox rule, or mass file access right after the sign-in.",
      "The user confirms they were not travelling and did not sign in.",
    ],
    fp: [
      "Corporate VPN or secure web gateway egress in another country.",
      "Mobile device on a carrier whose IP geolocates far away.",
      "The user is genuinely travelling (check with them or their manager, not just HR records).",
      "Only failed sign-ins from the far location, with no later success: that is a password-guessing problem, see the spray playbook.",
    ],
    escalate: [
      "A successful sign-in you cannot explain, especially to a privileged account.",
      "Post-sign-in activity: inbox rules, MFA method changes, OAuth app consent, file downloads, or mail sent to many recipients.",
      "Several users show sign-ins from the same unfamiliar IP.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "pull-signins", text: "Pull the user's sign-ins for 14 days: IP, location, app, client, device, result and MFA detail.",
          kql: `SigninLogs
| where TimeGenerated > ago(14d)
| where UserPrincipalName =~ "m.chen@contoso.example"
| extend City = tostring(LocationDetails.city), Country = tostring(LocationDetails.countryOrRegion), OS = tostring(DeviceDetail.operatingSystem), Browser = tostring(DeviceDetail.browser)
| project TimeGenerated, IPAddress, Country, City, AppDisplayName, ClientAppUsed, OS, Browser, ResultType, AuthenticationRequirement, ConditionalAccessStatus, RiskLevelDuringSignIn
| order by TimeGenerated asc`,
          spl: `index=azure sourcetype="azure:aad:signin" userPrincipalName="m.chen@contoso.example" earliest=-14d
| table _time ipAddress location.countryOrRegion appDisplayName clientAppUsed status.errorCode` },
        { id: "baseline", text: "Establish the baseline: which IPs, countries, devices and apps does this user normally use?", why: "\"Unfamiliar\" only means something against the user's own history." },
      ] },
      { id: "investigate", steps: [
        { id: "ip-reputation", text: "Look up the new IP: ISP / ASN (residential, mobile, hosting, VPN), reputation, other users seen from it.", tool: "subnet-calculator",
          kql: `SigninLogs
| where TimeGenerated > ago(30d)
| where IPAddress == "203.0.113.45"
| summarize Users = make_set(UserPrincipalName), Attempts = count(), Successes = countif(ResultType == "0") by IPAddress`,
          spl: `index=azure sourcetype="azure:aad:signin" ipAddress="203.0.113.45" earliest=-30d
| stats dc(userPrincipalName) as users values(userPrincipalName) count by ipAddress` },
        { id: "result-codes", text: "Read the result codes: was the password accepted? Was MFA completed, or interrupted?", tool: "entra-signin-errors",
          why: "Codes such as 50074/50076 (MFA required) or 53003 (blocked by Conditional Access) are only returned after a correct password." },
        { id: "user-agent", text: "Compare the user agent and device with the user's normal ones.", tool: "user-agent-parser", why: "A headless or scripting client (python-requests, axios, an old Chrome build on Linux) from a hosting IP is a classic token-replay sign." },
        { id: "post-activity", text: "Look at what happened after the suspicious sign-in: inbox rules, MFA changes, app consents, file downloads.", attack: ["T1098.005", "T1564.008"],
          kql: `let suspect = "m.chen@contoso.example";
union
  (AuditLogs | where TimeGenerated > ago(3d) | where tostring(InitiatedBy.user.userPrincipalName) =~ suspect | project TimeGenerated, Source = "AuditLogs", Action = OperationName),
  (OfficeActivity | where TimeGenerated > ago(3d) | where UserId =~ suspect | where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "FileDownloaded", "Send") | project TimeGenerated, Source = "OfficeActivity", Action = Operation)
| order by TimeGenerated asc` },
        { id: "ask-user", text: "Ask the user (by phone or chat, not by replying to a possibly compromised mailbox) whether they were travelling, using a VPN, or saw unexpected MFA prompts." },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: explained (VPN / travel / carrier), suspicious but unconfirmed, or compromised." },
      ] },
      { id: "contain", steps: [
        { id: "revoke", text: "Compromised: reset the password, revoke all sessions / refresh tokens, and confirm the revoke took effect.", attack: ["T1550.004"], why: "A password reset alone does not kill a stolen session cookie or refresh token." },
        { id: "mfa-methods", text: "Remove any MFA method or device registered by the attacker; require re-registration if in doubt." },
        { id: "block-ip", text: "Block the attacker IPs (Conditional Access named location or firewall) and hunt them across other users." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. add the corporate VPN egress range as a trusted named location"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 3
  {
    id: "password-spray",
    name: "Password spray / brute force",
    alert: "Many failed logons: one source against many accounts (spray), or many attempts against one account (brute force).",
    summary: "Internet-facing identity providers and VPNs see this every day and most attempts fail harmlessly. What matters is whether any attempt succeeded, whether the source is internal (an infected host), and whether lockouts are hurting real users.",
    attack: ["T1110.003", "T1110.001", "T1110.004"],
    tp: [
      "One IP, many usernames, one or two attempts each, at a steady pace (spray).",
      "Failures followed by a success from the same IP or ASN.",
      "Codes showing the password was right but MFA or Conditional Access stopped it (e.g. AADSTS50074, 50076, 53003).",
      "Usernames that exist only in an old leak or follow a guessed pattern (admin, test, firstname.lastname).",
      "Internal source: a workstation generating 4625 / 4771 against many accounts is probably infected.",
    ],
    fp: [
      "A service or scheduled task still using an old password after a change (same account, same host, constant interval).",
      "A user's phone or mail client retrying a stale password (one account, their own device and IP).",
      "Vulnerability scanner or penetration test (check the change calendar and the scanner IP list).",
    ],
    escalate: [
      "Any successful sign-in from the spraying source, or a correct password stopped only by MFA.",
      "The source is an internal host.",
      "Privileged or service accounts were targeted and one of them locked out or succeeded.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "shape", text: "Find the shape: failures per source IP, number of distinct accounts, time span.",
          kql: `SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType in ("50126", "50053", "50055", "50057", "50034")
| summarize Failures = count(), Accounts = dcount(UserPrincipalName), First = min(TimeGenerated), Last = max(TimeGenerated) by IPAddress
| where Accounts > 5
| order by Accounts desc`,
          spl: `index=azure sourcetype="azure:aad:signin" status.errorCode IN (50126, 50053, 50055, 50057, 50034) earliest=-1d
| stats count dc(userPrincipalName) as accounts min(_time) as first max(_time) as last by ipAddress
| where accounts > 5 | sort - accounts` },
        { id: "onprem", text: "On-premises: check 4625 (failed logon), 4771 (Kerberos pre-auth failed), 4776 (NTLM validation) and 4740 (lockout) by source.", tool: "windows-event-lookup",
          kql: `SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID in (4625, 4771, 4776)
| summarize Failures = count(), Accounts = dcount(TargetAccount) by IpAddress, Computer
| order by Accounts desc`,
          spl: `index=wineventlog EventCode=4625 earliest=-1d
| stats count dc(TargetUserName) as accounts values(Logon_Type) as logon_types by src_ip, dest
| sort - accounts` },
      ] },
      { id: "investigate", steps: [
        { id: "any-success", text: "Did anything succeed? Look for success (ResultType 0) or \"password correct, MFA required\" codes from the same IPs.", tool: "entra-signin-errors",
          kql: `let sprayIps = dynamic(["203.0.113.77"]);
SigninLogs
| where TimeGenerated > ago(7d)
| where IPAddress in (sprayIps)
| where ResultType in ("0", "50074", "50076", "50079", "500121", "53003", "50158")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType, ResultDescription`,
          spl: `index=azure sourcetype="azure:aad:signin" ipAddress="203.0.113.77" status.errorCode IN (0, 50074, 50076, 50079, 500121, 53003, 50158)
| table _time userPrincipalName ipAddress appDisplayName status.errorCode` },
        { id: "logon-type", text: "On-prem 4625: read the logon type and status / sub-status codes (e.g. 0xC000006A bad password, 0xC0000064 unknown user).", tool: "windows-event-lookup", why: "Logon type 3 from many accounts is network spraying; type 10 is RDP; type 8 is cleartext (often web apps or IIS basic auth)." },
        { id: "source", text: "Identify the source: internet hosting / proxy, partner, or an internal host. For internal hosts, check the process making the attempts.", tool: "port-reference", attack: ["T1110"] },
        { id: "legacy-auth", text: "Check the client app: legacy protocols (IMAP, POP, SMTP AUTH, older Exchange ActiveSync) bypass MFA and are favourite spray targets.",
          kql: `SigninLogs
| where TimeGenerated > ago(1d)
| where IPAddress == "203.0.113.77"
| summarize count() by ClientAppUsed, AppDisplayName, ResultType` },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: blocked noise (no success), stale credential (one account, known device), or compromise (any success / correct password)." },
      ] },
      { id: "contain", steps: [
        { id: "reset-hit", text: "For any account where the password was correct: reset it, revoke sessions and check for post-sign-in activity (use the impossible-travel playbook).", attack: ["T1078"] },
        { id: "block-source", text: "Block the source IPs / ranges; for an internal source, isolate the host and open a malware investigation." },
        { id: "legacy-block", text: "Recommend blocking legacy authentication and enforcing MFA for any targeted account that lacks it." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. fix the service account with the stale password"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 4
  {
    id: "mfa-fatigue",
    name: "MFA fatigue (push bombing)",
    alert: "A burst of MFA push requests or denials for one user, or the user reports prompts they did not start.",
    summary: "A burst of push prompts means someone already has the user's password and is hoping the user taps Approve to make the prompts stop. Treat the password as compromised even if every prompt was denied.",
    attack: ["T1621", "T1078.004", "T1110"],
    tp: [
      "Several MFA prompts in minutes, outside working hours, from an IP the user does not use.",
      "The user did not try to sign in.",
      "A success follows a run of denials or timeouts (the user gave in), or the attacker phones / messages the user pretending to be IT.",
    ],
    fp: [
      "A user's own device retrying in the background after a password change (same IP and device as usual).",
      "Several tabs or apps prompting at once after a token expiry, from the user's normal location.",
    ],
    escalate: [
      "Any approved prompt the user did not intend, or a success from the attacker's IP.",
      "New MFA method or device registered after the burst.",
      "Several users hit by prompts from the same IP (campaign).",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "burst", text: "List the MFA events for the user: time, IP, result (denied, timed out, approved), app.", tool: "entra-signin-errors",
          kql: `SigninLogs
| where TimeGenerated > ago(2d)
| where UserPrincipalName =~ "t.webb@contoso.example"
| where AuthenticationRequirement == "multiFactorAuthentication"
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, ResultDescription, MfaDetail, UserAgent
| order by TimeGenerated asc`,
          spl: `index=azure sourcetype="azure:aad:signin" userPrincipalName="t.webb@contoso.example" earliest=-2d
| table _time ipAddress location.countryOrRegion appDisplayName status.errorCode status.failureReason` },
        { id: "codes", text: "Read the codes: 500121 (strong auth failed or denied), 50074 / 50076 (MFA required), 50158 (external challenge). All mean the password was correct.", tool: "entra-signin-errors" },
      ] },
      { id: "investigate", steps: [
        { id: "ask-user", text: "Call the user: did they start any sign-in? Did they approve anything? Did anyone contact them claiming to be IT?", why: "Push-bombing is often paired with a phone call or Teams message from a fake help desk." },
        { id: "approved", text: "Check whether any prompt was approved (ResultType 0 from the attacker IP) and what the session did next.", attack: ["T1621"] },
        { id: "methods", text: "Check MFA method registrations and device registrations in the last days.", attack: ["T1098.005"],
          kql: `AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has "security info" or OperationName in ("Register device", "Add registered owner to device")
| where tostring(TargetResources[0].userPrincipalName) =~ "t.webb@contoso.example" or tostring(InitiatedBy.user.userPrincipalName) =~ "t.webb@contoso.example"
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources` },
        { id: "password-source", text: "Work out how the password leaked: recent phishing click, reuse from a breach, spray success. Check the phishing playbook if there was a click." },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: user's own activity (explained), attempted takeover (all denied), or account takeover (approved)." },
      ] },
      { id: "contain", steps: [
        { id: "reset", text: "Reset the password (it is known to the attacker either way) and revoke sessions." },
        { id: "remove-methods", text: "Remove any MFA method or device the user does not recognise." },
        { id: "number-matching", text: "Recommend number matching / phishing-resistant MFA (FIDO2, Windows Hello) for the user's group if push without number matching is still allowed." },
      ] },
      { id: "close", steps: [
        { id: "educate", text: "Tell the user: never approve a prompt you did not start; report it instead. Thank them if they reported it." },
        CLOSE_NOTE,
      ] },
    ],
  },

  // ------------------------------------------------------------------ 5
  {
    id: "malware",
    name: "Malware / EDR detection on a host",
    alert: "The EDR or antivirus detected (and maybe blocked or quarantined) a malicious file or behaviour on an endpoint.",
    summary: "\"Blocked\" does not mean finished. Find out how the file arrived, whether anything ran before the block, and whether there is persistence or command-and-control. One detection is often the visible tip of a larger chain.",
    attack: ["T1204.002", "T1059", "T1547.001", "T1053.005", "T1071.001", "T1105"],
    tp: [
      "Detection name is a known family (loader, info-stealer, RAT) rather than a generic PUA / adware label.",
      "Execution from a user-writable path: Downloads, %TEMP%, %APPDATA%, Public, a mounted ISO.",
      "Parent process is Office, a browser, a script host (wscript, mshta) or an archive tool.",
      "Network connections to rare domains or IPs right after execution; new Run key, scheduled task or service.",
    ],
    fp: [
      "Admin or IT tooling flagged as hacktool (PsExec, remote-support tools) used by a known admin as part of a ticket.",
      "Potentially unwanted application (toolbar, adware bundler) with no execution chain: clean up, low severity.",
      "Security-testing file (EICAR) or a sanctioned red-team exercise.",
    ],
    escalate: [
      "The file executed and was not fully remediated, or there is persistence or outbound C2.",
      "Credential-theft indicators (LSASS access, browser credential stores read) or lateral movement attempts.",
      "Server, domain controller or privileged user's machine affected; or the same hash seen on several hosts.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "alert-facts", text: "Record the facts: host, user, file path, SHA-256, detection name, action taken (blocked, quarantined, detected only)." },
        { id: "prevalence", text: "Check prevalence: how many hosts have this hash or file name?",
          kql: `DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 == "<sha256>" or FileName =~ "invoice_2026.exe"
| summarize Hosts = dcount(DeviceName), DeviceList = make_set(DeviceName, 50), First = min(Timestamp) by SHA256, FileName`,
          spl: `index=sysmon EventCode=11 (TargetFilename="*\\\\invoice_2026.exe") earliest=-30d
| stats dc(host) as hosts values(host) min(_time) as first by TargetFilename` },
        { id: "file", text: "Identify the file's real type and hash it; look the hash up in your threat-intel or sandbox.", tool: "file-inspector", why: "Never run the sample. If you only have the hash, the Hash Generator and your TI platform are enough to start." },
      ] },
      { id: "investigate", steps: [
        { id: "arrival", text: "How did it arrive? Find the file-creation event and the process that wrote it (browser download, mail client, USB, another process).", attack: ["T1105"],
          kql: `DeviceFileEvents
| where Timestamp > ago(7d)
| where DeviceName =~ "WKS-FIN-07" and FileName =~ "invoice_2026.exe"
| project Timestamp, ActionType, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, FileOriginUrl, FileOriginReferrerUrl` },
        { id: "execution", text: "Did it run? Look at the process tree: parent, children, command lines.", attack: ["T1059"], tool: "lolbin-explainer",
          kql: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where DeviceName =~ "WKS-FIN-07"
| where FileName =~ "invoice_2026.exe" or InitiatingProcessFileName =~ "invoice_2026.exe"
| project Timestamp, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, SHA256
| order by Timestamp asc`,
          spl: `index=sysmon EventCode=1 host="WKS-FIN-07" (Image="*\\\\invoice_2026.exe" OR ParentImage="*\\\\invoice_2026.exe")
| table _time User ParentImage Image CommandLine` },
        { id: "network", text: "Check outbound connections from the process right after execution (C2, payload download).", attack: ["T1071.001"], tool: "dga-domain-scorer",
          kql: `DeviceNetworkEvents
| where Timestamp > ago(7d)
| where DeviceName =~ "WKS-FIN-07"
| where InitiatingProcessFileName =~ "invoice_2026.exe"
| project Timestamp, RemoteIP, RemotePort, RemoteUrl, ActionType` },
        { id: "persistence", text: "Look for persistence: Run keys, scheduled tasks (4698), new services (7045), startup folder.", tool: "windows-event-lookup", attack: ["T1547.001", "T1053.005", "T1543.003"],
          kql: `DeviceRegistryEvents
| where Timestamp > ago(7d)
| where DeviceName =~ "WKS-FIN-07"
| where RegistryKey has @"\\CurrentVersion\\Run"
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName` },
        { id: "timeline", text: "Build a short timeline: delivery → execution → network → persistence → detection.", tool: "timeline-builder" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: blocked before execution (low), executed but remediated (medium, still check persistence), active infection (high, escalate), or benign / PUA." },
      ] },
      { id: "contain", steps: [
        { id: "isolate", text: "Active or uncertain infection: isolate the host through the EDR (keeps the EDR connection, cuts everything else)." },
        { id: "block", text: "Block the hash, domains and IPs; hunt them across all hosts.", tool: "hunt-query-generator" },
        { id: "creds", text: "If an info-stealer or credential access is involved: reset the user's passwords and revoke sessions; browser-saved passwords are compromised too.", attack: ["T1555.003"] },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "reimage", text: "Record the recovery decision (clean-up vs reimage). When in doubt about a successful execution, reimage." },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 6
  {
    id: "encoded-powershell",
    name: "Suspicious encoded PowerShell",
    alert: "A detection for powershell.exe with -EncodedCommand / -enc, a hidden window, a download cradle, or a suspicious script block (event 4104).",
    summary: "Base64-encoded PowerShell is used by attackers to hide a command, but also by plenty of legitimate management tools (SCCM / Intune scripts, monitoring agents). Decode it first, then judge it by what it does and what launched it.",
    attack: ["T1059.001", "T1027", "T1140", "T1105", "T1562.001"],
    tp: [
      "Decoded script downloads and runs code (Net.WebClient, Invoke-WebRequest, DownloadString, IEX) from an external URL.",
      "Parent is Office, a browser, mshta, wscript / cscript, or a service that should not spawn PowerShell (w3wp, sqlservr).",
      "Disables defences (Set-MpPreference -DisableRealtimeMonitoring, AMSI bypass strings), or adds exclusions.",
      "Several layers of encoding, string concatenation, char-code arrays or -bxor tricks.",
    ],
    fp: [
      "Parent is a known management agent (SCCM / ConfigMgr client, Intune Management Extension, RMM agent) with the same script seen across many machines.",
      "Decoded script only reads inventory, checks compliance or writes local logs.",
    ],
    escalate: [
      "The script downloaded and executed a payload, touched credentials, or disabled security tools.",
      "The same encoded command appears on multiple hosts not explained by IT tooling.",
      "Execution under a privileged account or on a server.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "get-cmdline", text: "Get the full command line and the parent process chain from the alert.", attack: ["T1059.001"] },
        { id: "decode", text: "Decode the payload (Base64 → UTF-16LE), then repeat for each inner layer (gzip / deflate, char codes, XOR).", tool: "powershell-decoder", attack: ["T1027", "T1140"] },
        { id: "layers", text: "If the result is still obfuscated, peel the remaining layers step by step.", tool: "decoder" },
      ] },
      { id: "investigate", steps: [
        { id: "what-it-does", text: "Explain what the decoded script does: downloads, writes, executes, connects, changes settings.", tool: "lolbin-explainer" },
        { id: "parent", text: "Judge the parent: who launched PowerShell, under which user, from which folder?",
          kql: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "-e ")
| summarize Hosts = dcount(DeviceName), Count = count() by InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Hosts asc`,
          spl: `index=sysmon EventCode=1 Image="*\\\\powershell.exe" (CommandLine="* -enc*" OR CommandLine="*-EncodedCommand*") earliest=-7d
| stats dc(host) as hosts count by ParentImage | sort hosts` },
        { id: "scriptblock", text: "Read the script-block logs (event 4104) on the host: they show the de-obfuscated code PowerShell actually ran.", tool: "windows-event-lookup",
          kql: `Event
| where TimeGenerated > ago(2d)
| where Source == "Microsoft-Windows-PowerShell" and EventID == 4104
| where Computer =~ "WKS-FIN-07"
| project TimeGenerated, Computer, RenderedDescription`,
          spl: `index=wineventlog source="*PowerShell/Operational" EventCode=4104 host="WKS-FIN-07" earliest=-2d
| table _time host ScriptBlockText` },
        { id: "followups", text: "Check what happened next on the host: files written, outbound connections, child processes.", attack: ["T1105"],
          kql: `DeviceNetworkEvents
| where Timestamp > ago(2d)
| where DeviceName =~ "WKS-FIN-07" and InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe")
| project Timestamp, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessCommandLine` },
        { id: "iocs", text: "Pull URLs, domains and IPs out of the decoded script and hunt them.", tool: "ioc-extractor" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: known management tooling (benign), suspicious but no payload, or malicious execution." },
      ] },
      { id: "contain", steps: [
        { id: "isolate", text: "Malicious: isolate the host, block the download URLs / domains, and continue with the malware playbook." },
        { id: "defender-settings", text: "Check whether Defender settings or exclusions were changed and revert them.", attack: ["T1562.001"] },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. exclude the signed management agent by parent path and script hash, not by \"powershell.exe\""),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 7
  {
    id: "inbox-rule",
    name: "Suspicious inbox rule / mailbox forwarding",
    alert: "A new inbox rule that deletes, moves or forwards mail, or external forwarding set on a mailbox.",
    summary: "After taking over a mailbox, attackers hide replies (rules moving mail to RSS Feeds, Archive or Deleted Items, often keyed on words like \"invoice\" or \"payment\") or forward everything outside. It is one of the clearest signs of business email compromise.",
    attack: ["T1564.008", "T1114.003", "T1114.002", "T1534"],
    tp: [
      "Rule name is one or two characters (\".\", \"..\", \"a\") or meaningless.",
      "Rule moves mail to RSS Feeds / Conversation History / Archive, or deletes and marks as read.",
      "Rule keys on finance words (invoice, payment, wire, bank) or on a specific external correspondent.",
      "Forwarding to a free-mail address, created from an IP the user does not use, shortly after a risky sign-in.",
    ],
    fp: [
      "Rule created by the user from their normal device, filing newsletters or notifications into a folder.",
      "Forwarding to a personal or shared mailbox approved by policy, or a delegate / assistant set-up.",
    ],
    escalate: [
      "Any rule or forward created from an unfamiliar IP or session: treat the mailbox as compromised.",
      "Evidence mail was read or sent by the attacker (MailItemsAccessed, Send), especially to finance contacts.",
      "Payment or bank-detail change emails sent from the mailbox.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "rule-events", text: "Find the rule and forwarding changes for the mailbox, with client IP and parameters.",
          kql: `OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| where UserId =~ "a.khan@contoso.example"
| project TimeGenerated, Operation, UserId, ClientIP, Parameters
| order by TimeGenerated desc`,
          spl: `index=o365 sourcetype="o365:management:activity" Operation IN ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox") UserId="a.khan@contoso.example" earliest=-30d
| table _time Operation UserId ClientIP Parameters{}.Name Parameters{}.Value` },
        { id: "read-rule", text: "Read the parameters: conditions (SubjectOrBodyContainsWords, From), actions (MoveToFolder, DeleteMessage, ForwardTo, RedirectTo), ForwardingSmtpAddress, name.", attack: ["T1564.008", "T1114.003"] },
      ] },
      { id: "investigate", steps: [
        { id: "who-created", text: "Match the rule's ClientIP and time against the user's sign-ins. Was it created from their device and location?",
          kql: `SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName =~ "a.khan@contoso.example"
| where IPAddress == "198.51.100.23"
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, UserAgent` },
        { id: "signins", text: "Review the user's recent sign-ins for the takeover (follow the impossible-travel steps if one looks wrong).", tool: "entra-signin-errors" },
        { id: "mail-activity", text: "Check what the attacker did in the mailbox: items accessed, mail sent, especially to external finance contacts.", attack: ["T1114.002", "T1534"],
          kql: `OfficeActivity
| where TimeGenerated > ago(14d)
| where UserId =~ "a.khan@contoso.example"
| where ClientIP startswith "198.51.100.23"
| summarize Count = count() by Operation
| order by Count desc` },
        { id: "sent", text: "List mail sent from the account after the suspicious sign-in (recipients, subjects).",
          kql: `EmailEvents
| where Timestamp > ago(14d)
| where SenderFromAddress =~ "a.khan@contoso.example"
| where EmailDirection == "Outbound"
| project Timestamp, RecipientEmailAddress, Subject, DeliveryAction` },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: user-created and harmless, or attacker-created (mailbox compromise / BEC)." },
      ] },
      { id: "contain", steps: [
        { id: "remove", text: "Remove the malicious rules and forwarding; take a screenshot / export first as evidence." },
        { id: "reset", text: "Reset the password, revoke sessions, review MFA methods and app consents for the user." },
        { id: "notify", text: "If mail was sent to partners or finance: warn them (out of band) not to act on payment changes, and involve finance and IR.", attack: ["T1534"] },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "policy", text: "Recommend blocking automatic external forwarding by default (outbound spam / remote-domain policy) if it is still allowed." },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 8
  {
    id: "new-admin",
    name: "New admin account / privileged group change",
    alert: "A user was added to Domain Admins, Administrators, an Entra ID admin role, or a new account was created and given privileges.",
    summary: "Privilege changes are routine for IT, but adding an account to an admin group is also a classic persistence and escalation step. Every privileged change should map to a ticket or change request; the job is to find that ticket or prove there is none.",
    attack: ["T1098", "T1098.003", "T1136.001", "T1136.002", "T1078.002"],
    tp: [
      "No change ticket, and the person who made the change says they did not.",
      "Change made by a non-admin account, a service account, or from an unusual host / IP / time.",
      "New account with a name that mimics a service or an admin (svc_backup2, adm-jdoe) created and immediately made privileged.",
      "Account added and removed again quickly (temporary use to cover tracks).",
    ],
    fp: [
      "Approved change with a matching ticket, done by the identity / AD team from an admin workstation.",
      "Privileged Identity Management (PIM) or just-in-time elevation that expires as designed.",
      "Onboarding of a new IT staff member.",
    ],
    escalate: [
      "No legitimate change record and the actor cannot confirm it.",
      "The privileged account was used right after the change (logons to DCs, GPO edits, mass changes).",
      "The change was made by an account that itself shows signs of compromise.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "events", text: "Find the change: 4728 / 4732 / 4756 (member added to global / local / universal security group), 4720 (user created), 4722 (enabled), 4724 (password reset).", tool: "windows-event-lookup",
          kql: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4720, 4722, 4724, 4728, 4732, 4756)
| project TimeGenerated, EventID, Activity, Computer, SubjectUserName, TargetUserName, MemberName
| order by TimeGenerated desc`,
          spl: `index=wineventlog EventCode IN (4720, 4722, 4724, 4728, 4732, 4756) earliest=-7d
| table _time EventCode host src_user user Group_Name MemberSid` },
        { id: "cloud", text: "Cloud: find role assignments and privileged group changes in AuditLogs.", attack: ["T1098.003"],
          kql: `AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to group", "Add user")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, Actor, Target, Result, TargetResources` },
        { id: "sids", text: "Resolve SIDs and well-known group RIDs (512 Domain Admins, 519 Enterprise Admins, 544 Administrators).", tool: "sid-lookup" },
      ] },
      { id: "investigate", steps: [
        { id: "ticket", text: "Find the change ticket or approval, and confirm with the actor through a separate channel.", why: "This single check closes most of these alerts." },
        { id: "actor", text: "Check the actor: is it an admin account, from an admin workstation, at a normal time? Any risky sign-ins for it?" },
        { id: "uac", text: "Inspect the new account's flags (password never expires, not delegated, enabled).", tool: "uac-decoder" },
        { id: "usage", text: "Check what the account did after the change: logons (4624, 4672 special privileges), hosts accessed, further changes.", attack: ["T1078.002"],
          kql: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4624, 4672)
| where TargetUserName =~ "svc_backup2" or SubjectUserName =~ "svc_backup2"
| summarize Logons = count(), Hosts = make_set(Computer) by EventID, LogonType, IpAddress`,
          spl: `index=wineventlog EventCode IN (4624, 4672) (user="svc_backup2" OR src_user="svc_backup2") earliest=-7d
| stats count values(host) as hosts by EventCode, Logon_Type, src_ip` },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: approved change (close with ticket reference), process gap (approved but no ticket), or unauthorised." },
      ] },
      { id: "contain", steps: [
        { id: "revert", text: "Unauthorised: remove the membership / role, disable the new account, and preserve the event logs first." },
        { id: "actor-account", text: "Treat the actor account as compromised: reset, revoke sessions, review its recent activity across hosts." },
        { id: "other-changes", text: "Hunt for other privilege changes by the same actor or from the same host in the same period.", attack: ["T1098"] },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "pim", text: "If privileged changes without tickets are common, recommend PIM / just-in-time admin and alerting on direct role assignment." },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 9
  {
    id: "web-attack",
    name: "Web server attack (scanner / SQLi / web shell)",
    alert: "WAF, IDS or a SIEM rule flagged attack patterns against a web application: scanning, SQL injection, path traversal, or a possible web shell.",
    summary: "Internet-facing servers are scanned constantly; a blocked SQLi probe is noise. What matters is whether a request succeeded (status, response size, follow-up behaviour), and whether the web server process started doing things a web server never does.",
    attack: ["T1190", "T1505.003", "T1595.002", "T1059"],
    tp: [
      "Attack requests answered with 200 and an unusual response size, or a sudden 500 burst followed by 200s on the same parameter.",
      "Requests to a new .aspx / .php / .jsp file that did not exist in the deployment, especially with POST bodies or cmd-like parameters.",
      "The web server process (w3wp.exe, httpd, nginx, java / tomcat, php-cgi) spawns cmd.exe, powershell, sh, whoami or net.",
      "Outbound connections from the web server to the internet that it does not normally make.",
    ],
    fp: [
      "Known scanner (your own vulnerability scanner, a pentest with approval) from a documented IP.",
      "Internet background noise: many 404s / 403s for paths your application does not have (wp-login.php on an IIS site).",
      "WAF blocks with no request reaching the application.",
    ],
    escalate: [
      "Any sign the attack succeeded: data in responses, new files in the web root, or the web server spawning shells.",
      "A web shell is found or suspected.",
      "The application holds personal or payment data and SQL injection returned 200 responses.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "logs", text: "Pull the access logs for the time window and the source IPs; get top talkers, status codes and URIs.", tool: "web-log-analyzer", attack: ["T1595.002"],
          kql: `W3CIISLog
| where TimeGenerated > ago(1d)
| where cIP == "192.0.2.66"
| summarize Requests = count(), Statuses = make_set(scStatus), Uris = make_set(csUriStem, 100) by cIP, csUserAgent, sSiteName`,
          spl: `index=web sourcetype=access_combined clientip="192.0.2.66" earliest=-1d
| stats count values(status) as statuses dc(uri_path) as paths by clientip, useragent` },
        { id: "classify", text: "Classify the traffic: scanner (many paths, 404s, tool user agent), targeted exploitation (one app, one parameter), or post-exploitation (requests to a single unknown script).", tool: "user-agent-parser" },
      ] },
      { id: "investigate", steps: [
        { id: "success", text: "Find attack requests that did not fail: status 200 / 500 with suspicious query strings, and compare response sizes.", attack: ["T1190"],
          kql: `W3CIISLog
| where TimeGenerated > ago(1d)
| where cIP == "192.0.2.66"
| where scStatus in ("200", "500")
| where csUriQuery has_any ("union", "select", "sleep(", "../", "%27", "cmd=")
| project TimeGenerated, csMethod, csUriStem, csUriQuery, scStatus, scBytes` },
        { id: "decode-params", text: "Decode URL-encoded or Base64 parameters to see the actual payload.", tool: "decoder" },
        { id: "webshell-files", text: "Look for new script files in the web root around the time of the attack.", attack: ["T1505.003"],
          kql: `DeviceFileEvents
| where Timestamp > ago(7d)
| where FolderPath has_any (@"\\inetpub\\wwwroot", "/var/www")
| where FileName endswith ".aspx" or FileName endswith ".php" or FileName endswith ".jsp" or FileName endswith ".ashx"
| where ActionType == "FileCreated"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName` },
        { id: "webshell-procs", text: "Check whether the web server process spawned shells or recon commands.", attack: ["T1505.003", "T1059"], tool: "lolbin-explainer",
          kql: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat9.exe", "java.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe", "certutil.exe", "bitsadmin.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine`,
          spl: `index=sysmon EventCode=1 (ParentImage="*\\\\w3wp.exe" OR ParentImage="*\\\\httpd.exe" OR ParentImage="*\\\\java.exe") (Image="*\\\\cmd.exe" OR Image="*\\\\powershell.exe" OR Image="*\\\\whoami.exe")
| table _time host ParentImage Image CommandLine` },
        { id: "timeline", text: "Line up web requests with host events on one timeline.", tool: "timeline-builder" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: noise / blocked scan, attempted exploitation (no success), or compromise (success or web shell)." },
      ] },
      { id: "contain", steps: [
        { id: "block", text: "Block the source IPs at the WAF / firewall (useful for noise reduction; attackers rotate IPs, so it is not containment on its own)." },
        { id: "webshell", text: "Web shell or confirmed exploitation: preserve the file and logs, take the server out of the load balancer or isolate it, and escalate to IR.", attack: ["T1505.003"] },
        { id: "patch", text: "Identify the vulnerable component and version; raise an urgent patch or virtual-patch (WAF rule) request." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. suppress WAF-blocked scanner noise that never reaches the app"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 10
  {
    id: "data-exfil",
    name: "Possible data exfiltration",
    alert: "A large upload to an external site, mass download from SharePoint / OneDrive, upload to a personal cloud or file-sharing service, or DLP match.",
    summary: "Most large uploads are backups, video calls, software updates or approved cloud services. Exfiltration stands out by destination (personal or newly seen service), timing (resignation, off-hours), volume against the user's normal, and preparation (archiving, staging, renaming).",
    attack: ["T1567.002", "T1048", "T1041", "T1560.001", "T1530"],
    tp: [
      "Upload to a personal cloud or file-sharing service not used by the business, or a never-seen-before domain.",
      "Volume far above the user's or host's baseline, off-hours, or right before the user leaves.",
      "Archives (zip, 7z, rar), often password-protected, created shortly before the upload.",
      "Upload by a tool rather than a browser (rclone, curl, PowerShell) or from a server that never uploads.",
    ],
    fp: [
      "Backup agent, software update, or sync client of the company's sanctioned cloud.",
      "Video conferencing or screen sharing (large, steady upload to known meeting services).",
      "Approved sharing with a customer or partner through a sanctioned service.",
    ],
    escalate: [
      "Sensitive data (DLP match, HR / finance / customer data) went to an unsanctioned destination.",
      "Exfiltration tooling (rclone, mega-cmd, renamed copies) or staging is found.",
      "The activity is part of a wider intrusion (follows malware, account takeover or a web shell). Insider cases: involve HR / legal as your process requires before contacting the user.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "volume", text: "Quantify: who / which host, destination, bytes out, time window, compared with the baseline.",
          kql: `CommonSecurityLog
| where TimeGenerated > ago(1d)
| where SourceIP == "198.51.100.14"
| summarize MBOut = sum(SentBytes) / 1048576.0, Requests = count() by DestinationHostName
| order by MBOut desc`,
          spl: `| tstats sum(Web.bytes_out) as bytes_out count from datamodel=Web where Web.src="198.51.100.14" earliest=-1d by Web.dest
| eval MB_out=round(bytes_out/1048576,1) | sort - MB_out` },
        { id: "destination", text: "Identify the destination: sanctioned company service, personal cloud, file-sharing, or unknown / new domain.", tool: "dga-domain-scorer", attack: ["T1567.002"] },
      ] },
      { id: "investigate", steps: [
        { id: "process", text: "On the endpoint: which process made the connections? Browser, sync client, or a command-line tool?", tool: "lolbin-explainer", attack: ["T1048"],
          kql: `DeviceNetworkEvents
| where Timestamp > ago(1d)
| where DeviceName =~ "WKS-ENG-12"
| where RemoteUrl has "files.transfer.example"
| summarize Connections = count() by InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl` },
        { id: "staging", text: "Look for staging before the upload: archive tools, large archives created, files copied to one folder.", attack: ["T1560.001", "T1074.001"],
          kql: `DeviceProcessEvents
| where Timestamp > ago(3d)
| where DeviceName =~ "WKS-ENG-12"
| where FileName in~ ("7z.exe", "7za.exe", "rar.exe", "winrar.exe", "tar.exe", "rclone.exe") or ProcessCommandLine has "Compress-Archive"
| project Timestamp, AccountName, FileName, ProcessCommandLine` },
        { id: "cloud", text: "Cloud: mass downloads or sharing links from SharePoint / OneDrive by the user.", attack: ["T1530"],
          kql: `OfficeActivity
| where TimeGenerated > ago(7d)
| where UserId =~ "r.moss@contoso.example"
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "AnonymousLinkCreated", "SharingInvitationCreated")
| summarize Count = count(), Files = dcount(OfficeObjectId) by Operation, bin(TimeGenerated, 1h)
| order by TimeGenerated asc`,
          spl: `index=o365 sourcetype="o365:management:activity" UserId="r.moss@contoso.example" Operation IN ("FileDownloaded", "FileSyncDownloadedFull", "AnonymousLinkCreated") earliest=-7d
| timechart span=1h count by Operation` },
        { id: "context", text: "Get context: is the user leaving, on a project with that partner, or flagged by HR? Is the host also showing malware or takeover signs?" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: sanctioned business activity, policy violation (personal cloud, no malice), or exfiltration (external attacker or insider)." },
      ] },
      { id: "contain", steps: [
        { id: "block", text: "Block the destination at the proxy and, for an external attacker, isolate the host and disable the account's sessions." },
        { id: "links", text: "Revoke anonymous sharing links and external shares created in the window." },
        { id: "insider", text: "Suspected insider: preserve evidence and follow your insider-threat process with HR / legal before any user contact." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. allow-list the backup agent's destination by process and domain"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 11
  {
    id: "ransomware",
    name: "Ransomware / mass file encryption",
    alert: "The EDR flagged ransomware behaviour, shadow copies were deleted, files are being renamed to a new extension in bulk, ransom notes appeared, or users report files they cannot open.",
    summary: "Ransomware is the one alert where minutes matter: encryption spreads over SMB shares and to every host the attacker can reach. By the time files are encrypted the attacker has usually been inside for days, stolen credentials and often copied data out. Your job is to confirm fast, isolate fast, preserve evidence and hand over to incident response, not to clean up alone.",
    attack: ["T1486", "T1490", "T1489", "T1562.001", "T1021.002", "T1570", "T1484.001", "T1567.002"],
    tp: [
      "vssadmin, wmic shadowcopy, wbadmin or bcdedit used to delete shadow copies, backup catalogs or disable recovery (vssadmin delete shadows, bcdedit /set recoveryenabled no).",
      "One process renaming or rewriting hundreds of files in minutes, all getting the same new extension.",
      "The same text or HTML file (README, HOW_TO_DECRYPT, RESTORE_FILES) dropped into many folders.",
      "Defender real-time protection or tamper protection being switched off, security services and backup / database services stopped (net stop, sc config, taskkill).",
      "Encryption arriving over SMB from another host (file server sees writes from one workstation's IP), or the same binary pushed by PsExec, a GPO or a scheduled task to many hosts.",
    ],
    fp: [
      "Backup or storage software managing its own snapshots (vssadmin used by the backup agent on schedule, documented in its runbook).",
      "Users or IT bulk-compressing, archiving or migrating files (7-Zip, robocopy, a OneDrive / SharePoint migration tool) with a matching ticket.",
      "Software deployment or disk-encryption tools (BitLocker) doing what they are designed to do.",
      "Authorised ransomware simulation or red-team exercise (confirm with whoever runs it before you stand down).",
    ],
    escalate: [
      "Escalate immediately on any credible sign of encryption or recovery inhibition; do not wait to finish the investigation. Ransomware is always an IR / major-incident case.",
      "More than one host affected, a server or file share affected, or encryption seen over SMB.",
      "Domain controllers, backup servers or hypervisors (ESXi, Hyper-V) involved, or backups deleted.",
      "Any sign data was copied out before encryption (double extortion) or a ransom note names your organisation.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "confirm", text: "Confirm what is happening right now: which host, which process, which user, and is it still writing files?", attack: ["T1486"],
          why: "Speed matters more than completeness here. A burst of renames by one process with one new extension is enough to act on.",
          kql: `DeviceFileEvents
| where Timestamp > ago(2h)
| where ActionType in ("FileRenamed", "FileModified", "FileCreated")
| summarize Files = dcount(FolderPath), Extensions = make_set(extract(@"\\.([^.]+)$", 1, FileName), 20) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 5m)
| where Files > 200
| order by Timestamp desc`,
          spl: `index=sysmon EventCode=11 earliest=-2h
| bin _time span=5m
| stats dc(TargetFilename) as files values(User) as users by host, Image, _time
| where files > 200 | sort - _time` },
        { id: "recovery", text: "Look for recovery inhibition and defence tampering: shadow-copy deletion, backup catalog deletion, boot recovery disabled, Defender turned off.", attack: ["T1490", "T1562.001"], tool: "lolbin-explainer",
          kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where (FileName in~ ("vssadmin.exe", "wbadmin.exe", "wmic.exe") and ProcessCommandLine has_any ("delete", "resize"))
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled", "bootstatuspolicy"))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Set-MpPreference", "Win32_ShadowCopy"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc`,
          spl: `index=sysmon EventCode=1 earliest=-1d (Image="*\\\\vssadmin.exe" OR Image="*\\\\wbadmin.exe" OR Image="*\\\\bcdedit.exe" OR Image="*\\\\wmic.exe") (CommandLine="*delete*" OR CommandLine="*recoveryenabled*" OR CommandLine="*resize*")
| table _time host User ParentImage Image CommandLine` },
        { id: "notes", text: "Find ransom notes and count the hosts and folders they appear in; photograph or copy one note (do not open links in it).",
          why: "The note usually names the group, which tells IR what to expect (data leak site, typical initial access, known decryptors).",
          kql: `DeviceFileEvents
| where Timestamp > ago(1d)
| where ActionType == "FileCreated"
| where FileName matches regex @"(?i)(readme|decrypt|restore|recover|how_to)" and (FileName endswith ".txt" or FileName endswith ".hta" or FileName endswith ".html")
| summarize Folders = dcount(FolderPath), Hosts = make_set(DeviceName, 50), First = min(Timestamp) by FileName, InitiatingProcessFileName
| where Folders > 10
| order by First asc` },
        { id: "blast-radius", text: "Scope the blast radius: every host with the same process hash, note name or extension, and every file share receiving writes from an affected host.", attack: ["T1021.002"],
          why: "Encryption over SMB shows on the file server, not the attacker's host. RequestSourceIP / RequestAccountName on the server's file events point back to the machine doing the encrypting.",
          kql: `DeviceFileEvents
| where Timestamp > ago(1d)
| where isnotempty(RequestSourceIP)
| where ActionType in ("FileRenamed", "FileModified")
| summarize Files = count(), Shares = make_set(tostring(split(FolderPath, @"\\")[1]), 20) by DeviceName, RequestSourceIP, RequestAccountName
| where Files > 200
| order by Files desc` },
      ] },
      { id: "investigate", steps: [
        { id: "binary", text: "Identify the encrypting binary or script: path, SHA-256, signer, parent process, and how it was launched (PsExec service, scheduled task, GPO, WMI).", tool: "file-inspector", attack: ["T1570", "T1484.001"],
          why: "The launch method tells you how far it can spread: a GPO or a domain-wide scheduled task reaches every machine that refreshes policy.",
          kql: `DeviceProcessEvents
| where Timestamp > ago(2d)
| where DeviceName =~ "SRV-FS-02"
| where SHA256 == "<sha256>" or FileName =~ "svc_update.exe"
| project Timestamp, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName` },
        { id: "services-stopped", text: "Check for services and processes killed just before encryption (backup agents, SQL / Exchange, security tools).", attack: ["T1489"],
          kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName in~ ("net.exe", "net1.exe", "sc.exe", "taskkill.exe")
| where ProcessCommandLine has_any ("stop", "config", "/f /im")
| summarize Commands = make_set(ProcessCommandLine, 50), Hosts = dcount(DeviceName) by InitiatingProcessFileName, AccountName` },
        { id: "tamper", text: "Check Defender health and tampering on the affected hosts: real-time protection off, exclusions added, tamper-protection blocks.", attack: ["T1562.001"],
          kql: `DeviceEvents
| where Timestamp > ago(2d)
| where ActionType in ("TamperingAttempt", "AntivirusDetection")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
| order by Timestamp asc` },
        { id: "patient-zero", text: "Work backwards to patient zero and initial access: the first host and account in the chain, then how the attacker got in (VPN / RDP with valid credentials, phishing payload, exploited public-facing app).", tool: "timeline-builder", attack: ["T1078", "T1133", "T1190"],
          why: "Restoring without closing the entry point invites a second encryption. Ransomware operators often return through the same VPN account." },
        { id: "accounts", text: "List the accounts used by the attacker (the encrypting process's account, PsExec / RDP logons, new admin accounts) and where else they logged on.", tool: "sid-lookup", attack: ["T1078.002", "T1021.001"],
          kql: `DeviceLogonEvents
| where Timestamp > ago(7d)
| where AccountName in~ ("svc_backup", "adm-kpatel")
| where ActionType == "LogonSuccess"
| summarize Hosts = make_set(DeviceName, 100), First = min(Timestamp), Last = max(Timestamp) by AccountName, LogonType, RemoteIP` },
        { id: "exfil", text: "Look for data theft before encryption: archive tools, rclone or similar sync tools, large uploads to file-sharing services (follow the data-exfiltration playbook).", attack: ["T1567.002", "T1560.001"], tool: "ioc-extractor" },
        { id: "backups", text: "Check the state of backups: are the backup server, its catalog and any immutable / offline copies intact and untouched?",
          why: "Recovery planning depends on this, and attackers deliberately target backup consoles. Ask the backup owner; do not log in to the backup console from a possibly compromised host." },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: confirmed ransomware (declare a major incident now), precursor activity without encryption yet (still escalate immediately), or explained activity (backup, migration, simulation) with evidence.",
          why: "Recovery-inhibition commands without encryption are often the last step before encryption starts: treat them as urgent." },
      ] },
      { id: "contain", steps: [
        { id: "isolate", text: "Isolate every affected host through the EDR network isolation (it keeps the EDR connection). Do not power hosts off or reboot them.",
          why: "Memory holds encryption keys, process details and attacker tooling. Shutting down destroys that and some ransomware damages files that were mid-encryption." },
        { id: "disable-accounts", text: "Disable the accounts the attacker is using and reset their passwords; with IR, plan wider credential resets (including service accounts) once the attacker's access is understood.", attack: ["T1078"] },
        { id: "block-spread", text: "Block the spreading paths with IR: the binary hash in the EDR, the malicious GPO or scheduled task, SMB / RDP between workstations, and the attacker's IPs and C2 domains.", tool: "hunt-query-generator", attack: ["T1484.001", "T1021.002"] },
        { id: "preserve", text: "Preserve evidence: EDR timeline export, the ransom note, a sample of an encrypted file, the binary (hashed), relevant event logs; record SHA-256 and who handled each item.", tool: "hash-generator" },
        { id: "notify", text: "Notify the incident manager, IT management and legal / compliance so they can decide on regulator, insurer and law-enforcement notification; follow your incident communication plan, not ad-hoc emails.",
          why: "Regulatory and insurance deadlines can start from the moment of discovery. Use an out-of-band channel if email or Teams may be affected." },
        { id: "no-contact", text: "Never contact, reply to, or pay the attacker from the SOC, and do not upload the ransom note or samples to public sites. Any negotiation is a management and legal decision handled by specialists." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "lessons", text: "After recovery, feed the root cause into lessons learned: how they got in, why detection was late, and which recovery-inhibition commands should alert or be blocked." },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 12
  {
    id: "insider-threat",
    name: "Insider threat / data theft by an employee",
    alert: "DLP, insider-risk management or a SIEM rule flagged an employee for mass downloads, copies to USB, uploads to personal cloud or email, or unusual access, often around a resignation.",
    summary: "Most of these alerts are explainable: a migration, a handover, a project deadline. The real cases usually involve a departing employee collecting customer lists, source code or pricing. Insider cases are different from external attacks: HR and legal lead, evidence must stand up later, privacy rules apply, and the employee must not be tipped off by the SOC.",
    attack: ["T1213.002", "T1530", "T1052.001", "T1567.002", "T1048", "T1114.003", "T1560.001"],
    tp: [
      "The user has resigned, been given notice, or is on a performance plan, and activity jumps in the last weeks.",
      "Volume far above the user's own baseline: hundreds of files downloaded from SharePoint / OneDrive, or sites they do not normally use.",
      "Business files emailed to a personal address, uploaded to personal cloud storage, or copied to a USB drive.",
      "Activity at unusual hours or while on leave, archives created before the copy, file names changed to look harmless.",
      "Mass printing of sensitive documents, or screenshots / photos of confidential data reported by colleagues.",
    ],
    fp: [
      "Approved handover or migration (a manager asked them to move files to a new site or a shared drive).",
      "Sync client re-downloading a whole library after a new laptop or OneDrive reset (FileSyncDownloadedFull with no other signals).",
      "Sharing with a customer or partner through the company's sanctioned channel as part of the job.",
      "Encrypted company USB drive used under an approved exception.",
    ],
    escalate: [
      "Sensitive data (customer, HR, financial, source code, trade secrets) left company control: escalate to your insider-threat lead, HR and legal.",
      "The user is privileged (IT admin, developer with production access) or is moving to a competitor.",
      "Signs of covering tracks: deleting files after copying, clearing browser history, disabling agents.",
      "Any request to monitor the user more closely or access their mailbox content: this needs HR / legal authorisation, not an analyst decision.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "facts", text: "Record exactly what fired: user, device, data involved, destination, volume and time window. Keep the case restricted to people who need to know.",
          why: "Insider cases are sensitive personnel matters. Do not discuss them in shared channels or with the user's colleagues or manager unless HR says so." },
        { id: "baseline", text: "Compare the user's file activity with their own 30-day baseline: downloads, syncs and sharing per day.", attack: ["T1213.002", "T1530"],
          kql: `OfficeActivity
| where TimeGenerated > ago(30d)
| where UserId =~ "l.novak@contoso.example"
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "FileCopied", "AnonymousLinkCreated", "SharingInvitationCreated", "FileAccessed")
| summarize Count = count(), Files = dcount(OfficeObjectId), Sites = dcount(Site_Url) by Operation, Day = bin(TimeGenerated, 1d)
| order by Day asc`,
          spl: `index=o365 sourcetype="o365:management:activity" UserId="l.novak@contoso.example" Operation IN ("FileDownloaded", "FileSyncDownloadedFull", "FileCopied", "AnonymousLinkCreated") earliest=-30d
| timechart span=1d count by Operation` },
        { id: "hr-context", text: "Ask HR (through your insider-threat process) for context: resignation or notice date, last working day, role, any open HR matter.",
          why: "A resignation date turns a vague spike into a clear timeline; without HR context you cannot judge intent." },
      ] },
      { id: "investigate", steps: [
        { id: "usb", text: "Check removable media: USB drives mounted on the user's device and files written to them.", attack: ["T1052.001"],
          kql: `let mounts = DeviceEvents
| where Timestamp > ago(30d)
| where DeviceName =~ "WKS-SAL-03" and ActionType == "UsbDriveMounted"
| extend DriveLetter = tostring(parse_json(AdditionalFields).DriveLetter), Product = tostring(parse_json(AdditionalFields).ProductName)
| project MountTime = Timestamp, DeviceId, DriveLetter, Product;
DeviceFileEvents
| where Timestamp > ago(30d)
| where DeviceName =~ "WKS-SAL-03" and ActionType in ("FileCreated", "FileModified")
| join kind=inner mounts on DeviceId
| where FolderPath startswith DriveLetter and Timestamp > MountTime
| summarize Files = dcount(FileName), Sample = make_set(FileName, 30) by DriveLetter, Product, bin(Timestamp, 1h)`,
          spl: `index=wineventlog EventCode=6416 host="WKS-SAL-03" earliest=-30d
| table _time host EventCode Message` },
        { id: "personal-email", text: "Check mail sent to personal addresses or free-mail domains, especially with attachments.", attack: ["T1114.003", "T1048"],
          kql: `let personalDomains = dynamic(["mail.example", "webmail.example"]);
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromAddress =~ "l.novak@contoso.example" and EmailDirection == "Outbound"
| extend RecipientDomain = tostring(split(RecipientEmailAddress, "@")[1])
| where RecipientDomain in~ (personalDomains) or RecipientEmailAddress has "novak"
| project Timestamp, RecipientEmailAddress, Subject, AttachmentCount, NetworkMessageId`,
          spl: `index=o365 sourcetype="o365:management:activity" Workload=Exchange Operation=Send UserId="l.novak@contoso.example" earliest=-30d
| table _time UserId ClientIP Item.Subject` },
        { id: "cloud-upload", text: "Check uploads to personal cloud storage or file-sharing sites from the user's device (proxy / CASB / EDR network events).", attack: ["T1567.002"], tool: "dga-domain-scorer",
          kql: `CommonSecurityLog
| where TimeGenerated > ago(30d)
| where SourceUserName =~ "l.novak" or SourceIP == "198.51.100.41"
| where RequestMethod in ("POST", "PUT")
| summarize MBOut = sum(SentBytes) / 1048576.0, Requests = count() by DestinationHostName, bin(TimeGenerated, 1d)
| where MBOut > 50
| order by MBOut desc`,
          spl: `index=proxy (user="l.novak" OR src="198.51.100.41") http_method IN ("POST", "PUT") earliest=-30d
| stats sum(bytes_out) as bytes_out count by dest, url_category
| eval MB_out=round(bytes_out/1048576,1) | sort - MB_out` },
        { id: "after-hours", text: "Look for access outside the user's normal hours or while they were on leave.",
          kql: `let weekend = dynamic([0, 6]); // dayofweek: 0 = Sunday ... 6 = Saturday; adjust to your working week
OfficeActivity
| where TimeGenerated > ago(30d)
| where UserId =~ "l.novak@contoso.example"
| extend Hour = hourofday(TimeGenerated), Weekday = dayofweek(TimeGenerated) / 1d
| where Hour < 7 or Hour > 19 or Weekday in (weekend)
| summarize Count = count(), Operations = make_set(Operation, 20) by Day = bin(TimeGenerated, 1d), ClientIP` },
        { id: "printing", text: "Check print activity if printing is in scope (print server log Microsoft-Windows-PrintService/Operational event 307, or your print-management system).",
          why: "Printing is a common blind spot: it never shows in network or cloud logs." },
        { id: "staging", text: "Look for preparation: archives created, files renamed, large collections copied into one folder, cleanup afterwards (deleted files, cleared history).", attack: ["T1560.001", "T1074.001"], tool: "list-compare" },
        { id: "timeline", text: "Build a factual timeline that lines up HR dates with data movements. Stick to observed events; leave conclusions about intent to HR and legal.", tool: "timeline-builder" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide with the insider-threat lead: explained business activity, policy violation (careless, no intent shown), or suspected data theft for HR / legal action.",
          why: "The SOC provides the evidence; disciplinary or legal steps are decided by HR and legal, never by the analyst." },
      ] },
      { id: "contain", steps: [
        { id: "no-tipoff", text: "Do not contact the user, change their access visibly, or ask their team about them unless HR / legal have approved the plan.",
          why: "Tipping off the user can lead to deleted evidence or faster exfiltration, and can harm someone who turns out to be innocent." },
        { id: "preserve", text: "Preserve evidence with chain of custody: export logs, record queries used, hash exported files and note who collected what and when.", tool: "hash-generator",
          why: "Insider cases can end in court or an employment tribunal. Evidence that cannot be shown to be untouched may not be usable." },
        { id: "restrict", text: "When HR / legal approve: block USB writes and personal-cloud uploads for the user, revoke external sharing links, and plan account disablement for the exit meeting.", attack: ["T1052.001", "T1567.002"] },
        { id: "privacy", text: "Respect privacy rules: only look at what the case needs, avoid reading personal content, and follow local law and company policy on employee monitoring." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. exclude approved migration accounts, or add a departing-employee watchlist fed by HR"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 13
  {
    id: "oauth-consent",
    name: "OAuth consent phishing / illicit app grant",
    alert: "A user (or admin) granted consent to an application, often a new, unverified multi-tenant app requesting mail or file access, or Defender for Cloud Apps flagged a risky OAuth app.",
    summary: "Consent phishing skips the password entirely: the user clicks a real Microsoft login page and is asked to allow an app to \"read your mail\" or \"access your files\". Once granted, the app keeps access through refresh tokens even after a password reset and MFA change. The fix is to remove the grant and the app, not just reset the user.",
    attack: ["T1528", "T1550.001", "T1566.002", "T1114.002", "T1098.003"],
    tp: [
      "App is new to the tenant, multi-tenant, from an unverified publisher, with a generic or look-alike name (\"Office Secure Doc\", \"Mail Sync\").",
      "Requested scopes include Mail.Read / Mail.ReadWrite / Mail.Send, Files.ReadWrite.All, Contacts.Read, plus offline_access (long-lived refresh tokens).",
      "Consent follows a phishing email or link within minutes, and the reply URL points at an unknown domain.",
      "Several users consented to the same app in a short window, or an admin granted tenant-wide consent unexpectedly.",
      "The app starts reading mailboxes or files via Graph from hosting IPs right after the grant.",
    ],
    fp: [
      "Well-known app from a verified publisher with low-impact scopes (User.Read, openid, profile, email).",
      "Business-approved SaaS integration added by IT through admin consent with a change ticket.",
      "User consenting to a legitimate productivity tool already used by many colleagues (still review the scopes).",
    ],
    escalate: [
      "Mail, file or directory permissions granted to an unverified or unknown app.",
      "Admin consent (tenant-wide) to an app nobody can account for, or app-only (Application) permissions granted.",
      "Evidence the app read or sent mail, downloaded files, or created inbox rules.",
      "Several users affected, or the app also requested Directory or RoleManagement permissions.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "consents", text: "List consent events: who consented, to which app, admin or user consent, and which permissions.", attack: ["T1528"],
          kql: `AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Consent to application", "Add delegated permission grant", "Add app role assignment to service principal")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), App = tostring(TargetResources[0].displayName), AppObjectId = tostring(TargetResources[0].id)
| mv-apply Prop = TargetResources[0].modifiedProperties on (
    summarize IsAdminConsent = take_anyif(tostring(Prop.newValue), tostring(Prop.displayName) == "ConsentContext.IsAdminConsent"),
              Permissions = take_anyif(tostring(Prop.newValue), tostring(Prop.displayName) == "ConsentAction.Permissions"))
| project TimeGenerated, OperationName, Actor, App, AppObjectId, IsAdminConsent, Permissions
| order by TimeGenerated desc`,
          spl: `index=azure sourcetype="azure:aad:audit" activityDisplayName IN ("Consent to application", "Add delegated permission grant") earliest=-30d
| table _time activityDisplayName initiatedBy.user.userPrincipalName targetResources{}.displayName targetResources{}.modifiedProperties{}.newValue` },
        { id: "scopes", text: "Read the granted scopes and classify them: low impact (User.Read, openid, profile) versus high impact (Mail.*, Files.ReadWrite.All, Contacts.Read, offline_access, any *.All application permission).",
          why: "offline_access means the app gets refresh tokens and keeps working without the user present. Combined with mail or file scopes, that is a full data-theft channel." },
        { id: "app-details", text: "Check the app itself: publisher verification, multi-tenant or single-tenant, creation date, reply URLs, homepage, number of users who consented.",
          why: "In Entra ID, Enterprise applications shows the publisher and verification badge; the app's reply URL domain is often the strongest indicator.", tool: "url-unwrapper" },
      ] },
      { id: "investigate", steps: [
        { id: "lure", text: "Find the lure: the email or message with the consent link (login.microsoftonline.com/.../oauth2/v2.0/authorize?client_id=...&scope=...). Decode the URL parameters.", tool: "html-link-inspector", attack: ["T1566.002"],
          kql: `UrlClickEvents
| where Timestamp > ago(30d)
| where Url has "oauth2" and Url has "client_id=" and Url has "11111111-2222-3333-4444-555555555555"
| project Timestamp, AccountUpn, Url, ActionType, NetworkMessageId` },
        { id: "other-users", text: "Find every user who consented to the same app or whose mailbox received the lure.",
          kql: `AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Consent to application"
| where tostring(TargetResources[0].displayName) =~ "Mail Sync Helper"
| summarize Users = make_set(tostring(InitiatedBy.user.userPrincipalName)), First = min(TimeGenerated), Last = max(TimeGenerated)` },
        { id: "app-activity", text: "Review what the app did with its access: Graph API calls, mail read or sent, files downloaded, from which IPs.", attack: ["T1550.001", "T1114.002"],
          why: "MicrosoftGraphActivityLogs needs to be enabled in diagnostic settings; if it is not, use the mailbox audit (MailItemsAccessed with the app's AppId) and SharePoint audit logs.",
          kql: `MicrosoftGraphActivityLogs
| where TimeGenerated > ago(14d)
| where AppId == "11111111-2222-3333-4444-555555555555"
| extend Endpoint = tostring(split(RequestUri, "?")[0])
| summarize Calls = count(), Users = dcount(UserId), IPs = make_set(IPAddress, 20) by Endpoint, RequestMethod
| order by Calls desc` },
        { id: "signins", text: "Check the app's sign-ins (non-interactive sign-ins for delegated access, service principal sign-ins for app-only access) and their IPs.", tool: "entra-signin-errors",
          kql: `AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(14d)
| where AppId == "11111111-2222-3333-4444-555555555555"
| summarize SignIns = count(), Users = make_set(UserPrincipalName, 50) by IPAddress, ResultType
| order by SignIns desc` },
        { id: "token", text: "If you have a token sample from the user's browser or a proxy log, decode it to read the scp (scopes) and appid claims.", tool: "jwt-decoder" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: legitimate approved app, risky but benign (over-broad scopes on a known tool: raise with app owners), or illicit consent grant (malicious)." },
      ] },
      { id: "contain", steps: [
        { id: "revoke-grants", text: "Remove the delegated permission grants and app role assignments for the app (Entra admin center, or Remove-MgOauth2PermissionGrant / Remove-MgServicePrincipalAppRoleAssignment).",
          why: "Resetting the user's password does not remove the consent. Until the grant is gone the app can keep requesting tokens." },
        { id: "disable-sp", text: "Disable sign-in for the service principal (or delete it) so no user can consent to it again, and keep a record of its app id and reply URLs.", attack: ["T1550.001"] },
        { id: "revoke-sessions", text: "Revoke the affected users' sessions and refresh tokens, and check their mailboxes for inbox rules or forwarding set during the access (see the inbox-rule playbook).", attack: ["T1098.003"] },
        { id: "consent-policy", text: "Recommend restricting user consent to verified publishers and low-impact permissions, with an admin consent workflow for everything else." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "block-lure", text: "Purge the lure email from all mailboxes and block the reply-URL domain; share the app id and domain with your threat-intel contacts.", tool: "ioc-extractor" },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 14
  {
    id: "credential-dumping",
    name: "Credential dumping / LSASS access",
    alert: "The EDR flagged access to lsass.exe memory, a process dump of LSASS, saving of the SAM / SECURITY / SYSTEM hives, or ntds.dit being copied.",
    summary: "Credential dumping means the attacker already has admin rights on that host and is collecting passwords and hashes to move further. Assume every credential used on that machine since it was compromised is in their hands. Blocked attempts still matter: they show an attacker is on the box.",
    attack: ["T1003", "T1003.001", "T1003.002", "T1003.003", "T1003.006", "T1558.001", "T1550.002"],
    tp: [
      "A non-security process opening lsass.exe with read-memory rights (Sysmon 10 GrantedAccess 0x1010, 0x1410, 0x1FFFFF) from a user-writable path.",
      "rundll32 calling comsvcs.dll MiniDump, procdump with -ma against lsass, Task Manager dumps of lsass, or new .dmp files in Temp or ProgramData.",
      "reg save of HKLM\\SAM, HKLM\\SECURITY and HKLM\\SYSTEM, especially to a temp folder or a share.",
      "On a domain controller: ntdsutil IFM, a new volume shadow copy followed by a copy of ntds.dit, or replication requests (DCSync) from a non-DC account.",
      "Tools or names associated with credential theft (mimikatz, nanodump, renamed procdump) or PowerShell that reads LSASS.",
    ],
    fp: [
      "Security and management agents that legitimately open LSASS (AV / EDR engines, Windows Defender MsMpEng.exe, some backup and identity agents) from their install path, consistently across the fleet.",
      "Windows Error Reporting (WerFault.exe) collecting a dump after an LSASS crash.",
      "Approved support or diagnostic dumps by IT, with a ticket and from an admin workstation.",
      "DC backups (ntdsutil / Windows Server Backup) run by the AD team on schedule.",
    ],
    escalate: [
      "Any confirmed LSASS dump or hive save by an unknown process: this host is compromised at admin level.",
      "Anything touching ntds.dit or DCSync: the whole domain's credentials may be exposed (krbtgt included).",
      "Privileged accounts (domain admins, service accounts with wide rights) logged on to the host recently.",
      "Lateral movement or new logons with the dumped accounts already visible.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "access", text: "Find which process accessed LSASS, with what rights, from which path, and under which account.", attack: ["T1003.001"], tool: "access-mask-decoder",
          why: "Decode GrantedAccess with the Access Mask Decoder (process type). PROCESS_VM_READ (0x0010) together with query rights is what a memory dump needs.",
          kql: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe"
| where InitiatingProcessFolderPath !startswith @"C:\\Program Files" and InitiatingProcessFileName !in~ ("MsMpEng.exe", "csrss.exe", "wininit.exe", "svchost.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, AdditionalFields`,
          spl: `index=sysmon EventCode=10 TargetImage="*\\\\lsass.exe" earliest=-7d NOT SourceImage IN ("*\\\\MsMpEng.exe", "*\\\\csrss.exe", "*\\\\wininit.exe")
| stats count values(GrantedAccess) as access values(CallTrace) as calltrace by host, SourceImage, SourceUser` },
        { id: "dump-commands", text: "Search command lines for dump and hive-save techniques on the host and across the fleet.", attack: ["T1003.001", "T1003.002", "T1003.003"], tool: "lolbin-explainer",
          kql: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where (ProcessCommandLine has "comsvcs" and ProcessCommandLine has "minidump")
    or (FileName =~ "reg.exe" and ProcessCommandLine has "save" and ProcessCommandLine has_any ("sam", "security", "system"))
    or (FileName =~ "ntdsutil.exe" and ProcessCommandLine has "ifm")
    or (ProcessCommandLine has "lsass" and ProcessCommandLine has_any ("-ma", "dump"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName`,
          spl: `index=sysmon EventCode=1 earliest=-7d ((CommandLine="*comsvcs*" CommandLine="*minidump*") OR (Image="*\\\\reg.exe" CommandLine="*save*" (CommandLine="*sam*" OR CommandLine="*security*")) OR (Image="*\\\\ntdsutil.exe" CommandLine="*ifm*"))
| table _time host User ParentImage Image CommandLine` },
        { id: "dump-files", text: "Look for dump and hive files written to disk (.dmp, sam / system / security copies, ntds.dit outside its normal path).",
          kql: `DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType == "FileCreated"
| where FileName endswith ".dmp" or FileName in~ ("sam", "system", "security", "ntds.dit", "sam.save", "system.save", "security.save")
| where FolderPath !contains @"\\Windows\\NTDS" and FolderPath !contains @"\\config\\"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine` },
      ] },
      { id: "investigate", steps: [
        { id: "parent-chain", text: "Trace the process chain back: how did the dumping process start, and how did the attacker get admin rights on this host?", tool: "timeline-builder", attack: ["T1059"] },
        { id: "who-logged-on", text: "List every account that logged on to the host since the likely compromise time; those credentials may be in the dump.", tool: "windows-event-lookup", attack: ["T1078.002"],
          why: "Interactive, RDP and service logons leave reusable material in LSASS. Network logons (type 3) usually do not, unless delegation is involved.",
          kql: `DeviceLogonEvents
| where Timestamp > ago(14d)
| where DeviceName =~ "WKS-ENG-22"
| where ActionType == "LogonSuccess" and LogonType in ("Interactive", "RemoteInteractive", "CachedInteractive", "Service", "Batch")
| summarize First = min(Timestamp), Last = max(Timestamp), Count = count() by AccountDomain, AccountName, LogonType, IsLocalAdmin
| order by Last desc`,
          spl: `index=wineventlog EventCode=4624 host="WKS-ENG-22" Logon_Type IN (2, 10, 11, 4, 5) earliest=-14d
| stats min(_time) as first max(_time) as last count by TargetUserName, Logon_Type` },
        { id: "dc-check", text: "If a DC is involved or DCSync is suspected: look for 4662 replication requests (DS-Replication-Get-Changes-All) from accounts that are not domain controllers.", attack: ["T1003.006"], tool: "windows-event-lookup",
          kql: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4662
| where Properties has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
| where SubjectUserName !endswith "$"
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, ObjectName` },
        { id: "reuse", text: "Look for use of the dumped credentials: new logons from this host to others, NTLM logons from unusual hosts, Kerberos anomalies (see the lateral-movement playbook).", attack: ["T1550.002", "T1558.001"] },
        { id: "sids", text: "Resolve the accounts and groups involved so you know which are privileged (Domain Admins 512, Enterprise Admins 519, service accounts).", tool: "sid-lookup" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: known security / diagnostic tool (benign, document the path and signer), blocked attempt (host still compromised: escalate), or successful dump (escalate as a major incident)." },
      ] },
      { id: "contain", steps: [
        { id: "isolate", text: "Isolate the host through the EDR and keep it powered on for memory and disk collection." },
        { id: "reset", text: "With IR, reset the passwords of every account that logged on to the host in the window, starting with privileged and service accounts; rotate the local administrator password (LAPS).", attack: ["T1078"] },
        { id: "krbtgt", text: "If ntds.dit or DCSync is confirmed, escalate the krbtgt question to IR / AD owners: krbtgt must be reset twice, with replication and the ticket lifetime in between, as a planned operation.", attack: ["T1558.001"],
          why: "Resetting krbtgt only once, or twice back-to-back, either leaves golden tickets valid or breaks Kerberos across the domain. It is not an analyst action." },
        { id: "hunt", text: "Hunt for the same tool hash, command line pattern and accounts on all other hosts.", tool: "hunt-query-generator" },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "hardening", text: "Recommend LSASS protection (RunAsPPL, Credential Guard), the ASR rule blocking credential stealing from LSASS, and fewer admin logons to workstations." },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 15
  {
    id: "lateral-movement",
    name: "Lateral movement (PsExec / WMI / WinRM / RDP / SMB)",
    alert: "Detections for remote service creation, remote WMI / WinRM execution, admin-share access, unusual RDP, or pass-the-hash style logons between internal hosts.",
    summary: "Admins move between machines all day with exactly the same tools attackers use. What separates them is who (which account), from where (admin workstation or a user's laptop), to where (a few servers or dozens of hosts), and what ran afterwards. One workstation suddenly talking admin protocols to many others is the classic sign.",
    attack: ["T1021.002", "T1021.001", "T1021.006", "T1047", "T1569.002", "T1550.002", "T1570"],
    tp: [
      "A normal user workstation connecting to ADMIN$ / C$ / IPC$ on many hosts, or one account logging on to many hosts in minutes.",
      "Service 7045 / 4697 with a random name or a binary in ADMIN$ / Temp (PSEXESVC or renamed copies), immediately after a 5145 write to ADMIN$.",
      "wmiprvse.exe or wsmprovhost.exe spawning cmd, PowerShell or unknown binaries.",
      "4624 logon type 9 (NewCredentials, LogonProcessName seclogo) or NTLM network logons from a host that normally uses Kerberos (pass-the-hash).",
      "RDP (type 10) from a workstation to a server or between workstations, outside admin jump hosts.",
    ],
    fp: [
      "Known admin jump hosts, management servers or deployment tools (SCCM, Intune, RMM) connecting to many hosts as designed.",
      "IT staff using PsExec or Enter-PSSession under a named admin account with a ticket.",
      "Vulnerability scanners authenticating to many hosts from their documented IPs.",
      "Backup and monitoring agents using WMI or admin shares on schedule.",
    ],
    escalate: [
      "Movement from a host already flagged for malware, phishing or credential dumping.",
      "A privileged account used from a non-admin workstation, or many hosts touched in a short time.",
      "Movement to domain controllers, backup servers or other crown-jewel systems.",
      "Tools copied to remote hosts and executed (lateral tool transfer), or signs of ransomware staging.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "fan-out", text: "Measure the fan-out: which accounts and source hosts logged on to many destinations over network or RDP logons?", attack: ["T1021.001", "T1021.002"],
          kql: `DeviceLogonEvents
| where Timestamp > ago(1d)
| where ActionType == "LogonSuccess" and LogonType in ("Network", "RemoteInteractive")
| where isnotempty(RemoteIP) and RemoteIPType == "Private"
| summarize Targets = dcount(DeviceName), TargetList = make_set(DeviceName, 50) by AccountName, RemoteIP, RemoteDeviceName, LogonType
| where Targets > 5
| order by Targets desc`,
          spl: `index=wineventlog EventCode=4624 Logon_Type IN (3, 10) earliest=-1d
| stats dc(dest) as targets values(dest) as target_hosts by TargetUserName, src_ip, Logon_Type
| where targets > 5 | sort - targets` },
        { id: "baseline", text: "Check whether the source host and account normally do this: is the source an admin jump host, a management server, or a user's laptop?",
          why: "Most noise disappears once you know the admin hosts and service accounts. Keep a list for your environment." },
      ] },
      { id: "investigate", steps: [
        { id: "admin-shares", text: "Look at admin-share access and files written to it (5140 share access, 5145 detailed file share with WriteData).", tool: "windows-event-lookup", attack: ["T1021.002", "T1570"],
          kql: `SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID in (5140, 5145)
| where ShareName has_any ("ADMIN$", "C$", "IPC$")
| summarize Events = count(), Targets = dcount(Computer), Files = make_set(RelativeTargetName, 20) by IpAddress, SubjectUserName, ShareName
| order by Targets desc`,
          spl: `index=wineventlog EventCode IN (5140, 5145) (Share_Name="*ADMIN$" OR Share_Name="*C$") earliest=-1d
| stats count dc(dest) as targets values(Relative_Target_Name) as files by Source_Address, SubjectUserName, Share_Name` },
        { id: "services", text: "Find remote service creation: 7045 (System log) / 4697 (Security), or EDR ServiceInstalled events, near the share writes.", attack: ["T1569.002", "T1543.003"],
          kql: `DeviceEvents
| where Timestamp > ago(1d)
| where ActionType == "ServiceInstalled"
| extend ServiceName = tostring(parse_json(AdditionalFields).ServiceName), StartType = tostring(parse_json(AdditionalFields).ServiceStartType)
| project Timestamp, DeviceName, ServiceName, StartType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessAccountName`,
          spl: `index=wineventlog sourcetype="WinEventLog:System" EventCode=7045 earliest=-1d
| table _time host Service_Name Service_File_Name Service_Start_Type Service_Account` },
        { id: "wmi-winrm", text: "Check for remote execution through WMI and WinRM: children of wmiprvse.exe and wsmprovhost.exe.", attack: ["T1047", "T1021.006"], tool: "lolbin-explainer",
          kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName in~ ("wmiprvse.exe", "wsmprovhost.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe") or FolderPath has_any (@"\\Temp\\", @"\\ProgramData\\", @"\\Users\\Public\\")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine`,
          spl: `index=sysmon EventCode=1 (ParentImage="*\\\\wmiprvse.exe" OR ParentImage="*\\\\wsmprovhost.exe") earliest=-1d
| table _time host User ParentImage Image CommandLine` },
        { id: "pth", text: "Look for pass-the-hash signs: 4624 logon type 9 with LogonProcessName seclogo, and NTLM network logons from unusual hosts.", attack: ["T1550.002"],
          why: "Type 9 on the source host is what runas /netonly and pass-the-hash tooling create; on the target, NTLM type 3 logons from a workstation to many servers are the matching trace.",
          kql: `SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4624
| where (LogonType == 9 and LogonProcessName has "seclogo")
    or (LogonType == 3 and AuthenticationPackageName == "NTLM" and TargetUserName !endswith "$" and TargetUserName != "ANONYMOUS LOGON")
| summarize Count = count(), Targets = dcount(Computer) by LogonType, AuthenticationPackageName, TargetUserName, IpAddress, WorkstationName
| order by Targets desc` },
        { id: "rdp", text: "Review RDP sessions: source, account, and whether the source is an approved jump host.", attack: ["T1021.001"],
          kql: `DeviceLogonEvents
| where Timestamp > ago(7d)
| where LogonType == "RemoteInteractive" and ActionType == "LogonSuccess"
| summarize Sessions = count(), First = min(Timestamp) by DeviceName, AccountName, RemoteIP, RemoteDeviceName
| order by First desc` },
        { id: "chain", text: "Put the movement on one timeline: first compromised host → each hop → what ran on each target.", tool: "timeline-builder" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: documented admin activity (close with the ticket), policy issue (admin tools used from the wrong host), or attacker movement (escalate)." },
      ] },
      { id: "contain", steps: [
        { id: "isolate", text: "Isolate the source host and any target where code was executed; keep them powered on." },
        { id: "accounts", text: "Disable or reset the accounts used for movement and revoke their sessions; check whether they were dumped from a host (credential-dumping playbook).", attack: ["T1078.002"] },
        { id: "block", text: "Block workstation-to-workstation SMB / RDP / WinRM at the host firewall if IR agrees, and hunt for the same service names and binaries everywhere.", tool: "hunt-query-generator" },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. exclude the documented jump hosts and deployment service accounts by host and account, not by tool name"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 16
  {
    id: "c2-beaconing",
    name: "C2 beaconing / suspicious outbound connection",
    alert: "Network detection, proxy, firewall or EDR flagged regular outbound connections, a rare or newly registered domain, possible DNS tunneling, or a known-bad IP / domain.",
    summary: "Malware calls home on a schedule, so command-and-control often looks like small, regular connections to a domain nobody else uses. Plenty of legitimate software also polls on a timer (updaters, telemetry, chat clients). Find the process behind the traffic and judge the destination; that answers most of these.",
    attack: ["T1071.001", "T1071.004", "T1573.002", "T1568.002", "T1572", "T1090", "T1102", "T1219"],
    tp: [
      "Connections at a near-constant interval (e.g. every 60 s with small jitter) with small, similar request sizes, to one destination.",
      "Destination domain is newly registered, rare in your environment (one or two hosts), random-looking (DGA) or on a dynamic-DNS provider.",
      "Process making the connections is unsigned, in a user-writable path, or a script host / rundll32 / regsvr32 rather than a browser.",
      "DNS queries with long, high-entropy subdomains or many unique subdomains of one parent domain (tunneling), often TXT or NULL record types.",
      "Unusual TLS fingerprint (JA3/JA4) or a user agent that does not match the process (a browser UA from a non-browser binary).",
    ],
    fp: [
      "Software updaters, AV / EDR cloud lookups, telemetry, NTP, chat and collaboration clients polling on a schedule.",
      "CDN or cloud-hosted SaaS endpoints that look random but belong to a known vendor.",
      "Legitimate remote-access tool approved by IT, connecting to its own relay (still check it is approved).",
      "Security tools and scanners resolving many random names on purpose.",
    ],
    escalate: [
      "The connecting process is malicious or unknown and the destination is not a known vendor.",
      "Data volume going out is growing (possible exfiltration over C2), or several hosts beacon to the same destination.",
      "DNS tunneling is confirmed, or a remote-access tool was installed without a ticket.",
      "The host is a server, a DC, or belongs to a privileged user.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "destination", text: "Record the destination (domain, IP, port, protocol) and look it up: registration age, hosting, reputation, how many of your hosts talk to it.", tool: "dga-domain-scorer", attack: ["T1568.002", "T1583.001"],
          kql: `DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "cdn-sync.example" or RemoteIP == "203.0.113.88"
| summarize Hosts = dcount(DeviceName), DeviceList = make_set(DeviceName, 50), Connections = count(), First = min(Timestamp), Last = max(Timestamp) by RemoteUrl, RemoteIP, RemotePort`,
          spl: `index=proxy (dest="cdn-sync.example" OR dest_ip="203.0.113.88") earliest=-30d
| stats dc(src) as hosts values(src) as sources count min(_time) as first max(_time) as last by dest, dest_ip, dest_port` },
        { id: "rarity", text: "Check how rare the destination is: first time seen, number of hosts, and whether it is in your allow-lists or known vendor ranges.",
          why: "A domain that one host started talking to yesterday is far more interesting than one 4,000 hosts use daily." },
      ] },
      { id: "investigate", steps: [
        { id: "interval", text: "Measure the timing: connection count, average gap and its spread between the host and the destination.", attack: ["T1071.001"],
          why: "Low spread relative to the average gap means a timer, not a human. Beacons often add jitter (10–30 %), so look for a narrow band, not an exact value.",
          kql: `DeviceNetworkEvents
| where Timestamp > ago(1d)
| where DeviceName =~ "WKS-HR-04" and RemoteIPType == "Public"
| project Timestamp, RemoteIP, RemoteUrl, InitiatingProcessFileName
| sort by RemoteIP asc, Timestamp asc
| extend Gap = iff(RemoteIP == prev(RemoteIP), datetime_diff("second", Timestamp, prev(Timestamp)), long(null))
| where isnotnull(Gap)
| summarize Connections = count(), AvgGap = avg(Gap), StdGap = stdev(Gap) by RemoteIP, RemoteUrl, InitiatingProcessFileName
| where Connections > 30 and StdGap < 0.3 * AvgGap
| order by Connections desc`,
          spl: `index=pan sourcetype="pan:traffic" src_ip="198.51.100.30" earliest=-1d
| sort 0 _time
| streamstats current=f last(_time) as prev_time by src_ip, dest_ip
| eval gap=_time-prev_time
| stats count avg(gap) as avg_gap stdev(gap) as sd_gap sum(bytes_out) as bytes_out by src_ip, dest_ip, dest_port, app
| where count > 30 AND sd_gap < avg_gap*0.3` },
        { id: "process", text: "Identify the process behind the connections, its path, signer, parent and command line.", tool: "lolbin-explainer", attack: ["T1071.001", "T1219"],
          kql: `DeviceNetworkEvents
| where Timestamp > ago(1d)
| where DeviceName =~ "WKS-HR-04" and RemoteUrl has "cdn-sync.example"
| summarize Connections = count() by InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256, InitiatingProcessCommandLine, InitiatingProcessAccountName` },
        { id: "dns", text: "Check DNS for tunneling: many unique, long subdomains under one parent domain, unusual record types (TXT, NULL), high query volume from one client.", attack: ["T1071.004", "T1572"],
          kql: `DnsEvents
| where TimeGenerated > ago(1d)
| where SubType == "LookupQuery"
| extend Parts = split(Name, ".")
| extend N = array_length(Parts)
| extend Parent = strcat(tostring(Parts[N - 2]), ".", tostring(Parts[N - 1])), Label = tostring(Parts[0])
| summarize Queries = count(), UniqueNames = dcount(Name), AvgLabelLen = avg(strlen(Label)), Types = make_set(QueryType) by ClientIP, Parent
| where UniqueNames > 200 and AvgLabelLen > 25
| order by UniqueNames desc`,
          spl: `index=dns sourcetype="stream:dns" earliest=-1d
| eval qlen=len(query)
| rex field=query "(?<parent>[^.]+\\.[^.]+)$"
| stats count dc(query) as unique_names avg(qlen) as avg_len values(query_type) as types by src_ip, parent
| where unique_names > 200 AND avg_len > 40` },
        { id: "fingerprint", text: "Compare the TLS fingerprint (JA3 / JA4 from Zeek or your NDR) and the user agent with what that process normally sends.", tool: "user-agent-parser", attack: ["T1573.002"],
          kql: `CommonSecurityLog
| where TimeGenerated > ago(1d)
| where SourceIP == "198.51.100.30" and DestinationHostName has "cdn-sync.example"
| summarize Requests = count(), BytesOut = sum(SentBytes), BytesIn = sum(ReceivedBytes) by RequestClientApplication, RequestURL, DeviceAction` },
        { id: "payloads", text: "Decode anything readable in the requests (URL parameters, cookies, DNS labels): Base64 or hex chunks often carry host or user data.", tool: "decoder" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: known software (document the vendor), unwanted software (adware, unapproved remote access), or command-and-control (escalate and switch to the malware playbook)." },
      ] },
      { id: "contain", steps: [
        { id: "block", text: "Block the domain and IPs at DNS, proxy and firewall; sinkhole the domain if your DNS supports it.", tool: "defang" },
        { id: "isolate", text: "Isolate hosts with a confirmed C2 process and collect the binary and its persistence (persistence playbook)." },
        { id: "hunt", text: "Hunt the destination, process hash and fingerprint across all hosts and the last 30+ days of logs.", tool: "hunt-query-generator", attack: ["T1102", "T1090"] },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. allow-list the vendor's update domain for its signed updater process only"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 17
  {
    id: "persistence",
    name: "Persistence: scheduled task / service / Run key",
    alert: "A new scheduled task, new service, registry Run / RunOnce value, startup-folder file or WMI event subscription was created and flagged as suspicious.",
    summary: "Software installs create tasks, services and Run keys constantly, so most of these are benign. Malicious persistence usually points at a script host or a binary in a user-writable folder, has a random or look-alike name, and appears minutes after a phishing click or a malware detection. Read what it runs, not just what it is called.",
    attack: ["T1053.005", "T1543.003", "T1547.001", "T1546.003", "T1112", "T1036"],
    tp: [
      "The task, service or Run value runs PowerShell, cmd, wscript / cscript, mshta, rundll32 or regsvr32 with an encoded or remote argument.",
      "The target binary lives in %APPDATA%, %TEMP%, ProgramData, Users\\Public or a random folder, and is unsigned.",
      "Names that imitate Windows or vendors with small differences (\"GoogleUpdateTaskMachineCore1\", \"MicrosoftEdgeUpdateSvc\" in the wrong path).",
      "Created by a non-installer process (Office, a script host, an unknown binary) or remotely from another host.",
      "WMI event subscriptions (filter + consumer + binding) with CommandLineEventConsumer or ActiveScriptEventConsumer.",
    ],
    fp: [
      "Software installer or updater creating its documented task / service (signed binary in Program Files).",
      "Group Policy, SCCM / Intune or RMM agents deploying tasks across many machines.",
      "User-installed apps adding themselves to Run (Teams, OneDrive, Spotify) from their normal install path.",
    ],
    escalate: [
      "The persistence runs a malicious or unknown payload, or was created by malware or an attacker session.",
      "The same persistence is present on several hosts (pushed by an attacker) or on a server / DC.",
      "SYSTEM-level services or WMI subscriptions created outside change control.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "what", text: "Get the full definition: task name and action (command + arguments), service ImagePath and account, Run value data, or WMI consumer command.", tool: "windows-event-lookup", attack: ["T1053.005", "T1543.003", "T1547.001"],
          why: "4698 contains the full task XML (TaskContent); 7045 / 4697 contain ServiceFileName. The action, not the name, tells you what it does." },
        { id: "tasks", text: "List scheduled tasks created on the host (and fleet-wide) in the window.", attack: ["T1053.005"],
          kql: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType in ("ScheduledTaskCreated", "ScheduledTaskUpdated")
| extend TaskName = tostring(parse_json(AdditionalFields).TaskName), TaskContent = tostring(parse_json(AdditionalFields).TaskContent)
| where TaskContent has_any ("powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", @"\\AppData\\", @"\\Temp\\", @"\\ProgramData\\", @"\\Users\\Public\\")
| project Timestamp, DeviceName, TaskName, TaskContent, InitiatingProcessFileName, InitiatingProcessAccountName`,
          spl: `index=wineventlog sourcetype="WinEventLog:Security" EventCode=4698 earliest=-7d
| table _time host SubjectUserName Task_Name Task_Content` },
        { id: "services", text: "List new services and their binaries.", attack: ["T1543.003"],
          kql: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "ServiceInstalled"
| extend ServiceName = tostring(parse_json(AdditionalFields).ServiceName), Account = tostring(parse_json(AdditionalFields).ServiceAccount)
| project Timestamp, DeviceName, ServiceName, Account, FolderPath, FileName, InitiatingProcessFileName`,
          spl: `index=wineventlog sourcetype="WinEventLog:System" EventCode=7045 earliest=-7d
| table _time host Service_Name Service_File_Name Service_Type Service_Start_Type Service_Account` },
      ] },
      { id: "investigate", steps: [
        { id: "run-keys", text: "Check Run / RunOnce and other autostart registry values (Sysmon 12/13, EDR registry events).", attack: ["T1547.001", "T1112"],
          kql: `DeviceRegistryEvents
| where Timestamp > ago(7d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has_any (@"\\CurrentVersion\\Run", @"\\CurrentVersion\\RunOnce", @"\\Winlogon", @"\\CurrentVersion\\Policies\\Explorer\\Run")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName`,
          spl: `index=sysmon EventCode IN (12, 13) (TargetObject="*\\\\CurrentVersion\\\\Run*" OR TargetObject="*\\\\Winlogon\\\\*") earliest=-7d
| table _time host EventType Image TargetObject Details` },
        { id: "startup", text: "Check the startup folders for new files (shortcuts, scripts, executables).", attack: ["T1547.001"],
          kql: `DeviceFileEvents
| where Timestamp > ago(7d)
| where FolderPath has @"\\Start Menu\\Programs\\Startup"
| where ActionType in ("FileCreated", "FileRenamed")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName` },
        { id: "wmi", text: "Check for WMI event subscriptions (Sysmon 19/20/21, EDR WmiBindEventFilterToConsumer).", attack: ["T1546.003"],
          kql: `DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "WmiBindEventFilterToConsumer"
| project Timestamp, DeviceName, AdditionalFields, InitiatingProcessFileName, InitiatingProcessCommandLine`,
          spl: `index=sysmon EventCode IN (19, 20, 21) earliest=-30d
| table _time host EventType Operation Name Query Type Destination Consumer Filter` },
        { id: "payload", text: "Examine what the persistence runs: decode encoded commands, explain LOLBins, hash and look up the binary.", tool: "powershell-decoder", attack: ["T1059.001"],
          why: "If the target file has already been deleted, the persistence is broken but the host was still compromised; keep going." },
        { id: "creator", text: "Find who created it: the initiating process and account, and what happened on the host just before (phishing click, download, remote logon).", tool: "timeline-builder" },
        { id: "masquerade", text: "Check names and paths for masquerading: Windows binary names outside System32, vendor names with odd paths, trailing spaces or look-alike characters.", tool: "hidden-character-detector", attack: ["T1036"] },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: legitimate software / IT deployment, unwanted but harmless (adware, user app), or malicious persistence (escalate with the malware playbook)." },
      ] },
      { id: "contain", steps: [
        { id: "isolate", text: "Malicious: isolate the host before removing anything, and export the task XML, service config or registry value as evidence." },
        { id: "remove", text: "Remove the persistence and its payload (via the EDR or IR), and confirm nothing recreates it after a reboot." },
        { id: "fleet", text: "Hunt the same task name, service name, Run value or payload hash across all hosts.", tool: "hunt-query-generator" },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        CLOSE_TUNE("e.g. exclude the signed updater by path, signer and task name together"),
      ] },
    ],
  },

  // ------------------------------------------------------------------ 18
  {
    id: "exploit-public-app",
    name: "Exploited public-facing application / critical CVE",
    alert: "A vendor advisory, CISA KEV entry or threat-intel report announces an actively exploited vulnerability in software you expose, or WAF / IDS / EDR shows exploitation attempts against it.",
    summary: "When a critical edge-device or web-app CVE is under mass exploitation, two questions matter: are we exposed (vulnerable version reachable from the internet), and were we already hit before the patch? Attempts alone are background noise within hours of disclosure. Success shows as new files, unexpected child processes, new accounts or outbound connections from the server.",
    attack: ["T1190", "T1505.003", "T1059", "T1133", "T1105", "T1595.002"],
    tp: [
      "Exploit-pattern requests followed by 200 responses, unusual response sizes, or requests to files that did not exist before.",
      "The server process (w3wp.exe, java, tomcat, httpd, nginx, php-fpm, node) spawning shells, whoami, curl / wget, certutil or PowerShell.",
      "New web-accessible files (.jsp, .aspx, .php) or modified application files near the time of the attempts.",
      "Outbound connections from the server to new IPs, especially downloads or reverse shells right after an exploit request.",
      "Vendor or CISA IOCs (hashes, paths, IPs) present on the device.",
    ],
    fp: [
      "Attempts only: blocked by the WAF or hitting a patched / non-vulnerable version, with no follow-up activity.",
      "Your own vulnerability scanner or an authorised scan checking for the CVE.",
      "Researchers and internet-wide scanners probing for the vulnerability without exploiting it.",
    ],
    escalate: [
      "A vulnerable version was exposed during the exploitation window and you cannot rule out success.",
      "Any post-exploitation sign: web shell, child processes, new accounts, outbound connections, IOC match.",
      "The vulnerable system is a VPN, firewall, mail gateway or file-transfer appliance (edge device with privileged network position).",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "advisory", text: "Read the advisory: affected products and versions, exploitation status (CISA KEV, vendor), attack vector, pre-auth or not, published IOCs and mitigations.", tool: "cvss-calculator",
          why: "CVSS gives severity, but \"known exploited\" plus \"internet-facing\" is what makes it urgent." },
        { id: "exposure", text: "Find your exposure: which hosts run an affected version, and which of them are reachable from the internet.", attack: ["T1190"],
          kql: `DeviceTvmSoftwareVulnerabilities
| where CveId == "<CVE-ID>"
| join kind=leftouter (DeviceInfo | summarize arg_max(Timestamp, PublicIP, IsInternetFacing) by DeviceId) on DeviceId
| project DeviceName, OSPlatform, SoftwareVendor, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel, RecommendedSecurityUpdate, PublicIP, IsInternetFacing`,
          why: "Appliances (VPNs, firewalls) usually have no EDR: use the asset inventory, the vendor console and external attack-surface data instead." },
        { id: "attempts", text: "Search web, WAF or appliance logs for exploitation attempts using the published request patterns, and note the earliest date.", tool: "web-log-analyzer", attack: ["T1595.002"],
          kql: `W3CIISLog
| where TimeGenerated > ago(30d)
| where csUriStem has_any ("/api/v1/upload", "/owa/auth/") and csMethod == "POST"
| summarize Requests = count(), Statuses = make_set(scStatus), First = min(TimeGenerated) by cIP, csUriStem, csUserAgent
| order by First asc`,
          spl: `index=web sourcetype=access_combined earliest=-30d uri_path IN ("/api/v1/upload*", "/owa/auth/*") method=POST
| stats count values(status) as statuses min(_time) as first by clientip, uri_path, useragent | sort first` },
      ] },
      { id: "investigate", steps: [
        { id: "success", text: "Separate attempts from success: compare status codes and response sizes, and look for follow-up requests from the same IPs to new paths.", tool: "decoder", attack: ["T1190"],
          why: "Decode URL-encoded or Base64 payloads to see the command the attacker tried to run; it tells you exactly what to look for on the host." },
        { id: "children", text: "Check the server process for unexpected child processes.", attack: ["T1059", "T1505.003"], tool: "linux-command-explainer",
          kql: `DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("w3wp.exe", "java.exe", "javaw.exe", "tomcat9.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "node.exe", "java", "httpd", "nginx", "php-fpm", "node")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe", "curl.exe", "sh", "bash", "dash", "whoami", "curl", "wget", "python3", "perl", "nc")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
| order by Timestamp asc`,
          spl: `index=sysmon EventCode=1 earliest=-30d (ParentImage="*\\\\w3wp.exe" OR ParentImage="*\\\\java.exe" OR ParentImage="*\\\\tomcat9.exe" OR ParentImage="*\\\\httpd.exe") (Image="*\\\\cmd.exe" OR Image="*\\\\powershell.exe" OR Image="*\\\\whoami.exe" OR Image="*\\\\certutil.exe")
| table _time host ParentImage Image CommandLine User` },
        { id: "webshells", text: "Look for new or modified files in web roots and application folders since the earliest attempt (web shells).", attack: ["T1505.003"], tool: "yara-rule-builder",
          kql: `DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_any (@"\\inetpub\\", @"\\webapps\\", @"\\Exchange Server\\", "/var/www/", "/opt/")
| where FileName endswith ".aspx" or FileName endswith ".ashx" or FileName endswith ".jsp" or FileName endswith ".jspx" or FileName endswith ".php"
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine` },
        { id: "outbound", text: "Check outbound connections from the server since the earliest attempt (payload downloads, reverse shells, C2).", attack: ["T1105"],
          kql: `DeviceNetworkEvents
| where Timestamp > ago(30d)
| where DeviceName =~ "SRV-WEB-01"
| where RemoteIPType == "Public" and ActionType == "ConnectionSuccess"
| summarize Connections = count(), First = min(Timestamp) by InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
| order by First asc` },
        { id: "ioc-sweep", text: "Sweep the published IOCs (hashes, file paths, IPs, domains, user agents) across EDR, proxy, firewall and web logs for the full exposure window.", tool: "ioc-extractor" },
        { id: "accounts", text: "Check for new local or application accounts, changed admin passwords or new API keys on the affected system.", attack: ["T1136.001", "T1133"] },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: not exposed, exposed but no sign of exploitation (patch urgently, keep monitoring), or compromised (escalate to IR)." },
      ] },
      { id: "contain", steps: [
        { id: "patch", text: "Patch or apply the vendor mitigation immediately; if neither is possible, take the service off the internet or restrict it to known IPs.",
          why: "For mass-exploited CVEs, attackers often get in within hours of disclosure. Patching does not remove a web shell or backdoor already planted." },
        { id: "isolate", text: "Compromised: preserve logs and a disk / memory image where possible, then isolate or rebuild the system from a known-good source with IR." },
        { id: "secrets", text: "Rotate credentials, keys and certificates stored on or passing through the system (service accounts, API keys, TLS private keys, VPN user passwords for edge devices)." },
        { id: "hunt", text: "Hunt for activity from the server to the internal network (lateral movement) since the earliest attempt.", tool: "hunt-query-generator" },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "track", text: "Record the CVE, affected assets, patch date and evidence checked, so the next advisory for the same product starts from a known inventory." },
      ] },
    ],
  },

  // ------------------------------------------------------------------ 19
  {
    id: "cloud-key-abuse",
    name: "Leaked cloud access key / cloud admin abuse",
    alert: "GuardDuty, Defender for Cloud, a CSPM / secret scanner or a SIEM rule flagged an access key used from an unusual IP or region, a key found in a public repo, or suspicious admin actions in AWS or Azure.",
    summary: "Long-lived access keys get leaked in code, CI logs, laptops and public repositories, and are abused within minutes by automated bots. Typical abuse: discovery calls, new users and keys for persistence, secrets read, and large compute instances started for cryptomining in regions you never use. Disable first, then work out what the key did.",
    attack: ["T1078.004", "T1552.001", "T1098.001", "T1580", "T1555.006", "T1578.002", "T1535", "T1496", "T1562.008"],
    tp: [
      "API calls from an IP, ASN, country or user agent the key has never used (e.g. a scripting SDK from a hosting provider instead of your CI runner).",
      "Bursts of discovery calls (GetCallerIdentity, ListBuckets, DescribeInstances, ListUsers) followed by write actions.",
      "CreateUser, CreateAccessKey, CreateLoginProfile, AttachUserPolicy or role trust changes by a key that never does IAM work.",
      "RunInstances of large or GPU instance types, often in regions you do not use; quota-increase requests.",
      "GetSecretValue or parameter reads, StopLogging / DeleteTrail, or public-access changes on storage.",
      "Secret-scanning alert or AWS notification that the key was exposed in a public repository.",
    ],
    fp: [
      "CI/CD pipeline or infrastructure-as-code (Terraform, CloudFormation) running from a new runner IP after a change.",
      "Engineers working from a new location or VPN egress with their own key, with matching activity.",
      "Planned expansion to a new region with a change ticket.",
    ],
    escalate: [
      "Any write or IAM action you cannot attribute, or the key belongs to an admin / highly privileged role.",
      "Secrets, databases or storage containing customer data were read or made public.",
      "New identities, keys or roles created by the suspect key (attacker persistence).",
      "Logging was stopped or altered, or several accounts / subscriptions are involved.",
    ],
    phases: [
      { id: "scope", steps: [
        { id: "key-activity", text: "Pull everything the key did: event names, regions, source IPs, user agents and errors.", attack: ["T1078.004", "T1580"],
          kql: `AWSCloudTrail
| where TimeGenerated > ago(14d)
| where UserIdentityAccessKeyId == "AKIAIOSFODNN7EXAMPLE"
| summarize Calls = count(), Errors = countif(isnotempty(ErrorCode)), First = min(TimeGenerated), Last = max(TimeGenerated) by EventName, EventSource, AWSRegion, SourceIpAddress, UserAgent
| order by First asc`,
          spl: `index=aws sourcetype="aws:cloudtrail" userIdentity.accessKeyId="AKIAIOSFODNN7EXAMPLE" earliest=-14d
| stats count min(_time) as first max(_time) as last values(errorCode) as errors by eventName, eventSource, awsRegion, sourceIPAddress, userAgent
| sort first` },
        { id: "owner", text: "Identify the key's owner (IAM user or role), what it is used for (CI, application, person), and its normal source IPs, regions and user agents.",
          why: "AccessDenied errors in a burst are typical of a bot testing what a leaked key can do; a legitimate pipeline rarely fails like that." },
        { id: "leak-source", text: "Find where the key leaked: public repository (secret-scanning alert, commit history), CI logs, a shared file, or a compromised laptop.", attack: ["T1552.001"],
          why: "AWS may attach a quarantine policy to a key it finds in a public repo; that limits damage but does not disable the key." },
      ] },
      { id: "investigate", steps: [
        { id: "persistence", text: "Look for persistence: new IAM users, access keys, login profiles, policies, role trust changes, or new app credentials in Azure / Entra.", attack: ["T1098.001", "T1136"],
          kql: `AWSCloudTrail
| where TimeGenerated > ago(14d)
| where EventName in ("CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "UpdateAssumeRolePolicy", "CreateRole", "AddUserToGroup")
| project TimeGenerated, EventName, UserIdentityArn, UserIdentityAccessKeyId, SourceIpAddress, AWSRegion, RequestParameters, ErrorCode
| order by TimeGenerated asc`,
          spl: `index=aws sourcetype="aws:cloudtrail" eventName IN ("CreateUser", "CreateAccessKey", "CreateLoginProfile", "AttachUserPolicy", "PutUserPolicy", "UpdateAssumeRolePolicy") earliest=-14d
| table _time eventName userIdentity.arn sourceIPAddress awsRegion requestParameters.userName errorCode` },
        { id: "compute", text: "Look for compute created for cryptomining: RunInstances (instance types, counts, regions), quota requests, new key pairs and security groups.", attack: ["T1578.002", "T1535", "T1496"],
          kql: `AWSCloudTrail
| where TimeGenerated > ago(14d)
| where EventName in ("RunInstances", "RequestSpotInstances", "CreateKeyPair", "ImportKeyPair", "AuthorizeSecurityGroupIngress", "RequestServiceQuotaIncrease")
| extend InstanceType = tostring(parse_json(RequestParameters).instanceType)
| summarize Calls = count(), Types = make_set(InstanceType), IPs = make_set(SourceIpAddress) by EventName, AWSRegion, UserIdentityArn
| order by AWSRegion asc` },
        { id: "data", text: "Check data access: secrets and parameters read, S3 objects listed or downloaded, bucket policies or public access changed.", attack: ["T1555.006", "T1530"],
          kql: `AWSCloudTrail
| where TimeGenerated > ago(14d)
| where UserIdentityAccessKeyId == "AKIAIOSFODNN7EXAMPLE"
| where EventName in ("GetSecretValue", "GetParameter", "GetParameters", "ListBuckets", "GetObject", "PutBucketPolicy", "PutBucketAcl", "DeletePublicAccessBlock")
| project TimeGenerated, EventName, AWSRegion, SourceIpAddress, RequestParameters, ErrorCode` },
        { id: "logging", text: "Check whether logging was tampered with (StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors; Azure diagnostic settings deleted).", attack: ["T1562.008"] },
        { id: "azure", text: "Azure: review the identity's control-plane actions (VM creation, role assignments, storage key listing) and new credentials on app registrations.", attack: ["T1098.001", "T1578.002"],
          kql: `AzureActivity
| where TimeGenerated > ago(14d)
| where Caller =~ "app-deploy@contoso.example" or CallerIpAddress == "203.0.113.150"
| where OperationNameValue has_any ("VIRTUALMACHINES/WRITE", "ROLEASSIGNMENTS/WRITE", "LISTKEYS/ACTION", "SECRETS/WRITE", "DIAGNOSTICSETTINGS/DELETE")
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, ResourceGroup, _ResourceId`,
          spl: `index=azure sourcetype="azure:aad:audit" activityDisplayName IN ("Add service principal credentials", "Update application*Certificates and secrets management*") earliest=-14d
| table _time activityDisplayName initiatedBy.user.userPrincipalName initiatedBy.app.displayName targetResources{}.displayName` },
        { id: "ip-pivot", text: "Pivot on the attacker's IPs and user agents: other keys, users or accounts used from the same sources.", tool: "user-agent-parser" },
      ] },
      { id: "decide", steps: [
        { id: "verdict", text: "Decide: explained (new pipeline runner, approved change), exposed but unused (rotate and close), or abused (escalate to cloud IR with the list of actions)." },
      ] },
      { id: "contain", steps: [
        { id: "disable", text: "Deactivate the leaked key immediately (do not delete it yet: you lose the easy link to its activity), then issue a new key to the legitimate owner and update the application.",
          why: "Bots try leaked keys within minutes of a public commit. Deactivating is reversible if you broke a pipeline; waiting is not." },
        { id: "remove-persistence", text: "Remove everything the attacker created: users, keys, login profiles, policies, roles, app secrets; revoke active role sessions (deny tokens issued before now).", attack: ["T1098.001"] },
        { id: "resources", text: "Terminate attacker-created instances and resources in every region (after snapshotting one for evidence if IR wants it), and restore logging.", attack: ["T1496", "T1535"] },
        { id: "secrets", text: "Rotate every secret, password or key the attacker could read, and purge the key from the repository history (removing it in a new commit is not enough)." },
      ] },
      { id: "close", steps: [
        CLOSE_NOTE,
        { id: "prevent", text: "Recommend short-lived credentials (roles, OIDC for CI) instead of long-lived keys, secret scanning on commits, region restrictions (SCP / Azure Policy) and billing anomaly alerts." },
      ] },
    ],
  },
];

// ---- normalise: phase names, and a stable `key` (playbook/step) on every step
for (const pb of PLAYBOOKS) {
  pb.phases = pb.phases.map((ph) => ({
    ...ph,
    name: PHASES.find((p) => p.id === ph.id)?.name ?? ph.id,
    steps: ph.steps.map((s) => ({ ...s, key: `${pb.id}/${ph.id}-${s.id}` })),
  }));
}

/** Every step of a playbook in order, each with its phase name. */
export function allSteps(pb) {
  return pb.phases.flatMap((ph) => ph.steps.map((s) => ({ ...s, phase: ph.name })));
}

export const playbookById = (id) => PLAYBOOKS.find((p) => p.id === id) ?? null;

/** "#phishing", "phishing", "#Phishing" -> playbook, or null. */
export function playbookFromHash(hash) {
  const id = decodeURIComponent(String(hash ?? "")).replace(/^#/, "").trim().toLowerCase();
  return id ? playbookById(id) : null;
}

/** done: Set or array of step keys. -> { done, total, pct } */
export function progress(pb, done) {
  const set = done instanceof Set ? done : new Set(done ?? []);
  const steps = allSteps(pb);
  const n = steps.filter((s) => set.has(s.key)).length;
  return { done: n, total: steps.length, pct: steps.length ? Math.round((n / steps.length) * 100) : 0 };
}

/** Text for a "+ Case" note item from one step. */
export function caseNote(pb, step, { done = false, note = "" } = {}) {
  const t = note.trim();
  return `${pb.name} · ${step.phase ?? ""}${step.phase ? ": " : ""}${step.text} [${done ? "done" : "open"}]${t ? ` - ${t}` : ""}`;
}

/** Fields for formatTicket (lib/ticket.js): { summary, notes }. state: { done: Set|array, notes: { [key]: text } } */
export function toTicket(pb, { done = [], notes = {} } = {}) {
  const set = done instanceof Set ? done : new Set(done);
  const p = progress(pb, set);
  const steps = allSteps(pb);
  const line = (s) => {
    const n = String(notes[s.key] ?? "").trim();
    return `- [${s.phase}] ${s.text}${n ? `\n    Note: ${n.replace(/\s*\n\s*/g, " ")}` : ""}`;
  };
  const completed = steps.filter((s) => set.has(s.key));
  const open = steps.filter((s) => !set.has(s.key));
  const out = [`Playbook: ${pb.name}`, `ATT&CK: ${pb.attack.join(", ")}`, ""];
  out.push(`Completed steps (${completed.length}):`, ...(completed.length ? completed.map(line) : ["- none"]), "");
  out.push(`Open steps (${open.length}):`, ...(open.length ? open.map(line) : ["- none"]));
  return { summary: `${pb.name} triage, ${p.done}/${p.total} steps done (${p.pct}%).`, notes: out.join("\n") };
}

/** Every SOCkit tool slug the playbooks link to (for tests and link checks). */
export function referencedTools() {
  return [...new Set(PLAYBOOKS.flatMap((pb) => allSteps(pb).map((s) => s.tool).filter(Boolean)))];
}

/** Every ATT&CK id used (playbook level and step level). */
export function referencedTechniques() {
  return [...new Set(PLAYBOOKS.flatMap((pb) => [...pb.attack, ...allSteps(pb).flatMap((s) => s.attack ?? [])]))];
}
