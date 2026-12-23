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
