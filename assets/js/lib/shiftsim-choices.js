// Multiple-choice triage options for the shift simulator's easy levels. Each alert gets four written conclusions:
// one matches the answer key (listed first here; the page shuffles), three are mistakes real L1s make.
// All names, hosts, domains and IPs are the fictional ones from shiftsim.js.

const DISPOSITION_KEYS = ["tp", "btp", "fp"];
const ACTION_KEYS = ["close", "escalate", "contain"];

const o = (text, disposition, action, why) => ({ text, disposition, action, why });

export const CHOICES = {
  "phish-payroll": [
    o("Credential phishing and s.duarte submitted the form: contain with a purge from all 23 mailboxes, a domain block and a reset for s.duarte.", "tp", "contain",
      "Right: a 4-day-old lookalike domain, SPF/DMARC fail and a POST to the fake login mean a credential is already exposed."),
    o("Mariam reported it herself and did not click, so nothing happened: close it and thank her for reporting.", "tp", "close",
      "The mail trace shows s.duarte submitted a POST to /sso/login, so a credential was given away; closing leaves that account exposed."),
    o("Looks like phishing, so hand it to L2 to investigate before anyone touches the mailboxes or accounts.", "tp", "escalate",
      "A user already submitted the form and 21 other mailboxes still hold the lure; this needs containment now, not a plain hand-off."),
    o("It is just a reminder from HR about payroll before the year end: close as a false positive.", "fp", "close",
      "Our real HR portal is hr.corp.example; corp-hr-portal.example was registered 4 days ago and fails SPF and DMARC."),
  ],
  "travel-vpn": [
    o("The Amsterdam sign-in is the ZTNA VPN egress from the same compliant CORP-LT-0388 with MFA: false positive, close it.", "fp", "close",
      "Right: 198.51.100.200 is our own VPN exit and the device is the same, so no travel or compromise happened."),
    o("Doha to Amsterdam in 9 minutes is impossible: k.alsayed is compromised, request a reset and session revoke now.", "tp", "contain",
      "198.51.100.200 is the corporate VPN's Amsterdam PoP, and both sign-ins came from the same compliant laptop with MFA."),
    o("Not sure why the location jumped, so escalate it to L2 to check the account.", "tp", "escalate",
      "The enrichment already answers it: the second IP is our ZTNA gateway, so there is nothing left for L2 to investigate."),
    o("The user really signed in from Amsterdam while travelling, which is expected: benign true positive, close it.", "btp", "close",
      "No travel is booked and the user is in Doha; the location is the VPN exit, so the travel the rule suspected never happened."),
  ],
  "brute-svc": [
    o("svc-backup's password was guessed from 198.51.100.23 and it logged on: contain with a disable/reset, IP block and closing the SMB rule.", "tp", "contain",
      "Right: 60 failures then a 4624 from an external scanner IP is a successful brute force on a privileged account."),
    o("Lots of failures for a service account usually means an old saved password: close it as a false positive.", "fp", "close",
      "The failures and the success come from 198.51.100.23, an external scanning IP, while svc-backup should only log on from BKP-01."),
    o("Brute force against FS-02 but blocked eventually, so just escalate to L2 to review the logs.", "tp", "escalate",
      "It was not blocked: a 4624 success followed, so a privileged account is in an attacker's hands and must be contained now."),
    o("It is the backup job retrying after a password change, which is expected: benign true positive, close it.", "btp", "close",
      "Backup jobs run from BKP-01 (10.10.4.20), not from an internet hosting IP listed for SMB/RDP scanning."),
  ],
  "macro-ps": [
    o("The .docm macro ran hidden PowerShell that fetched and started update.bin from 203.0.113.9: contain by isolating HR-LT-0217.", "tp", "contain",
      "Right: the payload downloaded and executed, and EDR only audited it, so the host must be isolated now."),
    o("EDR detected it, so it is handled: close the ticket as a true positive.", "tp", "close",
      "EDR for HR is in audit mode: it detected but did not block, and the unsigned update.bin already ran."),
    o("Suspicious Office behaviour on an invoice: escalate to L2 to decode the command first.", "tp", "escalate",
      "The decoded command and network log already show a payload ran; waiting for L2 without isolating gives it time to spread."),
    o("Finance and HR macros often call PowerShell for automation: benign true positive, close it.", "btp", "close",
      "The document came from a first-contact sender and pulled an unsigned PE from an unknown IP; no approved macro does that."),
  ],
  "scanner-approved": [
    o("SEC-SCAN-01 running the approved CHG-5120 scan inside its 08:00–10:00 window: benign true positive, close with the change number.", "btp", "close",
      "Right: the scan really happened, but it is the security team's scanner doing scheduled, approved work."),
    o("1,842 ports across 254 hosts is reconnaissance: isolate 10.20.5.15 immediately.", "tp", "contain",
      "10.20.5.15 is our own vulnerability scanner and the alert at 08:14 falls inside the approved CHG-5120 window."),
    o("A full SYN sweep is serious: escalate to L2 to confirm whether the scan was authorised.", "tp", "escalate",
      "You can confirm it yourself: the change calendar shows CHG-5120 covering this subnet and time, so escalating wastes L2's time."),
    o("The IDS signature misfired on normal traffic: false positive, close it.", "fp", "close",
      "The rule was right: a scan really happened. It is a benign true positive, and the note should cite CHG-5120."),
  ],
  "da-change": [
    o("Matches approved CHG-5133, done by a.karimi from ADM-JH-01: benign true positive, close and note DA expires after 30 Dec.", "btp", "close",
      "Right: an approved, temporary change by the usual admin from the jump host; record the expiry so it gets removed."),
    o("Anyone added to Domain Admins is a red flag: request containment and remove t.mwangi now.", "tp", "contain",
      "CHG-5133 approved this temporary access on 28 Dec; pulling it would break the planned DC upgrade."),
    o("Privileged change, so always escalate it to L2 even though a ticket exists.", "btp", "escalate",
      "The change ticket, approver, admin and jump host all check out; an approved change needs no L2 time, just a note."),
    o("t.mwangi is a new engineer so the rule fired by mistake: false positive, close it.", "fp", "close",
      "The rule was right: 4728 shows t.mwangi really was added. It is authorised, which makes it benign true positive, not false."),
  ],
  "beacon-cdn": [
    o("ENG-WS-0091 beacons every 60 s to young, TI-flagged cdn-update.example with a fake UA: contain by isolating the host.", "tp", "contain",
      "Right: steady timing, tiny identical requests, one host only and a C2 TI hit add up to an active beacon."),
    o("It says CDN and update, so it is software checking for updates: false positive, close it.", "fp", "close",
      "The domain is 11 days old, linked to a loader's C2, used by no other host, and the user agent matches no approved software."),
    o("Looks like C2, so escalate to L2 and let them decide whether to isolate.", "tp", "escalate",
      "An active C2 channel needs isolation now; escalating without containment leaves the attacker connected while L2 picks it up."),
    o("Periodic calls are normal for engineering tools: benign true positive, close it.", "btp", "close",
      "No approved tool uses 'Mozilla/4.0 (compatible)' or this domain, and only ENG-WS-0091 talks to it."),
  ],
  "mfa-fatigue": [
    o("MFA fatigue worked: n.chowdhury approved push 15, then an inbox rule appeared. Contain: revoke, reset, remove rule, block 203.0.113.77.", "tp", "contain",
      "Right: the user confirmed it was not them, and the new inbox rule shows the attacker is already acting."),
    o("The user approved the push, so it was their own sign-in: benign true positive, close it.", "btp", "close",
      "The user said they only pressed approve to stop the prompts, and the sign-in came from an unfamiliar residential proxy at 2 am."),
    o("The user pressed approve, so it is user error: escalate to L2 for awareness training.", "tp", "escalate",
      "An attacker is in the mailbox and has created an inbox rule; the sessions must be revoked now, not later."),
    o("The 14 denials show MFA did its job and blocked the attacker: false positive, close it.", "fp", "close",
      "The 15th push was approved and a sign-in succeeded from an unregistered device, so MFA did not stop it."),
  ],
  "eicar-test": [
    o("EICAR test file from o.adeyemi's announced monthly AV check on SEC-LT-0007: benign true positive, close it.", "btp", "close",
      "Right: EICAR is a harmless test string and the security engineer announced the check in team chat."),
    o("Malware was found on a security laptop: isolate SEC-LT-0007 and reset o.adeyemi.", "tp", "contain",
      "EICAR is not malware; it is the standard harmless test file, quarantined during an announced AV check."),
    o("AV flagged malware, so escalate to L2 to analyse the file.", "tp", "escalate",
      "The detection itself says 'EICAR-Test-File (not a virus)'; there is nothing for L2 to analyse."),
    o("The AV misdetected a normal file: false positive, close it.", "fp", "close",
      "The AV detected exactly what was there, the EICAR test file, so the rule was right: benign true positive."),
  ],
  "exfil-leaver": [
    o("Leaver p.vance pushed 4.2 GB of DLP-labelled customer data to mega-share.example: true positive, escalate to L2 for HR/legal.", "tp", "escalate",
      "Right: insider cases go to L2 with HR and legal; L1 does not lock the account or contact the user."),
    o("Disable p.vance's account now and call them to ask what they uploaded.", "tp", "contain",
      "Insider cases need HR and legal involved first, and contacting the user can tip them off and spoil evidence."),
    o("p.vance is a sales manager backing up their own work before leaving: benign true positive, close it.", "btp", "close",
      "Mega-share.example is blocked for confidential data, and 1,180 files carry customer list and price book labels."),
    o("Large uploads are often big videos and DLP over-matches: false positive, close it.", "fp", "close",
      "DLP matched 1,180 labelled files and the user has no uploads in 90 days, then 4.2 GB right before their last day."),
  ],
  "dns-vendor": [
    o("Random labels go to our EDR vendor's documented telemetry domain from every host since the 27 Dec update: false positive, close and tune.", "fp", "close",
      "Right: it is the vendor's documented channel (KB 4471) on all 2,300 endpoints, so no tunnelling is happening."),
    o("Long random TXT queries are textbook DNS tunnelling: isolate the hosts querying it.", "tp", "contain",
      "The domain is the EDR vendor's documented telemetry channel, seen on all 2,300 endpoints since the agent update."),
    o("Can't tell if it is tunnelling, so escalate to L2 to analyse the DNS traffic.", "tp", "escalate",
      "The enrichment settles it: vendor KB 4471, constant ~40 queries an hour, every managed endpoint. Close and request an allowlist."),
    o("Tunnelling is really happening, but it is the vendor's, so it is allowed: benign true positive, close it.", "btp", "close",
      "No tunnelling happened at all; it is normal vendor telemetry that only looks random, which makes it a false positive."),
  ],
  "webshell-iis": [
    o("Web shell on WEB-PUB-02: w3wp ran whoami, net user and certutil from 198.51.100.44. Contain: isolate, block IP, keep uploads folder.", "tp", "contain",
      "Right: an .aspx in an image uploads folder taking POSTs and spawning cmd.exe is an active web shell on a public server."),
    o("whoami and net user are admin commands; probably a developer testing the portal: benign true positive, close it.", "btp", "close",
      "The commands came from the IIS worker process via an uploaded .aspx, driven by 198.51.100.44, not from a developer session."),
    o("Serious, but the server is customer-facing, so escalate to L2 and keep it online meanwhile.", "tp", "escalate",
      "The attacker already downloaded a second shell (s.aspx); leaving it online lets them move further while L2 picks it up."),
    o("EDR confused normal IIS behaviour with a shell: false positive, close it.", "fp", "close",
      "w3wp.exe should never spawn cmd.exe, and the IIS log shows POSTs to an .aspx in the uploads folder from a new IP."),
  ],
  "spray-imap": [
    o("Spray from 198.51.100.88 hit j.mendes over IMAP and 1,400 messages left: contain with reset, session revoke and IP block.", "tp", "contain",
      "Right: many accounts with one or two tries each is a spray, and j.mendes's sign-in succeeded, followed by a mailbox download."),
    o("Only one in 40 accounts got in, so the spray mostly failed: close it as handled.", "tp", "close",
      "One success is enough: j.mendes's mailbox was downloaded over IMAP, so the account is compromised and must be contained."),
    o("Password spray from a known bad IP: escalate to L2 to look into it.", "tp", "escalate",
      "j.mendes is already compromised and the mail is being taken; reset and revoke now instead of waiting on L2."),
    o("Users mistyping passwords in old mail apps: false positive, close it.", "fp", "close",
      "40 different accounts from one IP with known spray reputation is not mistyping, and one sign-in succeeded."),
  ],
  "rare-updater": [
    o("ChatDeskUpdate.exe is validly signed, same hash on 386 hosts after release 6.2: false positive, close it.", "fp", "close",
      "Right: an approved app's signed updater from a new vendor release; 'rare' only means the version is new."),
    o("Executables in AppData are a malware trick: isolate MKT-LT-0322 now.", "tp", "contain",
      "The file has a valid ChatDesk Ltd signature, matches 386 hosts, and only talks to the vendor's update CDN."),
    o("Rare process, so escalate to L2 to check whether it is masquerading.", "tp", "escalate",
      "The signature, prevalence and vendor release already rule out masquerading; this does not need L2 time."),
    o("The rule caught an approved app updating, which is fine: benign true positive, escalate so L2 can tune it.", "btp", "escalate",
      "Nothing suspicious happened, so it is a false positive, and rule tuning is a note on the closed ticket, not an L2 escalation."),
  ],
};

export const choicesFor = (id) => CHOICES[id] || null;

/** Problems with the choice data (used by the tests). */
export function validateChoices(alerts) {
  const errors = [];
  const ids = new Set(alerts.map((a) => a.id));
  for (const id of Object.keys(CHOICES)) if (!ids.has(id)) errors.push(`${id}: choices for an unknown alert`);
  for (const alert of alerts) {
    const opts = CHOICES[alert.id];
    if (!Array.isArray(opts)) { errors.push(`${alert.id}: no choices`); continue; }
    if (opts.length !== 4) errors.push(`${alert.id}: ${opts.length} options, want 4`);
    const { disposition, action } = alert.answer;
    const correct = opts.filter((c) => c.disposition === disposition && c.action === action);
    if (correct.length !== 1) errors.push(`${alert.id}: ${correct.length} correct options, want 1`);
    const pairs = new Set();
    opts.forEach((c, i) => {
      const at = `${alert.id}[${i}]`;
      if (!DISPOSITION_KEYS.includes(c.disposition)) errors.push(`${at}: bad disposition ${c.disposition}`);
      if (!ACTION_KEYS.includes(c.action)) errors.push(`${at}: bad action ${c.action}`);
      if (typeof c.text !== "string" || c.text.trim().length < 20 || c.text.length > 160) errors.push(`${at}: text length ${c.text?.length}`);
      if (typeof c.why !== "string" || c.why.trim().length < 20 || c.why.length > 300) errors.push(`${at}: why length ${c.why?.length}`);
      const pair = `${c.disposition}/${c.action}`;
      if (pairs.has(pair)) errors.push(`${at}: duplicate pair ${pair}`);
      pairs.add(pair);
    });
  }
  return errors;
}
