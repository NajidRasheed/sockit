import assert from "node:assert/strict";
import { test } from "node:test";

import { bodySignals, htmlToText, huntQueries, lookalikeReason, sampleEmails, scanHidden, ticketData, triageEmail, VERDICTS } from "../assets/js/lib/phishtriage.js";
import { formatTicket } from "../assets/js/lib/ticket.js";

const NOW = new Date("2026-12-20T00:00:00Z");
const S = Object.fromEntries(sampleEmails().map((s) => [s.id, s.eml]));
const ids = (r) => r.reasons.map((x) => x.id);
const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

function eml({ headers = "", body = "", boundary = "" } = {}) {
  return `${headers}\nMIME-Version: 1.0\n${boundary ? `Content-Type: multipart/mixed; boundary="${boundary}"` : "Content-Type: text/plain; charset=utf-8"}\n\n${body}`;
}
const BASE_HEADERS = `Authentication-Results: mx.brightwater.example; spf=pass smtp.mailfrom=partner.example; dkim=pass header.d=partner.example; dmarc=pass header.from=partner.example
From: Lena Brandt <lena@partner.example>
To: Daniel Okafor <d.okafor@brightwater.example>
Subject: Project files
Date: Wed, 16 Dec 2026 10:00:00 +0000
Message-ID: <x1@partner.example>`;

function withAttachment(name, contentType, data) {
  return eml({
    headers: BASE_HEADERS,
    boundary: "BND",
    body: `--BND\nContent-Type: text/plain\n\nFiles attached.\n\n--BND\nContent-Type: ${contentType}; name="${name}"\nContent-Disposition: attachment; filename="${name}"\nContent-Transfer-Encoding: base64\n\n${data}\n\n--BND--\n`,
  });
}

test("phishing-triage: credential-phish sample is likely phishing with explained reasons", async () => {
  const r = await triageEmail(S.phish, { now: NOW });
  assert.equal(r.verdict.key, "phishing");
  assert.ok(r.score >= 45 && r.score <= 100);
  for (const id of ["auth-dmarc-fail", "link-mismatch", "link-lookalike", "sender-replyto", "body-mfa", "body-urgency"]) assert.ok(ids(r).includes(id), `missing ${id}`);
  for (const x of r.reasons) {
    assert.ok(x.points > 0 && x.title && x.evidence.length, `reason ${x.id} must carry points and evidence`);
  }
  assert.equal(r.summary.from.address, "it-servicedesk@brightwater.example");
  assert.equal(r.summary.replyTo.address, "servicedesk@brightvvater.example");
  assert.equal(r.auth.dmarc, "fail");
  assert.equal(r.summary.originIp, "198.51.100.23");
  assert.ok(r.hops.length >= 2);
});

test("phishing-triage: Safe Links wrapper is unwrapped and the display/href mismatch is caught", async () => {
  const r = await triageEmail(S.phish, { now: NOW });
  const link = r.links.find((l) => l.wrappedBy.length);
  assert.ok(link, "expected a wrapped link");
  assert.deepEqual(link.wrappedBy, ["Microsoft Safe Links"]);
  assert.equal(link.host, "login.brightvvater.example");
  assert.equal(link.claimed, "login.brightwater.example");
  assert.equal(link.mismatch, true);
  assert.ok(link.traits.some((t) => t.label === "look-alike domain"));
  // the analyst's own domain is context, not an IOC to block
  assert.ok(!r.iocs.domain.some((d) => d.endsWith("brightwater.example")));
  assert.ok(r.iocs.domain.includes("brightvvater.example"));
  assert.equal(r.ownDomainLeftOut, "brightwater.example");
});

test("phishing-triage: invoice sample with HTML credential attachment is malicious", async () => {
  const r = await triageEmail(S.invoice, { now: NOW });
  assert.equal(r.verdict.key, "malicious");
  assert.equal(r.payload, true);
  assert.equal(r.auth.dmarc, "pass");
  assert.ok(r.positives.some((p) => /DMARC passed/.test(p)), "passing auth is shown as context, not as a reason to trust");
  const a = r.attachments[0];
  assert.equal(a.name, "INV-20417.pdf.html");
  assert.equal(a.detectedType, "HTML document");
  assert.match(a.sha256, /^[0-9a-f]{64}$/);
  assert.equal(a.html.credentialForm, true);
  for (const id of ["att-html", "att-double-ext", "att-cred-form", "link-ip"]) assert.ok(ids(r).includes(id), `missing ${id}`);
  assert.ok(!ids(r).includes("link-cred-form"), "the attachment form is scored once, not twice");
  assert.ok(r.iocs.sha256.includes(a.sha256));
  assert.ok(r.iocs.ipv4.includes("203.0.113.45"));
});

test("phishing-triage: clean internal newsletter scores low", async () => {
  const r = await triageEmail(S.newsletter, { now: NOW });
  assert.equal(r.verdict.key, "safe");
  assert.ok(r.score < 20, `score ${r.score}`);
  assert.equal(r.links.filter((l) => l.mismatch).length, 0);
  assert.equal(r.attachments.length, 0);
});

test("phishing-triage: verdict bands follow the documented thresholds", async () => {
  // Reply-To to another domain (15) + payment language (10) = 25 -> suspicious
  const r = await triageEmail(
    eml({
      headers: BASE_HEADERS.replace("Subject: Project files", "Subject: Supplier update") + "\nReply-To: lena.brandt@other-mail.example",
      body: "Hi Daniel, please note our bank details have changed. I will send the new details shortly.",
    }),
  );
  assert.equal(r.score, 25);
  assert.equal(r.verdict, VERDICTS.suspicious);
});

test("phishing-triage: dangerous attachment types are flagged", async () => {
  const lnk = await triageEmail(withAttachment("Scan_0042.pdf.lnk", "application/octet-stream", b64("L\0\0\0 placeholder")));
  assert.ok(ids(lnk).includes("att-exec"));
  assert.ok(ids(lnk).includes("att-double-ext"));
  assert.equal(lnk.verdict.key, "malicious");

  const macro = await triageEmail(withAttachment("Budget_2027.xlsm", "application/vnd.ms-excel.sheet.macroEnabled.12", b64("placeholder")));
  assert.ok(ids(macro).includes("att-macro"));

  const iso = await triageEmail(withAttachment("Delivery.iso", "application/octet-stream", b64("placeholder")));
  assert.ok(ids(iso).includes("att-disk"));

  const svg = await triageEmail(withAttachment("voicemail.svg", "image/svg+xml", b64("<svg xmlns='http://www.w3.org/2000/svg'></svg>")));
  assert.ok(ids(svg).includes("att-html"));
});

test("phishing-triage: ZIP with a script inside and a password in the body", async () => {
  // Stored (uncompressed) ZIP holding "invoice.pdf.js", encrypted flag set.
  const name = "invoice.pdf.js";
  const data = Buffer.from("// harmless placeholder\n");
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(1, 6);
  local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(1, 8);
  central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(name.length, 28);
  const localPart = Buffer.concat([local, Buffer.from(name), data]);
  const centralPart = Buffer.concat([central, Buffer.from(name)]);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10);
  end.writeUInt32LE(centralPart.length, 12); end.writeUInt32LE(localPart.length, 16);
  const zip = Buffer.concat([localPart, centralPart, end]).toString("base64");
  const msg = withAttachment("Remittance.zip", "application/zip", zip).replace("Files attached.", "The archive password is 4471.");
  const r = await triageEmail(msg);
  for (const id of ["att-archive", "att-archive-exec", "att-encrypted", "att-password-in-body"]) assert.ok(ids(r).includes(id), `missing ${id}`);
  assert.equal(r.verdict.key, "malicious");
  assert.deepEqual(r.attachments[0].zip.map((e) => e.name), [name]);
});

test("phishing-triage: sender signals (display-name address, free mail, internal impersonation)", async () => {
  const r = await triageEmail(
    eml({
      headers: `From: "Brightwater Payroll payroll@brightwater.example" <brightwater.payroll@gmail.com>
To: d.okafor@brightwater.example
Subject: Payslip query`,
      body: "Please see below.",
    }),
  );
  assert.ok(ids(r).includes("sender-display-address"));
  assert.ok(ids(r).includes("sender-freemail"));
  assert.ok(ids(r).includes("sender-claims-internal"));
  assert.ok(r.warnings.some((w) => /Authentication-Results/.test(w)));
});

test("phishing-triage: look-alike detection and body language helpers", () => {
  assert.match(lookalikeReason("brightvvater.example", "brightwater.example"), /homoglyph|away/);
  assert.match(lookalikeReason("brightwater-secure.example", "brightwater.example"), /keyword added|contains/);
  assert.equal(lookalikeReason("mail.brightwater.example", "brightwater.example"), null);
  assert.equal(lookalikeReason("partner.example", "brightwater.example"), null);
  const sig = bodySignals("Please buy three gift cards and scratch the back. Urgent!");
  assert.deepEqual(sig.map((s) => s.id).sort(), ["body-giftcard", "body-urgency"]);
  assert.equal(htmlToText("<p>Hello <b>there</b></p><script>var x = 'MFA';</script><style>p{}</style>"), "Hello there");
});

test("phishing-triage: invisible characters in the body are reported", async () => {
  const r = await triageEmail(eml({ headers: BASE_HEADERS, body: "Your pass\u200bword ex\u200bpires today." }));
  assert.ok(ids(r).includes("body-hidden-chars"));
  assert.ok(r.hiddenChars.some((c) => c.code === "U+200B"));
});

test("phishing-triage: hunt queries and ticket note", async () => {
  const r = await triageEmail(S.phish, { now: NOW });
  const q = Object.fromEntries(r.queries.map((x) => [x.id, x.query]));
  assert.match(q["kql-copies"], /EmailEvents/);
  assert.match(q["kql-copies"], /SenderFromAddress =~ "it-servicedesk@brightwater\.example"/);
  assert.match(q["kql-copies"], /Subject == "Action required: MFA re-registration within 24 hours"/);
  assert.match(q["kql-clicks"], /UrlClickEvents/);
  assert.match(q["kql-clicks"], /login\.brightvvater\.example/);
  assert.match(q["ps-purge"], /New-ComplianceSearch -Name 'Phish-20261220-brightwater\.example'/);
  assert.match(q["ps-purge"], /-Purge -PurgeType SoftDelete/);
  assert.ok(!/'it-servicedesk@brightwater\.example'/.test(q["ps-block"]), "never block your own domain");
  assert.ok(r.actions.some((a) => /Purge/.test(a.step)));

  const text = formatTicket({ tool: "Phishing Triage Report", ...ticketData(r), when: NOW });
  assert.match(text, /Summary: Likely phishing \(score \d+\/100\)/);
  assert.match(text, /\[HIGH\] DMARC failed \(\+25\)/);
  assert.match(text, /brightvvater\[\.\]example/);

  // no attachments or links on the safe sample -> no block step
  const safe = await triageEmail(S.newsletter, { now: NOW });
  assert.equal(huntQueries(safe).some((x) => x.id === "ps-block"), false);
});

test("phishing-triage: malformed and empty input never throws", async () => {
  for (const input of ["", "just some words", "From:\n\n", "Content-Type: multipart/mixed; boundary=\"x\"\n\n--x\nContent-Transfer-Encoding: base64\n\n@@@", new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0, 1, 2]), null, undefined]) {
    const r = await triageEmail(input);
    assert.ok(r.verdict && typeof r.score === "number");
  }
  const empty = await triageEmail("");
  assert.equal(empty.incomplete, true);
  assert.equal(empty.verdict.key, "safe");
});

test("phishing-triage: large bodies stay fast and hidden characters keep their line numbers", async () => {
  const filler = "Plain line of newsletter text with https://cdn.partner-site.example/a/b\n".repeat(60_000);
  const t = Date.now();
  const r = await triageEmail(eml({ headers: BASE_HEADERS, body: `${filler}Your pass\u200bword\n` }));
  assert.ok(Date.now() - t < 10_000, "a ~4 MB message must not take more than a few seconds");
  assert.ok(r.bodyText.length <= 200_000);
  const hits = scanHidden("first line\nsecond line\nthird pass\u200bword");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].line, 3);
});
