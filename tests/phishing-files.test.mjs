import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";

import { analyzeLink, claimedHost, decodeEntities, inspectHtml, tokenize } from "../assets/js/lib/htmllinks.js";
import {
  attachmentFlags,
  decodeBase64,
  decodeQuotedPrintable,
  decodeWords,
  extensionRisk,
  flattenTree,
  parseEml,
  parseParams,
  zipEntries,
} from "../assets/js/lib/eml.js";
import { inspectFile } from "../assets/js/lib/fileinspect.js";
import { hashAll } from "../assets/js/lib/hash.js";

const has = (fs, re, sev) => fs.some((f) => re.test(f.title) && (!sev || f.severity === sev));
const text = (bytes) => new TextDecoder().decode(bytes);

// ------------------------------------------------------------------ HTML link inspector
test("htmllinks: decodes entities like a browser", () => {
  assert.equal(decodeEntities("https:&#x2F;&#x2f;a.example&#47;x?a=1&amp;b=2"), "https://a.example/x?a=1&b=2");
  assert.equal(decodeEntities("AT&T &lt;b&gt; &unknown; &#0;"), "AT&T <b> &unknown; \ufffd");
  assert.equal(decodeEntities("x?a=1&copy=2", true), "x?a=1&copy=2", "legacy entity followed by = stays literal in attributes");
  assert.equal(decodeEntities("&copy 2026"), "© 2026");
  assert.equal(decodeEntities("java&Tab;script&colon;", true), "java&Tab;script:", "unknown names untouched");
});

test("htmllinks: tolerant tokenizer", () => {
  const t = tokenize(`<A\n  HREF = 'https://a.example/'\n  class=x data-x="a>b" >one</a><!-- <a href="https://c.example/">x</a> --><script>if (a<b) document.write("<a href='https://d.example'>")</script><img src=https://e.example/i.png alt=hi/>`);
  const starts = t.filter((x) => x.type === "start");
  assert.deepEqual(starts.map((x) => x.name), ["a", "script", "img"]);
  assert.equal(starts[0].attrs.href, "https://a.example/");
  assert.equal(starts[0].attrs["data-x"], "a>b");
  assert.equal(starts[2].attrs.src, "https://e.example/i.png");
  const r = inspectHtml(`<a href="https://ok.example/">unclosed <a href='https://two.example/>never closed`);
  assert.equal(r.links.length, 2);
  assert.doesNotThrow(() => inspectHtml("<<<a <a href= > </ > <!-- <x"));
  assert.doesNotThrow(() => inspectHtml(null));
});

test("htmllinks: link text that lies about the destination", () => {
  const r = inspectHtml(`<P><A
 HREF="https:&#x2F;&#x2F;login.evil.example/x?a=1&amp;b=2">https://www.bank.example/login</A>
<a href="https://www.bank.example/help">bank.example/help</a>
<a href="https://mail.bank.example/">https://bank.example</a>
<a href="https://evil.example/">Invoice.pdf</a><a href="https://evil.example/">Click here</a><a href="mailto:x@evil.example">help@bank.example</a>`);
  const lie = r.links[0];
  assert.equal(lie.url, "https://login.evil.example/x?a=1&b=2");
  assert.equal(lie.text, "https://www.bank.example/login");
  assert.equal(lie.mismatch, "www.bank.example");
  assert.equal(r.findings.filter((f) => /different destination/.test(f.title)).length, 1, "same-site links and plain text are not flagged");
  assert.ok(has(r.findings, /different destination/, "high"));
  assert.equal(claimedHost("Invoice_4471.pdf"), null);
  assert.equal(claimedHost("Click here"), null);
  assert.equal(claimedHost("support@bank.example"), null);
  assert.equal(claimedHost("Visit www.Bank.example today"), "www.bank.example");
  assert.equal(claimedHost("hxxps://bank.example/a"), "bank.example");
});

test("htmllinks: dangerous schemes and URL tricks", () => {
  const r = inspectHtml(`<a href="java&#x09;script:alert(1)">Pay now</a>
<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">Open</a>
<a href="https://portal.bank.example@203.0.113.9/login">portal</a>
<a href="http://0xC0000205/">b</a><a href="http://192.0.2.5/x">c</a>
<a href="https://xn--bnk-sna.example/">d</a><a href="https://bit.ly/3abc">e</a><a href="https://my-login.web.app/">f</a>
<a href="https://cdn.example/files/update.iso">g</a>`);
  assert.ok(has(r.findings, /^javascript: link/, "high"));
  assert.ok(has(r.findings, /^data: URL/, "high"));
  assert.ok(has(r.findings, /^base64 data URI/, "medium"));
  assert.ok(has(r.findings, /user@host trick/, "high"));
  assert.equal(r.links[2].host, "203.0.113.9");
  assert.ok(has(r.findings, /obfuscated IP host/, "medium"));
  assert.ok(r.findings.some((f) => /raw IP host/.test(f.title) && /192\.0\.2\.5/.test(f.detail)));
  assert.ok(has(r.findings, /punycode host/, "medium"));
  assert.ok(has(r.findings, /URL shortener/, "medium"));
  assert.ok(has(r.findings, /free \/ abused hosting/, "medium"));
  assert.ok(has(r.findings, /direct file download/));
  assert.equal(analyzeLink("mailto:a@b.example").flags.length, 0);
  assert.equal(analyzeLink("/relative/path").url, null);
});

test("htmllinks: credential forms, redirects, frames, scripts and <base>", () => {
  const r = inspectHtml(`<html><head><title>Sign in</title><BASE HREF="https://kit.phish.example/a/">
<meta http-equiv="Refresh" content="5; URL='https://next.example/'">
<script src="//cdn.phish.example/x.js"></script></head>
<body><form action="post.php" method="POST"><input name=user><input type=password name=pw></form>
<input type="password" id="loose"><iframe src="https://frame.example/"></iframe>
<a href="reset.html">Forgot?</a>
<script>var u = atob('aHR0cHM6Ly9hLmV4YW1wbGU='); fetch(u); location.replace(u)</script></body></html>`);
  assert.equal(r.title, "Sign in");
  assert.equal(r.base, "https://kit.phish.example/a/");
  assert.equal(r.forms.length, 1);
  assert.equal(r.forms[0].hasPassword, true);
  assert.equal(r.forms[0].link.url, "https://kit.phish.example/a/post.php");
  assert.ok(r.findings.some((f) => /Credential form/.test(f.title) && f.severity === "high" && /POST to https:\/\/kit\.phish\.example\/a\/post\.php/.test(f.detail) && /user, pw/.test(f.detail)));
  assert.ok(has(r.findings, /Password field outside a form/, "high"));
  assert.ok(r.findings.some((f) => /Meta refresh/.test(f.title) && /next\.example/.test(f.detail) && /5 s/.test(f.detail)));
  assert.ok(has(r.findings, /<iframe>/, "medium"));
  assert.ok(r.findings.some((f) => f.title === "External script" && /cdn\.phish\.example/.test(f.detail)));
  assert.ok(has(r.findings, /<base href>/, "medium"));
  assert.equal(r.links.find((l) => l.raw === "reset.html").url, "https://kit.phish.example/a/reset.html");
  assert.ok(r.findings.some((f) => /Inline script/.test(f.title) && /atob/.test(f.detail) && /fetch/.test(f.detail) && /location/.test(f.detail)));
  assert.ok(!has(r.findings, /direct file download/), "script .js sources are not 'file downloads'");
});

test("htmllinks: hidden text and counts", () => {
  const r = inspectHtml(`<div style="color:red; DISPLAY : none">Filler words for the filter</div>
<span style="visibility:hidden"></span><p hidden>secret</p><font style="font-size:0px">zero</font>
<div style="display:block">visible</div><img src="data:image/png;base64,iVBORw0KGgo=">`);
  const hidden = r.findings.filter((f) => /Hidden text/.test(f.title));
  assert.equal(hidden.length, 3);
  assert.ok(hidden.every((f) => f.severity === "low"));
  assert.ok(hidden.some((f) => f.detail === "Filler words for the filter"));
  assert.ok(r.findings.some((f) => /base64 data URI/.test(f.title) && f.severity === "low"), "inline images are low");
  assert.equal(r.counts.low, r.findings.filter((f) => f.severity === "low").length);
  assert.equal(inspectHtml("<p>Just text, <b>no links</b>.</p>").findings.length, 0);
});

// ------------------------------------------------------------------ EML parsing
test("eml: RFC 2047 encoded words, quoted-printable and Base64", () => {
  assert.equal(decodeWords("=?UTF-8?B?w5xiZXJmw6RsbGlnZQ==?= =?utf-8?Q?_Zahlung_=E2=80=93_4471?="), "Überfällige Zahlung – 4471");
  assert.equal(decodeWords("=?iso-8859-1?Q?Caf=E9?= au lait"), "Café au lait");
  assert.equal(decodeWords("plain"), "plain");
  assert.equal(decodeWords("=?bogus-cs?B?SGk=?="), "Hi");
  assert.equal(text(decodeQuotedPrintable("We=E2=80=99ve a long =\r\nline and a =3D sign=\nhere   \nend")), "We’ve a long line and a = signhere\nend");
  assert.equal(text(decodeQuotedPrintable("50% = half")), "50% = half", "lone = kept");
  assert.equal(text(decodeBase64("SGVs\r\nbG8g\nV29y bGQ=")), "Hello World");
  assert.deepEqual([...decodeBase64("")], []);
});

test("eml: Content-Type / Content-Disposition parameters incl. RFC 2231", () => {
  assert.deepEqual(parseParams(`multipart/mixed; boundary="==A;B=="; charset=utf-8`), { value: "multipart/mixed", params: { boundary: "==A;B==", charset: "utf-8" } });
  assert.equal(parseParams(`attachment; filename*=UTF-8''r%C3%A9sum%C3%A9%20final.pdf`).params.filename, "résumé final.pdf");
  assert.equal(parseParams(`attachment; filename*0*=UTF-8''Very%20long%20; filename*1="name.pdf.html"`).params.filename, "Very long name.pdf.html");
  assert.equal(parseParams(`application/octet-stream; name="=?utf-8?B?UmVjaG51bmcucGRm?="`).params.name, "Rechnung.pdf");
  assert.equal(parseParams(`attachment; filename=plain.txt; filename*=iso-8859-1''Caf%E9.txt`).params.filename, "Café.txt");
});

const HTML_ATTACHMENT = `<html><body><form action="https://203.0.113.77/c.php" method="post"><input type="password" name="p"></form></body></html>`;
const ZIP_B64 =
  "UEsDBBQAAAAAAABIgV2yyBqwOQAAADkAAAAdAAAAUmVtaXR0YW5jZV9BZHZpY2VfNDQ3MS5wZGYuanMvLyBTT0NraXQgc2FtcGxlOiBoYXJtbGVzcyBwbGFjZWhvbGRlciwgbm90IHJlYWwgbWFsd2FyZQpQSwMEFAAAAAAAAEiBXfgI7ak0AAAANAAAAAoAAAByZWFkbWUudHh0T3BlbiB0aGUgcmVtaXR0YW5jZSBhZHZpY2UgdG8gdmlldyBwYXltZW50IGRldGFpbHMuClBLAQIUABQAAAAAAABIgV2yyBqwOQAAADkAAAAdAAAAAAAAAAAAAACAAQAAAABSZW1pdHRhbmNlX0FkdmljZV80NDcxLnBkZi5qc1BLAQIUABQAAAAAAABIgV34CO2pNAAAADQAAAAKAAAAAAAAAAAAAACAAXQAAAByZWFkbWUudHh0UEsFBgAAAAACAAIAgwAAANAAAAAAAA==";

const SAMPLE = `Return-Path: <bounce@mailer.bulk-send.example>
From: =?utf-8?Q?Halvorsen_Supply_=E2=80=93_Accounts?= <accounts@halvorsen-supply.example>
Reply-To: billing@freemail-inbox.example
To: Jordan Ito <j.ito@brightwater.example>
Subject: =?UTF-8?B?w5xiZXJmw6RsbGlnZQ==?=
 =?UTF-8?Q?_invoice_4471?=
Date: Tue, 15 Dec 2026 09:40:58 +0000
Message-ID: <4471@mailer.bulk-send.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="==MIX=="

preamble text
--==MIX==
Content-Type: multipart/alternative; boundary="--ALT"

----ALT
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

We=E2=80=99ve attached invoice 4471. Please pay at https://portal.halvorsen-supp=
ly.example/4471
----ALT
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

<p>Pay at <a href=3D"https://halvorsen-supply.example.pay-secure.example/4471">=
https://portal.halvorsen-supply.example/4471</a></p>
----ALT--
--==MIX==
Content-Type: application/octet-stream; name="Invoice_4471.pdf.html"
Content-Disposition: attachment; filename="Invoice_4471.pdf.html"
Content-Transfer-Encoding: base64

${Buffer.from(HTML_ATTACHMENT).toString("base64").replace(/.{76}/g, "$&\n")}
--==MIX==
Content-Type: application/zip
Content-Disposition: attachment;
	filename*=UTF-8''Remittance%20Advice.zip
Content-Transfer-Encoding: base64

${ZIP_B64.replace(/.{76}/g, "$&\n")}
--==MIX==--
epilogue`;

test("eml: full phishing sample (headers, tree, bodies, attachments)", async () => {
  const r = parseEml(SAMPLE);
  assert.deepEqual(r.warnings, []);
  assert.equal(r.key.From, "Halvorsen Supply – Accounts <accounts@halvorsen-supply.example>");
  assert.equal(r.key.Subject, "Überfällige invoice 4471");
  assert.equal(r.key["Reply-To"], "billing@freemail-inbox.example");
  assert.equal(r.key["Return-Path"], "<bounce@mailer.bulk-send.example>");
  assert.equal(r.key["Message-ID"], "<4471@mailer.bulk-send.example>");
  assert.match(r.headerText, /^Return-Path:[\s\S]*boundary="==MIX=="$/);

  const tree = flattenTree(r.root);
  assert.deepEqual(
    tree.map((x) => `${x.path} ${x.type}`),
    ["root multipart/mixed", "1 multipart/alternative", "1.1 text/plain", "1.2 text/html", "2 application/octet-stream", "3 application/zip"],
  );

  assert.equal(r.bodies.length, 2);
  assert.equal(r.bodies[0].text, "We’ve attached invoice 4471. Please pay at https://portal.halvorsen-supply.example/4471");
  const html = inspectHtml(r.bodies[1].text);
  assert.ok(has(html.findings, /different destination/, "high"));

  assert.deepEqual(r.attachments.map((a) => a.filename), ["Invoice_4471.pdf.html", "Remittance Advice.zip"]);
  const [inv, zip] = r.attachments;
  assert.equal(text(inv.bytes), HTML_ATTACHMENT);
  assert.equal(inv.size, HTML_ATTACHMENT.length);
  const insp = inspectFile(inv.bytes, inv.filename);
  const f = attachmentFlags(inv.filename, inv.type, inv.bytes, insp);
  assert.ok(f.flags.some((x) => x.severity === "high" && /HTML\/SVG attachment/.test(x.message)));
  assert.ok(f.flags.some((x) => x.severity === "high" && /Double extension: "pdf\.html"/.test(x.message)));
  assert.ok(has(inspectHtml(text(inv.bytes)).findings, /Credential form/, "high"));

  const hashes = await hashAll(zip.bytes);
  assert.equal(hashes["SHA-256"], crypto.createHash("sha256").update(Buffer.from(ZIP_B64, "base64")).digest("hex"));
  assert.equal(hashes.MD5, crypto.createHash("md5").update(Buffer.from(ZIP_B64, "base64")).digest("hex"));
  const zf = attachmentFlags(zip.filename, zip.type, zip.bytes);
  assert.deepEqual(zf.zip.map((e) => e.name), ["Remittance_Advice_4471.pdf.js", "readme.txt"]);
  assert.ok(zf.flags.some((x) => /Archive: may hide/.test(x.message) && x.severity === "medium"));
  assert.ok(zf.flags.some((x) => /contains risky files: Remittance_Advice_4471\.pdf\.js/.test(x.message) && x.severity === "high"));
  assert.ok(!zf.flags.some((x) => /Password-protected/.test(x.message)));

  // Same message as bytes with CRLF line endings
  const crlf = parseEml(new Uint8Array(Buffer.from(SAMPLE.replace(/\n/g, "\r\n"))));
  assert.equal(crlf.attachments.length, 2);
  assert.equal(text(crlf.attachments[0].bytes), HTML_ATTACHMENT);
  assert.equal(crlf.bodies[0].text, r.bodies[0].text);
  assert.equal(crlf.key.Subject, r.key.Subject);
});

test("eml: nested message/rfc822, 8-bit charsets and inline images", () => {
  const inner = `From: a@inner.example\nSubject: =?iso-8859-1?Q?R=E9union?=\nContent-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: 8bit\n\nR\xe9sum\xe9 attached`;
  const raw = `From: forwarder@corp.example\nSubject: Fwd\nContent-Type: multipart/mixed; boundary=b1\n\n--b1\nContent-Type: text/plain\n\nSee below\n--b1\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename="orig.eml"\n\n${inner}\n--b1\nContent-Type: image/png\nContent-ID: <logo@x>\nContent-Disposition: inline\nContent-Transfer-Encoding: base64\n\niVBORw0KGgo=\n--b1--\n`;
  const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0)); // latin1 bytes, as a real 8-bit .eml file
  const r = parseEml(bytes);
  const tree = flattenTree(r.root).map((x) => `${x.path} ${x.type}`);
  assert.deepEqual(tree, ["root multipart/mixed", "1 text/plain", "2 message/rfc822", "2.1 text/plain", "3 image/png"]);
  assert.equal(r.bodies.find((b) => b.path === "2.1").text, "Résumé attached");
  const msg = r.attachments.find((a) => a.type === "message/rfc822");
  assert.equal(msg.filename, "orig.eml");
  assert.equal(msg.message.root.headers.find((x) => x.name === "Subject").value, "=?iso-8859-1?Q?R=E9union?=");
  const png = r.attachments.find((a) => a.type === "image/png");
  assert.equal(png.contentId, "logo@x");
  assert.deepEqual([...png.bytes.slice(0, 4)], [0x89, 0x50, 0x4e, 0x47]);
  // Pasted text with real Unicode still decodes 8-bit UTF-8 parts
  const pasted = parseEml("Subject: Grüße\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\nGrüße – ok");
  assert.equal(pasted.key.Subject, "Grüße");
  assert.equal(pasted.bodies[0].text, "Grüße – ok");
});

test("eml: malformed input never throws", () => {
  for (const bad of ["", "garbage without headers", "Content-Type: multipart/mixed\n\nno boundary", "Content-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\ntruncated", "Content-Transfer-Encoding: base64\n\n%%%%", null, new Uint8Array(4096).map((_, i) => (i * 37) & 0xff)]) {
    assert.doesNotThrow(() => parseEml(bad));
  }
  const t = parseEml("Content-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\ntruncated");
  assert.ok(t.warnings.some((w) => /Closing boundary/.test(w)));
  assert.equal(t.bodies[0].text, "truncated");
  assert.ok(parseEml("no headers here").warnings.some((w) => /No header block/.test(w)));
  // Boundary that is a prefix of another line must not split there
  const p = parseEml("Content-Type: multipart/mixed; boundary=ab\n\n--ab\n\none\n--abc not a boundary\n--ab--\n");
  assert.equal(p.bodies.length, 1);
  assert.equal(p.bodies[0].text, "one\n--abc not a boundary");
  // Deep nesting is capped
  let deep = "body";
  for (let i = 0; i < 40; i++) deep = `Content-Type: multipart/mixed; boundary=b${i}\n\n--b${i}\n${deep}\n--b${i}--`;
  assert.doesNotThrow(() => parseEml(deep));
});

test("eml: attachment risk table, ZIP listing and encryption", () => {
  for (const ext of ["html", "svg", "iso", "vhdx", "lnk", "one", "js", "vbe", "hta", "exe", "scr", "msi", "bat", "ps1", "docm", "xlsm"]) assert.equal(extensionRisk(ext)?.severity, "high", ext);
  for (const ext of ["zip", "7z", "rar"]) assert.equal(extensionRisk(ext)?.severity, "medium", ext);
  assert.equal(extensionRisk("png"), null);
  assert.ok(attachmentFlags("photo.png", "image/png", new Uint8Array([0x89, 0x50])).flags.length === 0);
  assert.ok(attachmentFlags("scan.pdf", "application/pdf", new Uint8Array(1)).flags.some((x) => x.severity === "low"));
  assert.ok(attachmentFlags("invoice.html", "application/pdf", new Uint8Array(1)).flags.some((x) => /Declared as application\/pdf/.test(x.message)));
  // Same ZIP with the "encrypted" general-purpose flag set on the first entry
  const enc = Buffer.from(ZIP_B64, "base64");
  enc[6] |= 1; // local header
  const cd = enc.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  enc[cd + 8] |= 1; // central directory
  const z = zipEntries(new Uint8Array(enc));
  assert.equal(z[0].encrypted, true);
  assert.ok(attachmentFlags("docs.zip", "application/zip", new Uint8Array(enc)).flags.some((x) => /Password-protected ZIP/.test(x.message)));
  assert.equal(zipEntries(new Uint8Array([1, 2, 3])), null);
  assert.ok(zipEntries(new Uint8Array(Buffer.from(ZIP_B64, "base64").subarray(0, 140))).length >= 1, "truncated archive falls back to local headers");
});
