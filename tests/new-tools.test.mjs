import assert from "node:assert/strict";
import { test } from "node:test";

import { extractIocs } from "../assets/js/lib/ioc.js";
import { parseLog } from "../assets/js/lib/logparse.js";
import { parseUserAgent } from "../assets/js/lib/useragent.js";
import { entropy, extractStrings, inspectFile } from "../assets/js/lib/fileinspect.js";
import { baseScore, parseVector, roundUp, toVector } from "../assets/js/lib/cvss.js";
import { analyzeDomain, lookalikes, punycodeDecode, toAscii } from "../assets/js/lib/domains.js";
import { searchPorts } from "../assets/js/lib/ports.js";
import { gradeHeaders } from "../assets/js/lib/secheaders.js";
import { runRegex, segments } from "../assets/js/lib/regex.js";

const fields = (r) => Object.fromEntries(r.fields);

test("IPv6 extraction ignores times and MAC addresses", () => {
  const r = extractIocs("src 2001:db8::1 and fe80::a1b2:3c4d at 09:00:40 from 00:1a:2b:3c:4d:5e, std::vector");
  assert.deepEqual(r.ipv6, ["2001:db8::1", "fe80::a1b2:3c4d"]);
});

test("log parser: JSON, Windows XML, CEF, key=value", () => {
  const j = parseLog('{"event":{"id":4625},"user":{"name":"bob"},"tags":["a","b"]}');
  assert.equal(j.format, "JSON");
  assert.deepEqual(fields(j), { "event.id": "4625", "user.name": "bob", "tags.0": "a", "tags.1": "b" });

  const x = parseLog(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" /><EventID>4625</EventID><TimeCreated SystemTime="2026-11-03T09:00:00Z" /><Computer>SRV-01</Computer></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">203.0.113.4</Data><Data Name="Empty" /></EventData></Event>`);
  assert.equal(x.format, "Windows Event XML");
  const xf = fields(x);
  assert.equal(xf.EventID, "4625");
  assert.equal(xf["TimeCreated.SystemTime"], "2026-11-03T09:00:00Z");
  assert.equal(xf.TargetUserName, "admin");
  assert.equal(xf.Empty, "");
  assert.equal(xf["Provider.Name"], "Microsoft-Windows-Security-Auditing");

  const c = parseLog("Nov 3 09:00:00 fw01 CEF:0|Palo Alto|PAN-OS|10.1|threat|Spyware\\|C2 detected|8|src=10.0.0.5 dst=203.0.113.9 msg=beacon to evil host cs1=a\\=b");
  assert.equal(c.format, "CEF");
  const cf = fields(c);
  assert.equal(cf.Name, "Spyware|C2 detected");
  assert.equal(cf.Severity, "8");
  assert.equal(cf.msg, "beacon to evil host");
  assert.equal(cf.cs1, "a=b");
  assert.equal(cf.SyslogHeader, "Nov 3 09:00:00 fw01");

  const k = parseLog('<134>Nov  3 09:00:00 fw01 traffic: action=deny src=10.0.0.5 user="corp\\\\bob smith" dport=445');
  assert.equal(k.format, "key=value");
  const kf = fields(k);
  assert.equal(kf.action, "deny");
  assert.equal(kf.dport, "445");
  assert.equal(kf["syslog.host"], "fw01");
  assert.equal(kf["syslog.priority"], "134");
  assert.match(kf.user, /bob smith/);
});

test("user-agent parsing", () => {
  const chrome = parseUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
  assert.deepEqual([chrome.browser, chrome.os, chrome.osVersion, chrome.device, chrome.engine], ["Chrome", "Windows", "10 / 11", "Desktop", "Blink"]);
  assert.equal(chrome.flags[0].severity, "info");
  const edge = parseUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0");
  assert.equal(edge.browser, "Edge");
  const iphone = parseUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1");
  assert.deepEqual([iphone.browser, iphone.os, iphone.osVersion, iphone.device], ["Safari", "iOS", "17.4", "Mobile"]);
  const ps = parseUserAgent("Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.4648");
  assert.equal(ps.client, "PowerShell web request");
  assert.equal(parseUserAgent("sqlmap/1.7.2#stable (https://sqlmap.org)").flags[0].severity, "high");
  assert.ok(parseUserAgent("").flags.some((f) => /Empty/.test(f.message)));
});

test("file inspection: magic bytes, double extensions, PE header, strings", () => {
  const pe = new Uint8Array(512);
  pe.set([0x4d, 0x5a]);
  new DataView(pe.buffer).setUint32(0x3c, 0x80, true);
  pe.set([0x50, 0x45, 0, 0], 0x80);
  new DataView(pe.buffer).setUint16(0x84, 0x8664, true);
  new DataView(pe.buffer).setUint32(0x88, 1762160400, true);
  new DataView(pe.buffer).setUint16(0x96, 0x2022, true); // DLL flag
  const r = inspectFile(pe, "invoice.pdf.exe");
  assert.equal(r.type, "Windows executable (PE)");
  assert.deepEqual([r.pe.architecture, r.pe.kind], ["x64 (64-bit)", "DLL"]);
  assert.equal(r.pe.compiled.toISOString(), "2025-11-03T09:00:00.000Z");
  assert.ok(r.flags.some((f) => /Double extension/.test(f.message)));

  const disguised = inspectFile(pe, "photo.jpg");
  assert.ok(disguised.flags.some((f) => f.severity === "high" && /extension is \.jpg/.test(f.message)));

  const pdf = new TextEncoder().encode("%PDF-1.7\n1 0 obj");
  assert.equal(inspectFile(pdf, "report.pdf").flags[0].severity, "info");

  const mixed = new Uint8Array([...new TextEncoder().encode("hello world!"), 0, 1, ...Array.from("http://x.io", (c) => [c.charCodeAt(0), 0]).flat(), 0, 0]);
  const s = extractStrings(mixed, 6);
  assert.ok(s.includes("hello world!"));
  assert.ok(s.includes("http://x.io"));
  assert.equal(entropy(new Uint8Array(1000)), 0);
  assert.ok(entropy(Uint8Array.from({ length: 4096 }, (_, i) => i % 256)) > 7.9);
});

test("CVSS 3.1 matches FIRST reference scores", () => {
  const score = (v) => baseScore(parseVector(v)).score;
  assert.equal(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8);
  assert.equal(score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), 5.9);
  assert.equal(score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), 9.9);
  assert.equal(score("AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), 0);
  assert.equal(baseScore(parseVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).severity, "Critical");
  assert.equal(roundUp(4.02), 4.1);
  assert.equal(roundUp(4.0), 4.0);
  assert.throws(() => parseVector("AV:N/AC:L"), /Missing/);
  assert.throws(() => parseVector("AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), /Invalid/);
  assert.equal(toVector(parseVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
});

test("punycode and homoglyph analysis", () => {
  assert.equal(punycodeDecode("80ak6aa92e"), "аррӏе"); // Cyrillic "apple"
  assert.equal(toAscii("münchen.de"), "xn--mnchen-3ya.de");
  const r = analyzeDomain("xn--80ak6aa92e.com");
  assert.equal(r.unicode, "аррӏе.com");
  assert.equal(r.skeleton, "apple.com");
  assert.ok(r.flags.some((f) => /reads as "apple.com"/.test(f.message)));
  assert.ok(analyzeDomain("pаypal.com").flags.some((f) => /Mixes scripts/.test(f.message))); // Cyrillic а
  assert.equal(analyzeDomain("example.com").flags[0].severity, "info");
});

test("look-alike domain generation", () => {
  const list = lookalikes("paypal.com");
  const d = (x) => list.find((l) => l.domain === x)?.kind;
  assert.equal(d("paypa1.com"), "Homoglyph");
  assert.equal(d("papal.com"), "Omission");
  assert.equal(d("payppal.com"), "Repetition");
  assert.equal(d("papyal.com"), "Transposition");
  assert.equal(d("paypal.co"), "TLD swap");
  assert.equal(d("paypal-login.com"), "Keyword added");
  assert.ok(!list.some((l) => l.domain === "paypal.com"));
  assert.equal(new Set(list.map((l) => l.domain)).size, list.length);
  assert.ok(lookalikes("modern.co.uk").some((l) => l.domain === "modem.co.uk")); // rn -> m
  assert.ok(lookalikes("mail.corp.co.uk").every((l) => l.domain.startsWith("mail.")));
});

test("ports, security headers and regex", () => {
  assert.equal(searchPorts("3389")[0].service, "RDP");
  assert.ok(searchPorts("cobalt").some((p) => p.port === 50050));

  const bad = gradeHeaders("HTTP/1.1 200 OK\nServer: Apache/2.4.41 (Ubuntu)\nX-Powered-By: PHP/7.4.3\nSet-Cookie: sid=abc; Path=/");
  assert.equal(bad.grade, "F");
  assert.ok(bad.checks.some((c) => c.header === "Version disclosure"));
  assert.deepEqual(bad.cookies[0].missing, ["Secure", "HttpOnly", "SameSite"]);
  const good = gradeHeaders(`strict-transport-security: max-age=63072000; includeSubDomains
content-security-policy: default-src 'self'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=()
set-cookie: sid=1; Secure; HttpOnly; SameSite=Lax`);
  assert.equal(good.grade, "A");
  assert.equal(gradeHeaders("content-security-policy: script-src 'self' 'unsafe-inline'").checks.find((c) => c.header === "Content-Security-Policy").severity, "medium");

  const r = runRegex("(?<user>\\w+)@(\\w+)", "i", "a@b and c@d");
  assert.equal(r.matches.length, 2);
  assert.equal(r.matches[1].named.user, "c");
  assert.deepEqual(segments("a@b x", r.matches.slice(0, 1)), [{ text: "a@b", match: true }, { text: " x", match: false }]);
  assert.match(runRegex("(", "", "x").error, /Invalid|Unterminated|group/i);
});
