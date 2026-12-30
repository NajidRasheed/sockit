import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync } from "node:fs";

import { SHEETS, IOC_REGEX, searchSheets, toMarkdown, highlightParts, sheetById } from "../assets/js/lib/cheatsheets.js";

const COLORS = new Set(["coral", "lavender", "sky", "mint", "lemon"]);

test("at least 14 sheets with unique ids and valid shape", () => {
  assert.ok(SHEETS.length >= 14, `only ${SHEETS.length} sheets`);
  const ids = SHEETS.map((s) => s.id);
  assert.equal(new Set(ids).size, ids.length, "duplicate sheet id");
  for (const s of SHEETS) {
    assert.match(s.id, /^[a-z0-9-]+$/);
    assert.ok(s.title && s.blurb, `${s.id}: title/blurb`);
    assert.ok(COLORS.has(s.color), `${s.id}: colour ${s.color}`);
    assert.ok(s.sections.length > 0, `${s.id}: no sections`);
    if (s.link) assert.ok(existsSync(new URL(`../src/tools/${s.link}.html`, import.meta.url)), `${s.id}: link ${s.link} is not a tool`);
  }
});

test("every section is well-formed", () => {
  for (const s of SHEETS) {
    for (const sec of s.sections) {
      const where = `${s.id} / ${sec.title}`;
      assert.ok(sec.title, `${where}: title`);
      const kinds = ["rows", "items", "code"].filter((k) => sec[k] != null);
      assert.equal(kinds.length, 1, `${where}: exactly one of rows/items/code`);
      if (sec.rows) {
        assert.ok(Array.isArray(sec.columns) && sec.columns.length > 1, `${where}: columns`);
        assert.ok(sec.rows.length > 0, `${where}: empty rows`);
        for (const r of sec.rows) {
          assert.equal(r.length, sec.columns.length, `${where}: row ${JSON.stringify(r)} has wrong column count`);
          for (const v of r) assert.equal(typeof v, "string", `${where}: non-string cell`);
        }
      }
      if (sec.items) { assert.ok(sec.items.length > 0); for (const t of sec.items) assert.equal(typeof t, "string"); }
      if (sec.code != null) assert.ok(typeof sec.code === "string" && sec.code.trim(), `${where}: code`);
    }
  }
});

test("searchSheets finds sheets and rows", () => {
  const all = searchSheets("");
  assert.equal(all.length, SHEETS.length);
  assert.ok(all.every((r) => r.sheetMatch));

  const r4625 = searchSheets("4625");
  const win = r4625.find((r) => r.sheet.id === "windows-security-events");
  assert.ok(win, "4625 finds the Windows sheet");
  const sec = win.sections.find((m) => m.rows);
  assert.ok(sec);
  const row = win.sheet.sections[sec.index].rows[sec.rows[0]];
  assert.ok(row.join(" ").includes("4625"));

  assert.ok(searchSheets("summarize").some((r) => r.sheet.id === "spl-kql"));
  assert.ok(searchSheets("SUMMARIZE").some((r) => r.sheet.id === "spl-kql"), "case-insensitive");
  assert.ok(searchSheets("authorized_keys").some((r) => r.sheet.id === "linux-logs"), "searches code");
  assert.ok(searchSheets("quishing").some((r) => r.sheet.id === "email-auth"), "searches items");
  // multi-term AND, with titles as context
  const multi = searchSheets("logon type 10");
  assert.ok(multi.some((r) => r.sheet.id === "logon-types"));
  assert.equal(searchSheets("zzqqxxnotathing").length, 0);
});

test("highlightParts marks every term", () => {
  const parts = highlightParts("Failed logon 4625 then 4625", "4625 logon");
  assert.deepEqual(parts.filter((p) => p.mark).map((p) => p.text), ["logon", "4625", "4625"]);
  assert.equal(parts.map((p) => p.text).join(""), "Failed logon 4625 then 4625");
  assert.deepEqual(highlightParts("a.b", "."), [{ text: "a", mark: false }, { text: ".", mark: true }, { text: "b", mark: false }]);
});

test("toMarkdown produces tables, lists and code fences", () => {
  const md = toMarkdown(sheetById("common-ports"));
  assert.match(md, /^# Common ports & services/);
  assert.match(md, /\| Port \| Proto \| Service \| Watch for \|/);
  assert.match(md, /\| --- \| --- \| --- \| --- \|/);
  assert.match(md, /\| 445 \| TCP \| SMB \|/);
  const spl = toMarkdown(sheetById("spl-kql"));
  assert.ok(spl.includes("```text"));
  // pipes inside cells are escaped so the table stays intact
  assert.ok(spl.includes("\\| top 10 by c"));
  const lines = spl.split("\n").filter((l) => l.startsWith("| Count by field"));
  assert.equal(lines.length, 1);
  assert.equal(lines[0].split(/(?<!\\)\|/).length - 2, 4);
  assert.match(toMarkdown(sheetById("triage-checklist")), /^- Read the rule logic/m);
});

const cells = (id) => sheetById(id).sections.flatMap((s) => s.rows ?? []);
const rowFor = (id, key) => cells(id).find((r) => r[0] === key);

test("accuracy spot checks", () => {
  assert.match(rowFor("windows-security-events", "4624")[1], /successfully logged on/i);
  assert.match(rowFor("windows-security-events", "4625")[1], /failed/i);
  assert.match(rowFor("windows-security-events", "4720")[1], /created/i);
  assert.match(rowFor("windows-security-events", "1102")[1], /cleared/i);
  assert.match(rowFor("windows-security-events", "4769")[1], /service ticket/i);
  assert.equal(rowFor("logon-types", "10")[1], "RemoteInteractive");
  assert.equal(rowFor("logon-types", "3")[1], "Network");
  assert.equal(rowFor("logon-types", "2")[1], "Interactive");
  assert.match(rowFor("ntstatus-kerberos", "0xC000006A")[1], /password wrong/i);
  assert.match(rowFor("ntstatus-kerberos", "0xC0000064")[1], /does not exist/i);
  assert.match(rowFor("ntstatus-kerberos", "0xC0000234")[1], /locked/i);
  assert.equal(rowFor("ntstatus-kerberos", "0x18")[1], "KDC_ERR_PREAUTH_FAILED");
  assert.equal(rowFor("common-ports", "445")[2], "SMB");
  assert.equal(rowFor("common-ports", "3389")[2], "RDP");
  assert.equal(rowFor("common-ports", "88")[2], "Kerberos");
  assert.match(rowFor("sysmon-events", "1")[1], /process creation/i);
  assert.match(rowFor("sysmon-events", "3")[1], /network connection/i);
  assert.match(rowFor("sysmon-events", "22")[1], /dns/i);
  const tactics = cells("mitre-tactics");
  assert.equal(tactics.length, 14);
  assert.equal(rowFor("mitre-tactics", "TA0008")[1], "Lateral Movement");
  assert.equal(rowFor("mitre-tactics", "TA0011")[1], "Command and Control");
  assert.equal(rowFor("mitre-tactics", "TA0040")[1], "Impact");
  assert.equal(rowFor("dns", "3")[1], "NXDOMAIN");
  assert.match(rowFor("http-web-logs", "403")[1], /forbidden/i);
});

const rx = (k) => new RegExp(IOC_REGEX[k].pattern, IOC_REGEX[k].flags);
const CASES = {
  ipv4: ["src=203.0.113.45 port 22", "version 1.2.3 and 300.1.2.3.4x"],
  ipv4Defanged: ["IOC 198[.]51[.]100[.]7", "198.51.100.7"],
  domain: ["beacon to cdn-update.example", "no dots here at all"],
  url: ["see hxxps://login.example/reset?id=1", "ftp://files.example/a"],
  email: ["from billing@pay.example today", "user at example dot com"],
  md5: ["d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709"],
  sha1: ["da39a3ee5e6b4b0d3255bfef95601890afd80709", "d41d8cd98f00b204e9800998ecf8427e"],
  sha256: ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "da39a3ee5e6b4b0d3255bfef95601890afd80709"],
  base64: ["blob SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IHN0cmluZw== end", "short abc= and hello world!"],
  cve: ["patched CVE-2024-12345 today", "CVE-24-1"],
};

test("IOC regex snippets match samples and reject non-samples", () => {
  for (const k of Object.keys(IOC_REGEX)) assert.ok(CASES[k], `no test case for ${k}`);
  for (const [k, [yes, no]] of Object.entries(CASES)) {
    assert.ok(rx(k).test(yes), `${k} should match: ${yes}`);
    assert.ok(!rx(k).test(no), `${k} should not match: ${no}`);
  }
  assert.equal("src=203.0.113.45".match(rx("ipv4"))[0], "203.0.113.45");
  // the sheet shows the same patterns
  const shown = cells("ioc-regex").map((r) => r[1]).join("\n");
  for (const k of Object.keys(IOC_REGEX)) assert.ok(shown.includes(IOC_REGEX[k].pattern), `${k} not shown on the sheet`);
});

test("only documentation IPs and .example domains", () => {
  const text = JSON.stringify(SHEETS);
  const ips = text.match(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g) ?? [];
  for (const ip of ips) assert.match(ip, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./, `non-sample IP ${ip}`);
  const urls = text.match(/\bh(?:tt|xx)ps?:\/\/[^\s"'\\<>]+/g) ?? [];
  for (const raw of urls) {
    const u = raw.replaceAll("[.]", ".").replace(/[.,;)]+$/, "");
    assert.match(u, /^\w+:\/\/[^/]*\.example(?:[/:?]|$)/, `non-sample URL ${raw}`);
  }
  // bare host names that look like real domains (word.tld) other than .example are not allowed in prose/code
  const hosts = (text.match(/\b[a-z0-9-]+\.(?:com|net|org|io|ru|cn|xyz|top)\b/gi) ?? []);
  assert.deepEqual(hosts, [], `real-looking domains: ${hosts.join(", ")}`);
  const emails = text.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) ?? [];
  for (const e of emails) assert.match(e, /\.example$/, `non-sample email ${e}`);
});
