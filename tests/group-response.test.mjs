import assert from "node:assert/strict";
import { test } from "node:test";

import { buildNote, evidenceIocs, toUtcIso } from "../assets/js/lib/incident.js";
import { buildTimeline, findTimestamp, formatDelta, parseOffset } from "../assets/js/lib/timeline.js";
import { buildYara, escapeRegex, escapeText, sanitizeIdentifier, validateHex } from "../assets/js/lib/yara.js";
import { compareCsv, compareLists, parseList } from "../assets/js/lib/listcompare.js";

// ---------- Incident note ----------

test("incident note omits empty fields and sections", () => {
  const note = buildNote({ title: "Phishing on WKS-FIN-07", severity: "High", status: "", hosts: "WKS-FIN-07", summary: "User clicked a link.", actions: "  " });
  assert.match(note, /^PHISHING ON WKS-FIN-07\n=+/);
  assert.match(note, /Severity:\s+High/);
  assert.match(note, /Affected hosts:\s+WKS-FIN-07/);
  assert.doesNotMatch(note, /Status/);
  assert.doesNotMatch(note, /ACTIONS TAKEN/);
  assert.doesNotMatch(note, /Analyst/);
  assert.match(note, /SUMMARY\n-------\nUser clicked a link\./);
});

test("incident note defangs IOCs in evidence and groups them by type", () => {
  const evidence = "Beacon to https://login.portal.example/x from 203.0.113.9, reply-to billing@pay.example\nSHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
  const note = buildNote({ title: "C2", evidence }, "markdown");
  assert.match(note, /^# C2/);
  assert.match(note, /## Indicators \(defanged\)/);
  assert.match(note, /\*\*URLs\*\*\n- `hxxps\[:\/\/\]login\[\.\]portal\[\.\]example\/x`/);
  assert.match(note, /`203\[\.\]0\[\.\]113\[\.\]9`/);
  assert.match(note, /`billing\[@\]pay\[\.\]example`/);
  assert.match(note, /\*\*SHA-256\*\*/);
  // no live indicator survives anywhere in the note
  assert.doesNotMatch(note, /https:\/\/|203\.0\.113\.9|pay\.example/);
  const groups = evidenceIocs(evidence);
  assert.deepEqual(groups.map((g) => g.type), ["url", "ipv4", "email", "sha256"]);
});

test("incident note shows datetime-local values as UTC ISO", () => {
  assert.equal(toUtcIso("2026-11-03T09:05"), "2026-11-03T09:05:00Z");
  const note = buildNote({ firstSeen: "2026-11-03T09:05", lastSeen: "2026-11-03T10:00" }, "markdown");
  assert.match(note, /- \*\*First seen \(UTC\):\*\* 2026-11-03T09:05:00Z/);
  assert.match(note, /- \*\*Last seen \(UTC\):\*\* 2026-11-03T10:00:00Z/);
});

// ---------- Timeline ----------

const iso = (line, opts) => findTimestamp(line, opts)?.iso;

test("timestamps: ISO 8601 with Z, offset and no zone", () => {
  assert.equal(iso("2026-11-03T09:00:00Z sshd"), "2026-11-03T09:00:00.000Z");
  assert.equal(iso("t=2026-11-03T09:00:00+03:00 x"), "2026-11-03T06:00:00.000Z");
  assert.equal(iso("2026-11-03T09:00:00-0500 x"), "2026-11-03T14:00:00.000Z");
  assert.equal(iso("2026-11-03 09:00:00.123 x"), "2026-11-03T09:00:00.123Z");
  assert.equal(iso("2026-11-03 09:00:00 x", { offset: "+03:00" }), "2026-11-03T06:00:00.000Z");
  // an explicit zone wins over the selected default offset
  assert.equal(iso("2026-11-03T09:00:00Z", { offset: "+03:00" }), "2026-11-03T09:00:00.000Z");
});

test("timestamps: syslog uses the given year and offset", () => {
  assert.equal(iso("Nov  3 09:00:00 fw01 sshd[22]: Accepted", { syslogYear: 2025 }), "2025-11-03T09:00:00.000Z");
  assert.equal(iso("Nov  3 09:00:00 fw01", { syslogYear: 2026, offset: "+03:00" }), "2026-11-03T06:00:00.000Z");
  assert.equal(findTimestamp("Nov  3 09:00:00 x").iso.slice(0, 4), String(new Date().getUTCFullYear()));
});

test("timestamps: slash dates honour MM/DD vs DD/MM, and AM/PM", () => {
  assert.equal(iso("11/03/2026 09:00:00 PM logon"), "2026-11-03T21:00:00.000Z");
  assert.equal(iso("11/03/2026 12:15:00 AM logon"), "2026-11-03T00:15:00.000Z");
  assert.equal(iso("03/11/2026 09:00:00 x"), "2026-03-11T09:00:00.000Z");
  assert.equal(iso("03/11/2026 09:00:00 x", { slashOrder: "DMY" }), "2026-11-03T09:00:00.000Z");
  assert.equal(iso("25/11/2026 09:00:00 x"), undefined); // month 25 is invalid in MM/DD
});

test("timestamps: epoch seconds/ms and Apache format", () => {
  assert.equal(iso("ts=1793696400 event"), "2026-11-03T09:00:00.000Z");
  assert.equal(iso("1793696400123,login"), "2026-11-03T09:00:00.123Z");
  assert.equal(iso('198.51.100.7 - - [03/Nov/2026:09:00:00 +0300] "GET / HTTP/1.1"'), "2026-11-03T06:00:00.000Z");
  assert.equal(findTimestamp("order 4294967295123456 pid 1234"), null); // too long / out of range numbers are not epochs
});

test("timestamps: the first one in the line wins; none returns null", () => {
  const r = findTimestamp("received 2026-11-03T10:00:00Z orig Nov  3 08:00:00", { syslogYear: 2026 });
  assert.equal(r.format, "ISO 8601");
  assert.equal(r.iso, "2026-11-03T10:00:00.000Z");
  assert.equal(findTimestamp("just text 42"), null);
  assert.equal(parseOffset("+05:45"), 345);
  assert.equal(parseOffset("-0930"), -570);
});

test("buildTimeline sorts by UTC, computes deltas and keeps unparsed lines", () => {
  const text = [
    "EDR | 2026-11-03T09:04:12Z process created",
    "proxy | 2026-11-03 12:00:00 GET hxxp://bad[.]example (local +03:00)",
    "no timestamp at all",
    "FW | Nov  3 09:10:00 deny 203.0.113.5",
    "",
  ].join("\n");
  const t = buildTimeline(text, { offset: "+03:00", syslogYear: 2026 });
  assert.deepEqual(t.events.map((e) => e.iso), ["2026-11-03T06:10:00.000Z", "2026-11-03T09:00:00.000Z", "2026-11-03T09:04:12.000Z"]);
  assert.deepEqual(t.events.map((e) => e.source), ["FW", "proxy", "EDR"]);
  assert.deepEqual(t.events.map((e) => e.deltaText), ["", "+2h 50m 0s", "+4m 12s"]);
  assert.equal(t.unparsed.length, 1);
  assert.equal(t.unparsed[0].line, "no timestamp at all");
  assert.equal(t.events[2].line, "2026-11-03T09:04:12Z process created");
});

test("formatDelta", () => {
  assert.equal(formatDelta(0), "+0s");
  assert.equal(formatDelta(252000), "+4m 12s");
  assert.equal(formatDelta(1500), "+1.5s");
  assert.equal(formatDelta(90061000), "+1d 1h 1m 1s");
});

// ---------- YARA ----------

test("YARA identifier sanitising", () => {
  assert.equal(sanitizeIdentifier("APT-x loader.v2"), "APT_x_loader_v2");
  assert.equal(sanitizeIdentifier("2fast"), "_2fast");
  assert.equal(sanitizeIdentifier("rule"), "rule_");
  assert.equal(sanitizeIdentifier("  "), "new_rule");
});

test("YARA text escaping", () => {
  assert.equal(escapeText('C:\\Users\\"x"'), 'C:\\\\Users\\\\\\"x\\"');
  assert.equal(escapeText("a\nb\tc"), "a\\nb\\tc");
  assert.equal(escapeText("nul\x00\x7f\r"), "nul\\x00\\x7F\\x0D");
  assert.equal(escapeText("é"), "\\xC3\\xA9");
});

test("YARA hex validation", () => {
  assert.equal(validateHex("4D 5A ?? 00 [2-4] ( 6A | 6B ) 4?").text, "{ 4D 5A ?? 00 [2-4] ( 6A | 6B ) 4? }");
  assert.ok(validateHex("{4d5a9000}").ok);
  assert.equal(validateHex("{4d5a9000}").text, "{ 4D 5A 90 00 }");
  assert.ok(!validateHex("4D 5").ok, "odd digit count");
  assert.ok(validateHex("4D 5").errors[0].includes("Odd number"));
  assert.ok(!validateHex("4D ZZ").ok);
  assert.ok(!validateHex("[2] 4D").ok, "cannot start with a jump");
  assert.ok(!validateHex("4D [6-2] 5A").ok, "inverted jump");
  assert.ok(!validateHex("4D ( 5A | ) 00").ok, "empty alternative");
  assert.ok(!validateHex("4D ( 5A 00").ok, "unbalanced paren");
  assert.ok(!validateHex("4D | 5A").ok, "| outside alternative");
  assert.ok(!validateHex("?? ??").ok, "only wildcards");
});

test("YARA regex escapes forward slashes", () => {
  assert.equal(escapeRegex("https?://x/y"), "https?:\\/\\/x\\/y");
  assert.equal(escapeRegex("a\\/b"), "a\\/b"); // already escaped
  assert.equal(escapeRegex("/abc/"), "abc");
});

test("buildYara assembles a full rule", () => {
  const { text, errors } = buildYara({
    name: "Loader x",
    tags: "loader, apt",
    meta: { author: "j.doe", description: 'Finds "stage" loader', date: "2026-12-01" },
    strings: [
      { value: "cmd.exe /c", type: "text", modifiers: ["ascii", "wide", "nocase"] },
      { value: "4D 5A", type: "hex", modifiers: [] },
      { value: "evil[0-9]+/gate", type: "regex", modifiers: ["nocase"] },
      { value: "", type: "text" },
    ],
    condition: { preset: "n", n: 2 },
    peOnly: true,
    filesize: "2MB",
  });
  assert.deepEqual(errors, []);
  assert.match(text, /^rule Loader_x : loader apt\n\{/);
  assert.match(text, /description = "Finds \\"stage\\" loader"/);
  assert.match(text, /date = "2026-12-01"/);
  assert.match(text, /\$s1 = "cmd\.exe \/c" ascii wide nocase/);
  assert.match(text, /\$h1 = \{ 4D 5A \}/);
  assert.match(text, /\$r1 = \/evil\[0-9\]\+\\\/gate\/ nocase/);
  assert.match(text, /condition:\n {8}uint16\(0\) == 0x5A4D and filesize < 2MB and 2 of them\n\}/);
});

test("buildYara reports per-row errors and condition problems", () => {
  const r = buildYara({
    name: "t",
    strings: [
      { value: "abc", type: "text", modifiers: ["base64", "nocase"] },
      { value: "4D 5", type: "hex", modifiers: ["wide"] },
      { value: "x", type: "regex", modifiers: ["xor"] },
    ],
    condition: { preset: "n", n: 5 },
  });
  const rows = r.errors.filter((e) => e.row != null).map((e) => e.row);
  assert.ok(rows.includes(0) && rows.includes(1) && rows.includes(2));
  assert.ok(r.errors.some((e) => e.field === "condition" && /only 3 strings/.test(e.message)));
  assert.match(buildYara({ name: "x" }).text, /date = "\d{4}-\d{2}-\d{2}"/);
  assert.ok(buildYara({ name: "x" }).errors.some((e) => e.field === "condition"));
  assert.ok(buildYara({ name: "x", strings: [{ value: "a" }], filesize: "lots" }).errors.some((e) => e.field === "filesize"));
});

// ---------- List compare ----------

test("compareLists with refang and case-insensitive matching", () => {
  const a = "# from the vendor\nEvil[.]example\n203.0.113[.]5\nshared.example\n\nshared.example";
  const b = "evil.example\nhxxp://198.51.100[.]7/x\nSHARED.example";
  const r = compareLists(a, b, { refang: true, caseInsensitive: true });
  assert.deepEqual(r.both, ["Evil.example", "shared.example"]);
  assert.deepEqual(r.onlyA, ["203.0.113.5"]);
  assert.deepEqual(r.onlyB, ["http://198.51.100.7/x"]);
  assert.equal(r.a, 4);
});

test("compareLists: case-sensitive and no refang", () => {
  const r = compareLists("Evil.example\nbad[.]example", "evil.example\nbad.example", { refang: false, caseInsensitive: false });
  assert.deepEqual(r.both, []);
  assert.deepEqual(r.onlyA, ["Evil.example", "bad[.]example"]);
});

test("parseList: separators, trim and comments", () => {
  assert.deepEqual(parseList("a.example, b.example; c.example d.example", { separators: "any" }), ["a.example", "b.example", "c.example", "d.example"]);
  assert.deepEqual(parseList("  a.example  \n#x\n", { trim: true }), ["a.example"]);
  assert.deepEqual(parseList("#x\n", { skipComments: false }), ["#x"]);
  const keep = compareLists("x\nx", "y", { trim: false });
  assert.deepEqual(keep.onlyA, ["x", "x"]);
  assert.equal(compareCsv(compareLists("a\nb", "b")), '"set","value"\n"only_a","a"\n"both","b"\n');
});
