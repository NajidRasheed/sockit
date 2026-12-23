import assert from "node:assert/strict";
import { test } from "node:test";

import {
  base64Offsets,
  convert,
  convertAll,
  expandOf,
  kqlString,
  luceneEscape,
  luceneRegex,
  mappingRows,
  parseCondition,
  parseSigma,
  parseYaml,
  SAMPLES,
  SigmaError,
  sigmaPattern,
  splString,
  windash,
} from "../assets/js/lib/sigma.js";

const SYSMON = 'index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"';

/** Minimal rule around a detection block (indented 2 spaces under detection:). */
function rule(detection, { logsource = "  product: windows\n  category: process_creation", extra = "" } = {}) {
  return `title: Test rule
id: 11111111-2222-4333-8444-555555555555
level: medium
logsource:
${logsource}
detection:
${detection}
${extra}`;
}
const q = (text, backend) => convert(parseSigma(text), backend);
const throwsLine = (fn, line, re) =>
  assert.throws(fn, (e) => e instanceof SigmaError && e.line === line && re.test(e.message), `expected line ${line} ${re}`);

// ---------------------------------------------------------------- YAML

test("yaml: maps, lists, scalars and comments", () => {
  const doc = parseYaml(`# leading comment
title: Hello world   # trailing comment
count: 42
ratio: 1.5
flag: true
nothing: null
tilde: ~
hex: 0x1410
date: 2026-12-23
single: 'it''s C:\\Temp\\'
double: "tab\\there \\"q\\" \\u00e9"
hash: 'a # not a comment'
flow: [one, 'two, three', 3]
empty: []
nested:
  inner:
    - a
    - b
compact:
- x
- y
`);
  assert.deepEqual(doc, {
    title: "Hello world",
    count: 42,
    ratio: 1.5,
    flag: true,
    nothing: null,
    tilde: null,
    hex: "0x1410",
    date: "2026-12-23",
    single: "it's C:\\Temp\\",
    double: 'tab\there "q" é',
    hash: "a # not a comment",
    flow: ["one", "two, three", 3],
    empty: [],
    nested: { inner: ["a", "b"] },
    compact: ["x", "y"],
  });
});

test("yaml: list items holding maps, and Sigma field keys with pipes", () => {
  const doc = parseYaml(`selection:
  - Image|endswith:
      - '\\a.exe'
      - '\\b.exe'
    User: bob
  - OriginalFileName: 'c.exe'
`);
  assert.deepEqual(doc, { selection: [{ "Image|endswith": ["\\a.exe", "\\b.exe"], User: "bob" }, { OriginalFileName: "c.exe" }] });
});

test("yaml: block scalars with clip, strip and keep chomping, and folded plain lines", () => {
  const doc = parseYaml(`a: |
  line1
    indented
  line2

b: >-
  folded
  text

  para
c: |+
  keep

d: plain value
  continues here
e: end
`);
  assert.equal(doc.a, "line1\n  indented\nline2\n");
  assert.equal(doc.b, "folded text\npara");
  assert.equal(doc.c, "keep\n\n");
  assert.equal(doc.d, "plain value continues here");
  assert.equal(doc.e, "end");
});

test("yaml: unsupported or broken input fails with the line number", () => {
  throwsLine(() => parseYaml("a: 1\nb:\n\tc: 2"), 3, /tab/);
  throwsLine(() => parseYaml("a: &anchor 1"), 1, /anchors and aliases/);
  throwsLine(() => parseYaml("a: 1\nb: *ref"), 2, /anchors and aliases/);
  throwsLine(() => parseYaml("x: 1\ny: 'open"), 2, /unterminated/);
  throwsLine(() => parseYaml("a:\n  b: 1\n   c: 2"), 3, /indent/);
  throwsLine(() => parseYaml('p: "C:\\Windows"'), 1, /single quotes/);
  throwsLine(() => parseYaml("a: 1\na: 2"), 2, /duplicate key "a"/);
  throwsLine(() => parseYaml("a: 1\n---\nb: 2"), 2, /more than one YAML document/);
  throwsLine(() => parseYaml("a: {b: 1}"), 1, /flow maps/);
  throwsLine(() => parseYaml("a: !!str x"), 1, /tags/);
  throwsLine(() => parseYaml("a: |2\n  x"), 1, /block scalar header/);
});

// ---------------------------------------------------------------- values, escaping

test("sigma values: wildcards, escapes, windash and base64offset", () => {
  assert.deepEqual(sigmaPattern("a*b?c"), [{ t: "lit", v: "a" }, { t: "any" }, { t: "lit", v: "b" }, { t: "one" }, { t: "lit", v: "c" }]);
  assert.deepEqual(sigmaPattern(String.raw`50\*off\?`), [{ t: "lit", v: "50*off?" }], "\\* and \\? are literal");
  assert.deepEqual(sigmaPattern(String.raw`C:\Temp\\*`), [{ t: "lit", v: "C:\\Temp\\" }, { t: "any" }], "\\\\ is one backslash before a wildcard");
  assert.deepEqual(sigmaPattern("C:\\Windows\\"), [{ t: "lit", v: "C:\\Windows\\" }], "other backslashes are literal");
  assert.deepEqual(windash(" -enc "), [" -enc ", " /enc ", " \u2013enc ", " \u2014enc ", " \u2015enc "]);
  assert.deepEqual(windash("no dash-here"), ["no dash-here"], "only dashes at the start of a word");
  // reference values computed with Python's base64 using pySigma's offset algorithm
  assert.deepEqual(base64Offsets([...Buffer.from("http://")]), ["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"]);
  assert.deepEqual(base64Offsets([...Buffer.from("Invoke-", "utf16le")]), ["SQBuAHYAbwBrAGUALQ", "kAbgB2AG8AawBlAC0A", "JAG4AdgBvAGsAZQAtA"]);
  const r = parseSigma(rule("  sel:\n    CommandLine|base64offset|contains: 'http://'\n  b64:\n    CommandLine|base64: whoami\n  w:\n    CommandLine|wide|base64: ab\n  condition: sel or b64 or w"));
  const kql = convert(r, "defender").query;
  for (const v of ["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"]) assert.ok(kql.includes(`ProcessCommandLine contains "${v}"`), v);
  assert.ok(kql.includes('ProcessCommandLine in~ ("d2hvYW1p", "YQBiAA==")'), "base64, and wide = UTF-16LE before base64");
});

test("escaping per backend: quotes, backslashes and wildcards", () => {
  assert.equal(kqlString('say "hi"'), String.raw`"say \"hi\""`);
  assert.equal(kqlString(String.raw`C:\a "b"`), String.raw`@"C:\a ""b"""`, "verbatim string for backslashes, quotes doubled");
  assert.equal(kqlString("a\nb"), String.raw`"a\nb"`);
  assert.equal(splString(String.raw`C:\a "b"`), String.raw`"C:\\a \"b\""`);
  assert.equal(luceneEscape("a b:c/d*e(f)"), String.raw`a\ b\:c\/d\*e\(f\)`);
  assert.equal(luceneRegex("evil/[0-9]+"), String.raw`.*(evil\/[0-9]+).*`);
  assert.equal(luceneRegex("^start|end$"), "(start|end)");

  const text = rule(String.raw`  sel:
    CommandLine|contains: 'say "hi" C:\x'
    Image: 'C:\Users\\*\AppData\\?.exe'
    Description: '100\*'
  condition: sel`);
  const kql = q(text, "defender").query;
  assert.ok(kql.includes(String.raw`ProcessCommandLine contains @"say ""hi"" C:\x"`), kql);
  assert.ok(kql.includes(String.raw`FolderPath matches regex @"(?i)^C:\\Users\\.*\\AppData\\.\.exe$"`), kql);
  assert.ok(kql.includes('ProcessVersionInfoFileDescription =~ "100*"'), "escaped * is literal");
  assert.ok(parseSigma(text).warnings.some((w) => /"100\\\*" contains \\\* or \\\?/.test(w)), "escaped wildcards are pointed out");
  const spl = q(text, "splunk").query;
  assert.ok(spl.includes(String.raw`CommandLine="*say \"hi\" C:\\x*"`), spl);
  assert.match(spl, /\n\| where .*match\(coalesce\(Image, ""\), "\(\?i\)\^C:\\\\\\\\Users/, "? wildcard and literal * go to | where");
  assert.ok(spl.includes(String.raw`match(coalesce(Description, ""), "(?i)^100\\*$")`), spl);
  const es = q(text, "elastic").query;
  assert.ok(es.includes(String.raw`process.command_line:*say\ \"hi\"\ C\:\\x*`), es);
  assert.ok(es.includes(String.raw`process.executable:C\:\\Users\\*\\AppData\\?.exe`), es);
  assert.ok(es.includes(String.raw`process.pe.description:"100*"`), es);
});

// ---------------------------------------------------------------- modifiers

test("modifiers: contains, startswith, endswith and plain equality", () => {
  const text = rule("  sel:\n    CommandLine|contains: mid\n    Image|startswith: 'C:\\Temp\\'\n    ParentImage|endswith: '\\cmd.exe'\n    User: alice\n  condition: sel");
  assert.equal(
    q(text, "defender").query.split("\n").slice(2).join("\n"),
    String.raw`| where ProcessCommandLine contains "mid"
| where FolderPath startswith @"C:\Temp\"
| where InitiatingProcessFolderPath endswith @"\cmd.exe"
| where AccountName =~ "alice"`,
  );
  assert.equal(q(text, "splunk").query, String.raw`${SYSMON} EventCode=1 CommandLine="*mid*" AND Image="C:\\Temp\\*" AND ParentImage="*\\cmd.exe" AND User="alice"`);
  assert.equal(q(text, "elastic").query, String.raw`event.category:process AND event.type:start AND process.command_line:*mid* AND process.executable:C\:\\Temp\\* AND process.parent.executable:*\\cmd.exe AND user.name:"alice"`);
});

test("modifiers: all turns a value list into AND; plain lists are OR", () => {
  const text = rule("  sel:\n    CommandLine|contains|all:\n      - ' -nop '\n      - ' -w hidden '\n    Image|endswith:\n      - '\\a.exe'\n      - '\\b.exe'\n  condition: sel");
  const kql = q(text, "defender").query;
  assert.ok(kql.includes(`| where ProcessCommandLine contains " -nop "\n| where ProcessCommandLine contains " -w hidden "`), kql);
  assert.ok(kql.includes(String.raw`| where FolderPath endswith @"\a.exe" or FolderPath endswith @"\b.exe"`), kql);
  const spl = q(text, "splunk").query;
  assert.ok(spl.includes(`CommandLine="* -nop *" AND CommandLine="* -w hidden *" AND Image IN ("*\\\\a.exe", "*\\\\b.exe")`), spl);
});

test("modifiers: re with flags in every backend", () => {
  const text = rule("  sel:\n    CommandLine|re|i: 'https?://[0-9]{1,3}\\.'\n  condition: sel");
  assert.ok(q(text, "defender").query.endsWith(String.raw`| where ProcessCommandLine matches regex @"(?i)https?://[0-9]{1,3}\."`));
  assert.equal(q(text, "splunk").query, `${SYSMON} EventCode=1\n| where match(coalesce(CommandLine, ""), "(?i)https?://[0-9]{1,3}\\\\.")`);
  const es = q(text, "elastic");
  assert.ok(es.query.endsWith(String.raw`process.command_line:/.*(https?:\/\/[0-9]{1,3}\.).*/`), es.query);
  assert.ok(es.warnings.some((w) => /case-insensitive/.test(w)));
});

test("modifiers: cidr uses ipv4_is_in_range, cidrmatch and a CIDR term", () => {
  const text = rule("  sel:\n    Image|endswith: '\\curl.exe'\n  internal:\n    DestinationIp|cidr:\n      - '192.0.2.0/24'\n      - '2001:db8::/32'\n  condition: sel and not internal", { logsource: "  product: windows\n  category: network_connection" });
  assert.ok(q(text, "defender").query.endsWith(`| where not(ipv4_is_in_range(RemoteIP, "192.0.2.0/24") or ipv6_is_in_range(RemoteIP, "2001:db8::/32"))`));
  assert.equal(
    q(text, "splunk").query,
    `${SYSMON} EventCode=3 Image="*\\\\curl.exe"\n| where NOT (cidrmatch("192.0.2.0/24", coalesce(DestinationIp, "")) OR cidrmatch("2001:db8::/32", coalesce(DestinationIp, "")))`,
  );
  assert.equal(q(text, "elastic").query, String.raw`event.category:network AND process.executable:*\\curl.exe AND NOT (destination.ip:"192.0.2.0/24" OR destination.ip:"2001:db8::/32")`);
  assert.throws(() => parseSigma(rule("  sel:\n    DestinationIp|cidr: 192.0.2.999/24\n  condition: sel")), /not a CIDR range/);
});

test("null values, exists and numeric comparisons", () => {
  const text = rule("  sel:\n    ParentImage: null\n    CurrentDirectory|exists: true\n    ProcessId|gte: 4\n    ParentProcessId: 0\n  condition: sel");
  const kql = q(text, "defender").query;
  assert.ok(kql.includes("| where isempty(InitiatingProcessFolderPath)\n| where isnotempty(CurrentDirectory)\n| where ProcessId >= 4\n| where InitiatingProcessId == 0"), kql);
  assert.equal(q(text, "splunk").query, `${SYSMON} EventCode=1 NOT ParentImage=* AND CurrentDirectory=* AND ProcessId>=4 AND ParentProcessId=0`);
  assert.equal(q(text, "elastic").query, "event.category:process AND event.type:start AND NOT _exists_:process.parent.executable AND _exists_:process.working_directory AND process.pid:>=4 AND process.parent.pid:0");
});

test("keyword selections and an unmapped logsource", () => {
  const text = rule("  keywords:\n    - 'Accepted password'\n    - 'session opened'\n  condition: keywords", { logsource: "  product: linux\n  service: auth" });
  const [def, sen, spl, es] = convertAll(text);
  assert.equal(def.available, false);
  assert.ok(sen.query.includes('union *\n| where * has "Accepted password" or * has "session opened"'), sen.query);
  assert.ok(sen.warnings.some((w) => /union \*/.test(w)));
  assert.equal(spl.query, 'index=* ("Accepted password" OR "session opened")');
  assert.ok(spl.warnings.some((w) => /index=\*/.test(w)));
  assert.equal(es.query, '"Accepted password" OR "session opened"');
});

// ---------------------------------------------------------------- condition grammar

test("condition: precedence of not > and > or, and parentheses", () => {
  assert.deepEqual(parseCondition("a or b and not c"), {
    t: "or",
    items: [{ t: "sel", name: "a" }, { t: "and", items: [{ t: "sel", name: "b" }, { t: "not", item: { t: "sel", name: "c" } }] }],
  });
  assert.deepEqual(parseCondition("(a or b) and c"), { t: "and", items: [{ t: "or", items: [{ t: "sel", name: "a" }, { t: "sel", name: "b" }] }, { t: "sel", name: "c" }] });
  assert.deepEqual(parseCondition("1 of selection_* and not all of filter*"), {
    t: "and",
    items: [{ t: "of", q: "any", pattern: "selection_*" }, { t: "not", item: { t: "of", q: "all", pattern: "filter*" } }],
  });
  assert.throws(() => parseCondition("a and (b or c"), /missing \)/);
  assert.throws(() => parseCondition("a and"), /ended unexpectedly/);
  assert.throws(() => parseCondition("a | b"), /unexpected character "\|"/);
  assert.throws(() => parseCondition("2 of sel*"), /only "1 of" and "all of"/);
});

test("condition: 1 of / all of patterns and them, rendered in each backend", () => {
  assert.deepEqual(expandOf("sel_*", ["sel_a", "sel_b", "filter", "_hidden"]), ["sel_a", "sel_b"]);
  assert.deepEqual(expandOf("them", ["sel_a", "filter", "_hidden"]), ["sel_a", "filter"], "them skips _names");
  const text = rule("  selection_a:\n    Image|endswith: '\\a.exe'\n  selection_b:\n    CommandLine|contains: bee\n  filter_x:\n    User: svc\n  condition: 1 of selection_* and not 1 of filter_*");
  assert.ok(q(text, "defender").query.endsWith(String.raw`| where FolderPath endswith @"\a.exe" or ProcessCommandLine contains "bee"
| where not(AccountName =~ "svc")`));
  assert.equal(q(text, "splunk").query, String.raw`${SYSMON} EventCode=1 (Image="*\\a.exe" OR CommandLine="*bee*") AND NOT User="svc"`);
  assert.equal(q(text, "elastic").query, String.raw`event.category:process AND event.type:start AND (process.executable:*\\a.exe OR process.command_line:*bee*) AND NOT user.name:"svc"`);
  const all = q(rule("  sel1:\n    User: a\n  sel2:\n    CommandLine: b\n  condition: all of them"), "splunk").query;
  assert.equal(all, `${SYSMON} EventCode=1 User="a" AND CommandLine="b"`);
});

test("rule errors and warnings are explicit", () => {
  assert.throws(() => parseSigma(rule("  sel:\n    User: a\n  condition: sel and missing")), /unknown selection "missing"/);
  assert.throws(() => parseSigma(rule("  sel:\n    User: a\n  condition: 1 of nothing_*")), /matches no selection/);
  assert.throws(() => parseSigma(rule("  sel:\n    CommandLine|expand: '%x%'\n  condition: sel")), /modifier "expand" is not supported/);
  assert.throws(() => parseSigma(rule("  sel:\n    CommandLine|sounds_like: a\n  condition: sel")), /unknown modifier "sounds_like"/);
  assert.throws(() => parseSigma(rule("  sel:\n    CommandLine|contains|endswith: a\n  condition: sel")), /only one of contains/);
  assert.throws(() => parseSigma(rule("  sel:\n    CommandLine|base64offset: a\n  condition: sel")), /needs contains/);
  assert.throws(() => parseSigma(rule("  sel:\n    User: a\n  condition: sel | near other")), /unsupported aggregation/);
  assert.throws(() => parseSigma("title: x"), /missing detection/);
  assert.throws(() => parseSigma(""), /Paste a Sigma rule/);
  const r = parseSigma("title: t\ndetection:\n  sel:\n    User: a\n  unused:\n    User: b\n  condition: sel");
  assert.ok(r.warnings.some((w) => /"unused" is defined but not used/.test(w)));
  assert.ok(r.warnings.some((w) => /no id/.test(w)) && r.warnings.some((w) => /no level/.test(w)) && r.warnings.some((w) => /no logsource/.test(w)));
});

// ---------------------------------------------------------------- full rule per backend, mapping

const FULL = String.raw`title: Rundll32 Running Script Code
id: 11111111-2222-4333-8444-555555555555
status: test
level: medium
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: '\rundll32.exe'
  selection_cli:
    CommandLine|contains:
      - 'javascript:'
      - 'url.dll'
  filter:
    ParentImage: 'C:\Windows\explorer.exe'
  condition: all of selection_* and not filter
tags:
  - attack.defense_evasion
  - attack.t1218.011
`;

test("full rule: Defender XDR and Sentinel KQL", () => {
  const r = parseSigma(FULL);
  assert.deepEqual([r.title, r.level, r.techniques, r.tactics, r.warnings], ["Rundll32 Running Script Code", "medium", ["T1218.011"], ["defense_evasion"], []]);
  assert.equal(
    convert(r, "defender").query,
    String.raw`// Rundll32 Running Script Code (11111111-2222-4333-8444-555555555555)
DeviceProcessEvents
| where FolderPath endswith @"\rundll32.exe"
| where ProcessCommandLine contains "javascript:" or ProcessCommandLine contains "url.dll"
| where not(InitiatingProcessFolderPath =~ @"C:\Windows\explorer.exe")`,
  );
  const sen = convert(r, "sentinel");
  assert.equal(
    sen.query,
    String.raw`// Rundll32 Running Script Code (11111111-2222-4333-8444-555555555555)
SecurityEvent
| where EventID == 4688
| where NewProcessName endswith @"\rundll32.exe"
| where CommandLine contains "javascript:" or CommandLine contains "url.dll"
| where not(ParentProcessName =~ @"C:\Windows\explorer.exe")`,
  );
  assert.deepEqual(sen.warnings, []);
});

test("full rule: Splunk SPL and Elastic Lucene", () => {
  const r = parseSigma(FULL);
  assert.equal(convert(r, "splunk").query, String.raw`${SYSMON} EventCode=1 Image="*\\rundll32.exe" AND CommandLine IN ("*javascript:*", "*url.dll*") AND NOT ParentImage="C:\\Windows\\explorer.exe"`);
  assert.equal(
    convert(r, "elastic").query,
    String.raw`event.category:process AND event.type:start AND process.executable:*\\rundll32.exe AND process.command_line:(*javascript\:* OR *url.dll*) AND NOT process.parent.executable:"C:\\Windows\\explorer.exe"`,
  );
});

test("field mapping: unmapped fields pass through with a warning; Splunk renames EventID", () => {
  const text = rule("  sel:\n    Hashes|contains: 'SHA256=AB'\n    TerminalSessionId: 1\n  condition: sel");
  const def = q(text, "defender");
  assert.ok(def.query.includes(`Hashes contains "SHA256=AB"`) && def.query.includes("TerminalSessionId == 1"));
  assert.ok(def.warnings.some((w) => /Hashes has no equivalent/.test(w)));
  assert.ok(def.warnings.some((w) => /TerminalSessionId is not in the DeviceProcessEvents mapping/.test(w)));
  const es = q(text, "elastic");
  assert.ok(es.query.includes("winlog.event_data.TerminalSessionId:1"), es.query);
  const sec = rule("  sel:\n    EventID: 4720\n  condition: sel", { logsource: "  product: windows\n  service: security" });
  assert.equal(q(sec, "splunk").query, 'index=wineventlog source="WinEventLog:Security" EventCode=4720');
  assert.ok(q(sec, "sentinel").query.endsWith("SecurityEvent\n| where EventID == 4720"));
  assert.equal(q(sec, "defender").available, false);
  assert.ok(mappingRows().some((m) => m.field === "Image" && m.defender === "FolderPath" && m.sentinel === "NewProcessName" && m.elastic === "process.executable"));
});

test("aggregation: count() by group with timeframe", () => {
  const text = rule("  sel:\n    EventID: 4625\n  timeframe: 5m\n  condition: sel | count(TargetUserName) by IpAddress > 10", { logsource: "  product: windows\n  service: security" });
  const r = parseSigma(text);
  assert.deepEqual(r.aggregation, { field: "TargetUserName", groupBy: "IpAddress", op: ">", value: 10 });
  assert.ok(convert(r, "sentinel").query.endsWith("| where EventID == 4625\n| summarize hits = dcount(TargetUserName) by bin(TimeGenerated, 5m), IpAddress\n| where hits > 10"));
  assert.equal(convert(r, "splunk").query, 'index=wineventlog source="WinEventLog:Security" EventCode=4625\n| bin _time span=5m\n| stats dc(TargetUserName) AS hits by _time IpAddress\n| where hits > 10');
  const es = convert(r, "elastic");
  assert.ok(es.warnings.some((w) => /threshold rule grouped by source.ip/.test(w)), es.warnings.join("\n"));
});

test("bundled samples parse cleanly and convert for every backend that has a table", () => {
  for (const [name, text] of Object.entries(SAMPLES)) {
    const r = parseSigma(text);
    assert.deepEqual(r.warnings, [], name);
    assert.ok(r.techniques.length && r.title && r.level, name);
    const results = convertAll(r);
    for (const x of results.filter((x) => x.available)) assert.ok(x.query.length > 40, `${name} ${x.backend}`);
    assert.ok(!/\b(10|172|192\.168)\.\d+\.\d+\.\d+\b/.test(text), `${name}: samples use documentation addresses only`);
  }
  assert.equal(convert(SAMPLES.lsass, "sentinel").available, false, "no Sentinel table for Sysmon process access");
  assert.ok(convert(SAMPLES.lsass, "defender").query.includes('GrantedAccess in~ ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff")'));
  assert.ok(convert(SAMPLES.powershell, "splunk").query.includes('" /enc "'.replace(/"/g, "").trim()), "windash variants present");
  assert.ok(convert(SAMPLES.certutil, "splunk").query.includes('\n| where match(coalesce(CommandLine, ""), "(?i)https?://")'));
});
