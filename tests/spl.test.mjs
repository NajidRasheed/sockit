// SPL-subset search engine used by the shift simulator's log search pane.
import assert from "node:assert/strict";
import { test } from "node:test";

import { SPL_COMMANDS, SPL_HELP, fieldSummary, histogram, runQuery } from "../assets/js/lib/spl.js";

// ---- fixture: 20 fictional events (documentation/private IPs, *.example domains) ----
const T = (m, s = 0) => `2026-12-29T02:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}Z`;
const WIN = { index: "wineventlog", sourcetype: "WinEventLog:Security" };
const FW = { index: "network", sourcetype: "pan:traffic", host: "FW-01" };
const PX = { index: "proxy", sourcetype: "squid", host: "PROXY-1" };
const AH = "a.haddad@corp.example", JO = "j.okafor@corp.example";
const failed = (m, user, ip, host) => ({
  _time: T(m), ...WIN, host, EventCode: 4625, user, src_ip: ip, action: "failure",
  _raw: `EventCode=4625 An account failed to log on. Account Name: ${user} Source Network Address: ${ip} Failure Reason: Unknown user name or bad password.`,
});
const fw = (m, src, dest, port, action, bytes) => ({
  _time: T(m), ...FW, src_ip: src, dest_ip: dest, dest_port: port, action, bytes,
  _raw: `TRAFFIC,${action},${src},${dest},${port},${bytes}`,
});
const px = (m, user, url, status, bytes) => ({
  _time: T(m), ...PX, user, url, status, bytes, _raw: `10.1.2.3 ${user} "GET ${url} HTTP/1.1" ${status} ${bytes}`,
});
const EVENTS = [
  ...[0, 1, 2, 3, 4, 5].map((m) => failed(m, AH, "203.0.113.50", "WS-014")),
  failed(6, JO, "198.51.100.7", "WS-022"),
  { _time: T(7), ...WIN, host: "WS-014", EventCode: 4624, user: AH, src_ip: "203.0.113.50", action: "success",
    _raw: `EventCode=4624 An account was successfully logged on. Account Name: ${AH} Source Network Address: 203.0.113.50 Logon Type: 10` },
  { _time: T(20), ...WIN, host: "WS-022", EventCode: 4624, user: JO, src_ip: "10.1.2.3", action: "success",
    _raw: `EventCode=4624 An account was successfully logged on. Account Name: ${JO} Source Network Address: 10.1.2.3 Logon Type: 2` },
  { _time: T(8), ...WIN, host: "WS-014", EventCode: 4688, user: AH, process: "powershell.exe",
    _raw: `EventCode=4688 A new process has been created. New Process Name: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe Process Command Line: powershell -nop -w hidden -enc SQBFAFgA Creator: ${AH}` },
  fw(9, "10.1.2.3", "203.0.113.80", 443, "allowed", "5200"),
  fw(10, "10.1.2.3", "203.0.113.80", 443, "allowed", "4800"),
  fw(11, "10.1.2.3", "203.0.113.80", 443, "allowed", "5100"),
  fw(12, "10.1.2.9", "198.51.100.200", 445, "blocked", "0"),
  fw(13, "10.1.2.9", "198.51.100.201", 445, "blocked", "0"),
  fw(30, "10.1.2.4", "192.0.2.10", 53, "allowed", "120"),
  px(14, AH, "http://login.secure-verify.example/owa", 200, 3400),
  px(15, AH, "http://login.secure-verify.example/owa/auth?next=inbox", 302, 512),
  px(16, JO, "https://intranet.corp.example/", 200, 9000),
  px(40, "m.lindqvist@corp.example", "https://updates.vendor.example/pkg", 200, 150000),
];

const q = (query) => runQuery(EVENTS, query);
const count = (query) => {
  const r = q(query);
  assert.equal(r.kind, "events", `${query}: ${r.message ?? r.kind}`);
  return r.events.length;
};
const table = (query) => {
  const r = q(query);
  assert.equal(r.kind, "table", `${query}: ${r.message ?? r.kind}`);
  return r;
};
const errorOf = (query) => {
  const r = q(query);
  assert.equal(r.kind, "error", `${query} should fail`);
  return r.message;
};

test("spl: empty query and * return every event, newest first", () => {
  for (const query of ["", "*", "   ", "search *"]) assert.equal(count(query), 20);
  const r = q("");
  assert.equal(r.events[0]._time, T(40));
  assert.equal(r.events.at(-1)._time, T(0));
  assert.ok(Array.isArray(r.fields) && r.fields.length > 0);
  assert.equal(runQuery(null, null).kind, "events");
});

test("spl: bare words, phrases, wildcards and escaped quotes match _raw case-insensitively", () => {
  assert.equal(count("failed"), 7);
  assert.equal(count("FAILED"), 7);
  assert.equal(count("fail*"), 7);
  assert.equal(count("account failed"), 7);
  assert.equal(count('"Logon Type: 10"'), 1);
  assert.equal(count('"\\"GET http://login"'), 2);
  assert.equal(count('"C:\\Windows\\System32"'), 1);
  assert.equal(count("nosuchthing"), 0);
});

test("spl: field=value is case-insensitive in name and value, with wildcards", () => {
  assert.equal(count("EventCode=4625"), 7);
  assert.equal(count("eventcode=4625"), 7);
  assert.equal(count("USER=A.HADDAD@CORP.EXAMPLE"), 10);
  assert.equal(count("user=a.haddad*"), 10);
  assert.equal(count("user=*"), 14);
  assert.equal(count("user!=a.haddad@corp.example"), 4);
  assert.equal(count('url="http://login.secure-verify.example/owa"'), 1);
  assert.equal(count('url="*next=inbox"'), 1, "= inside a quoted value");
  assert.equal(count("src_ip=10.1.2.*"), 7);
});

test("spl: numeric comparisons work on numbers and numeric strings only", () => {
  assert.equal(count("bytes>1000"), 6);
  assert.equal(count("bytes>=5100"), 4);
  assert.equal(count("dest_port<100"), 1);
  assert.equal(count("bytes<=0"), 2);
  assert.equal(count("user>5"), 0);
});

test("spl: OR, NOT, AND and parentheses", () => {
  assert.equal(count(`(user=j.okafor* OR user=m.lindqvist*)`), 4);
  assert.equal(count("user=j.okafor* OR user=m.lindqvist*"), 4);
  assert.equal(count("NOT index=wineventlog"), 10);
  assert.equal(count("index=network NOT action=allowed"), 2);
  assert.equal(count("index=network AND action=blocked"), 2);
  assert.equal(count("index=proxy (status=302 OR bytes>100000)"), 2);
  assert.equal(count("NOT (index=network OR index=proxy)"), 10);
  assert.equal(count("(EventCode=4625 OR EventCode=4624) NOT (user=j.okafor*)"), 7);
});

test("spl: stats count by, sorted ascending by group", () => {
  const r = table("index=wineventlog | stats count by EventCode");
  assert.deepEqual(r.columns, ["EventCode", "count"]);
  assert.deepEqual(r.rows, [[4624, 2], [4625, 7], [4688, 1]]);
  // rows missing a by-field are skipped
  assert.deepEqual(table("| stats count by user").rows, [[AH, 10], [JO, 3], ["m.lindqvist@corp.example", 1]]);
  assert.deepEqual(table("nosuchthing | stats count").rows, [[0]]);
  assert.equal(table("| stats count by index, action").rows.length, 4);
});

test("spl: stats aggregations, aliases and default column names", () => {
  const r = table("index=wineventlog EventCode=4625 | stats count, dc(src_ip) as sources, values(host) by user");
  assert.deepEqual(r.columns, ["user", "count", "sources", "values(host)"]);
  assert.deepEqual(r.rows, [[AH, 6, 1, "WS-014"], [JO, 1, 1, "WS-022"]]);
  const n = table("index=network | stats sum(bytes) as total, avg(bytes), min(bytes), max(bytes) by src_ip");
  assert.deepEqual(n.columns, ["src_ip", "total", "avg(bytes)", "min(bytes)", "max(bytes)"]);
  assert.deepEqual(n.rows[0], ["10.1.2.3", 15100, 5033.33, "4800", "5200"]);
  const e = table("index=proxy | stats earliest(url) as first, latest(url) as last, count(status) by user");
  assert.deepEqual(e.rows[0], [AH, "http://login.secure-verify.example/owa", "http://login.secure-verify.example/owa/auth?next=inbox", 2]);
  assert.deepEqual(table("| stats distinct_count(host)").rows, [[4]]);
  assert.deepEqual(table("| stats values(action)").rows, [["allowed, blocked, failure, success"]]);
});

test("spl: commands chain on tables (stats | where | sort | rename)", () => {
  assert.deepEqual(table("| stats count by user | where count > 2 | sort -count").rows, [[AH, 10], [JO, 3]]);
  const r = table("index=proxy | stats count by user | rename count as hits, user as account | sort -hits | head 1");
  assert.deepEqual(r.columns, ["account", "hits"]);
  assert.deepEqual(r.rows, [[AH, 2]]);
  assert.deepEqual(table("| STATS count BY host | SEARCH host=WS* | Sort host").rows, [["WS-014", 8], ["WS-022", 2]]);
});

test("spl: top and rare", () => {
  const r = table("| top src_ip");
  assert.deepEqual(r.columns, ["src_ip", "count", "percent"]);
  assert.deepEqual(r.rows, [
    ["203.0.113.50", 7, 46.67], ["10.1.2.3", 4, 26.67], ["10.1.2.9", 2, 13.33], ["10.1.2.4", 1, 6.67], ["198.51.100.7", 1, 6.67],
  ]);
  assert.equal(table("| top limit=2 src_ip").rows.length, 2);
  assert.deepEqual(table("| rare limit=1 src_ip").rows, [["10.1.2.4", 1, 6.67]]);
  const b = table("index=wineventlog | top limit=1 user by host");
  assert.deepEqual(b.columns, ["host", "user", "count", "percent"]);
  assert.deepEqual(b.rows, [["WS-014", AH, 8, 100], ["WS-022", JO, 2, 100]]);
});

test("spl: sort (numeric-aware, multi-key, limit, stable, missing last), head and tail", () => {
  const top2 = q("index=network | sort -bytes | head 2").events.map((e) => e.bytes);
  assert.deepEqual(top2, ["5200", "5100"]);
  assert.deepEqual(table("index=network | sort dest_port, -bytes | table src_ip dest_port bytes").rows, [
    ["10.1.2.4", 53, "120"], ["10.1.2.3", 443, "5200"], ["10.1.2.3", 443, "5100"], ["10.1.2.3", 443, "4800"],
    ["10.1.2.9", 445, "0"], ["10.1.2.9", 445, "0"],
  ]);
  assert.equal(q("| sort 1 dest_port").events[0].dest_port, 53);
  assert.equal(q("| sort - bytes").events[0].bytes, 150000);
  assert.equal(q("| sort bytes").events.at(-1).bytes, undefined, "missing values sort last");
  assert.equal(count("| head"), 10);
  assert.equal(count("| head 3"), 3);
  assert.deepEqual(q("| tail 3").events.map((e) => e._time), [T(2), T(1), T(0)]);
});

test("spl: table / fields pick columns (case-insensitive, wildcards), missing cells are empty", () => {
  const r = table("index=proxy | table _time user url");
  assert.deepEqual(r.columns, ["_time", "user", "url"]);
  assert.equal(r.rows.length, 4);
  assert.deepEqual(r.rows[0], [T(40), "m.lindqvist@corp.example", "https://updates.vendor.example/pkg"]);
  assert.deepEqual(table("index=proxy | table USER | head 1").rows, [["m.lindqvist@corp.example"]]);
  assert.deepEqual(table("index=network | fields host, user | head 1").rows, [["FW-01", ""]]);
  assert.deepEqual(table("index=network | table dest_*").columns, ["dest_ip", "dest_port"]);
});

test("spl: dedup, where and rename on events", () => {
  assert.deepEqual(q("| dedup user").events.map((e) => e.user), ["m.lindqvist@corp.example", JO, AH]);
  assert.equal(count("| dedup host action"), 6);
  assert.equal(count("index=network | where bytes > 1000"), 3);
  assert.equal(count('index=network | where action="blocked"'), 2);
  assert.equal(count("index=network | where action != \"allowed\""), 2);
  assert.equal(count('| where like(url, "%secure-verify%")'), 2);
  assert.equal(count("index=network | where src_ip == src_ip"), 6, "unquoted word names a field");
  const r = q("index=proxy | rename user as account");
  assert.equal(r.events[0].account, "m.lindqvist@corp.example");
  assert.equal(r.events[0].user, undefined);
  assert.equal(EVENTS.at(-1).user, "m.lindqvist@corp.example", "original events are not mutated");
});

test("spl: timechart buckets, by-splits and default span", () => {
  const r = table("index=wineventlog | timechart span=5m count");
  assert.deepEqual(r.columns, ["_time", "count"]);
  assert.deepEqual(r.rows, [[T(0), 5], [T(5), 4], [T(10), 0], [T(15), 0], [T(20), 1]]);
  const b = table("| timechart span=10m count by index");
  assert.deepEqual(b.columns, ["_time", "network", "proxy", "wineventlog"]);
  assert.deepEqual(b.rows, [[T(0), 1, 0, 9], [T(10), 4, 3, 0], [T(20), 0, 0, 1], [T(30), 1, 0, 0], [T(40), 0, 1, 0]]);
  const d = table("| timechart count");
  assert.equal(d.rows.length, 9, "40 minutes of data -> 5-minute default span");
  assert.ok(d.rows.length <= 30);
  assert.equal(d.rows.reduce((a, row) => a + row[1], 0), 20);
  assert.equal(table("| timechart span=1h count").rows.length, 1);
});

test("spl: friendly error messages, never throws", () => {
  assert.equal(errorOf("| stat count"),
    'Unknown command "stat". Supported: search, stats, top, rare, sort, head, tail, table, fields, dedup, where, rename, timechart.');
  assert.match(errorOf('user="a.haddad'), /Unbalanced quote/);
  assert.match(errorOf("(user=a OR user=b"), /Unbalanced parentheses/);
  assert.match(errorOf("user=a)"), /Unbalanced parentheses/);
  assert.equal(errorOf("user= failed"), 'Missing value after "user="');
  assert.match(errorOf("bytes>lots"), /needs a number/);
  assert.match(errorOf("OR user=a"), /OR/);
  assert.match(errorOf("user=a NOT"), /NOT/);
  assert.match(errorOf("| stats foo(x)"), /Unknown function "foo"/);
  assert.match(errorOf("| stats avg"), /needs a field/);
  assert.match(errorOf("| stats count by"), /"by" needs a field/);
  assert.match(errorOf("| head lots"), /whole number/);
  assert.match(errorOf("user=* |"), /Empty command/);
  assert.match(errorOf("| where count"), /comparison/);
  assert.match(errorOf("| rename user"), /old as new/);
  assert.match(errorOf("| fields - user"), /isn't supported/);
  assert.match(errorOf("| timechart span=5x count"), /span/);
  assert.match(errorOf("| top"), /needs a field/);
});

test("spl: fieldSummary pins host/sourcetype/index, then count desc and name", () => {
  const f = fieldSummary(EVENTS);
  assert.deepEqual(f.slice(0, 3).map((s) => s.field), ["host", "sourcetype", "index"]);
  assert.ok(!f.some((s) => s.field === "_raw" || s.field === "_time"));
  const rest = f.slice(3);
  for (let i = 1; i < rest.length; i++) {
    const [a, b] = [rest[i - 1], rest[i]];
    assert.ok(a.count > b.count || (a.count === b.count && a.field.localeCompare(b.field) < 0), `${a.field} before ${b.field}`);
  }
  const host = f[0];
  assert.equal(host.count, 20);
  assert.equal(host.distinct, 4);
  assert.deepEqual(host.top[0], { value: "WS-014", count: 8 });
  assert.ok(f.every((s) => s.top.length <= 5));
  assert.equal(fieldSummary(EVENTS, 4).length, 4);
  assert.deepEqual(fieldSummary([]), []);
});

test("spl: histogram buckets events over _time", () => {
  const h = histogram(EVENTS, 4);
  assert.equal(h.start, Date.parse(T(0)));
  assert.equal(h.end, Date.parse(T(40)));
  assert.equal(h.span, 600000);
  assert.deepEqual(h.counts, [10, 7, 1, 2]);
  assert.equal(histogram(EVENTS).counts.length, 24);
  const empty = histogram([]);
  assert.equal(empty.counts.length, 24);
  assert.ok(empty.counts.every((c) => c === 0));
  const one = histogram([EVENTS[0]], 10);
  assert.equal(one.counts.reduce((a, b) => a + b, 0), 1);
  assert.ok(one.span > 0);
});

test("spl: exported command list and help examples all run", () => {
  assert.equal(SPL_COMMANDS.length, 13);
  assert.ok(SPL_HELP.length >= 8);
  for (const { q: query, does } of SPL_HELP) {
    assert.ok(typeof does === "string" && does.length > 0);
    assert.notEqual(q(query).kind, "error", `${query}: ${q(query).message}`);
  }
});
