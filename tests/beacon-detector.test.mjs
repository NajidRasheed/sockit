import assert from "node:assert/strict";
import { test } from "node:test";

import {
  analyzeBeacons, baseDomain, fmtDuration, hostOf, intervalStats, isAllowed, parseAllowlist, parseLog, parsePlainLine,
  parseTime, resultsCsv, reportText, scoreSeries, splitCsv,
} from "../assets/js/lib/c2timing.js";

const T0 = Date.UTC(2026, 11, 20, 8, 0, 0);
function rng(seed) {
  let s = seed >>> 0;
  return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 4294967296);
}
/** Event times (ms) from a gap function returning seconds. */
const series = (n, gap, start = T0) => {
  const out = [];
  let t = start;
  for (let i = 0; i < n; i++) { out.push(t); t += gap(i) * 1000; }
  return out;
};
const iso = (ms) => new Date(ms).toISOString();
const csvOf = (rows) => ["timestamp,src_ip,dst_host,dst_port,bytes_out"].concat(rows.map((r) => r.join(","))).join("\n");

test("beacon: a perfect 60 s beacon scores near 100", () => {
  const r = scoreSeries(series(120, () => 60), Array(120).fill(512));
  assert.ok(r.score >= 95, `score ${r.score}`);
  assert.equal(Math.round(r.stats.median), 60);
  assert.equal(r.stats.mad, 0);
  assert.equal(r.stats.jitter, 0);
});

test("beacon: 60 s ±20% jitter still scores high and the jitter is estimated", () => {
  const r0 = rng(42);
  const r = scoreSeries(series(150, () => 60 * (0.8 + 0.4 * r0())));
  assert.ok(r.score >= 80, `score ${r.score}`);
  assert.ok(Math.abs(r.stats.dominant - 60) < 6, `dominant ${r.stats.dominant}`);
  assert.ok(r.stats.jitter > 0.12 && r.stats.jitter < 0.28, `jitter ${r.stats.jitter}`);
});

test("beacon: random human-like traffic scores low", () => {
  const r0 = rng(7);
  const poisson = scoreSeries(series(150, () => -Math.log(1 - r0()) * 120));
  assert.ok(poisson.score < 40, `poisson ${poisson.score}`);
  const bursty = scoreSeries(series(150, () => (r0() < 0.8 ? 1 + r0() * 20 : 300 + r0() * 3000)), Array.from({ length: 150 }, () => Math.round(200 + r0() * 90000)));
  assert.ok(bursty.score < 40, `bursty ${bursty.score}`);
});

test("beacon: gaps (missed check-ins) barely hurt thanks to median-based scoring", () => {
  const r0 = rng(3);
  const r = scoreSeries(series(200, (i) => (i % 25 === 24 ? 120 : 60 * (0.95 + 0.1 * r0()))));
  assert.ok(r.score >= 85, `score ${r.score}`);
  assert.ok(r.stats.harmonicShare > r.stats.dominantShare, "doubled intervals are recognised as multiples");
});

test("beacon: intervalStats basics (Bowley skew, MAD, CV)", () => {
  const st = intervalStats([10, 20, 30, 40, 50]);
  assert.equal(st.median, 30);
  assert.equal(st.mad, 10);
  assert.equal(st.bowley, 0);
  assert.ok(Math.abs(st.cv - Math.sqrt(200) / 30) < 1e-9);
  const skewed = intervalStats([1, 1, 1, 2, 50, 60, 70]);
  assert.ok(skewed.bowley !== 0);
});

test("beacon: pairs with too few check-ins or too short a span are skipped", () => {
  const rows = series(5, () => 60).map((t) => [iso(t), "10.0.0.5", "few.example", 443, 100]);
  const res = analyzeBeacons(csvOf(rows));
  assert.equal(res.results.length, 0);
  assert.equal(res.tooFew, 1);
  const shortSpan = series(20, () => 10).map((t) => [iso(t), "10.0.0.5", "short.example", 443, 100]);
  assert.equal(analyzeBeacons(csvOf(shortSpan)).results.length, 0, "190 s span is under the 10 min default");
  assert.equal(analyzeBeacons(csvOf(shortSpan), { minSpan: 0 }).results.length, 1);
  assert.equal(analyzeBeacons(csvOf(rows), { minEvents: 5, minSpan: 0 }).results.length, 1);
});

test("beacon: end-to-end CSV ranks the beacon first among noise, with ATT&CK T1071.001", () => {
  const r0 = rng(11);
  const rows = series(200, () => 60 * (0.9 + 0.2 * r0())).map((t) => [iso(t), "10.0.5.23", "cdn-update.example", 443, 400 + Math.round(r0() * 20)]);
  for (let i = 0; i < 300; i++) rows.push([iso(T0 + r0() * 12000e3), "10.0.5.11", "news-portal.example", 443, Math.round(r0() * 50000)]);
  rows.sort((a, b) => a[0].localeCompare(b[0]));
  const res = analyzeBeacons(csvOf(rows));
  assert.equal(res.format, "CSV with header");
  assert.equal(res.results[0].dst, "cdn-update.example");
  assert.equal(res.results[0].severity, "high");
  assert.ok(res.results[1].score < 50, `noise scored ${res.results[1].score}`);
  assert.equal(res.findings[0].attack, "T1071.001");
  assert.match(res.findings[0].title, /every ~(59|60|61) s/);
  assert.match(resultsCsv(res).split("\n")[0], /^score,verdict,src,dst,port/);
  assert.match(reportText(res), /cdn-update\.example:443/);
});

test("beacon: allowlist by domain suffix, exact IP and CIDR", () => {
  const list = parseAllowlist("*.vendor.example, 192.0.2.123\n10.1.0.0/16");
  assert.ok(isAllowed("updates.vendor.example", list));
  assert.ok(isAllowed("vendor.example", list));
  assert.ok(!isAllowed("evilvendor.example", list), "suffix match needs a dot boundary");
  assert.ok(isAllowed("192.0.2.123", list));
  assert.ok(isAllowed("10.1.200.3", list));
  assert.ok(!isAllowed("10.2.0.1", list));
  const rows = series(30, () => 60).map((t) => [iso(t), "10.0.0.5", "updates.vendor.example", 443, 100]);
  const res = analyzeBeacons(csvOf(rows), { allowlist: "vendor.example" });
  assert.equal(res.results.length, 0);
  assert.equal(res.allowlisted, 30);
});

test("beacon: parses Zeek conn.log, http.log and dns.log", () => {
  const conn = [
    "#separator \\x09", "#path\tconn",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes",
    "1766217600.123456\tCa1\t10.0.7.14\t50000\t203.0.113.77\t443\ttcp\tssl\t0.5\t220\t1100",
    "1766217900.5\tCa2\t10.0.7.14\t50001\t203.0.113.77\t443\ttcp\tssl\t0.5\t-\t1100",
  ].join("\n");
  const c = parseLog(conn);
  assert.equal(c.format, "Zeek conn.log");
  assert.deepEqual([c.records[0].ts, c.records[0].src, c.records[0].dst, c.records[0].port, c.records[0].bytes], [1766217600123, "10.0.7.14", "203.0.113.77", 443, 220]);
  assert.equal(c.records[1].bytes, null, "'-' is unset");
  const http = parseLog("#separator \\x09\n#path\thttp\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tmethod\thost\turi\tuser_agent\tresponse_body_len\n1766217600\tC1\t10.0.5.23\t50000\t198.51.100.5\t80\tGET\tcdn-update.example\t/a\tcurl/8\t42");
  assert.equal(http.records[0].dst, "cdn-update.example");
  assert.equal(http.records[0].kind, "http");
  assert.equal(http.records[0].bytes, 42);
  const dns = parseLog("#separator \\x09\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\n1766217600\tC1\t10.0.9.31\t5353\t10.0.0.53\t53\tudp\tab12.t.data-sync.example\tTXT");
  assert.equal(dns.records[0].kind, "dns");
  assert.equal(dns.records[0].name, "ab12.t.data-sync.example");
});

test("beacon: DNS beacons group by parent domain and flag unique subdomains", () => {
  const lines = series(60, () => 30).map((t, i) => JSON.stringify({ "@timestamp": iso(t), source: { ip: "10.0.9.31" }, destination: { ip: "10.0.0.53", port: 53 }, dns: { question: { name: `x${i}q.t.data-sync.example` } } }));
  const res = analyzeBeacons(lines.join("\n"));
  assert.equal(res.format, "JSON");
  assert.equal(res.results.length, 1);
  assert.equal(res.results[0].dst, "data-sync.example");
  assert.equal(res.results[0].port, 53);
  assert.equal(res.results[0].uniqueNames, 60);
  assert.ok(res.findings.some((f) => f.attack === "T1071.004"));
  assert.ok(res.findings.some((f) => f.attack === "T1572"));
  assert.equal(baseDomain("a.b.example.co.uk"), "example.co.uk");
  assert.equal(baseDomain("203.0.113.5"), "203.0.113.5");
});

test("beacon: parses ECS JSON arrays, Squid access.log and plain lines", () => {
  const ecs = parseLog(JSON.stringify([{ "@timestamp": "2026-12-20T08:00:00Z", source: { ip: "10.0.0.5" }, destination: { ip: "203.0.113.9", port: 8443 }, url: { domain: "api.northwind-trading.example" }, source_bytes: 10 }]));
  assert.equal(ecs.records[0].dst, "api.northwind-trading.example");
  assert.equal(ecs.records[0].port, 8443);
  assert.equal(ecs.records[0].ts, Date.UTC(2026, 11, 20, 8));
  const squid = parseLog([
    "1766217600.123    245 10.0.5.23 TCP_MISS/200 1543 GET http://cdn-update.example/api/sync - HIER_DIRECT/203.0.113.20 text/html",
    "1766217660.456     88 10.0.5.23 TCP_TUNNEL/200 4210 CONNECT cdn-update.example:443 - HIER_DIRECT/203.0.113.20 -",
  ].join("\n"));
  assert.equal(squid.format, "Squid access.log");
  assert.deepEqual(squid.records.map((r) => [r.ts, r.src, r.dst, r.port, r.bytes]), [[1766217600123, "10.0.5.23", "cdn-update.example", 80, 1543], [1766217660456, "10.0.5.23", "cdn-update.example", 443, 4210]]);
  const fw = parsePlainLine("Dec 20 08:00:01 fw01 kernel: ACCEPT IN=eth0 SRC=10.0.5.23 DST=203.0.113.77 PROTO=TCP SPT=50432 DPT=443");
  assert.equal(fw.src, "10.0.5.23");
  assert.equal(fw.dst, "203.0.113.77");
  assert.equal(fw.port, 443);
  const iso8601 = parsePlainLine("2026-12-20T08:00:00Z allow 10.0.5.23 -> cdn-update.example:443");
  assert.deepEqual([iso8601.ts, iso8601.src, iso8601.dst, iso8601.port], [Date.UTC(2026, 11, 20, 8), "10.0.5.23", "cdn-update.example", 443]);
  const dnsmasq = parsePlainLine("Dec 20 08:00:01 dnsmasq[811]: query[TXT] ab12.t.data-sync.example from 10.0.9.31");
  assert.deepEqual([dnsmasq.src, dnsmasq.dst, dnsmasq.kind], ["10.0.9.31", "ab12.t.data-sync.example", "dns"]);
  assert.equal(parsePlainLine("no timestamp 10.0.0.1 10.0.0.2"), null);
});

test("beacon: helpers (time, host, CSV split, durations)", () => {
  assert.equal(parseTime("1766217600"), 1766217600000);
  assert.equal(parseTime("1766217600123"), 1766217600123);
  assert.equal(parseTime("20/Dec/2026:08:00:00 +0000"), Date.UTC(2026, 11, 20, 8));
  assert.equal(parseTime("nonsense"), null);
  assert.deepEqual(hostOf("https://User@Cdn-Update.example:8443/x?y"), { host: "cdn-update.example", port: 8443 });
  assert.deepEqual(hostOf("http://cdn.example/a"), { host: "cdn.example", port: 80 });
  assert.deepEqual(splitCsv('a,"b, c","d ""e"""'), ["a", "b, c", 'd "e"']);
  assert.equal(fmtDuration(60), "60 s");
  assert.equal(fmtDuration(300), "5 min");
  assert.equal(fmtDuration(5400), "90 min");
  assert.equal(fmtDuration(9000), "2.5 h");
  assert.equal(fmtDuration(0.25), "0.25 s");
});

test("beacon: bursts of requests within a second count as one check-in", () => {
  const rows = [];
  for (const t of series(40, () => 120)) for (let k = 0; k < 3; k++) rows.push([iso(t + k * 200), "10.0.0.8", "burst.example", 443, 300]);
  const res = analyzeBeacons(csvOf(rows));
  assert.equal(res.results[0].connections, 120);
  assert.equal(res.results[0].checkins, 40);
  assert.equal(Math.round(res.results[0].stats.median), 120);
  assert.ok(res.results[0].score >= 90);
});

test("beacon: large input stays fast", () => {
  const r0 = rng(5);
  const rows = [];
  for (let i = 0; i < 50000; i++) rows.push([iso(T0 + Math.floor(r0() * 86400e3)), `10.0.${i % 7}.${i % 50}`, `site${i % 40}.example`, 443, Math.round(r0() * 1000)]);
  const start = Date.now();
  const res = analyzeBeacons(csvOf(rows));
  assert.equal(res.parsed, 50000);
  assert.ok(Date.now() - start < 5000, `took ${Date.now() - start} ms`);
});
