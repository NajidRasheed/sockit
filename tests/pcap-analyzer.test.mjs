import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { analyzePcap, conversationsCsv, detectFormat, formatIPv6, ja3String, parseClientHello, parseDns, summaryJson } from "../assets/js/lib/pcap.js";
import { buildSampleCapture, concat, dnsQuery, dnsResponse, ethernet, ipv4, ipv6, TCP, tcp, tcpSession, tlsClientHello, udp, writePcap, writePcapng } from "../assets/js/lib/pcap-sample.js";

const T0 = Date.UTC(2026, 11, 20, 9, 0, 0) / 1000;
const dnsPkt = (ts, name = "portal.northwind-trading.example", opts = {}) => ({
  ts,
  data: ethernet(ipv4({ src: "10.0.0.5", dst: "10.0.0.2", proto: 17, payload: udp({ sport: 53000, dport: 53, payload: dnsQuery({ id: 7, name, ...opts }) }) }), opts.eth),
});
const dnsResp = (ts, name, answers, rcode = 0) => ({
  ts,
  data: ethernet(ipv4({ src: "10.0.0.2", dst: "10.0.0.5", proto: 17, payload: udp({ sport: 53, dport: 53000, payload: dnsResponse({ id: 7, name, answers, rcode }) }) })),
});
const md5hex = (s) => createHash("md5").update(s).digest("hex");

test("pcap: detects all four classic magics and pcapng", () => {
  const p = writePcap([dnsPkt(T0)]);
  assert.deepEqual(detectFormat(p), { format: "pcap", le: true, nano: false });
  assert.deepEqual(detectFormat(writePcap([dnsPkt(T0)], { bigEndian: true })), { format: "pcap", le: false, nano: false });
  assert.deepEqual(detectFormat(writePcap([dnsPkt(T0)], { nano: true })), { format: "pcap", le: true, nano: true });
  assert.deepEqual(detectFormat(writePcap([dnsPkt(T0)], { bigEndian: true, nano: true })), { format: "pcap", le: false, nano: true });
  assert.equal(detectFormat(writePcapng([dnsPkt(T0)])).format, "pcapng");
  assert.equal(detectFormat(new TextEncoder().encode("hello world")), null);
  assert.throws(() => analyzePcap(new TextEncoder().encode("not a capture")), /Not a pcap/);
});

test("pcap: little-endian Ethernet/IPv4/UDP DNS with compressed answers", () => {
  const r = analyzePcap(
    writePcap([
      dnsPkt(T0 + 1, "www.acmebank.example"),
      dnsResp(T0 + 1.01, "www.acmebank.example", [
        { type: "CNAME", value: "edge.acmebank.example" },
        { type: "A", value: "192.0.2.80" },
      ]),
    ]),
  );
  assert.equal(r.packets, 2);
  assert.equal(r.start, "2026-12-20T09:00:01.000Z");
  assert.equal(r.end, "2026-12-20T09:00:01.010Z");
  assert.equal(r.dns.queries, 1);
  assert.equal(r.dns.responses, 1);
  const n = r.dns.names.find((d) => d.name === "www.acmebank.example");
  assert.ok(n);
  assert.equal(n.types, "A");
  assert.deepEqual(n.answers, ["CNAME edge.acmebank.example", "A 192.0.2.80"]);
  assert.equal(r.conversations.length, 1);
  assert.equal(r.conversations[0].a, "10.0.0.5:53000");
  assert.equal(r.conversations[0].app, "DNS");
  assert.ok(r.protocols.some((p) => p.name === "DNS" && p.packets === 2));
});

test("pcap: parseDns follows compression pointers and rejects loops", () => {
  const msg = dnsResponse({ id: 9, name: "a.b.example", answers: [{ type: "AAAA", value: "2001:db8::5" }], rcode: 0 });
  const m = parseDns(msg);
  assert.equal(m.qr, true);
  assert.equal(m.questions[0].name, "a.b.example");
  assert.equal(m.answers[0].name, "a.b.example");
  assert.equal(m.answers[0].value, "2001:db8::5");
  // pointer that points at itself
  const bad = concat(new Uint8Array([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1]));
  assert.equal(parseDns(bad), null);
});

test("pcap: big-endian file with nanosecond timestamps", () => {
  const ts = T0 + 0.123456789;
  const r = analyzePcap(writePcap([dnsPkt(ts), dnsPkt(ts + 2.5)], { bigEndian: true, nano: true }));
  assert.match(r.format, /big-endian, nanosecond/);
  assert.equal(r.packets, 2);
  assert.equal(r.start, "2026-12-20T09:00:00.123Z");
  assert.ok(Math.abs(r.duration - 2.5) < 1e-6);
  assert.equal(r.dns.queries, 2);
});

test("pcapng: SHB/IDB/EPB with if_tsresol, simple packets, skipped blocks, big-endian", () => {
  const pk = [dnsPkt(T0 + 0.5), dnsPkt(T0 + 1.75)];
  const a = analyzePcap(writePcapng(pk));
  assert.equal(a.packets, 2);
  assert.equal(a.start, "2026-12-20T09:00:00.500Z");
  const ns = analyzePcap(writePcapng(pk, { tsresol: 9 }));
  assert.match(ns.format, /nanosecond/);
  assert.equal(ns.end, "2026-12-20T09:00:01.750Z");
  const be = analyzePcap(writePcapng(pk, { bigEndian: true }));
  assert.equal(be.packets, 2);
  assert.equal(be.dns.queries, 2);
  const spb = analyzePcap(writePcapng(pk, { simple: true }));
  assert.equal(spb.packets, 2);
  assert.equal(spb.dns.queries, 2);
});

test("pcap: link types — VLAN, raw IP, SLL, SLL2, NULL", () => {
  const ip = ipv4({ src: "10.0.0.5", dst: "10.0.0.2", proto: 17, payload: udp({ sport: 53001, dport: 53, payload: dnsQuery({ name: "x.example" }) }) });
  const vlan = analyzePcap(writePcap([{ ts: T0, data: ethernet(ip, { vlan: 20 }) }]));
  assert.equal(vlan.vlanTagged, 1);
  assert.equal(vlan.dns.queries, 1);
  const raw = analyzePcap(writePcap([{ ts: T0, data: ip }], { linktype: 101 }));
  assert.equal(raw.dns.queries, 1);
  const sll = concat(new Uint8Array([0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0x08, 0x00]), ip);
  assert.equal(analyzePcap(writePcap([{ ts: T0, data: sll }], { linktype: 113 })).dns.queries, 1);
  const sll2 = concat(new Uint8Array([0x08, 0x00, 0, 0, 0, 0, 0, 2, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0]), ip);
  assert.equal(analyzePcap(writePcap([{ ts: T0, data: sll2 }], { linktype: 276 })).dns.queries, 1);
  const nul = concat(new Uint8Array([2, 0, 0, 0]), ip);
  assert.equal(analyzePcap(writePcap([{ ts: T0, data: nul }], { linktype: 0 })).dns.queries, 1);
  const odd = analyzePcap(writePcap([{ ts: T0, data: ip }], { linktype: 147 }));
  assert.ok(odd.warnings.some((w) => /link type/.test(w)));
});

test("pcap: IPv6 with a hop-by-hop extension header, and IPv4 fragments", () => {
  const dns = udp({ sport: 5000, dport: 53, payload: dnsQuery({ name: "v6.example", qtype: 28 }) });
  const hbh = concat(new Uint8Array([17, 0, 5, 2, 0, 0, 1, 0]), dns); // next header UDP, 8 bytes
  const r = analyzePcap(writePcap([{ ts: T0, data: ethernet(ipv6({ src: "2001:db8::10", dst: "2001:db8::53", proto: 0, payload: hbh }), { ethertype: 0x86dd }) }]));
  assert.equal(r.dns.queries, 1);
  assert.equal(r.dns.names[0].types, "AAAA");
  assert.equal(r.endpoints[0].kind, "documentation");
  assert.equal(formatIPv6(new Uint8Array([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])), "fe80::1");

  const big = new Uint8Array(40);
  const f1 = ethernet(ipv4({ src: "10.0.0.5", dst: "10.0.0.9", proto: 17, mf: true, payload: udp({ sport: 4000, dport: 9999, payload: big }) }));
  const f2 = ethernet(ipv4({ src: "10.0.0.5", dst: "10.0.0.9", proto: 17, fragOffset: 6, payload: new Uint8Array(16) }));
  const fr = analyzePcap(writePcap([{ ts: T0, data: f1 }, { ts: T0 + 0.001, data: f2 }]));
  assert.equal(fr.fragments, 2);
  assert.equal(fr.packets, 2);
});

test("pcap: HTTP request/response, executable download and tool user-agent", () => {
  const out = [];
  const exe = concat("MZ", new Uint8Array(100));
  tcpSession(out, {
    t: T0,
    client: "10.0.0.5",
    server: "203.0.113.50",
    sport: 50000,
    dport: 80,
    request: "GET /drop/invoice.exe?x=1 HTTP/1.1\r\nHost: files.example\r\nUser-Agent: curl/8.5.0\r\n\r\n",
    response: concat("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n", exe),
  });
  const r = analyzePcap(writePcap(out));
  assert.equal(r.http.requests.length, 1);
  const q = r.http.requests[0];
  assert.equal(q.method, "GET");
  assert.equal(q.host, "files.example");
  assert.equal(q.uri, "/drop/invoice.exe?x=1");
  assert.equal(q.url, "http://files.example/drop/invoice.exe?x=1");
  assert.equal(q.ua, "curl/8.5.0");
  assert.equal(q.status, 200);
  assert.equal(q.mz, true);
  assert.ok(r.findings.some((f) => f.attack === "T1105" && f.severity === "high"));
  assert.ok(r.findings.some((f) => /user-agent/.test(f.title) && f.attack === "T1071.001"));
  assert.deepEqual(r.iocs.urls, ["http://files.example/drop/invoice.exe?x=1"]);
  assert.ok(r.iocs.ips.includes("203.0.113.50"));
  assert.ok(r.iocs.domains.includes("files.example"));
});

test("pcap: TLS ClientHello — SNI, version, JA3 with GREASE removed, split over two segments", () => {
  const rec = tlsClientHello({ sni: "cdn-sync.example", grease: true });
  const ch = parseClientHello(rec);
  assert.equal(ch.sni, "cdn-sync.example");
  assert.deepEqual(ch.alpn, ["h2", "http/1.1"]);
  const ja3 = ja3String(ch);
  assert.equal(ja3, "771,4865-4866-49195-49199-156,0-10-11-16,29-23-24,0");

  const out = [];
  tcpSession(out, { t: T0, client: "10.0.0.5", server: "198.51.100.77", sport: 50001, dport: 443, segments: [["c", rec.subarray(0, 40)], ["c", rec.subarray(40)]] });
  const r = analyzePcap(writePcap(out));
  assert.equal(r.tls.total, 1);
  const h = r.tls.hellos[0];
  assert.equal(h.sni, "cdn-sync.example");
  assert.equal(h.version, "TLS 1.2");
  assert.equal(h.ja3, ja3);
  assert.equal(h.ja3Hash, md5hex(ja3));
});

test("pcap: TLS to a public IP without SNI and SNI on an odd port are flagged", () => {
  const out = [];
  tcpSession(out, { t: T0, client: "10.0.0.5", server: "203.0.113.200", sport: 50002, dport: 443, segments: [["c", tlsClientHello()]] });
  tcpSession(out, { t: T0 + 5, client: "10.0.0.5", server: "203.0.113.201", sport: 50003, dport: 4444, segments: [["c", tlsClientHello({ sni: "update-check.example" })]] });
  const r = analyzePcap(writePcap(out));
  assert.ok(r.findings.some((f) => /no SNI/.test(f.title) && f.attack === "T1573.002"));
  assert.ok(r.findings.some((f) => /update-check\.example:4444/.test(f.title) && f.attack === "T1571"));
});

test("pcap: clear-text credentials — FTP, HTTP Basic, SMTP AUTH LOGIN/PLAIN, IMAP, POP3", () => {
  const out = [];
  const S = (t, dport, segments) => tcpSession(out, { t, client: "10.0.0.5", server: "10.0.0.25", sport: 40000 + dport, dport, segments });
  S(T0, 21, [["c", "USER alice\r\n"], ["c", "PASS s3cret\r\n"]]);
  S(T0 + 1, 25, [["c", "EHLO pc\r\n"], ["c", "AUTH LOGIN\r\n"], ["c", `${btoa("bob")}\r\n`], ["c", `${btoa("hunter2")}\r\n`]]);
  S(T0 + 2, 587, [["c", `AUTH PLAIN ${btoa("\0carol\0pa55")}\r\n`]]);
  S(T0 + 3, 143, [["c", 'a1 LOGIN dave "my pass"\r\n']]);
  S(T0 + 4, 110, [["c", "USER erin\r\nPASS letmein\r\n"]]);
  S(T0 + 5, 80, [["c", `GET / HTTP/1.1\r\nHost: printer.example\r\nAuthorization: Basic ${btoa("admin:Printer#123")}\r\n\r\n`]]);
  const r = analyzePcap(writePcap(out));
  const got = r.credentials.map((c) => `${c.proto}:${c.user}:${c.password}`).sort();
  assert.deepEqual(got, ["FTP:alice:s3cret", "HTTP Basic:admin:Printer#123", "IMAP:dave:my pass", "POP3:erin:letmein", "SMTP:bob:hunter2", "SMTP:carol:pa55"]);
  assert.ok(r.findings.some((f) => /clear-text credential/.test(f.title) && f.severity === "high"));
  const json = JSON.stringify(summaryJson(r));
  assert.ok(!json.includes("hunter2") && !json.includes("Printer#123"));
  assert.ok(json.includes('"h***"'));
});

test("pcap: beacon detection flags regular check-ins but not irregular ones", () => {
  const out = [];
  const jit = [0.3, -0.4, 0.8, -0.2, 0.5, -0.9, 0.1, 0.6, -0.3, 0.2];
  jit.forEach((j, i) => out.push({ ts: T0 + i * 60 + j, data: ethernet(ipv4({ src: "10.0.0.5", dst: "198.51.100.77", proto: 6, payload: tcp({ sport: 51000 + i, dport: 443, flags: TCP.SYN }) })) }));
  const gaps = [3, 70, 12, 200, 5, 41, 150, 9, 90];
  let t = T0;
  out.push({ ts: t, data: ethernet(ipv4({ src: "10.0.0.5", dst: "192.0.2.10", proto: 6, payload: tcp({ sport: 52000, dport: 443, flags: TCP.SYN }) })) });
  gaps.forEach((g, i) => {
    t += g;
    out.push({ ts: t, data: ethernet(ipv4({ src: "10.0.0.5", dst: "192.0.2.10", proto: 6, payload: tcp({ sport: 52001 + i, dport: 443, flags: TCP.SYN }) })) });
  });
  out.sort((a, b) => a.ts - b.ts);
  const r = analyzePcap(writePcap(out));
  const reg = r.beacons.find((b) => b.dst === "198.51.100.77");
  const irr = r.beacons.find((b) => b.dst === "192.0.2.10");
  assert.equal(reg.starts, 10);
  assert.ok(reg.regular && reg.jitter < 5 && Math.abs(reg.mean - 60) < 1);
  assert.equal(irr.regular, false);
  const beaconFindings = r.findings.filter((f) => /beacon/.test(f.title));
  assert.equal(beaconFindings.length, 1);
  assert.match(beaconFindings[0].title, /198\.51\.100\.77:443/);
});

test("pcap: port scan from one source is flagged", () => {
  const out = [];
  for (let p = 1; p <= 30; p++) {
    out.push({ ts: T0 + p * 0.01, data: ethernet(ipv4({ src: "10.0.0.66", dst: "10.0.0.15", proto: 6, payload: tcp({ sport: 61000, dport: p, flags: TCP.SYN }) })) });
    out.push({ ts: T0 + p * 0.01 + 0.001, data: ethernet(ipv4({ src: "10.0.0.15", dst: "10.0.0.66", proto: 6, payload: tcp({ sport: p, dport: 61000, flags: TCP.RST | TCP.ACK }) })) });
  }
  const r = analyzePcap(writePcap(out));
  assert.equal(r.scans.length, 1);
  assert.equal(r.scans[0].maxPorts, 30);
  assert.ok(r.findings.some((f) => f.attack === "T1046" && /10\.0\.0\.66/.test(f.title)));
});

test("pcap: truncated file stops cleanly with a warning; CSV export has every conversation", () => {
  const full = writePcap([dnsPkt(T0), dnsPkt(T0 + 1, "other.example")]);
  const r = analyzePcap(full.subarray(0, full.length - 10));
  assert.equal(r.packets, 1);
  assert.ok(r.warnings.some((w) => /mid-packet/.test(w)));
  const csv = conversationsCsv(analyzePcap(full)).split("\n");
  assert.equal(csv.length, 2);
  assert.match(csv[1], /"UDP","10\.0\.0\.5:53000","10\.0\.0\.2:53"/);
});

test("pcap: the built-in sample shows every scenario", () => {
  const r = analyzePcap(buildSampleCapture());
  const titles = r.findings.map((f) => f.title).join("\n");
  assert.match(titles, /invoice\.exe/);
  assert.match(titles, /198\.51\.100\.77:443/);
  assert.match(titles, /DNS tunnelling/);
  assert.match(titles, /clear-text credential/);
  assert.match(titles, /Port scan/);
  assert.ok(r.tls.hellos.some((h) => h.sni === "cdn-sync.example" && h.count === 12));
  assert.ok(r.credentials.some((c) => c.proto === "FTP" && c.user === "jdoyle"));
  for (const f of r.findings) if (f.attack) for (const id of f.attack.split(/,\s*/)) assert.match(id, /^T\d{4}(\.\d{3})?$/);
  // every IP in the sample is fictional (documentation or private ranges)
  for (const e of r.endpoints) assert.ok(["documentation", "private", "link-local", "multicast"].includes(e.kind), e.ip);
  for (const d of r.iocs.domains) assert.match(d, /\.example$/);
});
