import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";

import { ALERTS } from "../assets/js/lib/shiftsim.js";
import { ALERT_LOGS, logsFor } from "../assets/js/lib/shiftsim-logs.js";
import { extractIPv4s, isSafeSampleIp } from "../assets/js/lib/training.js";

const SPL_PATH = new URL("../assets/js/lib/spl.js", import.meta.url);
const hasSpl = existsSync(SPL_PATH);

const ev = (id) => ALERT_LOGS[id].events;
const where = (id, pred) => ev(id).filter(pred);

test("shift logs: every alert has a log set and vice versa", () => {
  const ids = ALERTS.map((a) => a.id).sort();
  assert.deepEqual(Object.keys(ALERT_LOGS).sort(), ids);
  for (const id of ids) assert.equal(logsFor(id), ALERT_LOGS[id]);
  assert.equal(logsFor("nope"), null);
});

test("shift logs: shape, counts, hints, queries and highlights", () => {
  for (const [id, l] of Object.entries(ALERT_LOGS)) {
    assert.ok(l.events.length >= 25 && l.events.length <= 120, `${id}: ${l.events.length} events`);
    assert.equal(l.hints.length, 3, `${id} hints`);
    for (const h of l.hints) assert.ok(typeof h === "string" && h.length > 20, `${id} hint text`);
    assert.ok(l.queries.length >= 2 && l.queries.length <= 4, `${id} queries`);
    for (const qq of l.queries) assert.ok(qq.label && /^index=/.test(qq.q), `${id} query ${qq.label}`);
    assert.ok(l.highlight.length >= 2 && l.highlight.length <= 6, `${id} highlight`);
    const raws = l.events.map((e) => e._raw.toLowerCase()).join("\n");
    for (const h of l.highlight) assert.ok(raws.includes(h.toLowerCase()), `${id}: highlight "${h}" appears in a raw event`);
    const lo = Date.parse("2026-12-28T00:00:00Z"), hi = Date.parse("2026-12-31T00:00:00Z");
    let prev = Infinity;
    for (const e of l.events) {
      for (const k of ["_time", "index", "sourcetype", "host", "_raw"]) assert.ok(typeof e[k] === "string" && e[k], `${id}: ${k}`);
      assert.match(e._time, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, `${id}: _time format`);
      const t = Date.parse(e._time);
      assert.ok(t >= lo && t < hi, `${id}: ${e._time} near 2026-12-29`);
      assert.ok(t <= prev, `${id}: events newest first`);
      prev = t;
      for (const [k, v] of Object.entries(e)) assert.ok(typeof v === "string" || typeof v === "number", `${id}: ${k} type`);
    }
  }
});

test("shift logs: only documentation/private IPs, .example domains and no brand names", () => {
  const text = JSON.stringify(ALERT_LOGS).replace(/eicar\.com/gi, "eicar.test-file");
  for (const ip of extractIPv4s(text)) assert.ok(isSafeSampleIp(ip), ip);
  assert.doesNotMatch(text, /\.(com|net|org|io|co|ru|cn|info|biz|xyz|top|us|uk|de|gov|edu)\b(?!\\)/i, "real-looking TLD");
  for (const m of text.matchAll(/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?=[/"'\s:)>,?]|$)/gi)) {
    const host = m[0].toLowerCase();
    if (!/[a-z]{2,}\.[a-z]{2,}/.test(host)) continue;
    const tld = host.split(".").pop();
    // Filenames and user names (first.last) are fine; anything that looks like a domain must be .example.
    if (/^(exe|dll|bin|aspx|docm|docx|xlsx|txt|png|jpg|css|js|pkg|example|test-file)$/.test(tld)) continue;
    if (/^[a-z]\.[a-z]+$/.test(host)) continue;
    assert.fail(`unexpected domain-like token ${host}`);
  }
  assert.doesNotMatch(text, /microsoft|google|okta|azure|office ?365|outlook|amazon|aws|splunk|crowdstrike|sentinel|cloudflare|dropbox|chrome|firefox|slack|zoom|github/i);
});

test("shift logs: brute-svc has 60 failures then one success from the attacker IP", () => {
  const fails = where("brute-svc", (e) => e.EventCode === 4625 && e.user === "svc-backup");
  assert.equal(fails.length, 60);
  assert.ok(fails.every((e) => e.src_ip === "198.51.100.23" && e.host === "FS-02" && e.LogonType === 3));
  const ok = where("brute-svc", (e) => e.EventCode === 4624 && e.user === "svc-backup" && e.src_ip === "198.51.100.23");
  assert.equal(ok.length, 1);
  assert.equal(ok[0]._time, "2026-12-29T01:52:44Z");
  assert.ok(fails.every((e) => e._time < ok[0]._time), "all failures come before the success");
});

test("shift logs: phishing reached 23 recipients, two clicked, s.duarte submitted", () => {
  const mail = where("phish-payroll", (e) => e.index === "mail" && e.sender === "payroll@corp-hr-portal.example");
  assert.equal(new Set(mail.map((e) => e.recipient)).size, 23);
  assert.ok(mail.some((e) => e.recipient === "m.farouk@corp.example"));
  const clicks = where("phish-payroll", (e) => e.index === "proxy" && String(e.url).includes("corp-hr-portal.example"));
  assert.deepEqual([...new Set(clicks.map((e) => e.user))].sort(), ["r.iyer", "s.duarte"]);
  assert.deepEqual(clicks.filter((e) => e.http_method === "POST").map((e) => e.user), ["s.duarte"]);
});

test("shift logs: spray-imap tried 40 accounts and only j.mendes succeeded", () => {
  const spray = where("spray-imap", (e) => e.index === "idp" && e.src_ip === "198.51.100.88");
  assert.equal(new Set(spray.map((e) => e.user)).size, 40);
  const perUser = {};
  for (const e of spray) perUser[e.user] = (perUser[e.user] || 0) + 1;
  assert.ok(Object.values(perUser).every((n) => n <= 2), "one or two attempts per account");
  assert.deepEqual(spray.filter((e) => e.result === "success").map((e) => e.user), ["j.mendes@corp.example"]);
  for (let i = 0; i < 10; i++) assert.ok(spray.some((e) => e._time === `2026-12-29T02:${10 + i}:0${i}Z`), `evidence line ${i}`);
});

test("shift logs: other signal facts match the alerts", () => {
  const mfa = where("mfa-fatigue", (e) => e.event_type === "mfa_push" && e.user === "n.chowdhury@corp.example");
  assert.equal(mfa.filter((e) => e.result === "denied").length, 14);
  assert.deepEqual(mfa.filter((e) => e.result === "approved").map((e) => e._time), ["2026-12-29T02:13:09Z"]);

  const tv = where("travel-vpn", (e) => e.index === "idp" && e.user === "k.alsayed@corp.example");
  assert.deepEqual(tv.map((e) => e.src_ip).sort(), ["10.8.1.24", "198.51.100.200"]);
  assert.ok(tv.every((e) => e.device === "CORP-LT-0388"));

  const beacon = where("beacon-cdn", (e) => e.dest === "cdn-update.example" && e.index === "proxy");
  assert.ok(beacon.length >= 30 && beacon.every((e) => e.src_ip === "10.20.14.37" && e.bytes_out === 312));

  const ex = where("exfil-leaver", (e) => e.user === "p.vance" && e.dest === "upload.mega-share.example" && e.index === "proxy");
  assert.equal(ex.reduce((a, e) => a + e.bytes_out, 0), 4213880512);
  assert.equal(ex.reduce((a, e) => a + e.requests, 0), 312);
  assert.equal(where("exfil-leaver", (e) => e.index === "dlp").reduce((a, e) => a + e.file_count, 0), 1180);

  const ws = where("webshell-iis", (e) => e.index === "edr" && e.parent_process === "w3wp.exe").map((e) => e.CommandLine).join(" ");
  for (const s of ["whoami", "net user /domain", "certutil"]) assert.ok(ws.includes(s), s);

  const ps = where("macro-ps", (e) => e.sourcetype === "edr:process" && e.process === "powershell.exe" && e.parent_process === "WINWORD.EXE");
  assert.equal(ps.length, 1);
  assert.match(ps[0].CommandLine, /-EncodedCommand [A-Za-z0-9+/=]+$/);
  assert.ok(where("macro-ps", (e) => e.url === "http://203.0.113.9/update.bin" && e.bytes_in === 412288).length === 1);

  assert.ok(where("da-change", (e) => e.EventCode === 4728 && e.user === "t.mwangi" && e.src_user === "a.karimi" && e._time === "2026-12-29T09:31:05Z").length === 1);
  assert.ok(where("scanner-approved", (e) => e.change_id === "CHG-5120").length === 1);
  assert.ok(where("rare-updater", (e) => e.host_count === 386).length === 1);
  assert.ok(where("dns-vendor", (e) => e.record_type === "TXT").every((e) => e.query.endsWith(".t.telemetry.edrvendor.example")));
  assert.ok(where("eicar-test", (e) => e.signature === "EICAR-Test-File" && e.action === "quarantined" && e.host === "SEC-LT-0007").length === 1);
});

test("shift logs: every suggested query runs and returns results", { skip: hasSpl ? false : "spl.js not present yet" }, async () => {
  const { runQuery } = await import(SPL_PATH.href);
  for (const [id, l] of Object.entries(ALERT_LOGS)) {
    for (const { label, q } of l.queries) {
      const res = runQuery(l.events, q);
      assert.notEqual(res.kind, "error", `${id} / ${label}: ${res.message}`);
      const n = res.kind === "table" ? res.rows.length : res.events.length;
      assert.ok(n > 0, `${id} / ${label}: no results`);
    }
  }
});
