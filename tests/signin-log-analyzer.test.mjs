import assert from "node:assert/strict";
import { test } from "node:test";

import {
  analyzeSigninLog, detectFormat, haversineKm, isMfaFail, isPwFail, mapColumns, parseSigninLog, parseTime, rowsToCsv, SAMPLES, toolAgent,
} from "../assets/js/lib/signins.js";

const ids = (r) => r.findings.map((f) => f.id);
const find = (r, id) => r.findings.find((f) => f.id === id);

test("signins: timestamps in the common export formats", () => {
  assert.equal(parseTime("2026-12-20T10:00:05Z"), Date.UTC(2026, 11, 20, 10, 0, 5));
  assert.equal(parseTime("2026-12-20T10:00:05.1234567Z"), Date.UTC(2026, 11, 20, 10, 0, 5, 123), "7-digit Windows fraction");
  assert.equal(parseTime("2026-12-20 12:00:00+02:00"), Date.UTC(2026, 11, 20, 10), "offset applied");
  assert.equal(parseTime("12/20/2026 1:05:00 PM"), Date.UTC(2026, 11, 20, 13, 5));
  assert.equal(parseTime("20/12/2026 13:05"), Date.UTC(2026, 11, 20, 13, 5), "day-first when day > 12");
  assert.equal(parseTime("Dec 20 07:10:02", 2026), Date.UTC(2026, 11, 20, 7, 10, 2), "syslog with given year");
  assert.equal(parseTime("not a time"), null);
});

test("signins: header matching is case-insensitive and prefers the UPN over the display name", () => {
  const c = mapColumns(["Date (UTC)", "User", "Username", "User ID", "IP address", "IP address (seen by resource)", "Status", "Sign-in error code", "User agent", "Client app"]);
  assert.equal(c.user, 2);
  assert.equal(c.ip, 4);
  assert.equal(c.ua, 8);
  assert.equal(c.code, 7);
  assert.equal(c.status, 6);
  assert.equal(c.time, 0);
  const g = mapColumns(["TIMESTAMP", "Login_Name", "Src_IP", "Outcome"]);
  assert.ok(g.time === 0 && g.ip === 2 && g.status === 3);
});

test("signins: format detection", () => {
  assert.equal(detectFormat(SAMPLES.entra()), "csv");
  assert.equal(detectFormat(SAMPLES.windows()), "windows-xml");
  assert.equal(detectFormat(SAMPLES.linux()), "linux-auth");
  assert.equal(detectFormat('{"value":[]}'), "json");
  assert.equal(detectFormat("  "), "empty");
});

test("signins: Entra CSV sample finds spray, MFA fatigue, correct password, legacy auth and BAV2ROPC", () => {
  const r = analyzeSigninLog(SAMPLES.entra(), { year: 2026 });
  assert.equal(r.format, "entra-csv");
  assert.equal(r.counts.rows, 22);
  const spray = find(r, "spray");
  assert.ok(spray && spray.severity === "high" && spray.attack === "T1110.003");
  assert.match(spray.title, /203\.0\.113\.45/);
  const mfa = find(r, "mfa-fatigue");
  assert.ok(mfa && /then success/.test(mfa.title) && mfa.attack === "T1621");
  assert.ok(find(r, "pw-correct"), "53003 from the spraying IP means the password was right");
  assert.ok(find(r, "legacy-attempts"));
  assert.ok(r.findings.some((f) => f.id === "tool-ua" && /BAV2ROPC/.test(f.title)));
  assert.ok(find(r, "country-change"), "j.doe London then Brazil within the hour");
  const row = r.rows.find((x) => x.code === "500121");
  assert.equal(row.country, "BR");
  assert.equal(row.city, "Sao Paulo");
  assert.ok(isMfaFail(row) && !isPwFail(row));
});

test("signins: Windows XML sample finds brute force then success, RDP from outside and username guessing", () => {
  const r = analyzeSigninLog(SAMPLES.windows(), { year: 2026 });
  assert.equal(r.format, "windows-xml");
  const b = find(r, "brute-success");
  assert.ok(b && b.severity === "high");
  assert.match(b.title, /administrator/);
  assert.ok(find(r, "win-remote-10"));
  assert.ok(find(r, "win-nouser"));
  assert.ok(find(r, "win-locked"));
  const internal = r.rows.find((x) => x.user === "svc-backup");
  assert.equal(internal.logonType, 3);
  assert.ok(!r.findings.some((f) => f.evidence.includes(internal)), "internal service logon is not flagged");
  const sub = r.rows.find((x) => x.user === "admin");
  assert.equal(sub.code, "0xc0000064");
  assert.match(sub.reason, /No such user/);
});

test("signins: Linux auth.log sample: invalid-user lines are not double counted; root brute force then success", () => {
  const r = analyzeSigninLog(SAMPLES.linux(), { year: 2026 });
  assert.equal(r.format, "linux-auth");
  // 7 invalid users (Invalid + Failed pair counted once) + 12 + 3 (message repeated) root failures
  assert.equal(r.counts.failure, 22);
  assert.ok(find(r, "brute-success"));
  assert.ok(find(r, "ssh-root"));
  assert.ok(find(r, "ssh-invalid"));
  assert.ok(find(r, "spray"), "one IP, seven usernames, one try each");
  assert.ok(!r.findings.some((f) => f.evidence.some((e) => e.ip === "10.0.0.12")), "the deploy key logins stay clean");
});

test("signins: Graph signIns JSON with coordinates gives impossible travel", () => {
  const ev = (time, ip, city, country, lat, lon, code = 0) => ({
    createdDateTime: time, userPrincipalName: "A.Rahman@northwind-trading.example", appDisplayName: "OfficeHome", ipAddress: ip,
    clientAppUsed: "Browser", status: { errorCode: code, failureReason: code ? "Other." : null },
    location: { city, countryOrRegion: country, geoCoordinates: { latitude: lat, longitude: lon } },
  });
  const events = [
    ev("2026-12-20T09:00:00Z", "192.0.2.10", "London", "GB", 51.5072, -0.1276),
    ev("2026-12-20T10:30:00Z", "198.51.100.50", "Sydney", "AU", -33.8688, 151.2093),
  ];
  const json = JSON.stringify({ value: events });
  const r = analyzeSigninLog(json);
  assert.equal(r.format, "entra-json");
  assert.equal(r.rows[0].user, "a.rahman@northwind-trading.example", "lower-cased");
  const f = find(r, "impossible-travel");
  assert.ok(f && f.severity === "high" && f.attack === "T1078");
  assert.match(f.detail, /km\/h/);
  const km = haversineKm(51.5072, -0.1276, -33.8688, 151.2093);
  assert.ok(km > 16900 && km < 17100, `London–Sydney ≈ 17,000 km, got ${km}`);
  // NDJSON works too
  assert.equal(parseSigninLog(events.map((e) => JSON.stringify(e)).join("\n")).rows.length, 2);
});

test("signins: generic CSV with time,user,ip,result; quiet data gives no findings", () => {
  const csv = ["time,user,ip,result", "2026-12-20 09:00,alice,192.0.2.5,success", "2026-12-20 09:05,bob,192.0.2.6,failed", "2026-12-20 09:06,bob,192.0.2.6,success"].join("\n");
  const r = analyzeSigninLog(csv);
  assert.equal(r.format, "csv");
  assert.equal(r.rows.length, 3);
  assert.equal(r.rows[1].result, "failure");
  assert.deepEqual(ids(r), []);
  assert.equal(r.users.find((u) => u.user === "bob").failures, 1);
});

test("signins: success after failures from the same IP is flagged even without brute-force volume", () => {
  const lines = ["time,user,ip,result"];
  ["p.novak", "s.iyer", "t.berg", "h.sato"].forEach((u, i) => lines.push(`2026-12-20T09:0${i}:00Z,${u},203.0.113.7,failure`));
  lines.push("2026-12-20T09:06:00Z,t.berg,203.0.113.7,success");
  const r = analyzeSigninLog(lines.join("\n"));
  const f = find(r, "success-after-fail");
  assert.ok(f, ids(r).join());
  assert.equal(f.attack, "T1078");
  assert.equal(f.evidence.length, 5);
});

test("signins: Windows CSV export with only a Message column is read from the message text", () => {
  const msg = "An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tS-1-0-0\n\tAccount Name:\t\t-\n\nLogon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tS-1-0-0\n\tAccount Name:\t\tbackup\n\nFailure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n\tStatus:\t\t\t0xC000006D\n\tSub Status:\t\t0xC000006A\n\nNetwork Information:\n\tWorkstation Name:\t-\n\tSource Network Address:\t203.0.113.80\n\tSource Port:\t\t0";
  const csv = `#TYPE System.Diagnostics.Eventing.Reader.EventLogRecord\n"Message","Id","TimeCreated"\n"${msg}","4625","12/20/2026 8:00:00 AM"`;
  const r = parseSigninLog(csv);
  assert.equal(r.format, "windows-csv");
  assert.equal(r.rows.length, 1);
  const row = r.rows[0];
  assert.equal(row.user, "backup");
  assert.equal(row.ip, "203.0.113.80");
  assert.equal(row.logonType, 3);
  assert.equal(row.code, "0xc000006a");
  assert.equal(row.time, "2026-12-20T08:00:00Z");
});

test("signins: tool user agents, CSV export escapes formulas", () => {
  assert.equal(toolAgent("python-requests/2.32.3").name, "Python HTTP library");
  assert.equal(toolAgent("Go-http-client/1.1").name, "Go-http-client");
  assert.equal(toolAgent("Mozilla/5.0 (Windows NT 10.0)"), null);
  const out = rowsToCsv([{ time: "t", user: "=HYPERLINK(1)", ip: "192.0.2.1", result: "success", reason: 'a "b", c' }]);
  assert.match(out.split("\n")[1], /"'=HYPERLINK\(1\)"/);
  assert.match(out, /"a ""b"", c"/);
});

test("signins: histogram buckets by hour and handles big input quickly", () => {
  const r = analyzeSigninLog(SAMPLES.linux(), { year: 2026 });
  assert.equal(r.histogram.unit, "hour");
  assert.equal(r.histogram.buckets.find((b) => b.label === "2026-12-20 07:00").failures, 22);
  const big = ["time,user,ip,result"];
  for (let i = 0; i < 30000; i++) big.push(`2026-12-20T${String(Math.floor(i / 1250)).padStart(2, "0")}:${String(Math.floor(i / 25) % 50).padStart(2, "0")}:00Z,user${i % 400}@acmebank.example,198.51.100.${i % 200},${i % 7 ? "failure" : "success"}`);
  const t0 = Date.now();
  const res = analyzeSigninLog(big.join("\n"));
  assert.equal(res.rows.length, 30000);
  assert.ok(Date.now() - t0 < 8000, `took ${Date.now() - t0} ms`);
});
