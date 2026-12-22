import assert from "node:assert/strict";
import { test } from "node:test";

import { analyzeSignins, CODES, lookupCode, normaliseCode, parseSignins } from "../assets/js/lib/entra.js";

const titles = (r) => r.verdicts.map((v) => v.title);
const hasVerdict = (r, re, sev) => r.verdicts.some((v) => re.test(v.title) && (!sev || v.severity === sev));

test("entra: code table is well formed and unique", () => {
  const seen = new Set();
  assert.ok(CODES.length >= 40);
  for (const c of CODES) {
    assert.match(c.code, /^\d+$/);
    assert.ok(!seen.has(c.code), `duplicate ${c.code}`);
    seen.add(c.code);
    assert.ok(c.name && c.meaning && c.action, `incomplete ${c.code}`);
    assert.ok(["high", "medium", "low", "info"].includes(c.sev), `bad sev ${c.code}`);
    assert.equal(typeof c.pwOk, "boolean");
  }
});

test("entra: normalise and look up single codes", () => {
  assert.equal(normaliseCode("AADSTS50126"), "50126");
  assert.equal(normaliseCode(" aadsts: 50126 "), "50126");
  assert.equal(normaliseCode("50126"), "50126");
  assert.equal(normaliseCode("hello"), null);
  assert.equal(lookupCode("AADSTS50126").name, "InvalidUserNameOrPassword");
  assert.equal(lookupCode("50053").kind, "lockout");
  assert.equal(lookupCode("99999999"), null);
  assert.equal(lookupCode("0").kind, "success");
});

test("entra: password-was-correct flags", () => {
  for (const c of ["50074", "50076", "50079", "50072", "500121", "53003", "53000", "50055", "50140", "50158"]) assert.equal(lookupCode(c).pwOk, true, c);
  for (const c of ["50126", "50053", "50034", "50057", "50058", "70008", "7000215"]) assert.equal(lookupCode(c).pwOk, false, c);
});

test("entra: parse free text with AADSTS prefixes, IPs and users", () => {
  const ev = parseSignins("2026-11-04 22:41 j.doe@contoso.example 192.0.2.10 AADSTS50126: bad password\nnoise line\n198.51.100.4 AADSTS500121");
  assert.equal(ev.length, 2);
  assert.deepEqual(ev[0], { code: "50126", ip: "192.0.2.10", user: "j.doe@contoso.example" });
  assert.equal(ev[1].code, "500121");
  assert.equal(ev[1].user, null);
});

test("entra: bare numbers only count when they are known codes and not parts of IPs or dates", () => {
  assert.deepEqual(parseSignins("50126").map((e) => e.code), ["50126"]);
  assert.deepEqual(parseSignins("10.50126.1.1 port 12345 2026-50126").map((e) => e.code), []);
  assert.deepEqual(parseSignins("codes 50126, 50074 and 53003").map((e) => e.code), ["50126", "50074", "53003"]);
});

test("entra: CSV export with quoted fields and a 'Sign-in error code' column", () => {
  const csv = `Date (UTC),Username,Status,Sign-in error code,Failure reason,IP address
2026-11-03,j.doe@contoso.example,Failure,50126,"Error validating credentials, invalid password",203.0.113.7
2026-11-03,a.khan@contoso.example,Success,0,,198.51.100.2
2026-11-03,m.chen@contoso.example,Failure,53003,"Blocked by
Conditional Access",203.0.113.7`;
  const ev = parseSignins(csv);
  assert.equal(ev.length, 3);
  assert.deepEqual(ev[0], { code: "50126", ip: "203.0.113.7", user: "j.doe@contoso.example" });
  assert.equal(ev[1].code, "0");
  assert.deepEqual(ev[2], { code: "53003", ip: "203.0.113.7", user: "m.chen@contoso.example" });
});

test("entra: KQL tab-separated output with ResultType", () => {
  const tsv = "TimeGenerated\tUserPrincipalName\tIPAddress\tResultType\n2026-11-03\tj.doe@contoso.example\t192.0.2.5\t50074\n2026-11-03\tj.doe@contoso.example\t192.0.2.5\t0";
  assert.deepEqual(parseSignins(tsv).map((e) => e.code), ["50074", "0"]);
});

test("entra: Graph / Log Analytics JSON", () => {
  const json = JSON.stringify({ value: [
    { userPrincipalName: "J.Doe@contoso.example", ipAddress: "203.0.113.9", status: { errorCode: 50126 } },
    { userPrincipalName: "j.doe@contoso.example", ipAddress: "203.0.113.9", status: { errorCode: 0 } },
  ] });
  const ev = parseSignins(json);
  assert.deepEqual(ev, [
    { code: "50126", ip: "203.0.113.9", user: "j.doe@contoso.example" },
    { code: "0", ip: "203.0.113.9", user: "j.doe@contoso.example" },
  ]);
  assert.ok(hasVerdict(analyzeSignins(json), /password guessed/, "high"));
});

test("entra: password spray from one IP across many users", () => {
  const users = ["a", "b", "c", "d", "e", "f"].map((u) => `${u}@contoso.example`);
  const text = users.map((u) => `${u} 203.0.113.77 AADSTS50126`).join("\n");
  const r = analyzeSignins(text);
  assert.ok(hasVerdict(r, /Password spray/, "high"), titles(r).join("|"));
  assert.equal(r.ips[0].ip, "203.0.113.77");
  assert.equal(r.ips[0].failUsers, 6);
  assert.ok(!hasVerdict(r, /Escalate/));
});

test("entra: spray that also hits a correct-password code escalates", () => {
  const lines = ["a", "b", "c", "d", "e"].map((u) => `${u}@contoso.example 203.0.113.77 AADSTS50126`);
  lines.push("f@contoso.example 203.0.113.77 AADSTS50076");
  const r = analyzeSignins(lines.join("\n"));
  assert.ok(hasVerdict(r, /Escalate: password guessed/, "high"));
  assert.equal(r.codes[0].code, "50076", "correct-password codes sort first");
});

test("entra: failures and correct-password codes without IPs still escalate", () => {
  const r = analyzeSignins("50126\n50126\n50074");
  assert.ok(hasVerdict(r, /Escalate: failures mixed/, "high"));
});

test("entra: MFA fatigue", () => {
  const text = Array.from({ length: 4 }, () => "m.chen@contoso.example 192.0.2.150 AADSTS500121").join("\n");
  const r = analyzeSignins(text);
  assert.ok(hasVerdict(r, /MFA fatigue/, "high"));
  assert.equal(r.users[0].mfaFail, 4);
  assert.ok(hasVerdict(r, /First factor succeeded/, "medium"));
});

test("entra: brute force against one user, lockout and username guessing", () => {
  const bf = Array.from({ length: 12 }, () => "j.doe@contoso.example 198.51.100.9 AADSTS50126").join("\n") + "\nj.doe@contoso.example 198.51.100.9 AADSTS50053";
  const r = analyzeSignins(bf);
  assert.ok(hasVerdict(r, /Brute force/, "high"));
  assert.ok(hasVerdict(r, /Smart Lockout/));
  const enumr = analyzeSignins(Array.from({ length: 6 }, (_, i) => `u${i}@contoso.example 203.0.113.1 AADSTS50034`).join("\n"));
  assert.ok(hasVerdict(enumr, /Username guessing/));
});

test("entra: MFA registration after correct password with failures is high", () => {
  const r = analyzeSignins("x@contoso.example 203.0.113.5 AADSTS50126\nx@contoso.example 203.0.113.5 AADSTS50079");
  assert.ok(hasVerdict(r, /open MFA registration/, "high"));
});

test("entra: unknown AADSTS code is reported, benign noise gives info verdict", () => {
  const r = analyzeSignins("AADSTS9999999");
  assert.deepEqual(r.unknown, ["9999999"]);
  const quiet = analyzeSignins("AADSTS50058\nAADSTS70008\nAADSTS50089");
  assert.deepEqual(quiet.verdicts.map((v) => v.severity), ["info"]);
  assert.deepEqual(analyzeSignins("").events, []);
});

test("entra: MFA fatigue followed by KMSI or success flags a possible approval", () => {
  const text = ["500121", "500121", "500121", "50140"].map((c) => `m.chen@contoso.example 192.0.2.150 AADSTS${c}`).join("\n");
  assert.ok(hasVerdict(analyzeSignins(text), /may have been approved/, "high"));
  assert.ok(!hasVerdict(analyzeSignins("m.chen@contoso.example 192.0.2.150 AADSTS500121\nm.chen@contoso.example 192.0.2.150 AADSTS500121"), /approved/));
});
