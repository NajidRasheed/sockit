import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ALERTS, SHIFTS, SLA_MIN, alertById, gradeFor, handoverText, noteCoverage, parseProgress, recordBest, scoreTicket,
  shiftById, shiftReport, validateData,
} from "../assets/js/lib/shiftsim.js";
import { TOOLS } from "../assets/js/tools.js";
import { TECHNIQUES } from "../assets/js/lib/attack.js";
import { decodePowerShell } from "../assets/js/lib/powershell.js";
import { extractIPv4s, isSafeSampleIp } from "../assets/js/lib/training.js";

const perfect = (a) => ({ ...a.answer, note: a.note.map((g) => g[0]).join(", ") + " — details in the ticket." });

test("shift sim: data is valid (tools, techniques, shifts)", () => {
  assert.deepEqual(validateData(new Set(TOOLS.map((t) => t.slug)), new Set(TECHNIQUES.map((t) => t.id))), []);
  assert.ok(ALERTS.length >= 12);
  for (const d of ["tp", "btp", "fp"]) assert.ok(ALERTS.some((a) => a.answer.disposition === d), d);
  for (const s of SHIFTS) assert.ok(s.queue.every(([, m], i, q) => i === 0 || m >= q[i - 1][1]), `${s.id} arrivals in order`);
});

test("shift sim: every IP in the samples is from a documentation or private range", () => {
  const priv = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
  for (const a of ALERTS) {
    const text = JSON.stringify(a).replace(/eicar\.com/g, "eicar.test-file");
    for (const ip of extractIPv4s(text)) assert.ok(isSafeSampleIp(ip) || priv(ip), `${a.id}: ${ip}`);
    assert.doesNotMatch(text, /\.(com|net|org)\b(?!\\)/i, `${a.id} uses a real-looking TLD`);
  }
});

test("shift sim: the encoded PowerShell evidence decodes to the download cradle", async () => {
  const ev = alertById("macro-ps").evidence.find((e) => e.tool === "powershell-decoder");
  const out = await decodePowerShell(ev.body);
  const text = JSON.stringify(out);
  assert.match(text, /203\.0\.113\.9\/update\.bin/);
});

test("shift sim: a perfect ticket inside the SLA scores 100", () => {
  for (const a of ALERTS) assert.equal(scoreTicket(a, perfect(a), 1).total, 100, a.id);
});

test("shift sim: closing a real attack is flagged as a missed incident", () => {
  const a = alertById("webshell-iis");
  const s = scoreTicket(a, { disposition: "fp", action: "close", severity: "low", note: "Looks like normal admin activity on the portal." }, 5);
  assert.ok(s.flags.includes("missed-incident"));
  assert.ok(s.flags.includes("no-containment"));
  assert.ok(s.total <= 15);
});

test("shift sim: partial credit for escalate vs contain, one-off severity, late tickets and thin notes", () => {
  const a = alertById("beacon-cdn"); // answer: tp, contain, high
  const s = scoreTicket(a, { disposition: "tp", action: "escalate", severity: "critical", note: "short" }, SLA_MIN.high + 1);
  assert.deepEqual(s.parts, { disposition: 40, action: 12, severity: 7, note: 0, sla: 0 });
  assert.ok(s.flags.includes("sla-breach"));
  assert.equal(noteCoverage(a, "Host ENG-WS-0091 beacons every 60s to cdn-update.example").ratio, 1);
});

test("shift sim: benign alerts escalated as attacks count as over-escalation", () => {
  const s = scoreTicket(alertById("scanner-approved"), { disposition: "tp", action: "escalate", severity: "medium", note: "Port scan from 10.20.5.15 across the subnet." }, 3);
  assert.ok(s.flags.includes("over-escalation"));
});

test("shift sim: report, grade, handover and progress", () => {
  const shift = shiftById("onboarding");
  const results = shift.queue.map(([id], i) => {
    const a = alertById(id);
    return i === 0 ? { alert: a, ticket: null, minutes: NaN } : { alert: a, ticket: perfect(a), minutes: 2 };
  });
  const r = shiftReport(results);
  assert.equal(r.worked, shift.queue.length - 1);
  assert.equal(r.percent, Math.round((100 * (shift.queue.length - 1)) / shift.queue.length));
  assert.equal(r.grade, gradeFor(r.percent));
  const text = handoverText(shift, r);
  assert.match(text, /Escalated \/ needs follow-up:/);
  assert.match(text, /Still in the queue/);
  let p = parseProgress("not json");
  p = recordBest(recordBest(p, "day", 70), "day", 55);
  assert.deepEqual(parseProgress(JSON.stringify(p)), { best: { day: 70 } });
  assert.deepEqual(parseProgress(JSON.stringify({ best: { nope: 90, day: 900 } })), { best: {} });
});
