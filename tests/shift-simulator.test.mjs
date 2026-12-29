import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ALERTS, HINT_COST, LEVELS, SLA_MIN, UNLOCK_AT, aidList, alertById, gradeFor, handoverText, isUnlocked, levelById,
  noteCoverage, parseProgress, recordBest, scoreTicket, shiftReport, slaMinutes, validateData,
} from "../assets/js/lib/shiftsim.js";
import { TOOLS } from "../assets/js/tools.js";
import { TECHNIQUES } from "../assets/js/lib/attack.js";
import { decodePowerShell } from "../assets/js/lib/powershell.js";
import { extractIPv4s, isSafeSampleIp } from "../assets/js/lib/training.js";

const perfect = (a) => ({ ...a.answer, note: a.note.map((g) => g[0]).join(", ") + " — details in the ticket." });

test("shift sim: data is valid (tools, techniques, levels)", () => {
  assert.deepEqual(validateData(new Set(TOOLS.map((t) => t.slug)), new Set(TECHNIQUES.map((t) => t.id))), []);
  assert.ok(ALERTS.length >= 12);
  for (const d of ["tp", "btp", "fp"]) assert.ok(ALERTS.some((a) => a.answer.disposition === d), d);
  assert.deepEqual([...new Set(LEVELS.map((l) => l.tier))], ["tutorial", "easy", "intermediate", "hard"]);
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
  const shift = levelById("int-1");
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
  p = recordBest(recordBest(p, "int-1", 70), "int-1", 55);
  assert.deepEqual(parseProgress(JSON.stringify(p)), { best: { "int-1": 70 } });
  assert.deepEqual(parseProgress(JSON.stringify({ best: { nope: 90, "int-1": 900 } })), { best: {} });
});

test("shift sim: levels drop the training aids as they get harder", () => {
  const helping = (l) => aidList(l.rules).filter(([, on]) => on).length;
  const counts = LEVELS.map(helping);
  for (let i = 1; i < counts.length; i++) assert.ok(counts[i] <= counts[i - 1], `${LEVELS[i].id} has more aids than the level before`);
  assert.equal(levelById("easy-1").rules.mode, "choice");
  assert.equal(levelById("hard-2").rules.pause, false);
  assert.ok(slaMinutes(alertById("brute-svc"), levelById("hard-2").rules) < SLA_MIN.high);
  assert.equal(slaMinutes(alertById("brute-svc"), levelById("easy-1").rules), Infinity);
});

test("shift sim: multiple-choice levels score only the call, and paid hints cost points", () => {
  const a = alertById("brute-svc");
  const easy = levelById("easy-1").rules;
  const right = scoreTicket(a, { disposition: "tp", action: "contain", severity: "low", note: "" }, 999, easy);
  assert.equal(right.total, 100);
  assert.deepEqual(Object.keys(right.parts), ["disposition", "action"]);
  const half = scoreTicket(a, { disposition: "tp", action: "escalate", severity: "low", note: "" }, 1, easy);
  assert.equal(half.total, Math.round((100 * 52) / 65));
  const int = levelById("int-1").rules;
  const hinted = scoreTicket(a, { ...a.answer, note: a.note.map((g) => g[0]).join(" ") + " and more words", hints: 2 }, 1, int);
  assert.equal(hinted.total, 100 - 2 * HINT_COST);
  assert.equal(scoreTicket(a, { ...a.answer, note: "x".repeat(30), hints: 2 }, 1, levelById("easy-1").rules).penalty, 0);
});

test("shift sim: levels unlock in order", () => {
  const p = { best: {} };
  assert.ok(isUnlocked(p, "tutorial") && isUnlocked(p, "easy-1"));
  assert.ok(!isUnlocked(p, "easy-2"));
  assert.ok(isUnlocked({ best: { "easy-1": UNLOCK_AT } }, "easy-2"));
  assert.ok(!isUnlocked({ best: { "easy-1": UNLOCK_AT - 1 } }, "easy-2"));
  assert.ok(!isUnlocked(p, "nope"));
});
