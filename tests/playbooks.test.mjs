import assert from "node:assert/strict";
import { test } from "node:test";

import { PHASES, PLAYBOOKS, allSteps, caseNote, playbookById, playbookFromHash, progress, referencedTechniques, referencedTools, toTicket } from "../assets/js/lib/playbooks.js";
import { TOOLS } from "../assets/js/tools.js";
import { formatTicket } from "../assets/js/lib/ticket.js";
import { TECHNIQUES } from "../assets/js/lib/attack.js";

const PHASE_IDS = PHASES.map((p) => p.id);
const ATTACK_RE = /^T\d{4}(\.\d{3})?$/;

test("playbooks: nineteen playbooks with all required fields", () => {
  assert.equal(PLAYBOOKS.length, 19);
  for (const pb of PLAYBOOKS) {
    assert.match(pb.id, /^[a-z][a-z0-9-]*$/, pb.id);
    for (const f of ["name", "alert", "summary"]) assert.ok(pb[f] && pb[f].length > 10, `${pb.id}.${f}`);
    for (const f of ["tp", "fp", "escalate", "attack"]) assert.ok(Array.isArray(pb[f]) && pb[f].length >= 2, `${pb.id}.${f}`);
  }
});

test("playbooks: all 19 expected playbook ids exist", () => {
  const ids = ["phishing", "impossible-travel", "password-spray", "mfa-fatigue", "malware", "encoded-powershell", "inbox-rule", "new-admin", "web-attack", "data-exfil",
    "ransomware", "insider-threat", "oauth-consent", "credential-dumping", "lateral-movement", "c2-beaconing", "persistence", "exploit-public-app", "cloud-key-abuse"];
  assert.equal(ids.length, 19);
  assert.deepEqual(PLAYBOOKS.map((p) => p.id), ids, "playbook order changed");
  for (const id of ids) assert.equal(playbookById(id)?.id, id, id);
});

test("playbooks: every ATT&CK id used is in the ATT&CK lookup", () => {
  const known = new Set(TECHNIQUES.map((t) => t.id));
  for (const id of referencedTechniques()) assert.ok(known.has(id), `${id} is not in lib/attack.js`);
});

test("playbooks: every playbook has all five phases in order, each with steps", () => {
  for (const pb of PLAYBOOKS) {
    assert.deepEqual(pb.phases.map((p) => p.id), PHASE_IDS, pb.id);
    for (const ph of pb.phases) {
      assert.ok(ph.steps.length >= 1, `${pb.id}/${ph.id} has no steps`);
      assert.ok(ph.name && ph.name !== ph.id, `${pb.id}/${ph.id} has no display name`);
      for (const s of ph.steps) assert.ok(s.text.length > 15, `${s.key} text too short`);
    }
    assert.ok(allSteps(pb).length >= 10, `${pb.id} has too few steps`);
  }
});

test("playbooks: ids are unique (playbooks, step keys, step ids within a phase)", () => {
  assert.equal(new Set(PLAYBOOKS.map((p) => p.id)).size, PLAYBOOKS.length);
  const keys = PLAYBOOKS.flatMap((pb) => allSteps(pb).map((s) => s.key));
  assert.equal(new Set(keys).size, keys.length, "duplicate step key");
  for (const k of keys) assert.match(k, /^[a-z0-9-]+\/[a-z]+-[a-z0-9-]+$/, k);
});

test("playbooks: every referenced tool slug exists in TOOLS", () => {
  const slugs = new Set(TOOLS.map((t) => t.slug));
  const used = referencedTools();
  assert.ok(used.length >= 15, "playbooks should link to many tools");
  for (const s of used) assert.ok(slugs.has(s), `unknown tool slug ${s}`);
  for (const must of ["email-header-analyzer", "eml-attachment-extractor", "entra-signin-errors", "powershell-decoder", "web-log-analyzer", "windows-event-lookup", "incident-note-builder"]) {
    assert.ok(used.includes(must), `expected a link to ${must}`);
  }
});

test("playbooks: every ATT&CK id is well formed", () => {
  const ids = referencedTechniques();
  assert.ok(ids.length >= 30);
  for (const id of ids) assert.match(id, ATTACK_RE, id);
  for (const pb of PLAYBOOKS) for (const s of allSteps(pb)) for (const a of s.attack ?? []) assert.match(a, ATTACK_RE, `${s.key}: ${a}`);
});

test("playbooks: queries use real table names, sample values stay fictional", () => {
  let kql = 0;
  let spl = 0;
  const TABLES = /^(SigninLogs|AuditLogs|OfficeActivity|EmailEvents|UrlClickEvents|DeviceProcessEvents|DeviceFileEvents|DeviceNetworkEvents|DeviceRegistryEvents|SecurityEvent|Event|W3CIISLog|CommonSecurityLog|DeviceEvents|DeviceLogonEvents|DeviceTvmSoftwareVulnerabilities|DnsEvents|AWSCloudTrail|AzureActivity|MicrosoftGraphActivityLogs|AADNonInteractiveUserSignInLogs|let |union)/;
  for (const pb of PLAYBOOKS) {
    for (const s of allSteps(pb)) {
      if (s.kql) {
        kql++;
        assert.match(s.kql, TABLES, `${s.key} KQL starts with an unexpected table`);
        assert.doesNotMatch(s.kql, /`/, `${s.key} KQL contains a backtick`);
      }
      if (s.spl) {
        spl++;
        assert.match(s.spl, /^(index=|\| tstats)/, `${s.key} SPL should start with index= or tstats`);
      }
      for (const q of [s.kql, s.spl].filter(Boolean)) {
        for (const ip of q.match(/\b\d{1,3}(\.\d{1,3}){3}\b/g) ?? []) assert.match(ip, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./, `${s.key} uses non-documentation IP ${ip}`);
        for (const mail of q.match(/[\w.-]+@[\w.-]+/g) ?? []) assert.match(mail, /\.example$/, `${s.key} uses non-example address ${mail}`);
      }
    }
  }
  assert.ok(kql >= 25, `only ${kql} KQL queries`);
  assert.ok(spl >= 15, `only ${spl} SPL queries`);
});

test("playbooks: hash lookup", () => {
  assert.equal(playbookFromHash("#phishing").id, "phishing");
  assert.equal(playbookFromHash("phishing").id, "phishing");
  assert.equal(playbookFromHash("#MFA-Fatigue").id, "mfa-fatigue");
  assert.equal(playbookFromHash("#encoded-powershell").name, "Suspicious encoded PowerShell");
  assert.equal(playbookFromHash(""), null);
  assert.equal(playbookFromHash("#"), null);
  assert.equal(playbookFromHash("#nope"), null);
  assert.equal(playbookFromHash(undefined), null);
  assert.equal(playbookById("web-attack").id, "web-attack");
  for (const pb of PLAYBOOKS) assert.equal(playbookFromHash(`#${pb.id}`), pb);
});

test("playbooks: progress counts only this playbook's steps", () => {
  const pb = playbookById("phishing");
  const total = allSteps(pb).length;
  assert.deepEqual(progress(pb, []), { done: 0, total, pct: 0 });
  const keys = allSteps(pb).map((s) => s.key);
  const other = allSteps(playbookById("malware")).map((s) => s.key);
  const p = progress(pb, new Set([keys[0], keys[1], ...other]));
  assert.equal(p.done, 2);
  assert.equal(p.pct, Math.round((2 / total) * 100));
  assert.equal(progress(pb, keys).pct, 100);
});

test("playbooks: ticket output lists completed steps, open steps and notes", () => {
  const pb = playbookById("inbox-rule");
  const steps = allSteps(pb);
  const t = toTicket(pb, { done: new Set([steps[0].key]), notes: { [steps[0].key]: "Rule \"..\" moves mail\nto RSS Feeds", [steps[2].key]: "IP not in user's history" } });
  assert.match(t.summary, /^Suspicious inbox rule \/ mailbox forwarding triage, 1\/\d+ steps done/);
  assert.match(t.notes, /^Playbook: Suspicious inbox rule \/ mailbox forwarding/);
  assert.match(t.notes, /Completed steps \(1\):\n- \[Scope\] Find the rule/);
  assert.match(t.notes, /Note: Rule "\.\." moves mail to RSS Feeds/, "multi-line notes are flattened");
  assert.match(t.notes, new RegExp(`Open steps \\(${steps.length - 1}\\):`));
  assert.match(t.notes, /Note: IP not in user's history/);
  assert.match(t.notes, /ATT&CK: T1564\.008/);

  const text = formatTicket({ tool: "Alert Triage Playbooks", ...t, when: new Date("2026-12-23T10:00:00Z") });
  assert.match(text, /^\[SOCkit\] Alert Triage Playbooks\nGenerated: 2026-12-23T10:00:00Z\n\nSummary: Suspicious inbox rule/);
  assert.match(text, /Notes:\nPlaybook: /);

  const empty = toTicket(pb);
  assert.match(empty.notes, /Completed steps \(0\):\n- none/);
});

test("playbooks: case note text", () => {
  const pb = playbookById("malware");
  const step = allSteps(pb)[0];
  assert.equal(caseNote(pb, step), `Malware / EDR detection on a host · Scope: ${step.text} [open]`);
  assert.match(caseNote(pb, step, { done: true, note: "  hash seen on 3 hosts " }), /\[done\] - hash seen on 3 hosts$/);
});
