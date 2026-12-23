import assert from "node:assert/strict";
import { test } from "node:test";

import { TECHNIQUES, TACTICS, searchTechniques, techniqueUrl } from "../assets/js/lib/attack.js";
import { decodeMask, decodeUac, describeSid, describeSids, encodeUac, hexToSid, parseAccessCodes, sidToHex } from "../assets/js/lib/winsec.js";

const HEX = "010500000000000515000000" + "a1b2c3d4" + "11223344" + "55667788" + "f4010000";

test("hex objectSid decodes and round-trips", () => {
  const sid = hexToSid(HEX);
  assert.equal(sid, "S-1-5-21-3569595041-1144201745-2289526357-500"); // 0x88776655 little-endian
  assert.equal(sidToHex(sid), HEX);
  assert.equal(hexToSid("0x" + HEX.toUpperCase().match(/../g).join(" ")), sid);
  const d = describeSid(HEX);
  assert.equal(d.rid, 500);
  assert.equal(d.name, "Administrator");
  assert.equal(d.privileged, true);
});

test("hex SID with bad length is rejected", () => {
  assert.ok(describeSid("0105000000000005150000").error);
  assert.throws(() => hexToSid("zz"));
});

test("well-known SIDs and RIDs", () => {
  assert.equal(describeSid("S-1-5-18").name, "SYSTEM (Local System)");
  assert.equal(describeSid("s-1-5-18").privileged, true);
  assert.equal(describeSid("S-1-5-32-544").privileged, true);
  assert.equal(describeSid("S-1-5-11").privileged, false);
  assert.equal(describeSid("S-1-5-21-1-2-3-512").name, "Domain Admins");
  assert.equal(describeSid("S-1-5-21-1-2-3-502").privileged, true);
  assert.equal(describeSid("S-1-5-21-1-2-3-513").privileged, false);
  assert.match(describeSid("S-1-5-21-1-2-3-1104").name, /RID 1104/);
  assert.equal(describeSid("S-1-16-12288").name, "High Mandatory Level");
  assert.equal(describeSids("S-1-1-0 S-1-5-7\n" + HEX).length, 3);
});

test("UAC 66048 = NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD", () => {
  const r = decodeUac("66048");
  assert.deepEqual(r.flags.map((f) => f.name), ["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]);
  assert.equal(r.hex, "0x10200");
  assert.equal(r.unknown, 0);
  assert.equal(encodeUac(["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]), 66048);
});

test("UAC 4194816 flags DONT_REQ_PREAUTH as high", () => {
  const r = decodeUac(4194816);
  assert.ok(r.flags.some((f) => f.name === "DONT_REQ_PREAUTH"));
  assert.ok(r.findings.some((f) => f.severity === "high" && f.title === "DONT_REQ_PREAUTH"));
});

test("UAC delegation on a DC is not high; unknown bits flagged", () => {
  const dc = decodeUac(0x82000);
  assert.ok(!dc.findings.some((f) => f.severity === "high"));
  const ws = decodeUac(0x81000);
  assert.ok(ws.findings.some((f) => f.severity === "high"));
  assert.equal(decodeUac(0x204).unknown, 0x4);
  assert.ok(decodeUac("nope").error);
});

test("process mask 0x1010 = VM_READ | QUERY_LIMITED_INFORMATION, flagged high", () => {
  const r = decodeMask("0x1010", "process");
  assert.deepEqual(r.rights.map((x) => x.name), ["PROCESS_VM_READ", "PROCESS_QUERY_LIMITED_INFORMATION"]);
  assert.equal(r.findings[0].severity, "high");
  assert.equal(decodeMask(0x1fffff, "process").named, "PROCESS_ALL_ACCESS");
  assert.ok(decodeMask(0x2a, "process").findings.some((f) => /injection/.test(f.title)));
});

test("file mask and %% access codes", () => {
  const p = parseAccessCodes("Accesses: %%4416 %%4417 %%1537 %%9999");
  assert.equal(p.mask, 0x10003);
  assert.deepEqual(p.unknown, [9999]);
  const r = decodeMask(p.mask, "file");
  assert.ok(r.rights.some((x) => x.name === "DELETE"));
  assert.equal(decodeMask(0x1f01ff, "file").named, "FILE_ALL_ACCESS");
  assert.equal(decodeMask(0x20019, "registry").named, "KEY_READ");
});

test("ATT&CK: unique IDs, valid tactics, URLs", () => {
  const ids = TECHNIQUES.map((x) => x.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.length >= 80);
  for (const x of TECHNIQUES) {
    assert.match(x.id, /^T\d{4}(\.\d{3})?$/);
    assert.ok(x.tactics.length && x.tactics.every((tt) => TACTICS.includes(tt)), x.id);
  }
  assert.equal(techniqueUrl("T1003.001"), "https://attack.mitre.org/techniques/T1003/001/");
});

test("ATT&CK search by ID prefix, keyword and tactic", () => {
  const ids = searchTechniques("t1003").map((x) => x.id);
  assert.deepEqual(ids, ["T1003", "T1003.001", "T1003.002", "T1003.003", "T1003.006", "T1003.008"]);
  assert.ok(searchTechniques("kerberoasting").some((x) => x.id === "T1558.003"));
  assert.ok(searchTechniques("lsass").some((x) => x.id === "T1003.001"));
  assert.ok(searchTechniques("4769").length >= 2);
  const imp = searchTechniques("", "Impact");
  assert.ok(imp.length >= 4 && imp.every((x) => x.tactics.includes("Impact")));
  assert.equal(searchTechniques("rdp", "Impact").length, 0);
});
