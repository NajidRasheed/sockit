import { test } from "node:test";
import assert from "node:assert/strict";
import { ENTRIES, SOURCES, searchEntries } from "../assets/js/lib/winref.js";
import securityAccounts from "../assets/js/lib/winev/security-accounts.js";
import securitySystem from "../assets/js/lib/winev/security-system.js";
import sysmonDefender from "../assets/js/lib/winev/sysmon-defender.js";
import channels from "../assets/js/lib/winev/channels.js";

const PACKS = { securityAccounts, securitySystem, sysmonDefender, channels };

test("every pack row is well formed", () => {
  for (const [pack, rows] of Object.entries(PACKS)) {
    for (const row of rows) {
      const [code, source, name, detail = "", check = "", attack] = row;
      const where = `${pack}: ${JSON.stringify(row).slice(0, 80)}`;
      assert.ok(row.length >= 3 && row.length <= 6, `row length, ${where}`);
      assert.ok(Number.isInteger(code) && code >= 0 && code < 100000, `numeric event id, ${where}`);
      assert.ok(typeof source === "string" && source.trim() === source && source.length > 0, `source, ${where}`);
      assert.ok(typeof name === "string" && name.length > 0, `name, ${where}`);
      assert.equal(typeof detail, "string", `detail, ${where}`);
      assert.equal(typeof check, "string", `check, ${where}`);
      if (attack !== undefined) assert.match(attack, /^T\d{4}(\.\d{3})?$/, `attack id, ${where}`);
    }
  }
});

test("no event appears twice in the merged list", () => {
  const keys = ENTRIES.map((e) => `${e.kind}|${e.source}|${e.code}`);
  assert.equal(new Set(keys).size, keys.length);
});

test("packs do not repeat each other", () => {
  const seen = new Map();
  for (const [pack, rows] of Object.entries(PACKS)) {
    for (const [code, source] of rows) {
      const key = `${source}|${code}`;
      assert.ok(!seen.has(key), `${key} is in both ${seen.get(key)} and ${pack}`);
      seen.set(key, pack);
    }
  }
});

test("log filter lists each log once and narrows the search", () => {
  assert.equal(new Set(SOURCES).size, SOURCES.length);
  assert.ok(SOURCES.includes("Security") && SOURCES.includes("Sysmon"));
  const sysmon = searchEntries("", "", "Sysmon");
  assert.ok(sysmon.length > 0 && sysmon.every((e) => e.source === "Sysmon"));
  assert.equal(searchEntries("4625", "", "Security")[0].code, "4625");
});

test("multi-word searches match each word, not the whole phrase", () => {
  for (const q of ["1100 shutdown", "shutdown 1100", "event 1100", "Event ID 1100"]) {
    assert.equal(searchEntries(q)[0]?.code, "1100", q);
  }
  assert.ok(searchEntries("rdp logon").length > 0);
  assert.ok(searchEntries("sysmon dns").some((e) => e.source === "Sysmon" && e.code === "22"));
  assert.equal(searchEntries("1149")[0].code, "1149");
  assert.equal(searchEntries("nonsenseword 1100").length, 0);
});
