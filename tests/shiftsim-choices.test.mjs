import assert from "node:assert/strict";
import { test } from "node:test";

import { ALERTS } from "../assets/js/lib/shiftsim.js";
import { CHOICES, choicesFor, validateChoices } from "../assets/js/lib/shiftsim-choices.js";

test("shift sim choices: every alert covered, no extras", () => {
  assert.deepEqual(Object.keys(CHOICES).sort(), ALERTS.map((a) => a.id).sort());
  for (const a of ALERTS) assert.equal(choicesFor(a.id), CHOICES[a.id]);
  assert.equal(choicesFor("no-such-alert"), null);
});

test("shift sim choices: data validates", () => {
  assert.deepEqual(validateChoices(ALERTS), []);
});

test("shift sim choices: one correct option, distractors differ from the answer", () => {
  for (const a of ALERTS) {
    const opts = CHOICES[a.id];
    const isRight = (c) => c.disposition === a.answer.disposition && c.action === a.answer.action;
    assert.equal(opts.filter(isRight).length, 1, a.id);
    assert.ok(isRight(opts[0]), `${a.id}: correct option listed first`);
    for (const c of opts.slice(1)) assert.ok(!isRight(c), `${a.id}: distractor matches answer`);
    assert.equal(new Set(opts.map((c) => `${c.disposition}/${c.action}`)).size, 4, `${a.id}: distinct pairs`);
  }
});

test("shift sim choices: validateChoices catches broken data", () => {
  const fake = [{ id: "ghost", answer: { disposition: "tp", action: "close" } }];
  const errs = validateChoices(fake);
  assert.ok(errs.some((e) => e.startsWith("ghost: no choices")));
  assert.ok(errs.some((e) => e.includes("unknown alert")));
});

test("shift sim choices: only documentation or private IPs", () => {
  const safe = (ip) => {
    const [a, b, c] = ip.split(".").map(Number);
    return (a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)
      || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  };
  const text = JSON.stringify(CHOICES);
  for (const ip of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []) assert.ok(safe(ip), `unsafe IP ${ip}`);
});
