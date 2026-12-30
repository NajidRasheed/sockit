import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CARDS, DAY_MS, DECKS, INTERVALS, PROGRESS_KEY, buildSession, cardById, cramSession, deckStats, dueCards, emptyProgress,
  grade, newCards, parseProgress, searchCards, summarize,
} from "../assets/js/lib/flashcards.js";
import { extractIPv4s, isSafeSampleIp } from "../assets/js/lib/training.js";

const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);

test("flashcard data is well-formed", () => {
  const ids = new Set();
  const deckIds = new Set(DECKS.map((d) => d.id));
  for (const c of CARDS) {
    assert.match(c.id, /^[a-z0-9]+(-[a-z0-9]+)*$/, `bad id ${c.id}`);
    assert.ok(!ids.has(c.id), `duplicate id ${c.id}`);
    ids.add(c.id);
    assert.ok(deckIds.has(c.deck), `unknown deck ${c.deck}`);
    assert.ok(c.front?.trim(), `${c.id} front empty`);
    assert.ok(c.back?.trim(), `${c.id} back empty`);
    if ("extra" in c) assert.ok(c.extra.trim(), `${c.id} extra empty`);
  }
  for (const d of DECKS) {
    assert.ok(d.name && d.short, `${d.id} names`);
    assert.ok(CARDS.some((c) => c.deck === d.id), `${d.id} empty`);
  }
  assert.equal(PROGRESS_KEY, "sockit-flashcards");
});

test("card and deck counts", () => {
  assert.ok(DECKS.length >= 10, `decks: ${DECKS.length}`);
  assert.ok(CARDS.length >= 250, `cards: ${CARDS.length}`);
});

test("accuracy spot checks", () => {
  assert.match(cardById("win-events-4625").back, /failed to log on/i);
  assert.match(cardById("win-events-4624").back, /successfully logged on/i);
  assert.match(cardById("win-events-1102").back, /cleared/i);
  assert.match(cardById("win-events-4740").back, /locked out/i);
  assert.match(cardById("win-events-4769").back, /service ticket/i);
  assert.match(cardById("logon-types-10").back, /RemoteInteractive/);
  assert.match(cardById("logon-types-3").back, /^Network/);
  assert.match(cardById("ports-3389").back, /RDP/);
  assert.match(cardById("ports-445").back, /SMB/);
  assert.match(cardById("ports-88").back, /Kerberos/);
  assert.match(cardById("attack-ta0001").back, /^Initial Access/);
  assert.match(cardById("attack-ta0040").back, /^Impact/);
  assert.match(cardById("attack-ta0011").back, /^Command and Control/);
  assert.match(cardById("auth-codes-c000006a").back, /wrong password/i);
  assert.match(cardById("auth-codes-c0000064").back, /does not exist/i);
  assert.match(cardById("auth-codes-krb-18").back, /PREAUTH_FAILED/);
  assert.match(cardById("sysmon-1").back, /Process creation/);
  assert.match(cardById("sysmon-22").back, /DNS/);
  assert.match(cardById("sysmon-10").back, /ProcessAccess/);
  const tactics = CARDS.filter((c) => /^attack-ta\d{4}$/.test(c.id));
  assert.equal(tactics.length, 14);
});

test("no real-looking IPs in card text", () => {
  const extraOk = (ip) => ip === "0.0.0.0" || ip.startsWith("255.");
  for (const c of CARDS) {
    for (const ip of extractIPv4s(`${c.front} ${c.back} ${c.extra ?? ""}`)) {
      assert.ok(isSafeSampleIp(ip) || extraOk(ip), `${c.id}: ${ip}`);
    }
  }
});

test("scheduling: good moves up, again resets to box 1, hard stays", () => {
  const id = "ports-3389";
  let p = grade(emptyProgress(), id, "good", NOW);
  assert.equal(p.cards[id].box, 2);
  assert.equal(p.cards[id].due, NOW + INTERVALS[2] * DAY_MS);
  p = grade(p, id, "good", NOW);
  assert.equal(p.cards[id].box, 3);
  p = grade(p, id, "easy", NOW);
  assert.equal(p.cards[id].box, 5);
  p = grade(p, id, "hard", NOW);
  assert.equal(p.cards[id].box, 5);
  assert.ok(p.cards[id].due > NOW);
  p = grade(p, id, "again", NOW);
  assert.equal(p.cards[id].box, 1);
  assert.equal(p.cards[id].due, NOW);
  assert.equal(p.cards[id].lapses, 1);
  assert.equal(p.cards[id].reviews, 5);
  // the input object is not mutated
  const before = emptyProgress();
  grade(before, id, "good", NOW);
  assert.deepEqual(before.cards, {});
  // unknown card / rating leaves progress unchanged
  assert.equal(grade(p, "nope", "good", NOW), p);
  assert.equal(grade(p, id, "meh", NOW), p);
});

test("due computation by date", () => {
  let p = grade(emptyProgress(), "ports-22", "good", NOW); // due in 1 day
  p = grade(p, "ports-80", "again", NOW); // due now
  assert.deepEqual(dueCards(p, ["ports"], NOW).map((c) => c.id), ["ports-80"]);
  const later = NOW + DAY_MS + 1;
  assert.deepEqual(dueCards(p, ["ports"], later).map((c) => c.id), ["ports-80", "ports-22"]);
  assert.deepEqual(dueCards(p, ["sysmon"], later), []);
  const stats = deckStats(p, "ports", NOW);
  const total = CARDS.filter((c) => c.deck === "ports").length;
  assert.equal(stats.total, total);
  assert.equal(stats.due, 1);
  assert.equal(stats.learning, 1);
  assert.equal(stats.new, total - 2);
  assert.equal(stats.mastered, 0);
});

test("sessions: due first then limited new; cram has every card", () => {
  let p = grade(emptyProgress(), "ports-80", "again", NOW);
  const s = buildSession(p, ["ports"], { newLimit: 10, now: NOW });
  assert.equal(s[0], "ports-80");
  assert.equal(s.length, 11);
  assert.equal(newCards(p, ["ports"], 5).length, 5);
  const cram = cramSession(["ports", "sysmon"], () => 0.3);
  assert.equal(cram.length, CARDS.filter((c) => c.deck === "ports" || c.deck === "sysmon").length);
  assert.equal(new Set(cram).size, cram.length);
});

test("parseProgress drops unknown ids and garbage", () => {
  assert.deepEqual(parseProgress("not json"), emptyProgress());
  assert.deepEqual(parseProgress(null), emptyProgress());
  assert.deepEqual(parseProgress('{"cards":[1,2]}'), emptyProgress());
  const raw = JSON.stringify({
    v: 1,
    cards: {
      "ports-22": { box: 3, due: NOW, reviews: 4, lapses: 1, last: NOW },
      "made-up": { box: 2, due: NOW },
      "ports-80": { box: 9, due: NOW },
      "ports-443": { box: 2, due: "soon" },
      "ports-445": "x",
      "ports-53": { box: 2, due: NOW, reviews: -3 },
    },
  });
  const p = parseProgress(raw);
  assert.deepEqual(Object.keys(p.cards).sort(), ["ports-22", "ports-53"]);
  assert.equal(p.cards["ports-22"].box, 3);
  assert.equal(p.cards["ports-53"].reviews, 0);
});

test("summary and search", () => {
  const sum = summarize({ a: ["good"], b: ["again", "good"], c: ["hard"], d: ["easy"] });
  assert.equal(sum.reviewed, 4);
  assert.equal(sum.ratings, 5);
  assert.equal(sum.pctGood, 50);
  assert.deepEqual(sum.hardest, ["b", "c"]);
  assert.ok(searchCards("kerberoast").length >= 2);
  assert.ok(searchCards("RDP", ["ports"]).every((c) => c.deck === "ports"));
  assert.equal(searchCards("", ["linux"]).length, CARDS.filter((c) => c.deck === "linux").length);
});
