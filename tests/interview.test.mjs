import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CATEGORIES, DRAFTS_KEY, LEVELS, PROGRESS_KEY, QUESTIONS, RATINGS,
  allStrings, buildMock, categoryStats, coverage, filterQuestions, formatTime, mockSummary, nextQuestion,
  parseProgress, questionById, questionText, recordRating, seededRng, studyList,
} from "../assets/js/lib/interview.js";

const CAT_IDS = new Set(CATEGORIES.map((c) => c.id));

test("interview: 80+ questions, unique ids, every category has at least 5", () => {
  assert.ok(QUESTIONS.length >= 80, `only ${QUESTIONS.length}`);
  const ids = QUESTIONS.map((q) => q.id);
  assert.equal(new Set(ids).size, ids.length, "duplicate id");
  for (const c of CATEGORIES) assert.ok(QUESTIONS.filter((q) => q.cat === c.id).length >= 5, `${c.id} has fewer than 5`);
  for (const l of LEVELS) assert.ok(QUESTIONS.some((q) => q.level === l), `no ${l}`);
  assert.equal(PROGRESS_KEY, "sockit-interview");
  assert.equal(DRAFTS_KEY, "sockit-interview-drafts");
});

test("interview: every question is well-formed", () => {
  for (const q of QUESTIONS) {
    assert.match(q.id, /^[a-z0-9-]+$/, q.id);
    assert.ok(CAT_IDS.has(q.cat), `${q.id} cat ${q.cat}`);
    assert.ok(LEVELS.includes(q.level), `${q.id} level`);
    assert.ok(q.q.trim().length > 15 && /[?.]\)?$/.test(q.q.trim()), `${q.id} question text`);
    assert.ok(Array.isArray(q.points) && q.points.length >= 3 && q.points.length <= 7, `${q.id} has ${q.points.length} points`);
    for (const p of q.points) assert.ok(typeof p === "string" && p.trim().length > 5, `${q.id} point`);
    assert.ok(q.answer.length >= 250 && q.answer.length <= 1500, `${q.id} answer length ${q.answer.length}`);
    const sentences = q.answer.split(/[.!?](?:\s|$)/).filter((s) => s.trim().length > 3).length;
    assert.ok(sentences >= 3 && sentences <= 9, `${q.id} answer has ${sentences} sentences`);
    for (const k of ["pitfalls", "followups"]) if (k in q) assert.ok(Array.isArray(q[k]), `${q.id} ${k}`);
  }
});

test("interview: behavioural answers give STAR guidance where they ask for a story", () => {
  const stories = QUESTIONS.filter((q) => q.cat === "behavioural" && /tell me about a time|mistake|disagreed|under pressure/i.test(q.q));
  assert.ok(stories.length >= 3);
  for (const q of stories) assert.match(q.answer + q.points.join(" "), /STAR/, q.id);
});

test("interview: only documentation IPs (or private ranges) and .example domains", () => {
  const ipOk = (ip) => {
    const o = ip.split(".").map(Number);
    if (o.some((n) => n > 255)) return true; // not an IP
    return (o[0] === 192 && o[1] === 0 && o[2] === 2) || (o[0] === 198 && o[1] === 51 && o[2] === 100) || (o[0] === 203 && o[1] === 0 && o[2] === 113)
      || o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) || o[0] === 127;
  };
  for (const s of allStrings()) {
    for (const ip of s.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []) assert.ok(ipOk(ip), `unsafe IP ${ip} in: ${s.slice(0, 60)}`);
    for (const d of s.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|ru|cn|xyz|info|biz|us|de)\b/gi) ?? []) assert.fail(`real-looking domain ${d}`);
  }
});

test("interview: coverage math ignores duplicates and out-of-range ticks", () => {
  const q = QUESTIONS[0];
  assert.deepEqual({ ...coverage(q, []), missed: undefined }, { covered: 0, total: q.points.length, pct: 0, missed: undefined });
  const all = q.points.map((_, i) => i);
  assert.equal(coverage(q, all).pct, 100);
  assert.equal(coverage(q, [0, 0, 0, 99, -1, 1.5, "x"]).covered, 1);
  const five = { points: ["a", "b", "c", "d", "e"] };
  const c = coverage(five, [0, 2]);
  assert.equal(c.pct, 40);
  assert.deepEqual(c.missed, ["b", "d", "e"]);
  assert.equal(coverage({ points: ["a", "b", "c"] }, [0]).pct, 33);
});

test("interview: filterQuestions by category, level and search", () => {
  assert.equal(filterQuestions().length, QUESTIONS.length);
  const win = filterQuestions({ cat: "windows" });
  assert.ok(win.length >= 5 && win.every((q) => q.cat === "windows"));
  assert.ok(filterQuestions({ level: "L2" }).every((q) => q.level === "L2"));
  const k = filterQuestions({ search: "kerberoasting" });
  assert.ok(k.some((q) => q.id === "kerberoasting"));
  assert.ok(filterQuestions({ search: "DMARC alignment" }).some((q) => q.id === "spf-dkim-dmarc"));
  assert.equal(filterQuestions({ search: "zzqqxx-nothing" }).length, 0);
});

test("interview: parseProgress drops garbage, unknown ids and bad ratings", () => {
  assert.deepEqual(parseProgress(null), { ratings: {} });
  assert.deepEqual(parseProgress("not json"), { ratings: {} });
  assert.deepEqual(parseProgress("[1,2]"), { ratings: {} });
  assert.deepEqual(parseProgress({ ratings: [] }), { ratings: {} });
  const id = QUESTIONS[0].id;
  const p = parseProgress(JSON.stringify({ ratings: {
    [id]: { r: "nailed", n: 3, at: 1700000000000 },
    "no-such-question": { r: "okay", n: 1, at: 1 },
    [QUESTIONS[1].id]: { r: "brilliant", n: 1 },
    [QUESTIONS[2].id]: { r: "again", n: -4, at: "yesterday" },
    __proto__: { r: "okay" },
  } }));
  assert.deepEqual(Object.keys(p.ratings).sort(), [id, QUESTIONS[2].id].sort());
  assert.deepEqual(p.ratings[QUESTIONS[2].id], { r: "again", n: 1, at: 0 });
});

test("interview: recordRating counts ratings and ignores unknowns, without mutating input", () => {
  const id = QUESTIONS[3].id;
  const p0 = { ratings: {} };
  const p1 = recordRating(p0, id, "again", 1000);
  const p2 = recordRating(p1, id, "nailed", 2000);
  assert.deepEqual(p0, { ratings: {} });
  assert.deepEqual(p2.ratings[id], { r: "nailed", n: 2, at: 2000 });
  assert.deepEqual(recordRating(p2, "nope", "okay"), p2);
  assert.deepEqual(recordRating(p2, id, "meh"), p2);
  assert.ok(Object.keys(RATINGS).length === 3);
  const s = categoryStats(p2);
  assert.equal(s[QUESTIONS[3].cat].nailed, 1);
});

test("interview: nextQuestion serves unseen first, then weakest, and is deterministic with a seed", () => {
  const pool = QUESTIONS.slice(0, 4);
  let p = { ratings: {} };
  p = recordRating(p, pool[0].id, "nailed", 10);
  p = recordRating(p, pool[1].id, "again", 20);
  p = recordRating(p, pool[2].id, "okay", 30);
  assert.equal(nextQuestion(p, pool, seededRng(1)).id, pool[3].id, "unseen first");
  p = recordRating(p, pool[3].id, "okay", 40);
  assert.equal(nextQuestion(p, pool, seededRng(1)).id, pool[1].id, "then 'again'");
  assert.notEqual(nextQuestion(p, pool, seededRng(1), pool[1].id).id, pool[1].id, "avoids the current question");
  const a = Array.from({ length: 5 }, (_, i) => nextQuestion({ ratings: {} }, QUESTIONS, seededRng(42 + i)).id);
  const b = Array.from({ length: 5 }, (_, i) => nextQuestion({ ratings: {} }, QUESTIONS, seededRng(42 + i)).id);
  assert.deepEqual(a, b);
  assert.equal(nextQuestion({ ratings: {} }, [], seededRng(1)), null);
});

test("interview: buildMock has 8 unique questions with a scenario and a behavioural question", () => {
  for (let seed = 1; seed <= 50; seed++) {
    const m = buildMock(seededRng(seed));
    assert.equal(m.length, 8);
    assert.equal(new Set(m.map((q) => q.id)).size, 8);
    assert.ok(m.some((q) => q.cat === "scenario"), `seed ${seed} scenario`);
    assert.ok(m.some((q) => q.cat === "behavioural"), `seed ${seed} behavioural`);
    assert.ok(new Set(m.map((q) => q.cat)).size >= 6, `seed ${seed} variety`);
  }
  assert.deepEqual(buildMock(seededRng(7)).map((q) => q.id), buildMock(seededRng(7)).map((q) => q.id));
  assert.equal(buildMock(seededRng(3), 12).length, 12);
});

test("interview: mock summary and study list", () => {
  const m = buildMock(seededRng(9));
  const results = m.map((q, i) => ({ id: q.id, ticked: i % 2 ? q.points.map((_, j) => j) : [0] }));
  const s = mockSummary(results);
  assert.equal(s.rows.length, 8);
  assert.equal(s.weak.length, 4);
  const text = studyList(results);
  assert.match(text, /Study list/);
  assert.ok(text.includes(m[0].q));
  assert.ok(text.includes("missed: " + m[0].points[1]));
  const perfect = studyList(m.map((q) => ({ id: q.id, ticked: q.points.map((_, j) => j) })));
  assert.match(perfect, /100%/);
});

test("interview: helpers", () => {
  assert.equal(formatTime(120), "2:00");
  assert.equal(formatTime(5), "0:05");
  assert.equal(formatTime(-3), "0:00");
  const q = questionById("cia-triad");
  const t = questionText(q);
  assert.ok(t.includes(q.q) && t.includes(q.answer) && t.includes("Key points"));
});
