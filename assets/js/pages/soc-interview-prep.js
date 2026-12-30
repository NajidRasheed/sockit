import { micButton } from "../voice.js";
import {
  CATEGORIES, DRAFTS_KEY, LEVELS, PROGRESS_KEY, QUESTIONS, RATINGS,
  buildMock, catName, categoryStats, coverage, filterQuestions, formatTime, mockSummary, nextQuestion,
  parseProgress, questionById, questionText, recordRating, studyList,
} from "../lib/interview.js";
import { $, copyButton, empty, h, toast } from "../ui.js";

const main = $("#iv-main");
const catList = $("#iv-cats");
const overall = $("#iv-overall");
const resetBtn = $("#iv-reset");
const tabs = [...document.querySelectorAll(".iv-mode")];

const TIME_LIMIT = 120;
const state = {
  mode: "browse",
  cat: "",
  level: "",
  search: "",
  timerOn: true,
  practice: null, // { q, revealed, ticked:Set }
  mock: null, // { list, i, revealed, ticked:Set, results:[], done }
};
const kids = (...c) => c.flat(Infinity).filter((x) => x != null && x !== false);

// ---- storage: ratings in localStorage, drafts in sessionStorage only

function loadProgress() {
  try {
    return parseProgress(localStorage.getItem(PROGRESS_KEY));
  } catch {
    return { ratings: {} };
  }
}
let progress = loadProgress();
function saveProgress() {
  try {
    if (Object.keys(progress.ratings).length) localStorage.setItem(PROGRESS_KEY, JSON.stringify(progress));
    else localStorage.removeItem(PROGRESS_KEY);
  } catch {
    /* storage blocked: ratings last for this page only */
  }
}
let drafts = {};
try {
  const d = JSON.parse(sessionStorage.getItem(DRAFTS_KEY) ?? "{}");
  if (d && typeof d === "object" && !Array.isArray(d)) for (const [k, v] of Object.entries(d)) if (questionById(k) && typeof v === "string") drafts[k] = v.slice(0, 20000);
} catch {
  drafts = {};
}
function saveDraft(id, text) {
  if (text.trim()) drafts[id] = text;
  else delete drafts[id];
  try {
    sessionStorage.setItem(DRAFTS_KEY, JSON.stringify(drafts));
  } catch {
    /* ignore */
  }
}

// ---- timer

let timer = null;
function stopTimer() {
  clearInterval(timer);
  timer = null;
}
function timerBlock() {
  const out = h("span.iv-time", { "aria-live": "off" }, formatTime(TIME_LIMIT));
  const wrap = h("div.iv-timer", {});
  let left = TIME_LIMIT;
  const tick = () => {
    out.textContent = left > 0 ? formatTime(left) : "Time's up";
    wrap.classList.toggle("warn", left <= 30 && left > 0);
    wrap.classList.toggle("over", left <= 0);
  };
  const start = () => {
    stopTimer();
    left = TIME_LIMIT;
    tick();
    if (!state.timerOn) return;
    timer = setInterval(() => {
      left--;
      tick();
      if (left <= 0) stopTimer();
    }, 1000);
  };
  const toggle = h("input", { type: "checkbox", checked: state.timerOn, onchange: (e) => {
    state.timerOn = e.target.checked;
    wrap.classList.toggle("off", !state.timerOn);
    start();
  } });
  wrap.classList.toggle("off", !state.timerOn);
  wrap.append(
    h("span.iv-clock", { "aria-hidden": "true" }, "⏱"),
    out,
    h("button.small.ghost", { type: "button", onclick: start, title: "Restart the 2:00 countdown" }, "Restart"),
    h("label.check", {}, toggle, "Timer"),
  );
  start();
  return wrap;
}

// ---- sidebar

function renderSide() {
  const stats = categoryStats(progress);
  const item = (id, name, s) =>
    h("li", {},
      h("button.iv-cat", { type: "button", "aria-pressed": state.cat === id ? "true" : "false", onclick: () => {
        state.cat = id;
        if (state.mode === "practise") state.practice = null;
        render();
      } },
        h("span.iv-cat-name", {}, name),
        h("span.iv-cat-count", {}, s.rated ? `${s.rated}/${s.total}` : String(s.total)),
        h("span.iv-bar", { "aria-hidden": "true" }, barFill(s.total ? s.nailed / s.total : 0, "nailed"), barFill(s.total ? (s.rated - s.nailed) / s.total : 0, "rated")),
      ));
  const all = Object.values(stats).reduce((a, s) => ({ total: a.total + s.total, rated: a.rated + s.rated, nailed: a.nailed + s.nailed }), { total: 0, rated: 0, nailed: 0 });
  catList.replaceChildren(item("", "All questions", all), ...CATEGORIES.map((c) => item(c.id, c.name, stats[c.id])));
  overall.textContent = all.rated
    ? `Practised ${all.rated} of ${all.total} · ${all.nailed} nailed. Bars: dark = nailed, light = practised.`
    : `${all.total} questions. Practise some to track progress here.`;
  resetBtn.hidden = !all.rated;
  if (state.mode === "mock") catList.closest(".iv-side").classList.add("muted");
  else catList.closest(".iv-side").classList.remove("muted");
}
function barFill(frac, kind) {
  const s = h(`span.iv-bar-${kind}`, {});
  s.style.width = `${Math.max(0, Math.min(1, frac)) * 100}%`;
  return s;
}

// ---- shared question pieces

const metaRow = (q, extra) =>
  h("div.iv-meta", {}, h("span.iv-tag", {}, catName(q.cat)), h(`span.iv-tag.lvl-${q.level.toLowerCase()}`, {}, q.level), extra);

function ratingTag(id) {
  const r = progress.ratings[id];
  return r ? h(`span.iv-tag.rate-${r.r}`, { title: `Rated ${r.n} time${r.n === 1 ? "" : "s"}` }, RATINGS[r.r]) : null;
}

function detailBlock(q, { pointsAsChecklist = null } = {}) {
  return h("div.iv-detail", {},
    pointsAsChecklist ?? h("div.iv-points", {}, h("h3", {}, "Key points a strong answer covers"), h("ul", {}, q.points.map((p) => h("li", {}, p)))),
    h("div.iv-answer", {}, h("h3", {}, q.cat === "behavioural" ? "How to answer (STAR guidance)" : "Model answer"), h("p", {}, q.answer)),
    q.pitfalls?.length ? h("div.iv-pitfalls", {}, h("h3", {}, "Weak answers to avoid"), h("ul", {}, q.pitfalls.map((p) => h("li", {}, p)))) : null,
    q.followups?.length ? h("div.iv-followups", {}, h("h3", {}, "Likely follow-ups"), h("ul", {}, q.followups.map((p) => h("li", {}, p)))) : null,
  );
}

function checklist(q, ticked, onChange) {
  const score = h("p.iv-score", {});
  const upd = () => {
    const c = coverage(q, [...ticked]);
    score.replaceChildren(h("strong", {}, `${c.covered}/${c.total} covered`), ` (${c.pct}%)`);
    score.className = `iv-score ${c.pct >= 70 ? "good" : c.pct >= 40 ? "mid" : "low"}`;
  };
  const items = q.points.map((p, i) =>
    h("li", {}, h("label.iv-tick", {},
      h("input", { type: "checkbox", checked: ticked.has(i), onchange: (e) => {
        if (e.target.checked) ticked.add(i);
        else ticked.delete(i);
        upd();
        onChange?.();
      } }),
      h("span", {}, p))));
  upd();
  return h("div.iv-points", {}, h("h3", {}, "Tick the points you covered"), h("ul.iv-checklist", {}, items), score);
}

function draftBox(q) {
  const ta = h("textarea.iv-draft", { "aria-label": "Your answer draft", placeholder: "Answer out loud, or draft it here. Bullet points are fine.", spellcheck: "true" });
  ta.value = drafts[q.id] ?? "";
  ta.addEventListener("input", () => saveDraft(q.id, ta.value));
  const mic = micButton(ta, { append: true, continuous: true, label: "Answer by voice" });
  return h("div.iv-draft-wrap", {}, mic ? h("div.iv-voice", {}, mic, h("span.hint", {}, "Speak your answer as you would in the interview; the words land in the draft box.")) : null, ta,
    h("p.hint", {}, mic ? "Drafts stay in this tab only (session storage) and are cleared when you close it. Typed text is never uploaded; for voice, see the note when you first press the mic." : "Drafts stay in this tab only (session storage) and are cleared when you close it. Nothing is uploaded."));
}

// ---- Browse

function renderBrowse() {
  const search = h("input", { type: "search", placeholder: "Search questions, points, answers…", "aria-label": "Search questions", value: state.search });
  const level = h("select.inline-select", { "aria-label": "Level" }, h("option", { value: "" }, "L1 + L2"), LEVELS.map((l) => h("option", { value: l }, l)));
  level.value = state.level;
  const list = h("div.iv-list", {});
  const count = h("p.hint.iv-count", {});
  const draw = () => {
    state.search = search.value;
    state.level = level.value;
    const shown = filterQuestions({ cat: state.cat, level: state.level, search: state.search });
    count.textContent = `${shown.length} question${shown.length === 1 ? "" : "s"}${state.cat ? ` in ${catName(state.cat)}` : ""}`;
    if (!shown.length) return list.replaceChildren(empty("No question matches. Try another word or category."));
    list.replaceChildren(...shown.map((q) =>
      h("details.iv-item", {},
        h("summary", {}, h("span.iv-item-q", {}, q.q), metaRow(q, ratingTag(q.id))),
        detailBlock(q),
        h("div.toolbar", {},
          h("button.small", { type: "button", onclick: () => startPractice(q) }, "Practise this"),
          copyButton(() => questionText(q), "Copy question + model answer"))),
    ));
  };
  search.addEventListener("input", draw);
  const searchMic = micButton(search);
  level.addEventListener("change", draw);
  main.replaceChildren(h("div.panel.iv-panel", {},
    h("div.iv-browse-bar", {}, search, searchMic, level), count, list));
  draw();
}

// ---- Practise

function poolForPractice() {
  return filterQuestions({ cat: state.cat, level: state.level });
}
function startPractice(q) {
  state.practice = { q, revealed: false, ticked: new Set() };
  setMode("practise");
}
function nextPractice() {
  const pool = poolForPractice();
  const q = nextQuestion(progress, pool.length ? pool : QUESTIONS, Math.random, state.practice?.q?.id);
  state.practice = { q, revealed: false, ticked: new Set() };
  renderPractice();
}

function renderPractice() {
  if (!state.practice) return nextPractice();
  const p = state.practice;
  const q = p.q;
  const level = h("select.inline-select", { "aria-label": "Level" }, h("option", { value: "" }, "L1 + L2"), LEVELS.map((l) => h("option", { value: l }, l)));
  level.value = state.level;
  level.addEventListener("change", () => {
    state.level = level.value;
    nextPractice();
  });
  const pool = poolForPractice();
  const seen = pool.filter((x) => progress.ratings[x.id]).length;

  const actions = h("div.toolbar.iv-actions", {});
  const body = h("div.iv-reveal", {});
  const reveal = () => {
    if (p.revealed) return;
    p.revealed = true;
    stopTimer();
    drawRevealed();
  };
  function drawRevealed() {
    body.replaceChildren(detailBlock(q, { pointsAsChecklist: checklist(q, p.ticked) }));
    actions.replaceChildren(...kids(
      h("span.hint", {}, "How did it go?"),
      Object.entries(RATINGS).map(([k, label]) => h(`button.iv-rate.rate-${k}`, { type: "button", onclick: () => rate(k) }, label)),
      h("span.spacer", {}),
      copyButton(() => questionText(q), "Copy question + model answer"),
      h("button.small.ghost", { type: "button", onclick: nextPractice, title: "Next without rating (N)" }, "Skip"),
    ));
  }
  function rate(k) {
    progress = recordRating(progress, q.id, k);
    saveProgress();
    renderSide();
    toast(`Rated "${RATINGS[k]}"`);
    nextPractice();
  }
  if (p.revealed) drawRevealed();
  else actions.replaceChildren(
    h("button.primary", { type: "button", onclick: reveal }, "Reveal key points"),
    h("button.ghost", { type: "button", onclick: nextPractice }, "Skip"),
  );
  p.reveal = reveal;

  main.replaceChildren(h("div.panel.iv-panel.iv-card", {},
    h("div.iv-card-top", {},
      h("p.hint.iv-count", {}, `${state.cat ? catName(state.cat) : "All categories"} · ${seen}/${pool.length} practised · unseen first, then weakest`),
      level),
    metaRow(q, ratingTag(q.id)),
    h("h2.iv-question", {}, q.q),
    p.revealed ? null : timerBlock(),
    draftBox(q),
    actions,
    body,
  ));
  if (p.revealed) stopTimer();
}

// ---- Mock interview

function renderMock() {
  stopTimer();
  const m = state.mock;
  if (!m) {
    main.replaceChildren(h("div.panel.iv-panel.iv-mock-start", {},
      h("h2", {}, "Mock interview"),
      h("p", {}, "Eight questions mixed across categories, like a real first-round SOC interview: technical questions, at least one scenario and a behavioural question to finish."),
      h("ul.iv-howto", {},
        h("li", {}, "Answer each one out loud or in the draft box, ideally within 2 minutes."),
        h("li", {}, "Reveal, then tick the key points you genuinely covered."),
        h("li", {}, "At the end you get coverage per question and a study list of weak topics.")),
      h("div.toolbar", {}, h("button.primary", { type: "button", onclick: () => {
        state.mock = { list: buildMock(), i: 0, revealed: false, ticked: new Set(), results: [], done: false };
        renderMock();
      } }, "Start mock interview"))));
    return;
  }
  if (m.done) return renderMockSummary();
  const q = m.list[m.i];
  const body = h("div.iv-reveal", {});
  const actions = h("div.toolbar.iv-actions", {});
  const last = m.i === m.list.length - 1;
  const next = () => {
    if (!m.revealed) return;
    m.results.push({ id: q.id, ticked: [...m.ticked] });
    if (last) m.done = true;
    else Object.assign(m, { i: m.i + 1, revealed: false, ticked: new Set() });
    renderMock();
  };
  const reveal = () => {
    if (m.revealed) return;
    m.revealed = true;
    stopTimer();
    main.querySelector(".iv-timer")?.remove();
    body.replaceChildren(detailBlock(q, { pointsAsChecklist: checklist(q, m.ticked) }));
    actions.replaceChildren(h("button.primary", { type: "button", onclick: next }, last ? "Finish and see summary" : "Next question"));
  };
  m.reveal = reveal;
  m.next = next;
  actions.replaceChildren(h("button.primary", { type: "button", onclick: reveal }, "Reveal key points"));
  const steps = h("ol.iv-steps", { "aria-label": "Progress" }, m.list.map((_, i) => h(`li${i < m.i ? ".done" : i === m.i ? ".now" : ""}`, {}, String(i + 1))));
  main.replaceChildren(h("div.panel.iv-panel.iv-card", {},
    h("div.iv-card-top", {},
      h("p.hint.iv-count", {}, `Question ${m.i + 1} of ${m.list.length}`),
      steps,
      h("button.small.ghost", { type: "button", onclick: () => {
        state.mock = null;
        renderMock();
      } }, "Quit mock")),
    metaRow(q),
    h("h2.iv-question", {}, q.q),
    timerBlock(),
    draftBox(q),
    actions,
    body,
  ));
}

function renderMockSummary() {
  const m = state.mock;
  const sum = mockSummary(m.results);
  const text = studyList(m.results);
  const rows = sum.rows.map((r, i) => {
    const bar = h("span.iv-bar.wide", { "aria-hidden": "true" }, barFill(r.pct / 100, r.pct >= 70 ? "nailed" : "rated"));
    return h("tr", {},
      h("td", {}, String(i + 1)),
      h("td", {}, h("span.iv-sum-q", {}, r.question), h("span.hint", {}, catName(r.cat))),
      h("td.iv-pct", {}, `${r.pct}%`, bar));
  });
  main.replaceChildren(h("div.panel.iv-panel", {},
    h("h2", {}, `Mock complete: ${sum.avg}% average coverage`),
    h("p.hint", {}, sum.weak.length ? `${sum.weak.length} question${sum.weak.length === 1 ? "" : "s"} under 70% coverage made the study list.` : "Every answer covered at least 70% of the key points."),
    h("div.table-wrap", {}, h("table.data.iv-sum", {}, h("thead", {}, h("tr", {}, h("th", {}, "#"), h("th", {}, "Question"), h("th", {}, "Coverage"))), h("tbody", {}, rows))),
    h("h3", {}, "Study list"),
    h("pre.output.iv-study", {}, text),
    h("div.toolbar", {},
      copyButton(text, "Copy study list"),
      h("button.primary", { type: "button", onclick: () => {
        state.mock = { list: buildMock(), i: 0, revealed: false, ticked: new Set(), results: [], done: false };
        renderMock();
      } }, "New mock interview"),
      h("button.ghost", { type: "button", onclick: () => {
        state.mock = null;
        renderMock();
      } }, "Back"))));
}

// ---- mode switching, keyboard, reset

function setMode(mode) {
  state.mode = mode;
  if (location.hash.slice(1) !== mode) history.replaceState(null, "", `#${mode}`);
  render();
}
function render() {
  stopTimer();
  for (const t of tabs) t.setAttribute("aria-selected", String(t.dataset.mode === state.mode));
  renderSide();
  if (state.mode === "practise") renderPractice();
  else if (state.mode === "mock") renderMock();
  else renderBrowse();
}
for (const t of tabs) t.addEventListener("click", () => setMode(t.dataset.mode));

document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const tag = e.target?.tagName;
  if (tag === "TEXTAREA" || tag === "INPUT" || tag === "SELECT" || e.target?.isContentEditable) return;
  const k = e.key.toLowerCase();
  if (state.mode === "practise" && state.practice) {
    if (k === "r") state.practice.reveal?.();
    else if (k === "n") nextPractice();
    else return;
  } else if (state.mode === "mock" && state.mock && !state.mock.done) {
    if (k === "r") state.mock.reveal?.();
    else if (k === "n") state.mock.next?.();
    else return;
  } else return;
  e.preventDefault();
});

/** Two-click confirm (no confirm() dialog). */
(function armReset() {
  const label = resetBtn.textContent;
  let t = null;
  resetBtn.addEventListener("click", () => {
    if (t) {
      clearTimeout(t);
      t = null;
      resetBtn.textContent = label;
      progress = { ratings: {} };
      saveProgress();
      render();
      toast("Progress reset");
      return;
    }
    resetBtn.textContent = "Click again to confirm";
    t = setTimeout(() => {
      t = null;
      resetBtn.textContent = label;
    }, 4000);
  });
})();

const initial = location.hash.slice(1);
const linked = questionById(initial);
if (linked) startPractice(linked);
else setMode(["browse", "practise", "mock"].includes(initial) ? initial : "browse");
