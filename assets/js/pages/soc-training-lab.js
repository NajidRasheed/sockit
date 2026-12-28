import {
  DIFFICULTY, PROGRESS_KEY, SCENARIOS, TRAINING_CATEGORIES, VERDICTS,
  filterScenarios, nextScenario, parseProgress, recordResult, scenarioFromHash, scoreAnswers,, displayOptions } from "../lib/training.js";
import { toolBySlug } from "../tools.js";
import { sendTo } from "../handoff.js";
import { $, attackTag, copyButton, empty, h, pill } from "../ui.js";

const root = document.body?.dataset.root ?? "./";
const baseTitle = document.title;
const list = $("#tl-list");
const view = $("#tl-view");
const catSelect = $("#tl-cat");
const diffSelect = $("#tl-diff");
const progressLine = $("#tl-progress");
const resetBtn = $("#tl-reset");

const catName = (id) => TRAINING_CATEGORIES.find((c) => c.id === id)?.name ?? id;
const SEV = { high: "high", medium: "medium", low: "low" };
const KIND = { log: "log", email: "email", process: "process / command", text: "note", kql: "query" };

// ---- progress in localStorage (completed scenario ids and best score only)

function loadProgress() {
  try {
    return parseProgress(localStorage.getItem(PROGRESS_KEY));
  } catch {
    return { done: {} };
  }
}
let progress = loadProgress();
function saveProgress() {
  try {
    if (Object.keys(progress.done).length) localStorage.setItem(PROGRESS_KEY, JSON.stringify(progress));
    else localStorage.removeItem(PROGRESS_KEY);
  } catch {
    /* storage blocked: progress lasts for this page only */
  }
}

// ---- picker

for (const c of TRAINING_CATEGORIES) catSelect.append(h("option", { value: c.id }, c.name));

function bestText(id) {
  const d = progress.done[id];
  return d ? `✓ best ${d.best}/${d.max}` : "";
}

function renderProgressLine() {
  const ids = Object.keys(progress.done);
  if (!ids.length) {
    progressLine.textContent = `${SCENARIOS.length} scenarios, 3–6 minutes each. Nothing completed yet.`;
    resetBtn.hidden = true;
    return;
  }
  const pts = ids.reduce((n, id) => n + progress.done[id].best, 0);
  const max = ids.reduce((n, id) => n + progress.done[id].max, 0);
  progressLine.textContent = `${ids.length} of ${SCENARIOS.length} completed · ${pts}/${max} points on completed scenarios (${Math.round((pts / max) * 100)}%).`;
  resetBtn.hidden = false;
}

function renderList(current) {
  const shown = filterScenarios({ category: catSelect.value, difficulty: Number(diffSelect.value) });
  renderProgressLine();
  if (!shown.length) {
    list.replaceChildren(h("li", {}, empty("No scenario matches these filters.")));
    return;
  }
  list.replaceChildren(
    ...shown.map((s) => {
      const n = SCENARIOS.indexOf(s) + 1;
      const done = progress.done[s.id];
      return h(
        "li",
        {},
        h(
          "a.pb-tile",
          { href: `#${s.id}`, "aria-current": current?.id === s.id ? "true" : false },
          h("span.pb-tile-num", { "aria-hidden": "true" }, String(n).padStart(2, "0")),
          h("span.pb-tile-name", {}, s.title),
          h(
            "span.pb-tile-count",
            {},
            `${catName(s.category)} · ${DIFFICULTY[s.difficulty]} · ~${s.minutes} min`,
            done ? [" · ", h("strong", {}, bestText(s.id))] : null,
          ),
        ),
      );
    }),
  );
}

// ---- scenario view

function alertCard(s) {
  const a = s.alert;
  return h(
    "div.panel.tl-alert",
    {},
    h("div.toolbar.top", {}, h("h3.tl-h", {}, "Alert"), pill(SEV[a.severity] ?? "neutral", a.severity)),
    h(
      "dl.kv",
      {},
      ["Rule", a.rule, "Host", a.host, "User", a.user, "Time", a.time, "Source", a.source].flatMap((v, i, arr) =>
        i % 2 ? [] : [h("dt", {}, v), h("dd", {}, arr[i + 1])],
      ),
    ),
  );
}

function evidenceBlock(e, i) {
  const tool = e.tool ? toolBySlug(e.tool) : null;
  return h(
    "details.panel.tl-evidence",
    { open: i === 0 ? true : false },
    h("summary", {}, e.label, " ", h("span.hint", {}, `(${KIND[e.kind] ?? e.kind})`)),
    h(
      "div.toolbar.top",
      {},
      copyButton(e.content, "Copy"),
      tool
        ? h("button.small", { type: "button", title: e.send ? `Opens ${tool.name} with the key values from this evidence (stays in your browser). Use Back to return.` : `Opens ${tool.name} with this evidence filled in (stays in your browser). Use Back to return.`, onclick: () => sendTo(tool.slug, e.send ?? e.content) }, `Open in ${tool.name} →`)
        : null,
    ),
    h("pre.output", { tabindex: "0" }, e.content),
  );
}

function questionBlock(q, n) {
  const multi = q.type === "multi";
  const inputs = [];
  const labels = new Map();
  const legend = h("legend", {}, `Q${n}. ${q.prompt}`);
  const hint = h("p.hint.tl-qhint", {}, multi ? "Choose all that apply. Wrong picks cost a point." : "Choose one.");
  const optionsList = h(
    "div.tl-options",
    {},
    displayOptions(q).map((o) => {
      const input = h("input", { type: multi ? "checkbox" : "radio", name: `q-${q.id}`, value: o.id });
      inputs.push(input);
      const mark = h("span.tl-mark");
      const label = h("label.tl-opt", {}, input, " ", h("span", {}, o.text), " ", mark);
      labels.set(o.id, { label, mark });
      return label;
    }),
  );
  const result = h("div.tl-result");
  const fieldset = h("fieldset.metric.tl-q", {}, legend, hint, optionsList, result);

  return {
    q,
    fieldset,
    picked: () => inputs.filter((i) => i.checked).map((i) => i.value),
    reveal(r) {
      for (const i of inputs) i.disabled = true;
      const right = new Set(q.answer);
      for (const [id, { label, mark }] of labels) {
        const chosen = r.picked.includes(id);
        if (right.has(id)) {
          label.classList.add("is-correct");
          mark.replaceChildren(pill("ok", chosen ? "correct" : "missed"));
        } else if (chosen) {
          label.classList.add("is-wrong");
          mark.replaceChildren(pill("high", "wrong pick"));
        }
      }
      const status = !r.answered
        ? pill("neutral", "not answered")
        : r.correct
          ? pill("ok", "correct")
          : r.earned > 0
            ? pill("medium", "partly right")
            : pill("high", "wrong");
      fieldset.classList.add(r.correct ? "tl-q-right" : "tl-q-wrong");
      result.replaceChildren(
        h("p.tl-status", {}, status, " ", h("strong", {}, `${r.earned} / ${r.max} points`)),
        h("p.tl-explain", {}, q.explanation),
      );
    },
  };
}

function toolLinks(s) {
  const tools = s.tools.map(toolBySlug).filter(Boolean);
  return h(
    "div.panel",
    {},
    h("h3.tl-h", {}, "Tools that help"),
    h("ul.tl-tools", {}, tools.map((t) => h("li", {}, h("a", { href: `${root}tools/${t.slug}/` }, t.name), h("span.hint", {}, ` · ${t.job}`)))),
  );
}

function signals(title, items, cls) {
  return h(`div.pb-signal${cls ? `.${cls}` : ""}`, {}, h("h3", {}, title), h("ul", {}, items.map((t) => h("li", {}, t))));
}

function resultText(s, r) {
  const lines = [`SOCkit training: ${s.title}`, `Score: ${r.points}/${r.max} (${r.pct}%), grade ${r.grade.letter}`, `Verdict: ${VERDICTS[s.verdict]}`, ""];
  s.questions.forEach((q, i) => {
    const pq = r.perQuestion[i];
    lines.push(`Q${i + 1}. ${q.prompt} ${pq.correct ? "[correct]" : `[${pq.earned}/${pq.max}]`}`);
  });
  lines.push("", `What happened: ${s.debrief.summary}`);
  return lines.join("\n");
}

/** Two-click confirm (no confirm() dialog): first click arms the button for 4 seconds, second click runs it. */
function armTwoClick(btn, onConfirm) {
  const label = btn.textContent;
  let timer = null;
  btn.addEventListener("click", () => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
      btn.textContent = label;
      onConfirm();
      return;
    }
    btn.textContent = "Click again to confirm";
    timer = setTimeout(() => {
      timer = null;
      btn.textContent = label;
    }, 4000);
  });
}

function renderView(s, focus) {
  if (!s) {
    view.replaceChildren(empty("Choose a scenario above. Read the alert, open the evidence, answer the questions, then check your answers."));
    return;
  }
  const next = nextScenario(s.id, Object.keys(progress.done));
  const blocks = s.questions.map((q, i) => questionBlock(q, i + 1));
  const scoreBox = h("div.tl-score", { "aria-live": "polite" });
  const after = h("div.stack");
  const checkBtn = h("button.primary", { type: "button" }, "Check answers");
  const retryBtn = h("button.ghost", { type: "button", hidden: true, onclick: () => renderView(s, true) }, "Try again");
  const unanswered = h("span.hint");

  checkBtn.addEventListener("click", () => {
    const answers = Object.fromEntries(blocks.map((b) => [b.q.id, b.picked()]));
    const r = scoreAnswers(s, answers);
    r.perQuestion.forEach((pq, i) => blocks[i].reveal(pq));
    const prevBest = progress.done[s.id];
    progress = recordResult(progress, s.id, r.points, r.max, new Date().toISOString());
    saveProgress();
    renderList(s);
    checkBtn.hidden = true;
    retryBtn.hidden = false;
    unanswered.textContent = "";
    const newBest = !prevBest || r.points / r.max > prevBest.best / prevBest.max;
    scoreBox.replaceChildren(
      h(
        "div.panel.tl-score-panel",
        {},
        h("p.tl-score-line", {}, h("strong", {}, `${r.points} / ${r.max} points`), ` · ${r.pct}% · Grade ${r.grade.letter}: ${r.grade.label}`),
        h("p.hint.tl-score-note", {}, `Correct verdict: ${VERDICTS[s.verdict]}. `, newBest ? "Saved as your best score." : `Your best is ${prevBest.best}/${prevBest.max}.`),
        h("div.toolbar", {}, copyButton(() => resultText(s, r), "Copy my results")),
      ),
    );
    after.replaceChildren(debrief(s), navBar(s, nextScenario(s.id, Object.keys(progress.done))));
    scoreBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  // Gentle nudge while questions are still open (does not block checking).
  const form = h("form.tl-form", { onsubmit: (e) => e.preventDefault(), onchange: () => {
    const open = blocks.filter((b) => !b.picked().length).length;
    unanswered.textContent = open ? `${open} question${open === 1 ? "" : "s"} still unanswered.` : "All answered.";
  } }, blocks.map((b) => b.fieldset));

  view.replaceChildren(
    h(
      "div.panel.pb-head",
      {},
      h("h2", { id: "tl-title", tabindex: "-1" }, s.title),
      h("p.tl-meta", {}, pill("neutral", catName(s.category)), " ", pill("neutral", DIFFICULTY[s.difficulty]), " ", h("span.hint", {}, `about ${s.minutes} minutes`)),
      h("p", {}, s.brief),
    ),
    alertCard(s),
    h("h3", {}, "Evidence"),
    ...s.evidence.map(evidenceBlock),
    h("h3", {}, "Questions"),
    form,
    h("div.toolbar", {}, checkBtn, retryBtn, unanswered, h("span.spacer"), h("a.btn", { href: `#${next.id}` }, "Skip to next scenario →")),
    scoreBox,
    after,
    toolLinks(s),
  );
  document.title = `${s.title} · Training lab | SOCkit`;
  if (focus) {
    const t = $("#tl-title");
    t?.focus({ preventScroll: true });
    t?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function debrief(s) {
  const d = s.debrief;
  return h(
    "section.panel.tl-debrief",
    { "aria-labelledby": "tl-debrief-h" },
    h("h3.tl-h", { id: "tl-debrief-h" }, "Debrief"),
    h("p", {}, h("strong", {}, `${VERDICTS[s.verdict]}. `), d.summary),
    h("div.pb-attack.tl-attack", {}, h("span.hint", {}, "ATT&CK "), attackTag(s.attack.join(","), root)),
    h("div.pb-signals", {}, signals("Key evidence", d.evidence, s.verdict === "tp" ? "tp" : "fp"), signals("Containment and follow-up", d.containment, "esc")),
  );
}

function navBar(s, next) {
  return h(
    "div.toolbar",
    {},
    h("button.primary", { type: "button", onclick: () => { location.hash = next.id; } }, `Next scenario: ${next.title} →`),
    h("a.btn.ghost", { href: "#", onclick: (e) => { e.preventDefault(); history.pushState(null, "", location.pathname + location.search); route(false); window.scrollTo({ top: 0, behavior: "smooth" }); } }, "All scenarios"),
  );
}

// ---- routing and controls

function route(focus) {
  const s = scenarioFromHash(location.hash);
  renderList(s);
  renderView(s, focus);
  if (!s) document.title = baseTitle;
}

catSelect.addEventListener("change", () => renderList(scenarioFromHash(location.hash)));
diffSelect.addEventListener("change", () => renderList(scenarioFromHash(location.hash)));

armTwoClick(resetBtn, () => {
  progress = { done: {} };
  saveProgress();
  route(false);
});

window.addEventListener("hashchange", () => route(true));
route(!!location.hash);
