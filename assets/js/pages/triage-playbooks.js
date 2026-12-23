import { PLAYBOOKS, allSteps, caseNote, playbookFromHash, progress, toTicket } from "../lib/playbooks.js";
import { toolBySlug } from "../tools.js";
import { $, attackTag, caseButton, copyButton, debounce, empty, h, ticketButton } from "../ui.js";

// Ticks and notes live in sessionStorage so they survive a trip to a linked tool and back in this tab.
const KEY = "sockit-playbook";
const root = document.body?.dataset.root ?? "./";

function load() {
  try {
    const s = JSON.parse(sessionStorage.getItem(KEY) ?? "{}");
    return { done: new Set(Array.isArray(s.done) ? s.done : []), notes: s.notes && typeof s.notes === "object" ? s.notes : {} };
  } catch {
    return { done: new Set(), notes: {} };
  }
}
const state = load();
function save() {
  try {
    const notes = Object.fromEntries(Object.entries(state.notes).filter(([, v]) => String(v).trim()));
    sessionStorage.setItem(KEY, JSON.stringify({ done: [...state.done], notes }));
  } catch {
    /* storage blocked: state stays in memory for this page */
  }
}
const saveSoon = debounce(save, 300);

const list = $("#pb-list");
const view = $("#pb-view");
const tileCounts = new Map();
const baseTitle = document.title;

function countText(pb) {
  const p = progress(pb, state.done);
  return p.done ? `${p.done}/${p.total} done` : `${p.total} steps`;
}

function renderList(current) {
  tileCounts.clear();
  list.replaceChildren(
    ...PLAYBOOKS.map((pb, i) => {
      const count = h("span.pb-tile-count", {}, countText(pb));
      tileCounts.set(pb.id, count);
      return h(
        "li",
        {},
        h(
          "a.pb-tile",
          { href: `#${pb.id}`, "aria-current": current?.id === pb.id ? "true" : false },
          h("span.pb-tile-num", { "aria-hidden": "true" }, String(i + 1).padStart(2, "0")),
          h("span.pb-tile-name", {}, pb.name),
          count,
        ),
      );
    }),
  );
}

function codeBlock(label, code) {
  return h(
    "div.pb-query",
    {},
    h("div.pb-query-head", {}, h("span.hint", {}, label), copyButton(code, "Copy query")),
    h("pre.output.pb-code", { tabindex: "0" }, code),
  );
}

function stepItem(pb, step, onToggle) {
  const id = `pb-${step.key.replace(/[^a-z0-9-]/gi, "-")}`;
  const box = h("input", { type: "checkbox", id });
  box.checked = state.done.has(step.key);
  const li = h("li.pb-step");
  li.classList.toggle("is-done", box.checked);
  box.addEventListener("change", () => {
    if (box.checked) state.done.add(step.key);
    else state.done.delete(step.key);
    li.classList.toggle("is-done", box.checked);
    save();
    onToggle();
  });

  const tool = step.tool ? toolBySlug(step.tool) : null;
  const queries = [step.kql && ["KQL · Microsoft Sentinel / Defender XDR", step.kql], step.spl && ["SPL · Splunk", step.spl]].filter(Boolean);

  const noteBox = h("textarea.pb-note-input", { id: `${id}-note`, rows: "2", placeholder: "What you found, values checked, who you spoke to…" });
  noteBox.value = state.notes[step.key] ?? "";
  noteBox.addEventListener("input", () => {
    state.notes[step.key] = noteBox.value;
    noteDetails.classList.toggle("has-note", !!noteBox.value.trim());
    saveSoon();
  });
  const noteDetails = h(
    "details.pb-note",
    { open: noteBox.value.trim() ? true : false },
    h("summary", {}, "Note"),
    h("label.visually-hidden", { for: `${id}-note` }, `Note for: ${step.text}`),
    noteBox,
  );
  noteDetails.classList.toggle("has-note", !!noteBox.value.trim());

  li.append(...[
    h("div.pb-step-main", {}, box, h("label.pb-step-text", { for: id }, step.text)),
    step.why ? h("p.pb-why", {}, h("strong", {}, "Why: "), step.why) : null,
    h(
      "div.pb-step-actions",
      {},
      tool ? h("a.btn.pb-tool", { href: `${root}tools/${tool.slug}/`, title: tool.job }, `Open ${tool.name} →`) : null,
      step.attack?.length ? h("span.pb-attack", {}, attackTag(step.attack.join(","), root)) : null,
      caseButton(() => ({ kind: "note", text: caseNote(pb, step, { done: state.done.has(step.key), note: state.notes[step.key] ?? "" }) })),
    ),
    queries.length
      ? h("details.pb-queries", {}, h("summary", {}, queries.length > 1 ? "Example queries (KQL, SPL)" : `Example query (${queries[0][0].split(" ")[0]})`), queries.map(([l, q]) => codeBlock(l, q)))
      : null,
    noteDetails,
  ].filter(Boolean)
  );
  return li;
}

function signals(title, items, cls) {
  return h(`div.pb-signal.${cls}`, {}, h("h3", {}, title), h("ul", {}, items.map((t) => h("li", {}, t))));
}

function renderView(pb) {
  if (!pb) {
    view.replaceChildren(empty("Choose an alert type above to open its runbook. Each one links to the SOCkit tools and queries for that step."));
    return;
  }
  const bar = h("span");
  const barText = h("span.pb-progress-text");
  const phaseCounts = [];
  const update = () => {
    const p = progress(pb, state.done);
    bar.style.width = `${p.pct}%`;
    barText.textContent = `${p.done} of ${p.total} steps done (${p.pct}%)`;
    meter.setAttribute("aria-valuenow", String(p.pct));
    for (const [ph, el] of phaseCounts) el.textContent = `${ph.steps.filter((s) => state.done.has(s.key)).length}/${ph.steps.length}`;
    const tc = tileCounts.get(pb.id);
    if (tc) tc.textContent = countText(pb);
  };
  const meter = h("div.meter.pb-meter", { role: "progressbar", "aria-label": "Playbook progress", "aria-valuemin": "0", "aria-valuemax": "100" }, bar);

  const reset = h("button.small.ghost", {
    type: "button",
    onclick: () => {
      if (!confirm(`Clear all ticks and notes for "${pb.name}"?`)) return;
      for (const s of allSteps(pb)) {
        state.done.delete(s.key);
        delete state.notes[s.key];
      }
      save();
      renderList(pb);
      renderView(pb);
    },
  }, "Reset");

  view.replaceChildren(
    h(
      "div.panel.pb-head",
      {},
      h("h2", { id: "pb-title", tabindex: "-1" }, pb.name),
      h("p.pb-fires", {}, h("strong", {}, "Fires when: "), pb.alert),
      h("p", {}, h("strong", {}, "What it usually means: "), pb.summary),
      h("div.pb-attack", {}, h("span.hint", {}, "ATT&CK "), attackTag(pb.attack.join(","), root)),
      meter,
      h(
        "div.toolbar",
        {},
        barText,
        h("span.spacer"),
        ticketButton(() => toTicket(pb, state)),
        reset,
      ),
    ),
    h(
      "div.pb-signals",
      {},
      signals("True-positive signs", pb.tp, "tp"),
      signals("Usually benign when", pb.fp, "fp"),
      signals("Escalate to L2 / IR if", pb.escalate, "esc"),
    ),
    ...pb.phases.map((ph, i) => {
      const count = h("span.pill.neutral.pb-phase-count");
      phaseCounts.push([ph, count]);
      return h(
        "section.panel.pb-phase",
        { "aria-labelledby": `pb-ph-${ph.id}` },
        h("h3.pb-phase-title", { id: `pb-ph-${ph.id}` }, h("span.pb-phase-num", {}, `${i + 1}`), ph.name, count),
        h("ol.pb-steps", {}, ph.steps.map((s) => stepItem(pb, { ...s, phase: ph.name }, update))),
      );
    }),
  );
  update();
}

function route(focus) {
  const pb = playbookFromHash(location.hash);
  renderList(pb);
  renderView(pb);
  document.title = pb ? `${pb.name} playbook | SOCkit` : baseTitle;
  if (pb && focus) $("#pb-title")?.focus();
}

window.addEventListener("hashchange", () => route(true));
route(false);
