// SOC L1 shift simulator page: the level map, the three-pane console (queue · investigation with log search ·
// hints and ticket), the tutorial walkthrough and the end-of-shift review. Rules, data and scoring live in
// lib/shiftsim.js; logs in lib/shiftsim-logs.js; multiple-choice options in lib/shiftsim-choices.js.
import {
  ACTIONS, DISPOSITIONS, HINT_COST, LEVELS, PROGRESS_KEY, SEVERITIES, SPEED, TIERS, UNLOCK_AT,
  aidList, alertById, entityLine, handoverText, isUnlocked, levelById, parseProgress, recordBest, scoreTicket,
  shiftReport, slaMinutes,
} from "../lib/shiftsim.js";
import { logsFor } from "../lib/shiftsim-logs.js";
import { choicesFor } from "../lib/shiftsim-choices.js";
import { SPL_HELP, histogram, runQuery } from "../lib/spl.js";
import { startTour } from "../tour.js";
import { toolBySlug } from "../tools.js";
import { sendTo } from "../handoff.js";
import { $, attackTag, copyButton, h, pill } from "../ui.js";

const RUN_KEY = "sockit-shiftsim-run";
const pick = $("#ss-pick");
const runBox = $("#ss-run");
const reportBox = $("#ss-report");
const queueEl = $("#ss-queue");
const overview = $("#ss-overview");
const side = $("#ss-side");
const pauseBtn = $("#ss-pause");
const qInput = $("#ss-q");

// ---- storage: best scores (local) and the shift in progress (session, so "Open in…" and Back keep it)

let progress = (() => {
  try {
    return parseProgress(localStorage.getItem(PROGRESS_KEY));
  } catch {
    return { best: {} };
  }
})();

// run = { levelId, simSec, paused, selected, tab, tickets: {id: {...ticket, at}}, drafts: {}, hints: {id: n}, queries: {id: q} }
let run = null;

function saveRun() {
  try {
    if (run) sessionStorage.setItem(RUN_KEY, JSON.stringify(run));
    else sessionStorage.removeItem(RUN_KEY);
  } catch {
    /* storage blocked: the shift lasts for this page only */
  }
}

function loadRun() {
  try {
    const r = JSON.parse(sessionStorage.getItem(RUN_KEY) ?? "null");
    if (r && levelById(r.levelId) && Number.isFinite(r.simSec)) return { drafts: {}, tickets: {}, hints: {}, queries: {}, tab: "overview", ...r, paused: true };
  } catch {
    /* ignore */
  }
  return null;
}

// ---- helpers

/** replaceChildren that skips null/false children (conditional parts), like h() does. */
const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));

const level = () => levelById(run.levelId);
const rules = () => level().rules;
const arrived = () => level().queue.filter(([, min]) => min * 60 <= run.simSec);
const arrivedAt = (id) => level().queue.find(([a]) => a === id)[1] * 60;
const slaLeft = (id) => slaMinutes(alertById(id), rules()) * 60 - (run.simSec - arrivedAt(id));
const fmtClock = (sec) => {
  const m = Math.floor(sec / 60);
  return `T+${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
};
const allClosed = () => level().queue.every(([id]) => run.tickets[id]);
const hintsUsed = (id) => run.hints[id] ?? 0;

/** Stable shuffle per alert, so the right option is not always first and does not move on re-render. */
function seededShuffle(list, seedText) {
  let seed = [...seedText].reduce((n, c) => (n * 31 + c.charCodeAt(0)) >>> 0, 7);
  const out = [...list];
  for (let i = out.length - 1; i > 0; i--) {
    seed = (seed * 1103515245 + 12345) >>> 0;
    const j = seed % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

/** Text with the alert's key indicators wrapped in <mark> (only on levels that highlight). */
function marked(text, id) {
  const terms = rules().highlight ? (logsFor(id)?.highlight ?? []).filter(Boolean) : [];
  if (!terms.length) return String(text);
  const esc = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).sort((a, b) => b.length - a.length);
  const re = new RegExp(`(${esc.join("|")})`, "gi");
  return String(text).split(re).map((part, i) => (i % 2 ? h("mark", {}, part) : part));
}

// ---- level map

function renderPicker() {
  const passed = LEVELS.filter((l) => (progress.best[l.id] ?? -1) >= UNLOCK_AT).length;
  $("#ss-passed").textContent = String(passed);
  $("#ss-total").textContent = String(LEVELS.length);
  $("#ss-unlock-at").textContent = String(UNLOCK_AT);
  $("#ss-progress-fill").style.width = `${Math.round((100 * passed) / LEVELS.length)}%`;
  put($("#ss-levels"), 
    ...Object.entries(TIERS).map(([tier, t]) =>
      h(`section.ss-tier.t-${tier}`, { "aria-label": t.label },
        h("header.ss-tier-head", {}, h("b", {}, t.label), h("small", {}, t.blurb)),
        h("ol.ss-tier-levels", {}, LEVELS.filter((l) => l.tier === tier).map(levelCard)))),
  );
}

function levelCard(l) {
  const n = LEVELS.indexOf(l);
  const open = isUnlocked(progress, l.id);
  const best = progress.best[l.id];
  const crit = l.queue.filter(([id]) => alertById(id).answer.severity === "critical").length;
  const prev = LEVELS[n - 1];
  return h("li", {},
    h(`button.ss-level-card${open ? "" : ".locked"}${best != null && best >= UNLOCK_AT ? ".passed" : ""}`, {
      type: "button", disabled: !open, onclick: () => start(l.id),
    },
      h("span.ss-lc-top", {}, h("span.ss-lc-num", {}, n === 0 ? "T" : String(n)), h("b", {}, l.name),
        best != null ? h("span.ss-best", {}, `Best ${best}%`) : open ? null : h("span.ss-lock", {}, "Locked")),
      h("span.ss-lc-blurb", {}, l.blurb),
      h("span.ss-lc-meta", {}, `${l.queue.length} alert${l.queue.length > 1 ? "s" : ""}${crit ? ` · ${crit} critical` : ""}`),
      h("ul.ss-aids", { "aria-label": "Training aids" },
        aidList(l.rules).map(([label, on]) => h(`li${on ? ".on" : ".off"}`, {}, h("span", { "aria-hidden": "true" }, on ? "✓" : "✕"), h("span.visually-hidden", {}, on ? "on: " : "off: "), ` ${label}`))),
      open ? null : h("span.ss-lc-lock", {}, `Score ${UNLOCK_AT}% on “${prev.name}” to unlock`)));
}

function start(levelId) {
  run = { levelId, simSec: 0, paused: false, selected: null, tab: "overview", tickets: {}, drafts: {}, hints: {}, queries: {} };
  saveRun();
  showRun();
  if (level().tutorial) setTimeout(runTutorial, 400);
}

function showRun() {
  pick.hidden = true;
  reportBox.hidden = true;
  runBox.hidden = false;
  document.documentElement.classList.add("ss-live");
  const l = level();
  put($("#ss-lvl"), h(`span.ss-tier-chip.t-${l.tier}`, {}, TIERS[l.tier].label), h("b", {}, ` ${l.name}`));
  $("#ss-tour").hidden = !l.tutorial;
  $("#ss-hints-wrap").hidden = rules().hints === "off";
  lastArrived = -1;
  renderPause();
  renderQueue();
  renderAll();
  updateBar();
  runBox.scrollIntoView({ block: "start" });
}

function renderPause() {
  pauseBtn.textContent = run.paused ? "Resume" : "Pause";
  pauseBtn.hidden = !rules().pause && !run.paused;
  runBox.classList.toggle("paused", run.paused);
}

// ---- the loop

let lastArrived = -1;
setInterval(() => {
  if (!run || run.paused || runBox.hidden) return;
  run.simSec += SPEED / 4;
  const n = arrived().length;
  if (n !== lastArrived) {
    const fresh = n > lastArrived && lastArrived >= 0;
    lastArrived = n;
    renderQueue(fresh);
    if (!run.selected) renderAll();
  }
  updateBar();
  if (!rules().coach && allClosed()) return endShift();
  if (Math.round(run.simSec) % 60 === 0) saveRun();
}, 250);

function updateBar() {
  $("#ss-clock").textContent = fmtClock(run.simSec);
  const here = arrived();
  $("#ss-open").textContent = String(here.filter(([id]) => !run.tickets[id]).length);
  $("#ss-done").textContent = String(Object.keys(run.tickets).length);
  $("#ss-left").textContent = String(level().queue.length - here.length);
  $("#ss-hints").textContent = String(Object.values(run.hints).reduce((a, b) => a + b, 0));
  for (const li of queueEl.querySelectorAll("[data-sla]")) {
    const out = li.querySelector(".ss-sla");
    if (!rules().sla) {
      out.textContent = `waiting ${Math.floor((run.simSec - arrivedAt(li.dataset.sla)) / 60)}m`;
      continue;
    }
    const left = slaLeft(li.dataset.sla);
    out.textContent = left > 0 ? `SLA ${Math.ceil(left / 60)}m` : "SLA breached";
    out.classList.toggle("warn", left > 0 && left < 5 * 60);
    out.classList.toggle("breach", left <= 0);
    const total = slaMinutes(alertById(li.dataset.sla), rules()) * 60;
    const bar = li.querySelector(".ss-sla-bar span");
    if (bar) bar.style.width = `${Math.max(0, Math.min(100, (100 * left) / total))}%`;
  }
}

// ---- queue: open alerts first, then by severity, then by arrival

function renderQueue(fresh = false) {
  const rank = (id) => SEVERITIES.length - SEVERITIES.indexOf(alertById(id).severity);
  const items = arrived().map(([id]) => id).sort((a, b) => Number(!!run.tickets[a]) - Number(!!run.tickets[b]) || rank(a) - rank(b) || arrivedAt(a) - arrivedAt(b));
  $("#ss-queue-empty").hidden = items.length > 0;
  const newest = fresh ? arrived().at(-1)?.[0] : null;
  put(queueEl, 
    ...items.map((id) => {
      const a = alertById(id);
      const done = run.tickets[id];
      return h(`li.ss-item.sev-${a.severity}${run.selected === id ? ".on" : ""}${done ? ".done" : ""}${id === newest ? ".fresh" : ""}`, done ? {} : { "data-sla": id },
        h("button", { type: "button", onclick: () => select(id), "aria-current": run.selected === id ? "true" : null },
          h("span.ss-item-top", {}, pill(a.severity), h("span.ss-src", {}, a.source), done ? h("span.ss-sla.ok", {}, "closed ✓") : h("span.ss-sla", {}, "")),
          h("b", {}, a.rule),
          h("small", {}, `${fmtClock(arrivedAt(id))} · ${entityLine(a)}`),
          done || !rules().sla ? null : h("span.ss-sla-bar", { "aria-hidden": "true" }, h("span", {}))));
    }),
  );
  updateBar();
}

function select(id) {
  run.selected = id;
  run.tab = rules().evidence ? "overview" : "search";
  saveRun();
  renderQueue();
  renderAll();
}

// ---- the three panes

function renderAll() {
  renderOverview();
  renderSearch();
  renderSide();
  setTab(run.tab ?? "overview", false);
}

function setTab(tab, persist = true) {
  run.tab = tab;
  for (const [name, panel] of [["overview", overview], ["search", $("#ss-search")]]) {
    const btn = $(`#ss-tab-${name}`);
    btn.setAttribute("aria-selected", String(name === tab));
    btn.tabIndex = name === tab ? 0 : -1;
    panel.hidden = name !== tab;
  }
  if (persist) saveRun();
}

function renderOverview() {
  const id = run.selected;
  if (!id) {
    put(overview, h("div.ss-empty", {},
      h("b", {}, arrived().length ? "Pick an alert from the queue" : "Your shift has started"),
      h("p.hint", {}, arrived().length ? "Critical and high first, and watch the SLA timers." : "The first alert is on its way.")));
    return;
  }
  const a = alertById(id);
  const r = rules();
  put(overview, 
    h("div.ss-head", {}, pill(a.severity), h("span.ss-src", {}, `${a.source} · arrived ${fmtClock(arrivedAt(id))}`)),
    h("h2.ss-title", { id: "ss-alert-title", tabindex: "-1" }, a.rule),
    h("p.ss-summary", {}, marked(a.summary, id)),
    h("dl.ss-entity", {}, Object.entries(a.entity).flatMap(([k, v]) => [h("dt", {}, k), h("dd.mono", {}, marked(v, id))])),
    h("div.ss-ov-grid", {},
      h("div.ss-ov-col", { id: "ss-evidence" },
        h("h3.ss-h", {}, "Evidence"),
        r.evidence
          ? a.evidence.map((e) => {
            const tool = e.tool && toolBySlug(e.tool);
            return h("details.ss-ev", { open: true },
              h("summary", {}, e.title),
              h("pre.ss-pre", {}, marked(e.body, id)),
              h("div.toolbar", {}, copyButton(() => e.body, "Copy"),
                tool ? h("button.small.ghost", { type: "button", onclick: () => openIn(e.tool, e.body) }, `Open in ${tool.name} →`) : null));
          })
          : h("div.ss-noev", {}, h("p", {}, "No evidence cards on this level. Find what happened in the raw logs."),
            h("button.small", { type: "button", onclick: () => setTab("search") }, "Open the log search →"))),
      h("div.ss-ov-col", { id: "ss-enrichment" },
        h("h3.ss-h", {}, "Enrichment"),
        h("p.hint", {}, "Threat intel, asset and identity context the SIEM attached."),
        h("table.data.ss-enrich", {}, h("tbody", {}, a.enrichment.map(([k, v]) => h("tr", {}, h("th", { scope: "row" }, marked(k, id)), h("td", {}, marked(v, id)))))),
        h("button.ghost.small.ss-to-search", { type: "button", onclick: () => setTab("search") }, `Search the logs (${logsFor(id)?.events.length ?? 0} events) →`))),
  );
}

function openIn(slug, text) {
  run.paused = true;
  saveRun();
  sendTo(slug, text);
}

// ---- log search

function renderSearch() {
  const id = run.selected;
  const logs = id ? logsFor(id) : null;
  qInput.disabled = !logs;
  $("#ss-q-run").disabled = !logs;
  if (!logs) {
    put($("#ss-suggest"), );
    put($("#ss-fields"), );
    put($("#ss-results"), h("p.hint", {}, "Pick an alert first. Each alert comes with the logs around it."));
    return;
  }
  put($("#ss-suggest"), ...(rules().queries
    ? [h("span.ss-suggest-label", {}, "Suggested searches"), ...logs.queries.map((s) => h("button.small.ghost", { type: "button", title: s.q, onclick: () => search(s.q) }, s.label))]
    : [h("span.hint", {}, "No suggested searches on this level. Start broad (*), then filter with field=value and | stats count by …")]));
  search(run.queries[id] ?? "*", false);
}

function search(q, fromUser = true) {
  const id = run.selected;
  const logs = id && logsFor(id);
  if (!logs) return;
  qInput.value = q;
  run.queries[id] = q;
  if (fromUser) saveRun();
  renderResults(runQuery(logs.events, q), logs);
  if (fromUser) document.dispatchEvent(new CustomEvent("tour:searched"));
}

/** Add `field="value"` before the first pipe of the current query and run it. */
function addFilter(field, value) {
  const q = qInput.value.trim();
  const term = `${field}="${String(value).replace(/"/g, '\\"')}"`;
  const pipe = q.indexOf("|");
  const head = (pipe < 0 ? q : q.slice(0, pipe)).trim();
  const tail = pipe < 0 ? "" : " " + q.slice(pipe);
  search(`${head === "*" || !head ? "" : head + " "}${term}${tail}`);
}

function renderResults(res, logs) {
  const out = $("#ss-results");
  const fields = $("#ss-fields");
  if (res.kind === "error") {
    put(fields, );
    put(out, h("p.ss-q-error", { role: "alert" }, res.message));
    return;
  }
  const head = (label, n) => h("div.ss-res-head", {},
    h("span.ss-res-tab.on", {}, `${label} (${n})`),
    h("span.ss-res-note", {}, res.kind === "events" ? "Tip: add | stats count by <field> for a table" : `from ${logs.events.length} events`));
  if (res.kind === "table") {
    put(fields, h("p.hint", {}, "Statistics view. Remove the pipes to see the matching events and their fields."));
    put(out, head("Statistics", res.rows.length),
      res.rows.length
        ? h("div.ss-table-wrap", {}, h("table.data.ss-stats", {},
          h("thead", {}, h("tr", {}, res.columns.map((c, i) => h(`th${res.rows.length && res.rows.every((r) => typeof r[i] === "number") ? ".num" : ""}`, { scope: "col" }, c)))),
          h("tbody", {}, res.rows.map((row) => h("tr", {}, row.map((cell) => h(`td${typeof cell === "number" ? ".num" : ""}`, {}, marked(cell, run.selected))))))))
        : h("p.hint", {}, "No results."));
    return;
  }
  const evs = res.events;
  put(fields, h("h3.ss-fields-h", {}, "Interesting fields"),
    ...res.fields.map((f) => h("details.ss-field", {},
      h("summary", {}, h("span", {}, f.field), h("small", {}, String(f.distinct))),
      h("ul", {}, f.top.map((t) => h("li", {},
        h("button", { type: "button", title: `Filter on ${f.field}="${t.value}"`, onclick: () => addFilter(f.field, t.value) },
          h("span.ss-fv", {}, String(t.value)), h("small", {}, String(t.count)))))))));
  const hist = histogram(evs, 30);
  const peak = Math.max(1, ...hist.counts);
  const bars = h("div.ss-hist", { role: "img", "aria-label": `${evs.length} events over time` },
    hist.counts.map((c, i) => {
      const bar = h("span", { title: `${new Date(hist.start + i * hist.span).toISOString().slice(11, 19)}Z · ${c} events` });
      bar.style.height = `${c ? Math.max(6, Math.round((100 * c) / peak)) : 0}%`;
      return bar;
    }));
  const shown = evs.slice(0, 150);
  put(out, head("Events", evs.length), evs.length ? bars : null,
    evs.length ? h("ol.ss-events", {}, shown.map((e) => h("li", {},
      h("details", {},
        h("summary", {}, h("span.ss-ev-time", {}, `${String(e._time).slice(11, 19)}`), h("code.ss-raw", {}, marked(e._raw, run.selected))),
        h("table.ss-ev-fields", {}, h("tbody", {}, Object.entries(e).filter(([k]) => k !== "_raw").map(([k, v]) => h("tr", {},
          h("th", { scope: "row" }, k),
          h("td", {}, h("button", { type: "button", title: `Filter on ${k}`, onclick: () => addFilter(k, v) }, String(v)))))))))))
      : h("p.hint", {}, "No events match. Try fewer terms, or check a field name in the list on the left."),
    evs.length > shown.length ? h("p.hint", {}, `Showing the newest ${shown.length}. Narrow the search or use | stats.`) : null);
}

$("#ss-q-form").addEventListener("submit", (e) => {
  e.preventDefault();
  search(qInput.value.trim() || "*");
});
$("#ss-q-help-btn").addEventListener("click", (e) => {
  const box = $("#ss-q-help");
  box.hidden = !box.hidden;
  e.currentTarget.setAttribute("aria-expanded", String(!box.hidden));
  if (!box.hidden && !box.childElementCount) {
    box.append(h("table.data", {}, h("tbody", {}, SPL_HELP.map((x) => h("tr", {},
      h("td", {}, h("button.ss-help-q", { type: "button", title: "Run this", onclick: () => run?.selected && search(x.q) }, h("code", {}, x.q))), h("td", {}, x.does))))));
  }
});
for (const name of ["overview", "search"]) $(`#ss-tab-${name}`).addEventListener("click", () => setTab(name));
$(".ss-tabs").addEventListener("keydown", (e) => {
  if (!run || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return;
  const next = run.tab === "overview" ? "search" : "overview";
  setTab(next);
  $(`#ss-tab-${next}`).focus();
});

// ---- side pane: hints, then the ticket (multiple choice or full form), then feedback

function renderSide() {
  const id = run.selected;
  if (!id) {
    put(side, h("h2.ss-pane-h", {}, "Your ticket"), h("p.hint", {}, "Select an alert to start a ticket."));
    return;
  }
  const a = alertById(id);
  const done = run.tickets[id];
  put(side, 
    hintsCard(a, done),
    done ? doneView(a, done) : rules().mode === "choice" ? choiceForm(a) : ticketForm(a),
  );
}

function hintsCard(a, done) {
  const r = rules();
  if (r.hints === "off") return null;
  const hints = logsFor(a.id)?.hints ?? [];
  const used = hintsUsed(a.id);
  const more = !done && used < hints.length;
  return h("section.ss-hints", { "aria-labelledby": "ss-hints-h" },
    h("h2.ss-pane-h", { id: "ss-hints-h" }, "Hints"),
    used ? h("ol.ss-hint-list", {}, hints.slice(0, used).map((t) => h("li", {}, t))) : h("p.hint", {}, r.hints === "paid" ? `Stuck? Each hint costs ${HINT_COST} points on this ticket.` : "Stuck? Hints are free on this level."),
    more ? h("button.small.ghost", { type: "button", id: "ss-hint-btn", onclick: () => { run.hints[a.id] = used + 1; saveRun(); renderSide(); updateBar(); } },
      `Show hint ${used + 1} of ${hints.length}${r.hints === "paid" ? ` (−${HINT_COST})` : ""}`) : null);
}

function choiceForm(a) {
  const draft = (run.drafts[a.id] ??= { choice: null });
  const options = seededShuffle(choicesFor(a.id) ?? [], a.id);
  const error = h("p.hint.ss-error", { role: "alert" });
  return h("form.ss-ticket", {
    onsubmit: (e) => {
      e.preventDefault();
      const o = options[draft.choice];
      if (!o) { error.textContent = "Pick one of the four calls first."; return; }
      submitTicket(a, { disposition: o.disposition, action: o.action, severity: a.answer.severity, note: o.text, choice: draft.choice, hints: hintsUsed(a.id) });
    },
  },
    h("h2.ss-pane-h", {}, "What's the call?"),
    h("p.hint", {}, "Read the alert, run a search or two, then pick the best call."),
    h("div.ss-choices", { id: "ss-choices", role: "radiogroup", "aria-label": "Your call" },
      options.map((o, i) => h("label.ss-choice", {},
        h("input", { type: "radio", name: `c-${a.id}`, value: String(i), checked: draft.choice === i, onchange: () => { draft.choice = i; saveRun(); document.dispatchEvent(new CustomEvent("tour:chose")); } }),
        h("span.ss-choice-letter", { "aria-hidden": "true" }, "ABCD"[i]),
        h("span", {}, o.text)))),
    error,
    h("div.toolbar", {}, h("button", { type: "submit", id: "ss-submit" }, "Submit call")));
}

function radioGroup(name, options, value, onchange) {
  return h("div.ss-radios", { role: "radiogroup" },
    Object.entries(options).map(([k, o]) =>
      h("label.ss-radio", {},
        h("input", { type: "radio", name, value: k, checked: value === k, onchange: () => onchange(k) }),
        h("span", {}, h("b", {}, o.label), h("small", {}, o.hint)))));
}

function ticketForm(a) {
  const draft = (run.drafts[a.id] ??= { disposition: null, action: null, severity: a.severity, note: "" });
  const persist = () => saveRun();
  const error = h("p.hint.ss-error", { role: "alert" });
  const note = h("textarea", { id: "ss-note", rows: "5", placeholder: "What happened, the key indicators (account, host, IP, domain), and what you did or asked for." });
  note.value = draft.note;
  note.addEventListener("input", () => { draft.note = note.value; persist(); });
  const sev = h("select", { id: "ss-sev", class: "inline-select" }, SEVERITIES.map((s) => h("option", { value: s, selected: draft.severity === s }, s[0].toUpperCase() + s.slice(1))));
  sev.addEventListener("change", () => { draft.severity = sev.value; persist(); });
  return h("form.ss-ticket", {
    onsubmit: (e) => {
      e.preventDefault();
      if (!draft.disposition || !draft.action) { error.textContent = "Choose a disposition and an action first."; return; }
      if (draft.note.trim().length < 20) { error.textContent = "Write a ticket note (at least a sentence) so L2 or the next shift can follow it."; return; }
      submitTicket(a, { disposition: draft.disposition, action: draft.action, severity: draft.severity, note: draft.note, hints: hintsUsed(a.id) });
    },
  },
    h("h2.ss-pane-h", {}, "Your ticket"),
    h("fieldset", {}, h("legend", {}, "Disposition"), radioGroup(`d-${a.id}`, DISPOSITIONS, draft.disposition, (v) => { draft.disposition = v; persist(); })),
    h("fieldset", {}, h("legend", {}, "Action"), radioGroup(`a-${a.id}`, ACTIONS, draft.action, (v) => { draft.action = v; persist(); })),
    h("p.ss-row", {}, h("label", { for: "ss-sev" }, "Your severity "), sev, h("span.hint", {}, ` (rule raised: ${a.severity})`)),
    h("label", { for: "ss-note" }, "Ticket note"),
    level().tier === "intermediate" ? h("p.hint", {}, "Name the account, host, IP or domain and what you asked for: the note is scored on the key indicators.") : null,
    note,
    error,
    h("div.toolbar", {}, h("button", { type: "submit", id: "ss-submit" }, "Submit ticket")));
}

function submitTicket(a, ticket) {
  run.tickets[a.id] = { ...ticket, at: run.simSec };
  delete run.drafts[a.id];
  saveRun();
  renderQueue();
  if (rules().coach) renderSide();
  else nextOpen();
  document.dispatchEvent(new CustomEvent("tour:submitted"));
}

function nextOpen() {
  if (allClosed()) return endShift();
  const next = arrived().map(([id]) => id).filter((id) => !run.tickets[id]).sort((x, y) => slaLeft(x) - slaLeft(y))[0];
  run.selected = null;
  if (next) select(next);
  else renderAll();
}

function doneView(a, t) {
  const last = allClosed();
  const nextBtn = h("button.small", { type: "button", id: "ss-next", onclick: nextOpen }, last ? "Finish the shift →" : "Next alert →");
  const head = h("p.ss-closed", {}, `Submitted at ${fmtClock(t.at)}: ${DISPOSITIONS[t.disposition].label} · ${ACTIONS[t.action].label}${rules().severity ? ` · ${t.severity}` : ""}.`);
  if (!rules().coach) return h("div.ss-done", {}, head, h("p.hint", {}, "Feedback comes in the end-of-shift review."), h("div.toolbar", {}, nextBtn));
  return h("div.ss-done", { id: "ss-feedback" }, head, feedback(a, t, (t.at - arrivedAt(a.id)) / 60, rules()), h("div.toolbar", {}, nextBtn));
}

function feedback(a, t, minutes, r) {
  const s = scoreTicket(a, t, minutes, r);
  const k = a.answer;
  const picked = t && t.choice != null ? seededShuffle(choicesFor(a.id) ?? [], a.id)[t.choice] : null;
  const good = s.parts.disposition === 40 && s.parts.action === 25;
  return h(`div.ss-feedback${good ? ".good" : ".bad"}`, {},
    h("p.ss-fb-score", {}, h("b", {}, `${s.total}/100`), s.penalty ? h("span.hint", {}, ` (−${s.penalty} for hints)`) : null),
    h("p", {}, `Expected: ${DISPOSITIONS[k.disposition].label}, ${ACTIONS[k.action].label}${r.severity ? `, ${k.severity}` : ""}.`),
    picked ? h("p.ss-why", {}, picked.why) : null,
    flagLine(s.flags),
    s.missing.length ? h("p.hint", {}, `Your note did not mention: ${s.missing.join(", ")}.`) : null,
    h("p", {}, a.explanation),
    a.attack.length ? attackTag(a.attack) : null);
}

const FLAG_TEXT = {
  "missed-incident": "Missed incident: a real attack was closed or left in the queue.",
  "no-containment": "Containment should have been requested.",
  "over-escalation": "Over-escalation: this was not an attack.",
  "sla-breach": "SLA breached.",
  unworked: "Left in the queue.",
};
const flagLine = (flags) => flags.length ? h("ul.ss-flags", {}, flags.map((f) => h(`li.${f === "missed-incident" ? "bad" : "warn"}`, {}, FLAG_TEXT[f]))) : null;

// ---- end of shift

function endShift() {
  stopTour();
  const l = level();
  const results = l.queue.map(([id]) => {
    const t = run.tickets[id];
    return { alert: alertById(id), ticket: t ?? null, minutes: t ? (t.at - arrivedAt(id)) / 60 : NaN };
  });
  const report = shiftReport(results, l.rules);
  const wasLocked = LEVELS.filter((x) => !isUnlocked(progress, x.id)).map((x) => x.id);
  progress = recordBest(progress, l.id, report.percent);
  try {
    localStorage.setItem(PROGRESS_KEY, JSON.stringify(progress));
  } catch {
    /* ignore */
  }
  const unlocked = LEVELS.find((x) => wasLocked.includes(x.id) && isUnlocked(progress, x.id));
  const next = LEVELS[LEVELS.indexOf(l) + 1];
  run = null;
  saveRun();
  document.documentElement.classList.remove("ss-live");
  runBox.hidden = true;
  reportBox.hidden = false;
  put(reportBox, 
    h("h2", { id: "ss-report-h", tabindex: "-1" }, `${l.name}: shift review`),
    h("div.ss-score", {},
      h("span.ss-grade", {}, report.grade),
      h("div", {}, h("b", {}, `${report.percent}%`), h("span", {}, ` · ${report.correct}/${report.results.length} dispositions right · ${report.worked} worked`)),
      h("ul.ss-kpis", {},
        h(`li${report.missedIncidents ? ".bad" : ""}`, {}, h("b", {}, String(report.missedIncidents)), " missed incidents"),
        l.rules.sla ? h(`li${report.slaBreaches ? ".warn" : ""}`, {}, h("b", {}, String(report.slaBreaches)), " SLA breaches") : null,
        h("li", {}, h("b", {}, String(report.overEscalations)), " over-escalations"))),
    unlocked ? h("p.ss-unlocked", {}, `Unlocked: ${TIERS[unlocked.tier].label} · ${unlocked.name}. ${aidList(unlocked.rules).filter(([, on]) => !on).length} training aids are off there.`)
      : report.percent < UNLOCK_AT && next ? h("p.hint", {}, `Score ${UNLOCK_AT}% here to unlock “${next.name}”.`) : null,
    h("div.toolbar", {},
      next && isUnlocked(progress, next.id) ? h("button.small", { type: "button", onclick: () => start(next.id) }, `Next level: ${next.name} →`) : null,
      copyButton(() => handoverText(l, report), "Copy shift handover"),
      h("button.small.ghost", { type: "button", onclick: () => start(l.id) }, "Play this level again"),
      h("button.small.ghost", { type: "button", onclick: backToPicker }, "All levels")),
    h("h3.ss-h", {}, "Ticket by ticket"),
    h("ol.ss-review", {},
      report.results.map((r) => h("li", {},
        h("details", {},
          h("summary", {}, pill(r.alert.severity), h("b", {}, ` ${r.alert.rule}`), h("span.ss-pts", {}, `${r.score.total}/100`)),
          r.ticket
            ? h("p.hint", {}, `You: ${DISPOSITIONS[r.ticket.disposition].label}, ${ACTIONS[r.ticket.action].label}${l.rules.severity ? `, ${r.ticket.severity}` : ""}, after ${Math.round(r.minutes)} min. ${l.rules.mode === "choice" ? "" : `Note: "${r.ticket.note.trim()}"`}`)
            : h("p.hint", {}, "Not worked."),
          feedback(r.alert, r.ticket, r.minutes, l.rules))))),
  );
  reportBox.scrollIntoView({ block: "start" });
  reportBox.querySelector("h2").focus({ preventScroll: true });
}

function backToPicker() {
  reportBox.hidden = true;
  runBox.hidden = true;
  pick.hidden = false;
  document.documentElement.classList.remove("ss-live");
  renderPicker();
}

// ---- tutorial walkthrough (level "tutorial"): coach marks over the real console

let tour = null;
function stopTour() {
  tour?.stop();
  tour = null;
}

function runTutorial() {
  if (!run || !level().tutorial) return;
  const first = level().queue[0][0];
  tour = startTour([
    { target: null, title: "Welcome to your first shift", body: "You're the level 1 analyst. Alerts land in a queue, you investigate each one and make the call. This walkthrough takes about two minutes.", advance: "next" },
    { target: ".ss-bar", title: "The shift bar", body: "The shift clock runs 15× faster than real time. Here you see what's in your queue, what you've closed and what's still coming. Pause whenever you need to.", advance: "next" },
    { target: () => queueEl.querySelector(`[data-sla="${first}"] button`) ?? queueEl.querySelector("li button"), title: "Pick up the alert", body: "Each card shows the severity the rule raised, the source and the user or host. Click it to start working.", advance: "click",
      before: () => { if (run?.selected) { run.selected = null; renderQueue(); renderAll(); } } },
    { target: "#ss-overview", title: "Read the alert", body: "Start with the summary, the evidence and the enrichment (threat intel and who the user is). Highlighted text is a key indicator; highlights switch off at harder levels.", advance: "next", before: () => setTab("overview") },
    { target: "#ss-tab-search", title: "Now check the logs", body: "Alerts tell you what a rule saw. The logs tell you what really happened. Open the Log search.", advance: "click" },
    { target: () => document.querySelector("#ss-suggest button") ?? $("#ss-q-form"), title: "Run a search", body: "Click a suggested search. You can also type your own, for example index=proxy user=s.duarte, or add | stats count by user to count.", advance: { event: "searched" }, before: () => setTab("search") },
    { target: "#ss-results", title: "Read the results", body: "A search with | stats gives a table like this one: here, how many people got the email. Without pipes you get the raw events, newest first, with a timeline above them.", advance: "next" },
    { target: "#ss-fields", title: "Filter by clicking", body: "This is the raw view (the search is just *). The column lists every field and its top values. Click a value to add it to your search: the quickest way to pivot.", advance: "next", before: () => search("*", false) },
    { target: () => $("#ss-hint-btn") ?? $(".ss-hints"), title: "Hints", body: "Stuck? Hints are free on easy levels, cost points on intermediate ones, and are gone on hard.", advance: "next" },
    { target: "#ss-choices", title: "Make the call", body: "Pick the call that fits the facts: who clicked, who submitted, how many people got the email. Real attack or not, and what has to happen next?", advance: { event: "chose" } },
    { target: "#ss-submit", title: "Submit", body: "Submit your call. On easy levels the coach tells you straight away how you did and why.", advance: "click" },
    { target: () => $("#ss-feedback") ?? side, title: "The coach", body: "Your score, what was expected and why. From the intermediate levels you also set the severity and write the ticket note yourself. Click Finish the shift for your review, then move on to Easy 1.", advance: "next" },
  ], { onEnd: () => { tour = null; } });
}

$("#ss-tour").addEventListener("click", () => {
  if (!run) return;
  run.tickets = {};
  run.drafts = {};
  run.hints = {};
  run.selected = null;
  renderQueue();
  renderAll();
  runTutorial();
});

pauseBtn.addEventListener("click", () => {
  run.paused = !run.paused;
  renderPause();
  saveRun();
});
$("#ss-end").addEventListener("click", () => {
  if (run) endShift();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden && run) saveRun();
});

renderPicker();
run = loadRun();
if (run) showRun();
