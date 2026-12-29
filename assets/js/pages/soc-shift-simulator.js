import {
  ACTIONS, DISPOSITIONS, PROGRESS_KEY, SEVERITIES, SHIFTS, SLA_MIN, SPEED,
  alertById, entityLine, handoverText, parseProgress, recordBest, scoreTicket, shiftById, shiftReport,
} from "../lib/shiftsim.js";
import { toolBySlug } from "../tools.js";
import { sendTo } from "../handoff.js";
import { $, attackTag, copyButton, h, pill } from "../ui.js";

const RUN_KEY = "sockit-shiftsim-run";
const pick = $("#ss-pick");
const runBox = $("#ss-run");
const reportBox = $("#ss-report");
const queueEl = $("#ss-queue");
const work = $("#ss-work");
const pauseBtn = $("#ss-pause");

// ---- storage: best scores (local) and the shift in progress (session, so "Open in…" and Back keep it)

let progress = (() => {
  try {
    return parseProgress(localStorage.getItem(PROGRESS_KEY));
  } catch {
    return { best: {} };
  }
})();

let run = null; // { shiftId, coach, simSec, paused, selected, tickets: { [id]: { ...ticket, at } }, drafts: {} }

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
    if (r && shiftById(r.shiftId) && Number.isFinite(r.simSec)) return { drafts: {}, tickets: {}, ...r, paused: true };
  } catch {
    /* ignore */
  }
  return null;
}

// ---- clock helpers

const shift = () => shiftById(run.shiftId);
const arrivalSec = (min) => min * 60;
const arrived = () => shift().queue.filter(([, min]) => arrivalSec(min) <= run.simSec);
const fmtClock = (sec) => {
  const m = Math.floor(sec / 60);
  return `T+${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
};
const arrivedAt = (id) => arrivalSec(shift().queue.find(([a]) => a === id)[1]);
const slaLeft = (id) => SLA_MIN[alertById(id).severity] * 60 - (run.simSec - arrivedAt(id));

// ---- shift picker

function renderPicker() {
  $("#ss-shifts").replaceChildren(
    ...SHIFTS.map((s) => {
      const crit = s.queue.filter(([id]) => alertById(id).answer.severity === "critical").length;
      return h("li", {},
        h("button.ss-shift", { type: "button", onclick: () => start(s.id) },
          h("span.ss-shift-top", {}, h("b", {}, s.name), h("span.ss-level", {}, s.level)),
          h("span.ss-shift-blurb", {}, s.blurb),
          h("span.ss-shift-meta", {}, `${s.queue.length} alerts · ${crit} critical · ~${s.queue.at(-1)[1] + 20} min of shift time`),
          progress.best[s.id] != null ? h("span.ss-best", {}, `Best: ${progress.best[s.id]}%`) : null));
    }),
  );
}

function start(shiftId) {
  run = { shiftId, coach: $("#ss-coach").checked, simSec: 0, paused: false, selected: null, tickets: {}, drafts: {} };
  saveRun();
  showRun();
}

function showRun() {
  pick.hidden = true;
  reportBox.hidden = true;
  runBox.hidden = false;
  pauseBtn.textContent = run.paused ? "Resume" : "Pause";
  renderQueue();
  renderWork();
  updateBar();
}

// ---- the loop

let lastArrived = -1;
setInterval(() => {
  if (!run || run.paused || runBox.hidden) return;
  run.simSec += SPEED / 4;
  const n = arrived().length;
  if (n !== lastArrived) {
    lastArrived = n;
    renderQueue();
    if (!run.selected) renderWork();
  }
  updateBar();
  if (!run.coach && allClosed()) return endShift();
  if (Math.round(run.simSec) % 60 === 0) saveRun();
}, 250);

function updateBar() {
  $("#ss-clock").textContent = fmtClock(run.simSec);
  const here = arrived();
  $("#ss-open").textContent = String(here.filter(([id]) => !run.tickets[id]).length);
  $("#ss-done").textContent = String(Object.keys(run.tickets).length);
  $("#ss-left").textContent = String(shift().queue.length - here.length);
  for (const li of queueEl.querySelectorAll("[data-sla]")) {
    const left = slaLeft(li.dataset.sla);
    const out = li.querySelector(".ss-sla");
    out.textContent = left > 0 ? `SLA ${Math.ceil(left / 60)}m` : "SLA breached";
    out.classList.toggle("warn", left > 0 && left < 5 * 60);
    out.classList.toggle("breach", left <= 0);
  }
}

// ---- queue (newest at the bottom, open alerts first, critical on top)

function renderQueue() {
  const rank = (id) => SEVERITIES.length - SEVERITIES.indexOf(alertById(id).severity);
  const items = arrived().map(([id]) => id).sort((a, b) => Number(!!run.tickets[a]) - Number(!!run.tickets[b]) || rank(a) - rank(b) || arrivedAt(a) - arrivedAt(b));
  $("#ss-queue-empty").hidden = items.length > 0;
  queueEl.replaceChildren(
    ...items.map((id) => {
      const a = alertById(id);
      const done = run.tickets[id];
      return h(`li.ss-item${run.selected === id ? ".on" : ""}${done ? ".done" : ""}`, done ? {} : { "data-sla": id },
        h("button", { type: "button", onclick: () => select(id), "aria-current": run.selected === id ? "true" : null },
          h("span.ss-item-top", {}, pill(a.severity), h("span.ss-src", {}, a.source), done ? h("span.ss-sla.ok", {}, "closed ✓") : h("span.ss-sla", {}, "")),
          h("b", {}, a.rule),
          h("small", {}, `${fmtClock(arrivedAt(id))} · ${entityLine(a)}`)));
    }),
  );
  updateBar();
}

function select(id) {
  run.selected = id;
  saveRun();
  renderQueue();
  renderWork();
  work.querySelector("h2")?.focus();
}

// ---- investigation pane

function renderWork() {
  const id = run.selected;
  if (!id) {
    work.replaceChildren(h("p.hint", {}, arrived().length ? "Pick an alert from the queue. Critical and high first, and watch the SLA timers." : "Your shift has started. The first alert is on its way."));
    return;
  }
  const a = alertById(id);
  const done = run.tickets[id];
  work.replaceChildren(
    h("div.ss-head", {}, pill(a.severity), h("span.ss-src", {}, `${a.source} · arrived ${fmtClock(arrivedAt(id))}`)),
    h("h2.ss-title", { tabindex: "-1" }, a.rule),
    h("p", {}, a.summary),
    h("dl.ss-entity", {}, Object.entries(a.entity).flatMap(([k, v]) => [h("dt", {}, k), h("dd.mono", {}, v)])),
    h("h3.ss-h", {}, "Evidence"),
    ...a.evidence.map((e) => {
      const tool = e.tool && toolBySlug(e.tool);
      return h("details.ss-ev", { open: true },
        h("summary", {}, e.title),
        h("pre.ss-pre", {}, e.body),
        h("div.toolbar", {}, copyButton(() => e.body, "Copy"),
          tool ? h("button.small.ghost", { type: "button", onclick: () => openIn(e.tool, e.body) }, `Open in ${tool.name} →`) : null));
    }),
    h("h3.ss-h", {}, "Enrichment"),
    h("table.data.ss-enrich", {}, h("tbody", {}, a.enrichment.map(([k, v]) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, v))))),
    done ? doneView(a, done) : ticketForm(a),
  );
}

function openIn(slug, text) {
  run.paused = true;
  saveRun();
  sendTo(slug, text);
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
  const submit = h("button", { type: "submit" }, "Submit ticket");
  const error = h("p.hint.ss-error", { role: "alert" });
  const note = h("textarea", { id: "ss-note", rows: "4", placeholder: "What happened, the key indicators (account, host, IP, domain), and what you did or asked for." });
  note.value = draft.note;
  note.addEventListener("input", () => { draft.note = note.value; persist(); });
  const sev = h("select", { id: "ss-sev", class: "inline-select" }, SEVERITIES.map((s) => h("option", { value: s, selected: draft.severity === s }, s[0].toUpperCase() + s.slice(1))));
  sev.addEventListener("change", () => { draft.severity = sev.value; persist(); });
  return h("form.ss-ticket", {
    onsubmit: (e) => {
      e.preventDefault();
      if (!draft.disposition || !draft.action) { error.textContent = "Choose a disposition and an action first."; return; }
      if (draft.note.trim().length < 20) { error.textContent = "Write a ticket note (at least a sentence) so L2 or the next shift can follow it."; return; }
      run.tickets[a.id] = { disposition: draft.disposition, action: draft.action, severity: draft.severity, note: draft.note, at: run.simSec };
      delete run.drafts[a.id];
      saveRun();
      renderQueue();
      if (run.coach) renderWork();
      else nextOpen();
    },
  },
    h("h3.ss-h", {}, "Your ticket"),
    h("fieldset", {}, h("legend", {}, "Disposition"), radioGroup(`d-${a.id}`, DISPOSITIONS, draft.disposition, (v) => { draft.disposition = v; persist(); })),
    h("fieldset", {}, h("legend", {}, "Action"), radioGroup(`a-${a.id}`, ACTIONS, draft.action, (v) => { draft.action = v; persist(); })),
    h("p.ss-row", {}, h("label", { for: "ss-sev" }, "Your severity "), sev, h("span.hint", {}, ` (rule raised: ${a.severity})`)),
    h("label", { for: "ss-note" }, "Ticket note"),
    note,
    error,
    h("div.toolbar", {}, submit),
  );
}

const allClosed = () => shift().queue.every(([id]) => run.tickets[id]);

function nextOpen() {
  if (allClosed()) return endShift();
  const next = arrived().map(([id]) => id).filter((id) => !run.tickets[id]).sort((x, y) => slaLeft(x) - slaLeft(y))[0];
  run.selected = null;
  if (next) select(next);
  else renderWork();
}

function doneView(a, t) {
  const minutes = (t.at - arrivedAt(a.id)) / 60;
  const head = h("p.ss-closed", {}, `Ticket submitted at ${fmtClock(t.at)}: ${DISPOSITIONS[t.disposition].label} · ${ACTIONS[t.action].label} · ${t.severity}.`);
  if (!run.coach) return h("div.ss-done", {}, head, h("p.hint", {}, "Feedback comes in the end-of-shift review."), h("div.toolbar", {}, h("button.small", { type: "button", onclick: nextOpen }, "Next alert →")));
  return h("div.ss-done", {}, head, feedback(a, t, minutes), h("div.toolbar", {}, h("button.small", { type: "button", onclick: nextOpen }, "Next alert →")));
}

function feedback(a, t, minutes) {
  const s = scoreTicket(a, t, minutes);
  const k = a.answer;
  return h("div.ss-feedback", {},
    h("p", {}, h("b", {}, `${s.total}/100`), ` · Expected: ${DISPOSITIONS[k.disposition].label}, ${ACTIONS[k.action].label}, ${k.severity}.`),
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
  const s = shift();
  const results = s.queue.map(([id]) => {
    const t = run.tickets[id];
    return { alert: alertById(id), ticket: t ?? null, minutes: t ? (t.at - arrivedAt(id)) / 60 : NaN };
  });
  const report = shiftReport(results);
  progress = recordBest(progress, s.id, report.percent);
  try {
    localStorage.setItem(PROGRESS_KEY, JSON.stringify(progress));
  } catch {
    /* ignore */
  }
  run = null;
  saveRun();
  runBox.hidden = true;
  reportBox.hidden = false;
  reportBox.replaceChildren(
    h("h2", { id: "ss-report-h", tabindex: "-1" }, `${s.name}: shift review`),
    h("div.ss-score", {},
      h("span.ss-grade", {}, report.grade),
      h("div", {}, h("b", {}, `${report.percent}%`), h("span", {}, ` · ${report.correct}/${report.results.length} dispositions right · ${report.worked} worked`)),
      h("ul.ss-kpis", {},
        h(`li${report.missedIncidents ? ".bad" : ""}`, {}, h("b", {}, String(report.missedIncidents)), " missed incidents"),
        h(`li${report.slaBreaches ? ".warn" : ""}`, {}, h("b", {}, String(report.slaBreaches)), " SLA breaches"),
        h("li", {}, h("b", {}, String(report.overEscalations)), " over-escalations"))),
    h("div.toolbar", {},
      copyButton(() => handoverText(s, report), "Copy shift handover"),
      h("button.small.ghost", { type: "button", onclick: () => start(s.id) }, "Run this shift again"),
      h("button.small.ghost", { type: "button", onclick: backToPicker }, "Pick another shift")),
    h("h3.ss-h", {}, "Ticket by ticket"),
    h("ol.ss-review", {},
      report.results.map((r) => h("li", {},
        h("details", {},
          h("summary", {}, pill(r.alert.severity), h("b", {}, ` ${r.alert.rule}`), h("span.ss-pts", {}, `${r.score.total}/100`)),
          r.ticket
            ? h("p.hint", {}, `You: ${DISPOSITIONS[r.ticket.disposition].label}, ${ACTIONS[r.ticket.action].label}, ${r.ticket.severity}, closed after ${Math.round(r.minutes)} min. Note: "${r.ticket.note.trim()}"`)
            : h("p.hint", {}, "Not worked."),
          feedback(r.alert, r.ticket, r.minutes))))),
  );
  reportBox.querySelector("h2").focus();
}

function backToPicker() {
  reportBox.hidden = true;
  runBox.hidden = true;
  pick.hidden = false;
  renderPicker();
}

pauseBtn.addEventListener("click", () => {
  run.paused = !run.paused;
  pauseBtn.textContent = run.paused ? "Resume" : "Pause";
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

