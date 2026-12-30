import { micButton } from "../voice.js";
import {
  CARDS, DECKS, MAX_BOX, PROGRESS_KEY, RATINGS, buildSession, cardById, cramSession, deckById, deckStats, dueCards,
  emptyProgress, grade, newCards, parseProgress, searchCards, shuffle, summarize,
} from "../lib/flashcards.js";
import { $, empty, h, toast } from "../ui.js";

const DECKS_KEY = "sockit-flashcards-decks";
const LABEL = { again: "Again", hard: "Hard", good: "Good", easy: "Easy" };
const BROWSE_CAP = 150;

const chipsEl = $("#fc-chips");
const stage = $("#fc-stage");
const totalsEl = $("#fc-totals");
const studyBtn = $("#fc-study");
const cramBtn = $("#fc-cram");
const newLimitSel = $("#fc-newlimit");
const overviewEl = $("#fc-overview");
const resetBtn = $("#fc-reset");
const browseDeck = $("#fc-browse-deck");
const searchInput = $("#fc-search");
const searchMic = micButton(searchInput);
if (searchMic) searchInput.after(searchMic);
const listEl = $("#fc-list");
const browseCount = $("#fc-browse-count");

const kids = (...nodes) => nodes.flat(Infinity).filter((n) => n != null && n !== false);

// ---- storage

function load(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}
function store(key, value) {
  try {
    if (value == null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    /* storage blocked: progress lasts for this page only */
  }
}

let progress = parseProgress(load(PROGRESS_KEY));
function saveProgress() {
  store(PROGRESS_KEY, Object.keys(progress.cards).length ? JSON.stringify(progress) : null);
}

let selected = (() => {
  try {
    const ids = JSON.parse(load(DECKS_KEY) ?? "null");
    if (Array.isArray(ids)) {
      const ok = ids.filter((id) => deckById(id));
      if (ok.length) return new Set(ok);
    }
  } catch {
    /* ignore */
  }
  return new Set(DECKS.map((d) => d.id));
})();
const saveSelected = () => store(DECKS_KEY, JSON.stringify([...selected]));

// ---- deck picker

function renderChips() {
  const now = Date.now();
  chipsEl.replaceChildren(
    ...DECKS.map((d) => {
      const s = deckStats(progress, d, now);
      const box = h("input", { type: "checkbox", value: d.id, checked: selected.has(d.id) });
      box.addEventListener("change", () => {
        if (box.checked) selected.add(d.id);
        else selected.delete(d.id);
        saveSelected();
        renderChips();
        if (!session) renderIdle();
      });
      return h(
        "label.fc-chip",
        { "data-on": selected.has(d.id) ? "true" : "false" },
        box,
        h("span.fc-chip-name", {}, d.short),
        h("span.fc-chip-count", { title: `${s.total} cards, ${s.due} due, ${s.new} new` }, s.due ? `${s.total} · ${s.due} due` : String(s.total)),
      );
    }),
  );
  const ids = [...selected];
  const due = dueCards(progress, ids).length;
  const fresh = newCards(progress, ids, Number(newLimitSel.value)).length;
  const all = CARDS.filter((c) => selected.has(c.deck)).length;
  studyBtn.textContent = `Study due cards (${due} due + ${fresh} new)`;
  studyBtn.disabled = !(due + fresh);
  cramBtn.textContent = `Cram (${all} cards, shuffled)`;
  cramBtn.disabled = !all;
  totalsEl.textContent = ids.length
    ? `${ids.length} of ${DECKS.length} decks selected · ${all} cards.`
    : "Pick at least one deck.";
}

$("#fc-all").addEventListener("click", () => {
  selected = new Set(DECKS.map((d) => d.id));
  saveSelected();
  renderChips();
  if (!session) renderIdle();
});
$("#fc-none").addEventListener("click", () => {
  selected = new Set();
  saveSelected();
  renderChips();
  if (!session) renderIdle();
});
newLimitSel.addEventListener("change", () => {
  renderChips();
  if (!session) renderIdle();
});

// ---- session

/** session: { mode: "study"|"cram"|"restudy", queue, pos, flipped, results, done:Set, total } */
let session = null;

function start(mode, ids) {
  if (!ids.length) {
    toast("No cards to study in the selected decks");
    return;
  }
  session = { mode, queue: [...ids], pos: 0, flipped: false, results: {}, done: new Set(), total: new Set(ids).size };
  renderCard(true);
  stage.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

studyBtn.addEventListener("click", () => start("study", buildSession(progress, [...selected], { newLimit: Number(newLimitSel.value) })));
cramBtn.addEventListener("click", () => start("cram", cramSession([...selected])));

function flip() {
  if (!session) return;
  session.flipped = !session.flipped;
  const card = stage.querySelector(".fc-card");
  if (!card) return;
  card.classList.toggle("flipped", session.flipped);
  card.querySelector(".fc-front").setAttribute("aria-hidden", session.flipped ? "true" : "false");
  card.querySelector(".fc-back").setAttribute("aria-hidden", session.flipped ? "false" : "true");
  card.setAttribute("aria-pressed", session.flipped ? "true" : "false");
  stage.querySelector(".fc-rate").hidden = !session.flipped;
  stage.querySelector(".fc-show").hidden = session.flipped;
}

function rate(rating) {
  if (!session || !session.flipped) return;
  const id = session.queue[session.pos];
  (session.results[id] ??= []).push(rating);
  if (session.mode === "study") {
    progress = grade(progress, id, rating);
    saveProgress();
    renderChips();
    renderOverview();
  }
  if (rating === "again") {
    const at = Math.min(session.pos + 4, session.queue.length);
    session.queue.splice(at, 0, id);
  } else session.done.add(id);
  session.pos++;
  session.flipped = false;
  if (session.pos >= session.queue.length) {
    renderSummary();
    refreshSide();
  } else renderCard(true);
}

function fmtWait(ms) {
  if (ms <= 0) return "now";
  const hrs = ms / 3_600_000;
  if (hrs < 24) return `${Math.round(hrs)}h`;
  return `${Math.round(hrs / 24)}d`;
}

function renderCard(focus) {
  const id = session.queue[session.pos];
  const card = cardById(id);
  const deck = deckById(card.deck);
  const pct = Math.round((session.done.size / session.total) * 100);
  const entry = progress.cards[id];
  const status = session.mode !== "study" ? (session.mode === "cram" ? "Cram — schedule unchanged" : "Re-study — schedule unchanged") : entry ? `Box ${entry.box} of ${MAX_BOX}` : "New card";
  const now = Date.now();

  const bar = h("div.fc-bar", { role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct), "aria-label": "Session progress" }, h("span.fc-bar-fill"));
  bar.firstChild.style.width = `${pct}%`;

  const cardEl = h(
    "div.fc-card",
    { role: "button", tabindex: "0", "aria-pressed": "false", "aria-label": "Flashcard — press Space or Enter to flip", onclick: flip },
    h(
      "div.fc-inner",
      {},
      h(
        "div.fc-face.fc-front",
        { "aria-hidden": "false" },
        h("span.fc-deck", {}, deck.name),
        h("p.fc-front-text", {}, card.front),
        h("span.fc-tap.hint", {}, "Click, Space or Enter to show the answer"),
      ),
      h(
        "div.fc-face.fc-back",
        { "aria-hidden": "true" },
        h("span.fc-deck", {}, card.front),
        h("p.fc-back-text", {}, card.back),
        card.extra ? h("p.fc-extra", {}, h("strong", {}, "What to check: "), card.extra) : null,
      ),
    ),
  );

  const rateRow = h(
    "div.fc-rate",
    { hidden: true },
    RATINGS.map((r, i) => {
      const wait = session.mode === "study" ? fmtWait(grade(progress, id, r, now).cards[id].due - now) : null;
      return h(
        `button.fc-r.fc-r-${r}`,
        { type: "button", onclick: () => rate(r), title: `${LABEL[r]} (key ${i + 1})` },
        h("span.fc-r-key", { "aria-hidden": "true" }, String(i + 1)),
        h("span", {}, LABEL[r]),
        wait ? h("span.fc-r-wait", {}, r === "again" ? "repeat" : wait) : null,
      );
    }),
  );

  stage.replaceChildren(
    ...kids(
      h(
        "div.fc-meta",
        {},
        h("span.fc-count", {}, `${session.done.size} / ${session.total} done`),
        h("span.hint", {}, status),
        h("span.spacer"),
        h("button.small.ghost", { type: "button", onclick: () => (Object.keys(session.results).length ? renderSummary() : endSession()) }, "End session"),
      ),
      bar,
      cardEl,
      h("div.fc-controls", {}, h("button.fc-show.primary", { type: "button", onclick: flip }, "Show answer"), rateRow),
      h("p.hint.fc-keys", {}, "Keys: Space / Enter flip · 1 Again · 2 Hard · 3 Good · 4 Easy"),
    ),
  );
  if (focus && (document.activeElement === document.body || stage.contains(document.activeElement) || !document.activeElement)) cardEl.focus({ preventScroll: true });
}

function endSession() {
  session = null;
  refreshSide();
  renderIdle();
}

function renderSummary() {
  const results = session.results;
  const sum = summarize(results);
  const mode = session.mode;
  session = null;
  const hard = sum.hardest.map(cardById).filter(Boolean);
  stage.replaceChildren(
    ...kids(
      h("div.fc-summary", {},
        h("h3", {}, "Session complete"),
        h(
          "div.fc-stats",
          {},
          stat(String(sum.reviewed), "cards reviewed"),
          stat(`${sum.pctGood}%`, "Good or Easy first time"),
          stat(String(sum.hardest.length), "needed another look"),
        ),
        mode === "study" ? h("p.hint", {}, "Your schedule is saved. Come back when cards are due — the deck overview shows what's next.") : h("p.hint", {}, "Cram and re-study don't change your schedule."),
        hard.length
          ? h(
              "div",
              {},
              h("h4", {}, "Hardest cards"),
              h("ul.fc-hard", {}, hard.slice(0, 12).map((c) => h("li", {}, h("strong", {}, c.front), h("span", {}, c.back)))),
            )
          : h("p", {}, "No misses — nice work."),
        h(
          "div.toolbar",
          {},
          hard.length ? h("button.primary", { type: "button", onclick: () => start("restudy", shuffle(hard.map((c) => c.id))) }, `Re-study these ${hard.length}`) : null,
          h("button", { type: "button", onclick: endSession }, "Done"),
        ),
      ),
    ),
  );
}

function stat(value, label) {
  return h("div.fc-stat", {}, h("strong", {}, value), h("span", {}, label));
}

function renderIdle() {
  const ids = [...selected];
  const due = dueCards(progress, ids).length;
  const fresh = newCards(progress, ids, Number(newLimitSel.value)).length;
  const seen = Object.keys(progress.cards).length;
  stage.replaceChildren(
    h(
      "div.fc-idle",
      {},
      h("div.fc-card.fc-ghost", { "aria-hidden": "true" }, h("div.fc-inner", {}, h("div.fc-face.fc-front", {}, h("span.fc-deck", {}, "SOC Flashcards"), h("p.fc-front-text", {}, "Windows event ID 4625"), h("span.fc-tap.hint", {}, "→ An account failed to log on.")))),
      h(
        "div.fc-idle-text",
        {},
        ids.length
          ? h("p", {}, due ? `${due} card${due === 1 ? "" : "s"} due for review` : "Nothing due right now", fresh ? `, plus ${fresh} new card${fresh === 1 ? "" : "s"} ready.` : ".")
          : h("p", {}, "Pick one or more decks on the left to begin."),
        h("p.hint", {}, seen ? `You've studied ${seen} of ${CARDS.length} cards so far.` : `${CARDS.length} cards in ${DECKS.length} decks. Choose decks, then press "Study due cards" or "Cram".`),
        h("p.hint", {}, "Flip with Space / Enter, then rate yourself with 1–4. Honest ratings make the schedule work."),
        h(
          "div.toolbar",
          {},
          h("button.primary", { type: "button", disabled: !(due + fresh), onclick: () => studyBtn.click() }, "Start studying"),
        ),
      ),
    ),
  );
}

document.addEventListener("keydown", (e) => {
  if (!session || e.ctrlKey || e.metaKey || e.altKey) return;
  const t = e.target;
  if (t?.closest?.("input, textarea, select, [contenteditable]")) return;
  const onCard = t?.classList?.contains("fc-card");
  if (e.key === " " || e.key === "Enter") {
    if (!onCard && t?.closest?.("button, a, summary")) return; // let real buttons activate
    e.preventDefault();
    flip();
  } else if (/^[1-4]$/.test(e.key) && session.flipped) {
    e.preventDefault();
    rate(RATINGS[Number(e.key) - 1]);
  }
});

// ---- overview table

function bar(stats) {
  const wrap = h("div.fc-mastery", { title: `${stats.mastered} mastered, ${stats.learning} learning, ${stats.due} due, ${stats.new} new` });
  for (const [k, cls] of [["mastered", "m"], ["learning", "l"], ["due", "d"]]) {
    if (!stats[k]) continue;
    const seg = h(`span.fc-seg.fc-seg-${cls}`);
    seg.style.width = `${(stats[k] / stats.total) * 100}%`;
    wrap.append(seg);
  }
  return wrap;
}

function renderOverview() {
  const now = Date.now();
  const rows = DECKS.map((d) => ({ d, s: deckStats(progress, d, now) }));
  const tot = rows.reduce((a, { s }) => {
    for (const k of ["total", "new", "learning", "due", "mastered"]) a[k] += s[k];
    return a;
  }, { total: 0, new: 0, learning: 0, due: 0, mastered: 0 });
  const row = (name, s, mastery, isTotal = false) =>
    h(
      isTotal ? "tr.fc-total" : "tr",
      {},
      h("td", {}, name),
      h("td.num", {}, String(s.total)),
      h("td.num", {}, String(s.new)),
      h("td.num", {}, String(s.learning)),
      h("td.num", {}, s.due ? h("strong.fc-due", {}, String(s.due)) : "0"),
      h("td.num", {}, String(s.mastered)),
      h("td.fc-bar-cell", {}, bar(s), h("span.hint", {}, `${mastery}%`)),
    );
  const totMastery = Math.round(rows.reduce((n, { s }) => n + s.mastery * s.total, 0) / Math.max(1, tot.total));
  overviewEl.replaceChildren(
    h(
      "table.data.fc-table",
      {},
      h("thead", {}, h("tr", {}, ["Deck", "Cards", "New", "Learning", "Due", "Mastered", "Mastery"].map((x, i) => h(i && i < 6 ? "th.num" : "th", { scope: "col" }, x)))),
      h("tbody", {}, rows.map(({ d, s }) => row(h("span", { title: d.name }, d.short), s, s.mastery)), row("All decks", tot, totMastery, true)),
    ),
    h("p.hint.fc-legend", {}, h("span.fc-dot.fc-seg-m"), " mastered (box 5) ", h("span.fc-dot.fc-seg-l"), " learning ", h("span.fc-dot.fc-seg-d"), " due · Mastery = average box height."),
  );
  resetBtn.hidden = !Object.keys(progress.cards).length;
}

let resetTimer = 0;
resetBtn.addEventListener("click", () => {
  if (!resetBtn.classList.contains("armed")) {
    resetBtn.classList.add("armed");
    resetBtn.textContent = "Click again to reset";
    clearTimeout(resetTimer);
    resetTimer = setTimeout(disarm, 4000);
    return;
  }
  disarm();
  progress = emptyProgress();
  saveProgress();
  store(DECKS_KEY, null);
  selected = new Set(DECKS.map((d) => d.id));
  session = null;
  refreshSide();
  renderIdle();
  toast("Flashcard progress reset");
});
function disarm() {
  clearTimeout(resetTimer);
  resetBtn.classList.remove("armed");
  resetBtn.textContent = "Reset progress";
}

// ---- browse

for (const d of DECKS) browseDeck.append(h("option", { value: d.id }, `${d.name} (${d.count})`));

function boxLabel(id, now) {
  const e = progress.cards[id];
  if (!e) return h("span.fc-badge", {}, "New");
  if (e.due <= now) return h("span.fc-badge.due", {}, "Due");
  return h(`span.fc-badge${e.box >= MAX_BOX ? ".m" : ""}`, {}, `Box ${e.box}`);
}

function renderBrowse() {
  const deck = browseDeck.value;
  const found = searchCards(searchInput.value, deck ? [deck] : null);
  const now = Date.now();
  browseCount.textContent = found.length > BROWSE_CAP ? `Showing ${BROWSE_CAP} of ${found.length} cards — search to narrow.` : `${found.length} card${found.length === 1 ? "" : "s"}.`;
  if (!found.length) {
    listEl.replaceChildren(h("li", {}, empty("No card matches.")));
    return;
  }
  listEl.replaceChildren(
    ...found.slice(0, BROWSE_CAP).map((c) =>
      h(
        "li.fc-item",
        {},
        h("div.fc-item-head", {}, h("strong", {}, c.front), boxLabel(c.id, now)),
        h("p", {}, c.back),
        c.extra ? h("p.hint", {}, c.extra) : null,
        deck ? null : h("span.fc-item-deck", {}, deckById(c.deck).short),
      ),
    ),
  );
}
let browseTimer = 0;
searchInput.addEventListener("input", () => {
  clearTimeout(browseTimer);
  browseTimer = setTimeout(renderBrowse, 120);
});
browseDeck.addEventListener("change", renderBrowse);

// ---- boot

function refreshSide() {
  renderChips();
  renderOverview();
  renderBrowse();
}
refreshSide();
renderIdle();

// Keep counts fresh if progress changes in another tab.
window.addEventListener("storage", (e) => {
  if (e.key !== PROGRESS_KEY) return;
  progress = parseProgress(e.newValue);
  refreshSide();
  if (!session) renderIdle();
});
