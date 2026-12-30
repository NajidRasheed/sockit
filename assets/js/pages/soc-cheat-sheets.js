import { micButton } from "../voice.js";
import { SHEETS, searchSheets, highlightParts, toMarkdown } from "../lib/cheatsheets.js";
import { $, h, copyText } from "../ui.js";

const root = document.body?.dataset.root ?? "../../";
document.body.classList.add("cs-page");

const q = $("#cs-q");
const qMic = micButton(q);
if (qMic) q.after(qMic);
const grid = $("#cs-grid");
const chips = $("#cs-chips");
const count = $("#cs-count");

/** Text with the query terms wrapped in <mark>. */
const hl = (text, query) => highlightParts(text, query).map((p) => (p.mark ? h("mark.cs-mark", {}, p.text) : p.text));

function filterSection(s, m) {
  if (m.all) return s;
  if (s.rows) return { ...s, rows: m.rows.map((i) => s.rows[i]) };
  if (s.items) return { ...s, items: m.items.map((i) => s.items[i]) };
  return s;
}

function renderSection(s, query) {
  const title = h("h3.cs-sec-title", {}, hl(s.title, query));
  if (s.rows) {
    const table = h(
      "table.data.cs-table",
      {},
      h("thead", {}, h("tr", {}, s.columns.map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", {}, s.rows.map((r) => h("tr", {}, r.map((v, c) => h(c === 0 ? (v.length <= 14 ? "td.cs-key.cs-key-short" : "td.cs-key") : "td", {}, hl(v, query)))))),
    );
    return h("section.cs-sec", {}, title, h("div.table-wrap.cs-scroll", {}, table));
  }
  if (s.items) return h("section.cs-sec", {}, title, h("ul.cs-list", {}, s.items.map((t) => h("li", {}, hl(t, query)))));
  return h(
    "section.cs-sec",
    {},
    h("div.cs-sec-head", {}, title, h("button.small.ghost.cs-mini", { type: "button", title: "Copy this block", onclick: () => copyText(s.code) }, "Copy")),
    h("pre.cs-code", {}, h("code", {}, hl(s.code, query))),
  );
}

function printSheet(card) {
  document.body.classList.add("cs-print-one");
  card.classList.add("cs-print-target");
  window.print();
}
window.addEventListener("afterprint", () => {
  document.body.classList.remove("cs-print-one");
  document.querySelectorAll(".cs-print-target").forEach((n) => n.classList.remove("cs-print-target"));
});

function renderCard(result, query) {
  const { sheet } = result;
  const shown = { ...sheet, sections: result.sections.map((m) => filterSection(sheet.sections[m.index], m)) };
  const partial = shown.sections.length !== sheet.sections.length || result.sections.some((m) => !m.all);
  const card = h(`article.cs-sheet.c-${sheet.color}`, { id: sheet.id, "aria-labelledby": `${sheet.id}-h` });
  const actions = h(
    "div.cs-actions",
    {},
    h("button.small.ghost", { type: "button", title: partial ? "Copies the matching rows shown" : "Copies the whole sheet", onclick: () => copyText(toMarkdown(shown)) }, "Copy as Markdown"),
    h("button.small.ghost", { type: "button", onclick: () => printSheet(card) }, "Print this sheet"),
    sheet.link ? h("a.cs-link", { href: `${root}tools/${sheet.link}/` }, "Full lookup →") : null,
  );
  card.append(
    h("header.cs-head", {}, h("h2", { id: `${sheet.id}-h` }, hl(sheet.title, query)), h("p.cs-blurb", {}, hl(sheet.blurb, query)), actions),
    h("div.cs-body", {}, shown.sections.map((s) => renderSection(s, query))),
    partial ? h("p.cs-partial", {}, "Showing matching rows only. ", h("button.linkish", { type: "button", onclick: () => showWhole(sheet.id) }, "Show the whole sheet")) : null,
  );
  return card;
}

function showWhole(id) {
  q.value = "";
  render();
  document.getElementById(id)?.scrollIntoView({ block: "start" });
}

function renderChips(results) {
  const ids = new Set(results.map((r) => r.sheet.id));
  chips.replaceChildren(
    ...SHEETS.map((s) => {
      const on = ids.has(s.id);
      return h(`a.cs-chip.c-${s.color}`, { href: `#${s.id}`, "data-off": on ? null : "true" }, s.title);
    }),
  );
}

let lastQuery = null;
function render() {
  const query = q.value.trim();
  if (query === lastQuery) return;
  lastQuery = query;
  const results = searchSheets(query);
  renderChips(results);
  grid.replaceChildren(
    ...(results.length
      ? results.map((r) => renderCard(r, query))
      : [h("div.empty.cs-empty", {}, `Nothing matches “${query}”. Try an event ID, port, command or keyword.`)]),
  );
  const hits = results.reduce((n, r) => n + r.hits, 0);
  count.textContent = query
    ? `${results.length} sheet${results.length === 1 ? "" : "s"} · ${hits} match${hits === 1 ? "" : "es"}`
    : `${SHEETS.length} sheets`;
  const u = new URL(location.href);
  if (query) u.searchParams.set("q", query);
  else u.searchParams.delete("q");
  history.replaceState(null, "", u);
}

let timer;
q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(render, 120); });
q.addEventListener("keydown", (e) => { if (e.key === "Escape") { q.value = ""; render(); } });
$("#cs-clear").addEventListener("click", () => { q.value = ""; render(); q.focus(); });
$("#cs-print-all").addEventListener("click", () => {
  if (q.value.trim()) { q.value = ""; render(); }
  window.print();
});

// "/" focuses this page's search box instead of the site-wide tool search (capture phase runs first).
window.addEventListener(
  "keydown",
  (e) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
    if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      e.stopImmediatePropagation();
      q.focus();
      q.select();
    }
  },
  true,
);

// A chip for a sheet hidden by the current search clears the search first.
chips.addEventListener("click", (e) => {
  const a = e.target.closest("a.cs-chip");
  if (!a || a.dataset.off !== "true") return;
  e.preventDefault();
  showWhole(a.hash.slice(1));
});

const initial = new URL(location.href).searchParams.get("q");
if (initial) q.value = initial;
render();
if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
