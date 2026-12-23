// The case notebook: findings, indicators and notes collected from any tool while you work one alert.
// Kept in sessionStorage, so it follows you from tool to tool in this tab and is gone when the tab closes.

import { formatCase } from "./lib/ticket.js";
import { sendTo } from "./handoff.js";

const KEY = "sockit-case";
const LIMIT = 500;
const listeners = new Set();

export function caseItems() {
  try {
    const items = JSON.parse(sessionStorage.getItem(KEY) ?? "[]");
    return Array.isArray(items) ? items : [];
  } catch {
    return [];
  }
}

function save(items) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(items.slice(-LIMIT)));
  } catch {
    /* storage blocked or full: the panel still shows this page's items until reload */
  }
  for (const fn of listeners) fn(items);
}

const sameItem = (a, b) => a.kind === b.kind && a.value === b.value && a.title === b.title && a.text === b.text && a.tool === b.tool;

/** Add one item or several. Each: { kind: "ioc", type, value } | { kind: "finding", severity, title, detail?, attack? } | { kind: "note", text }.
 *  `tool` is filled from the page title when missing. Returns how many were new. */
export function addToCase(input) {
  const tool = document.querySelector("h1")?.textContent?.trim() ?? "";
  const items = caseItems();
  let added = 0;
  for (const raw of [input].flat()) {
    const item = { tool, ...raw };
    if (!items.some((x) => sameItem(x, item))) {
      items.push(item);
      added++;
    }
  }
  if (added) save(items);
  return added;
}

export function onCaseChange(fn) {
  listeners.add(fn);
}

export function caseText() {
  return formatCase(caseItems());
}

// ---- panel UI (built here so every page gets it without template changes)

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function button(text, cls, onclick) {
  const b = el("button", cls, text);
  b.type = "button";
  b.addEventListener("click", onclick);
  return b;
}

function describe(item) {
  if (item.kind === "ioc") return [item.type, item.value];
  if (item.kind === "finding") return [item.severity, item.title + (item.attack ? ` · ${item.attack}` : "")];
  return ["note", item.text];
}

export function setupCasePanel({ copyText, download }) {
  const fab = button("", "case-fab", () => (panel.hidden ? openPanel() : closePanel()));
  fab.setAttribute("aria-controls", "case-panel");
  fab.setAttribute("aria-expanded", "false");
  fab.title = "Case notebook (C)";

  const panel = el("aside", "case-panel");
  panel.id = "case-panel";
  panel.hidden = true;
  panel.setAttribute("aria-label", "Case notebook");

  const head = el("div", "case-head");
  head.append(el("strong", null, "Case notebook"), button("✕", "small ghost", () => closePanel()));
  head.lastChild.setAttribute("aria-label", "Close the case notebook");
  const hint = el("p", "hint", "Collected from any tool with “+ Case”. Stays in this tab only and clears when you close it.");
  const list = el("ul", "case-list");
  const actions = el("div", "actions");
  actions.append(
    button("Copy ticket note", "small primary", () => copyText(caseText())),
    button("Incident note →", "small", () => sendTo("incident-note-builder", caseText())),
    button("Download .txt", "small ghost", () => download(`sockit-case-${new Date().toISOString().slice(0, 10)}.txt`, caseText())),
    button("Clear", "small ghost danger", () => save([])),
  );
  panel.append(head, hint, list, actions);
  document.body.append(fab, panel);

  function render(items = caseItems()) {
    fab.textContent = `Case · ${items.length}`;
    fab.hidden = !items.length && panel.hidden;
    list.replaceChildren(
      ...(items.length
        ? items.map((item, i) => {
            const [kind, text] = describe(item);
            const li = el("li", `case-item k-${item.kind} s-${item.severity ?? ""}`);
            li.append(el("span", "case-kind", kind), el("span", "case-text", text), el("small", "case-tool", item.tool ?? ""));
            const rm = button("✕", "small ghost case-rm", () => save(caseItems().filter((_, j) => j !== i)));
            rm.setAttribute("aria-label", `Remove ${text} from the case`);
            li.append(rm);
            return li;
          })
        : [el("li", "empty", "Empty. Use “+ Case” next to any finding or indicator.")]),
    );
  }
  function openPanel() {
    panel.hidden = false;
    fab.hidden = false;
    fab.setAttribute("aria-expanded", "true");
    render();
    panel.querySelector("button")?.focus({ preventScroll: true });
  }
  function closePanel() {
    panel.hidden = true;
    fab.setAttribute("aria-expanded", "false");
    render();
    fab.focus({ preventScroll: true });
  }

  onCaseChange(render);
  // Another tab of this site cannot share sessionStorage, but the same page restored from bfcache can be stale.
  addEventListener("pageshow", () => render());
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !panel.hidden) closePanel();
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
    if (!typing && !e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === "c") panel.hidden ? openPanel() : closePanel();
  });
  render();
  return { open: openPanel };
}
