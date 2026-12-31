// The case notebook: findings, indicators and notes collected from any tool while you work one alert.
// Kept in sessionStorage, so it follows you from tool to tool in this tab and is gone when the tab closes.

import { DEFANG_TYPES, SEV_ORDER, defang, formatCase } from "./lib/ticket.js";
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
  // Opened from the header's Case button (or any [data-case-open], or the C key); focus returns to the opener.
  let opener = null;
  const openers = () => document.querySelectorAll("[data-case-open]");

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
    button("Print / PDF", "small ghost", () => printCaseReport(caseItems())),
    button("Clear", "small ghost danger", () => save([])),
  );
  panel.append(head, hint, list, actions);
  document.body.append(panel);

  function render(items = caseItems()) {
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
  function openPanel(from = document.activeElement) {
    opener = from;
    panel.hidden = false;
    openers().forEach((b) => b.setAttribute("aria-expanded", "true"));
    render();
    panel.querySelector("button")?.focus({ preventScroll: true });
  }
  function closePanel() {
    panel.hidden = true;
    openers().forEach((b) => b.setAttribute("aria-expanded", "false"));
    render();
    opener?.focus?.({ preventScroll: true });
    opener = null;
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
  openers().forEach((b) => { b.setAttribute("aria-controls", "case-panel"); b.setAttribute("aria-expanded", "false"); });
  return { open: openPanel, toggle: (from) => (panel.hidden ? openPanel(from) : closePanel()) };
}

// ---- printable report: a one-off section shown only by the print stylesheet, then removed again.

function table(head, rows) {
  const t = el("table");
  const tr = el("tr");
  for (const h of head) tr.append(el("th", null, h));
  const tbody = el("tbody");
  for (const r of rows) {
    const row = el("tr");
    for (const c of r) row.append(el("td", null, c));
    tbody.append(row);
  }
  t.append(el("thead"), tbody);
  t.tHead.append(tr);
  return t;
}

export function printCaseReport(items) {
  const findings = items.filter((i) => i.kind === "finding").sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  const iocs = items.filter((i) => i.kind === "ioc");
  const notes = items.filter((i) => i.kind === "note");
  const tools = [...new Set(items.map((i) => i.tool).filter(Boolean))];
  const techniques = [...new Set(findings.map((f) => f.attack).filter(Boolean))];
  const count = (s) => findings.filter((f) => f.severity === s).length;

  const r = el("section", "print-report");
  r.append(
    el("h1", null, "Case report"),
    el("p", "pr-meta", `Generated ${new Date().toISOString().replace(/\.\d{3}Z$/, "Z")} with SOCkit · ${tools.length} tool${tools.length === 1 ? "" : "s"}: ${tools.join(", ") || "–"}`),
    el("p", "pr-sum", `${findings.length} findings (high ${count("high")}, medium ${count("medium")}, low ${count("low")}, info ${count("info")}) · ${iocs.length} indicators · ${notes.length} notes`),
  );
  if (findings.length) {
    r.append(el("h2", null, "Findings"), table(["Severity", "Finding", "ATT&CK", "Source"], findings.map((f) => [String(f.severity ?? "").toUpperCase(), f.title + (f.detail ? ` — ${f.detail}` : ""), f.attack ?? "", f.tool ?? ""])));
  }
  if (techniques.length) r.append(el("h2", null, "ATT&CK techniques"), el("p", null, techniques.join(", ")));
  if (iocs.length) {
    r.append(el("h2", null, "Indicators (defanged)"), table(["Type", "Value", "Source"], iocs.map((i) => [i.type, DEFANG_TYPES.has(i.type) ? defang(i.value) : i.value, i.tool ?? ""])));
  }
  if (notes.length) {
    const ul = el("ul");
    for (const n of notes) ul.append(el("li", null, n.text));
    r.append(el("h2", null, "Notes"), ul);
  }
  if (!items.length) r.append(el("p", null, "The case is empty."));
  r.append(el("p", "pr-foot", "Prepared in the browser with SOCkit. Nothing in this report was uploaded anywhere."));

  document.querySelector(".print-report")?.remove();
  document.body.append(r);
  document.body.classList.add("printing-case");
  const done = () => {
    document.body.classList.remove("printing-case");
    r.remove();
  };
  addEventListener("afterprint", done, { once: true });
  print();
}
