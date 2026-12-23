// Small DOM helpers shared by tool pages. Everything builds nodes; nothing uses innerHTML with user data.

export { copyText, toast } from "./site.js";
import { copyText, toast } from "./site.js";
import { pivotsFor } from "./lib/pivots.js";
import { routesFor } from "./lib/routes.js";
import { formatTicket } from "./lib/ticket.js";
import { sendTo, currentSlug } from "./handoff.js";
import { addToCase } from "./case.js";

/** h("div.cls", { attr }, ...children) */
export function h(tag, attrs = {}, ...children) {
  const [name, ...classes] = tag.split(".");
  const node = document.createElement(name || "div");
  if (classes.length) node.className = classes.join(" ");
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v === false || v == null) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) if (c != null && c !== false) node.append(c instanceof Node ? c : String(c));
  return node;
}

export const $ = (sel) => document.querySelector(sel);

export function pill(severity, text = severity) {
  return h(`span.pill.${severity}`, {}, text);
}

export function copyButton(getText, label = "Copy") {
  return h("button.small.ghost", { type: "button", onclick: () => copyText(typeof getText === "function" ? getText() : getText) }, label);
}

export function empty(text) {
  return h("div.empty", {}, text);
}

export function errorBox(text) {
  return h("div.error", { role: "alert" }, text);
}

/** Render findings [{ severity, title?, message?, detail?, attack? }] sorted by severity.
 *  `attack` (an ATT&CK id such as "T1059.001") shows as a tag linking to the ATT&CK lookup.
 *  Each finding gets a "+ Case" button unless opts.case is false. */
const ORDER = { high: 0, medium: 1, low: 2, info: 3 };
export function findingsList(items, opts = {}) {
  if (!items.length) return empty("No findings.");
  const root = document.body?.dataset.root ?? "./";
  return h(
    "ul.findings",
    {},
    [...items]
      .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
      .map((f) =>
        h(
          "li",
          {},
          pill(f.severity, f.severity === "info" ? "ok" : f.severity),
          h(
            "div",
            {},
            h("strong", {}, f.title ?? f.message),
            f.attack ? attackTag(f.attack, root) : null,
            f.detail ? h("span.detail", {}, f.detail) : null,
          ),
          opts.case === false || f.severity === "info" ? null : caseButton(() => ({ kind: "finding", severity: f.severity, title: f.title ?? f.message, detail: f.detail, attack: f.attack })),
        ),
      ),
  );
}

/** ATT&CK technique tag(s); `ids` may be "T1059.001" or "T1059.001, T1027". */
export function attackTag(ids, root = document.body?.dataset.root ?? "./") {
  return [String(ids)]
    .flatMap((s) => s.split(/[,\s]+/))
    .filter((id) => /^T\d{4}(\.\d{3})?$/.test(id))
    .map((id) => h("a.attack-tag", { href: `${root}tools/mitre-attack-lookup/#${id}`, title: `MITRE ATT&CK ${id}` }, id));
}

/** "+ Case" button: adds whatever get() returns (one item or an array) to the case notebook. */
export function caseButton(get, label = "+ Case") {
  return h("button.small.ghost.case-add", {
    type: "button",
    title: "Add to the case notebook",
    onclick: () => {
      const n = addToCase(get());
      toast(n ? `Added to case (${n})` : "Already in the case");
    },
  }, label);
}

/** "Send to" menu for a value: other tools that take this type, opened with the value already filled in. */
export function sendToMenu(value, type, label = "Send to") {
  const routes = routesFor(type, currentSlug());
  if (!routes.length || !value) return null;
  return h(
    "details.sendto",
    {
      ontoggle: (e) => {
        const d = e.currentTarget;
        if (!d.open) return;
        const menu = d.querySelector(".sendto-menu");
        menu.classList.remove("flip");
        if (menu.getBoundingClientRect().right > document.documentElement.clientWidth - 4) menu.classList.add("flip");
      },
    },
    h("summary", { title: "Open this in another SOCkit tool (stays in your browser)" }, label),
    h("div.sendto-menu", {}, routes.map((r) => h("button.small.ghost", { type: "button", onclick: () => sendTo(r.slug, value) }, r.label))),
  );
}

/** Pivots, send-to and + Case for one indicator, in one row. */
export function iocActions(value, type) {
  return h("span.ioc-actions", {}, pivotLinks(value, type), sendToMenu(value, type), caseButton(() => ({ kind: "ioc", type, value }), "+"));
}

/** "Copy ticket note" button. get() returns { summary?, findings?, iocs?, notes? }; the tool name comes from the page. */
export function ticketButton(get, label = "Copy ticket note") {
  return h("button.small", {
    type: "button",
    title: "Copy a plain-text note for ServiceNow, Jira or your SIEM case",
    onclick: () => copyText(formatTicket({ tool: document.querySelector("h1")?.textContent?.trim() ?? "SOCkit", ...get() })),
  }, label);
}

export function download(filename, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function debounce(fn, ms = 150) {
  let t;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  };
}

/** Re-run `fn` whenever any of the given inputs changes, and once now. */
export function live(inputs, fn, ms = 120) {
  const run = debounce(fn, ms);
  for (const el of inputs) {
    el.addEventListener("input", run);
    el.addEventListener("change", run);
  }
  fn();
}

/** Small row of reputation links for an indicator (see lib/pivots.js), or null when none apply. */
export function pivotLinks(value, type) {
  const links = pivotsFor(value, type);
  if (!links.length) return null;
  return h(
    "span.pivots",
    { title: "Opens in a new tab and sends this indicator to that site" },
    links.map((l) => h("a.pivot", { href: l.url, target: "_blank", rel: "noopener noreferrer" }, l.name)),
  );
}

// Close an open "Send to" menu when you click outside it or press Escape.
document.addEventListener("click", (e) => {
  for (const d of document.querySelectorAll("details.sendto[open]")) if (!d.contains(e.target)) d.open = false;
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") for (const d of document.querySelectorAll("details.sendto[open]")) d.open = false;
});
