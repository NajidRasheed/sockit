// Small DOM helpers shared by tool pages. Everything builds nodes; nothing uses innerHTML with user data.

export { copyText, toast } from "./site.js";
import { copyText } from "./site.js";
import { pivotsFor } from "./lib/pivots.js";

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
  for (const c of children.flat()) if (c != null && c !== false) node.append(c instanceof Node ? c : String(c));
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

/** Render findings [{ severity, title?, message?, detail? }] sorted by severity. */
const ORDER = { high: 0, medium: 1, low: 2, info: 3 };
export function findingsList(items) {
  if (!items.length) return empty("No findings.");
  return h(
    "ul.findings",
    {},
    [...items]
      .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
      .map((f) => h("li", {}, pill(f.severity, f.severity === "info" ? "ok" : f.severity), h("div", {}, h("strong", {}, f.title ?? f.message), f.detail ? h("span.detail", {}, f.detail) : null))),
  );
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
