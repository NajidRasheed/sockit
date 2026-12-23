// Hand a value from one tool to another without it leaving the browser.
// sendTo() parks the text in sessionStorage (this tab only, gone when the tab closes) and opens the target tool;
// the target page takes it once, puts it in its main input and fires `input` so the tool runs.

const KEY = "sockit-handoff";
const MAX_AGE_MS = 60_000;
const root = document.body?.dataset.root ?? "./";

export function toolUrl(slug) {
  return `${root}tools/${slug}/`;
}

export function sendTo(slug, text) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify({ slug, text: String(text), at: Date.now() }));
  } catch {
    /* storage blocked: still navigate, the user can paste */
  }
  location.href = toolUrl(slug);
}

/** The text waiting for `slug`, removed as it is read; null when there is none or it is stale. */
export function takeHandoff(slug) {
  let item = null;
  try {
    item = JSON.parse(sessionStorage.getItem(KEY) ?? "null");
    if (item) sessionStorage.removeItem(KEY);
  } catch {
    return null;
  }
  if (!item || item.slug !== slug || Date.now() - item.at > MAX_AGE_MS) return null;
  return item.text;
}

/** The current tool's slug, from its URL (…/tools/<slug>/), or "" off tool pages. */
export function currentSlug() {
  return location.pathname.match(/\/tools\/([^/]+)\/?$/)?.[1] ?? "";
}

// The main input of a tool page: [data-handoff] when a page marks one, else #input or #q.
function mainInput() {
  return document.querySelector("[data-handoff]") ?? document.getElementById("input") ?? document.getElementById("q");
}

/** On a tool page, fill the main input with a waiting hand-off. Runs after page scripts so their listeners exist. */
export function applyHandoff() {
  const slug = currentSlug();
  if (!slug) return;
  const text = takeHandoff(slug);
  if (text == null) return;
  const el = mainInput();
  if (!el) return;
  el.value = text;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  el.focus({ preventScroll: true });
}
