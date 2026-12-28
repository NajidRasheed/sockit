import { h, debounce } from "../ui.js";
import { sendTo } from "../handoff.js";
import { detect } from "../lib/detect.js";
import { TOOLS, categoryOf } from "../tools.js";

// ---- "Paste anything": classify the pasted text locally and offer the best tools, top match first.
const pasteInput = document.getElementById("paste-input");
const pasteList = document.getElementById("paste-matches");
const pasteStatus = document.getElementById("paste-status");
const BY_SLUG = new Map(TOOLS.map((t) => [t.slug, t]));
let matches = [];

function renderMatches() {
  const text = pasteInput.value;
  matches = detect(text);
  pasteList.replaceChildren();
  if (!text.trim()) {
    pasteList.hidden = true;
    pasteStatus.textContent = "";
    return;
  }
  if (!matches.length) {
    pasteList.hidden = true;
    pasteStatus.textContent = "Nothing recognised. Try the finder below or open the IOC Extractor.";
    return;
  }
  pasteStatus.textContent = `${matches.length} suggested tool${matches.length === 1 ? "" : "s"}. Best match: ${BY_SLUG.get(matches[0].slug).name}.`;
  pasteList.append(
    ...matches.map((m, i) => {
      const tool = BY_SLUG.get(m.slug);
      return h(
        `li.paste-match.c-${categoryOf(tool)?.color ?? "sky"}`,
        {},
        h(
          i === 0 ? "button.primary" : "button",
          { type: "button", onclick: () => sendTo(m.slug, pasteInput.value), title: `Open ${tool.name} with this text filled in` },
          `Open in ${tool.name}`,
          i === 0 ? h("kbd.paste-kbd", { "aria-hidden": "true" }, "Ctrl+Enter") : null,
        ),
        h("span.paste-reason", {}, m.reason),
      );
    }),
  );
  pasteList.hidden = false;
}

if (pasteInput) {
  const run = debounce(renderMatches, 180);
  pasteInput.addEventListener("input", run);
  pasteInput.addEventListener("paste", () => setTimeout(renderMatches, 0));
  pasteInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      renderMatches();
      if (matches[0]) sendTo(matches[0].slug, pasteInput.value);
    }
  });
  if (pasteInput.value) renderMatches(); // text restored by the browser after Back
}

// ---- "What are you holding?" finder: one chip at a time shows the tools tagged with that intent.
const chips = [...document.querySelectorAll(".finder-chip")];
const results = document.getElementById("finder-results");
const status = document.getElementById("finder-status");

function show(intent) {
  let count = 0;
  for (const card of results.querySelectorAll(".card")) {
    const hit = card.dataset.finds.split(" ").includes(intent);
    card.hidden = !hit;
    count += hit;
  }
  results.hidden = false;
  const label = chips.find((c) => c.dataset.intent === intent).textContent.toLowerCase();
  status.textContent = `${count} tools for ${label}`;
}

for (const chip of chips) {
  chip.addEventListener("click", () => {
    const wasOn = chip.getAttribute("aria-pressed") === "true";
    chips.forEach((c) => c.setAttribute("aria-pressed", "false"));
    if (wasOn) {
      results.hidden = true;
      status.textContent = "";
      return;
    }
    chip.setAttribute("aria-pressed", "true");
    show(chip.dataset.intent);
  });
}

// ---- "Recently opened": tool pages record their slug in localStorage (see site.js rememberTool); show those cards here.
const recent = document.getElementById("recent");
function showRecent() {
  let slugs = [];
  try {
    slugs = JSON.parse(localStorage.getItem("sockit-recent") ?? "[]");
  } catch {
    /* storage blocked: no recent row */
  }
  const cards = (Array.isArray(slugs) ? slugs : [])
    .map((slug) => results.querySelector(`.card[href$="tools/${CSS.escape(String(slug))}/"]`))
    .filter(Boolean)
    .map((card) => {
      const copy = card.cloneNode(true);
      copy.hidden = false;
      return copy;
    });
  document.getElementById("recent-grid").replaceChildren(...cards);
  recent.hidden = !cards.length;
}
document.getElementById("recent-clear").addEventListener("click", () => {
  try {
    localStorage.removeItem("sockit-recent");
  } catch {
    /* ignore */
  }
  showRecent();
});
showRecent();
addEventListener("pageshow", showRecent);
