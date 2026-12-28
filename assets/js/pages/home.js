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

// ---- Demo alert queue in the hero: fictional alerts roll in and get routed to the tool that triages them.
const FEED = [
  ["high", "Password spray: 41 accounts from 203.0.113.45", "signin-log-analyzer"],
  ["high", "User reported “MFA re-registration” email", "phishing-triage"],
  ["medium", "WINWORD.EXE spawned powershell.exe -enc", "process-tree"],
  ["high", "Host calls cdn-update.example every 60 s ±10%", "beacon-detector"],
  ["medium", "Event 4625 burst, sub-status 0xC000006A", "windows-event-lookup"],
  ["low", "Safe Links URL in a ticket needs unwrapping", "url-unwrapper"],
  ["high", "LOLBin download flagged on a finance laptop", "lolbin-explainer"],
  ["medium", "capture-0412.pcapng attached to escalation", "pcap-analyzer"],
  ["low", "AADSTS50074 on a VIP sign-in", "entra-signin-errors"],
  ["medium", "invoice_8841.pdf.exe quarantined", "file-inspector"],
  ["high", "Shadow copies deleted on FS-02", "triage-playbooks"],
  ["low", "Look-alike domain acrnebank.example registered", "homoglyph-checker"],
];
const feed = document.getElementById("feed");
if (feed) {
  const root = document.body.dataset.root ?? "./";
  const stamp = () => new Date().toISOString().slice(11, 19) + "Z";
  let next = 0;
  const line = ([sev, text, slug], settled) => {
    const tool = BY_SLUG.get(slug);
    const status = h("span.feed-status", {}, settled ? "routed ✓" : "triaging…");
    const li = h(
      `li.feed-line.s-${sev}${settled ? "" : ".fresh"}`,
      {},
      h("time.feed-time", {}, stamp()),
      h(`span.feed-sev.sev-${sev}`, {}, sev),
      h("a.feed-text", { href: `${root}tools/${slug}/` }, text, h("span.feed-tool", {}, ` → ${tool?.name ?? slug}`)),
      status,
    );
    if (!settled) setTimeout(() => { status.textContent = "routed ✓"; li.classList.remove("fresh"); }, 1400);
    return li;
  };
  const push = (settled = false) => {
    feed.prepend(line(FEED[next++ % FEED.length], settled));
    while (feed.children.length > 4) feed.lastElementChild.remove();
  };
  for (let i = 0; i < 4; i++) push(true);
  if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
    setInterval(() => { if (!document.hidden && !feed.matches(":hover, :focus-within")) push(); }, 2800);
  }
}
