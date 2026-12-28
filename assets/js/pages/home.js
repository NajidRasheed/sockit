import { h, debounce } from "../ui.js";
import { sendTo } from "../handoff.js";
import { detect } from "../lib/detect.js";
import { caseItems, onCaseChange } from "../case.js";
import { TOOLS, categoryOf } from "../tools.js";

const BY_SLUG = new Map(TOOLS.map((t) => [t.slug, t]));
const root = document.body.dataset.root ?? "./";
const readJSON = (store, key, fallback) => {
  try {
    return JSON.parse(store.getItem(key) ?? "null") ?? fallback;
  } catch {
    return fallback; // storage blocked or corrupt
  }
};

// ---- Composer: "Paste anything" classifies the pasted text locally and offers the best tools, top match first.
const pasteInput = document.getElementById("paste-input");
const pasteList = document.getElementById("paste-matches");
const pasteStatus = document.getElementById("paste-status");
let matches = [];

function grow() {
  pasteInput.style.height = "auto";
  pasteInput.style.height = `${Math.min(pasteInput.scrollHeight + 2, 320)}px`;
}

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
    pasteStatus.textContent = "Nothing recognised. Pick what you are holding below, or open the IOC Extractor.";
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
  pasteInput.addEventListener("input", () => { grow(); run(); });
  pasteInput.addEventListener("paste", () => setTimeout(() => { grow(); renderMatches(); }, 0));
  pasteInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      renderMatches();
      if (matches[0]) sendTo(matches[0].slug, pasteInput.value);
    }
  });
  if (pasteInput.value) { grow(); renderMatches(); } // text restored by the browser after Back
}

// ---- "Holding" chips in the composer: one chip at a time shows the tools tagged with that intent, at the top of the feed.
const chips = [...document.querySelectorAll(".finder-chip")];
const panel = document.getElementById("finder-panel");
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
  panel.hidden = false;
  const label = chips.find((c) => c.dataset.intent === intent).textContent.toLowerCase();
  status.textContent = `${count} tool${count === 1 ? "" : "s"} for ${/^[aeiou]/.test(label) ? "an" : "a"} ${label}`;
}
function hideFinder() {
  chips.forEach((c) => c.setAttribute("aria-pressed", "false"));
  results.hidden = true;
  panel.hidden = true;
}

for (const chip of chips) {
  chip.addEventListener("click", () => {
    const wasOn = chip.getAttribute("aria-pressed") === "true";
    if (wasOn) return hideFinder();
    chips.forEach((c) => c.setAttribute("aria-pressed", "false"));
    chip.setAttribute("aria-pressed", "true");
    show(chip.dataset.intent);
  });
}
document.getElementById("finder-close")?.addEventListener("click", () => {
  const on = chips.find((c) => c.getAttribute("aria-pressed") === "true");
  hideFinder();
  on?.focus();
});

// ---- Feed sections: long divisions show their first six cards until "See all" is pressed (all cards show without JS).
for (const sec of document.querySelectorAll("[data-collapsible]")) {
  const buttons = [...sec.querySelectorAll("[data-expand]")];
  const [head, foot] = buttons;
  const total = sec.querySelectorAll(".card").length;
  const set = (open) => {
    sec.classList.toggle("is-collapsed", !open);
    buttons.forEach((b) => b.setAttribute("aria-expanded", String(open)));
    head.textContent = open ? "Show fewer" : `See all ${total}`;
    foot.hidden = open;
  };
  head.addEventListener("click", () => {
    const open = sec.classList.contains("is-collapsed");
    set(open);
    if (!open) sec.scrollIntoView({ block: "nearest" });
  });
  foot.addEventListener("click", () => {
    set(true);
    sec.querySelectorAll(".card")[6]?.focus();
  });
  set(false);
}
// A link or search that lands on a hidden card opens its section first.
function revealHash() {
  const target = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
  const sec = target?.closest?.(".is-collapsed");
  if (sec) sec.querySelector("[data-expand]").click();
}
addEventListener("hashchange", revealHash);

// ---- Left rail: shift stats and "Recently opened". Tool pages record their slug in localStorage (see site.js rememberTool).
const cardFor = (slug) => results.querySelector(`.card[href$="tools/${CSS.escape(String(slug))}/"]`);
const recentSlugs = () => {
  const list = readJSON(localStorage, "sockit-recent", []);
  return (Array.isArray(list) ? list : []).filter((s) => BY_SLUG.has(s));
};
function miniRow(slug, pill) {
  const tool = BY_SLUG.get(slug);
  const svg = cardFor(slug)?.querySelector(".card-icon svg")?.cloneNode(true);
  return h(
    `li.hm-mini.c-${categoryOf(tool)?.color ?? "sky"}`,
    {},
    h(
      "a",
      { href: `${root}tools/${slug}/` },
      h("span.hm-mini-ico", {}, svg),
      h("span.hm-mini-text", {}, h("b", {}, tool.name), h("small", {}, tool.job)),
      pill ? h("span.hm-pill", { "aria-hidden": "true" }, "Open") : null,
    ),
  );
}

function trainingCleared() {
  const raw = readJSON(localStorage, "sockit-training", null);
  const done = raw && typeof raw === "object" && raw.done && typeof raw.done === "object" ? raw.done : {};
  return Object.values(done).filter((v) => v && Number.isFinite(Number(v.best)) && Number(v.max) > 0).length;
}

function showRecent() {
  const slugs = recentSlugs();
  document.getElementById("recent-grid").replaceChildren(...slugs.map((s) => miniRow(s, false)));
  document.getElementById("recent-empty").hidden = slugs.length > 0;
  document.getElementById("recent-clear").hidden = !slugs.length;
  document.getElementById("stat-recent").textContent = String(slugs.length);
  document.getElementById("stat-train").textContent = String(trainingCleared());
  // "Add to your toolkit": priority tools first, then new ones, skipping anything opened recently.
  const seen = new Set(slugs);
  const pool = [...TOOLS.filter((t) => t.featured), ...TOOLS.filter((t) => t.isNew), ...TOOLS].map((t) => t.slug);
  const picks = [...new Set(pool)].filter((s) => !seen.has(s)).slice(0, 3);
  document.getElementById("hm-suggest").replaceChildren(...picks.map((s) => miniRow(s, true)));
}
const showCase = () => { document.getElementById("stat-case").textContent = String(caseItems().length); };

document.getElementById("recent-clear").addEventListener("click", () => {
  try {
    localStorage.removeItem("sockit-recent");
  } catch {
    /* ignore */
  }
  showRecent();
});
showRecent();
showCase();
onCaseChange(showCase);
addEventListener("pageshow", () => { showRecent(); showCase(); revealHash(); });
addEventListener("storage", showRecent);

// ---- Left rail "Shift checklist": ticks are saved per UTC day, so a new shift starts clean.
const checks = [...document.querySelectorAll("[data-check]")];
if (checks.length) {
  const today = () => new Date().toISOString().slice(0, 10);
  const load = () => {
    const saved = readJSON(localStorage, "sockit-shift", null);
    return saved && saved.date === today() && Array.isArray(saved.done) ? saved.done : [];
  };
  const paint = (done = load()) => {
    let n = 0;
    for (const box of checks) {
      box.checked = done.includes(box.dataset.check);
      n += box.checked;
    }
    document.getElementById("hm-check-n").textContent = n === checks.length ? "done ✓" : `${n}/${checks.length}`;
    document.getElementById("hm-check-bar").style.width = `${(n / checks.length) * 100}%`;
  };
  for (const box of checks) {
    box.addEventListener("change", () => {
      const done = checks.filter((b) => b.checked).map((b) => b.dataset.check);
      try {
        localStorage.setItem("sockit-shift", JSON.stringify({ date: today(), done }));
      } catch {
        /* storage blocked: ticks last until reload */
      }
      paint(done);
    });
  }
  paint();
  addEventListener("pageshow", () => paint());
}

// ---- Right rail "SOCkit desk": fictional alerts roll in and get routed to the tool that triages them.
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
  const stamp = () => new Date().toISOString().slice(11, 16) + "Z";
  let next = 0;
  const line = ([sev, text, slug], settled) => {
    const tool = BY_SLUG.get(slug);
    const state = h("span.feed-status", {}, settled ? "routed ✓" : "triaging…");
    const li = h(
      `li.feed-line.s-${sev}${settled ? "" : ".fresh"}`,
      {},
      h("a.feed-text", { href: `${root}tools/${slug}/` }, text),
      h(
        "span.feed-meta",
        {},
        h(`span.feed-sev.sev-${sev}`, {}, sev),
        h("time.feed-time", {}, stamp()),
        h("span.feed-tool", {}, `→ ${tool?.name ?? slug}`),
        state,
      ),
    );
    if (!settled) setTimeout(() => { state.textContent = "routed ✓"; li.classList.remove("fresh"); }, 1400);
    return li;
  };
  const push = (settled = false) => {
    feed.prepend(line(FEED[next++ % FEED.length], settled));
    while (feed.children.length > 5) feed.lastElementChild.remove();
  };
  for (let i = 0; i < 5; i++) push(true);
  if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
    setInterval(() => { if (!document.hidden && !feed.matches(":hover, :focus-within")) push(); }, 3200);
  }
}
