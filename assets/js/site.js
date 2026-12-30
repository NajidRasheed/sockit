// Site-wide behaviour: tool search ("/" to focus) and copy buttons.

import { TOOLS, CATEGORIES } from "./tools.js";
import { applyHandoff } from "./handoff.js";
import { caseItems, onCaseChange, setupCasePanel } from "./case.js";
import { micButton } from "./voice.js";

const root = document.body.dataset.root ?? "./";

function setupSearch() {
  const input = document.getElementById("tool-search");
  const list = document.getElementById("tool-search-results");
  if (!input || !list) return;
  let active = -1;
  let matches = [];

  const render = () => {
    const q = input.value.trim().toLowerCase();
    matches = q ? TOOLS.filter((t) => `${t.name} ${t.description}`.toLowerCase().includes(q)).slice(0, 8) : [];
    active = matches.length ? 0 : -1;
    list.replaceChildren(
      ...matches.map((t, i) => {
        const li = document.createElement("li");
        li.setAttribute("role", "option");
        li.id = `search-opt-${i}`;
        li.setAttribute("aria-selected", String(i === active));
        const a = document.createElement("a");
        a.href = `${root}tools/${t.slug}/`;
        a.append(t.name);
        const small = document.createElement("small");
        small.textContent = t.description;
        a.append(small);
        li.append(a);
        return li;
      }),
    );
    if (q && !matches.length) {
      const li = document.createElement("li");
      li.className = "hint";
      li.style.padding = "8px 10px";
      li.textContent = "No matching tool";
      list.append(li);
    }
    list.hidden = !q;
    input.setAttribute("aria-expanded", String(!list.hidden));
    input.setAttribute("aria-activedescendant", active >= 0 ? `search-opt-${active}` : "");
  };
  const highlight = () => {
    [...list.children].forEach((li, i) => li.setAttribute("aria-selected", String(i === active)));
    input.setAttribute("aria-activedescendant", active >= 0 ? `search-opt-${active}` : "");
  };

  input.addEventListener("input", render);
  // voice search: speak a tool name or what you hold ("decode powershell")
  const mic = micButton(input);
  if (mic) input.after(mic);
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" && matches.length) { active = (active + 1) % matches.length; highlight(); e.preventDefault(); }
    else if (e.key === "ArrowUp" && matches.length) { active = (active - 1 + matches.length) % matches.length; highlight(); e.preventDefault(); }
    else if (e.key === "Enter" && active >= 0) { location.href = `${root}tools/${matches[active].slug}/`; }
    else if (e.key === "Escape") { input.value = ""; render(); input.blur(); }
  });
  input.addEventListener("blur", () => setTimeout(() => { list.hidden = true; }, 150));
  input.addEventListener("focus", render);
  document.addEventListener("keydown", (e) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
    if (e.key === "/" && !typing) { e.preventDefault(); input.focus(); }
  });
}

export function toast(message) {
  const t = document.createElement("div");
  t.className = "toast";
  t.setAttribute("role", "status");
  t.textContent = message;
  document.body.append(t);
  setTimeout(() => t.remove(), 1600);
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied");
  } catch {
    toast("Copy failed: select and copy manually");
  }
}

// <button data-copy="#some-id"> copies that element's value or text.
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  const target = document.querySelector(btn.dataset.copy);
  if (target) copyText("value" in target ? target.value : target.textContent);
});

// Slide-out side index of every tool: [data-drawer-open] opens it, [data-drawer-close], Escape or a link closes it.
function setupDrawer() {
  const drawer = document.getElementById("drawer");
  const backdrop = document.querySelector(".drawer-backdrop");
  const tab = document.querySelector(".side-tab");
  const filter = document.getElementById("drawer-filter");
  if (!drawer) return;
  let opener = null;

  const open = (from) => {
    opener = from ?? tab;
    drawer.inert = false;
    drawer.classList.add("open");
    backdrop.hidden = false;
    tab?.setAttribute("aria-expanded", "true");
    document.body.classList.add("drawer-open");
    filter?.focus({ preventScroll: true });
  };
  const close = () => {
    if (!drawer.classList.contains("open")) return;
    drawer.classList.remove("open");
    drawer.inert = true;
    backdrop.hidden = true;
    tab?.setAttribute("aria-expanded", "false");
    document.body.classList.remove("drawer-open");
    opener?.focus({ preventScroll: true });
  };

  document.addEventListener("click", (e) => {
    const openBtn = e.target.closest("[data-drawer-open]");
    if (openBtn) return drawer.classList.contains("open") ? close() : open(openBtn);
    if (e.target.closest("[data-drawer-close]")) return close();
    if (e.target.closest("#drawer a")) close();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") close();
  });
  filter?.addEventListener("input", () => {
    const q = filter.value.trim().toLowerCase();
    for (const section of drawer.querySelectorAll(".drawer-div")) {
      let shown = 0;
      for (const li of section.querySelectorAll("li")) {
        const hit = !q || li.textContent.toLowerCase().includes(q);
        li.hidden = !hit;
        shown += hit;
      }
      section.hidden = !shown;
    }
  });
}

// Light/dark switch. theme.js already applied the starting theme; this keeps the button in sync and saves choices.
function setupTheme() {
  const btn = document.getElementById("theme-toggle");
  if (!btn) return;
  const html = document.documentElement;
  const sync = () => {
    const dark = html.dataset.theme === "dark";
    btn.textContent = dark ? "☀" : "☾";
    btn.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
  };
  btn.addEventListener("click", () => {
    html.dataset.theme = html.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("sockit-theme", html.dataset.theme); } catch { /* storage blocked: still switches */ }
    sync();
  });
  // With no saved choice, follow the OS when it changes.
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", (e) => {
    let saved = null;
    try { saved = localStorage.getItem("sockit-theme"); } catch { /* ignore */ }
    if (!saved) { html.dataset.theme = e.matches ? "dark" : "light"; sync(); }
  });
  sync();
}

function saveFile(filename, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Ctrl+K / Cmd+K command palette: jump to any tool by name, job or what it takes, plus a few site actions.
export function rankTools(query, tools = TOOLS) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return tools.filter((t) => t.featured).concat(tools.filter((t) => !t.featured));
  const cat = Object.fromEntries(CATEGORIES.map((c) => [c.id, c.name]));
  return tools
    .map((t) => {
      const name = t.name.toLowerCase();
      const hay = `${name} ${t.job} ${t.description} ${t.finds.join(" ")} ${cat[t.category]} ${t.slug}`.toLowerCase();
      if (!words.every((w) => hay.includes(w))) return null;
      const q = words.join(" ");
      const score = (name.startsWith(q) ? 4 : 0) + (name.includes(q) ? 2 : 0) + words.filter((w) => name.includes(w)).length + (t.featured ? 0.5 : 0);
      return { t, score };
    })
    .filter(Boolean)
    .sort((a, b) => b.score - a.score)
    .map((x) => x.t);
}

function setupPalette(casePanel) {
  const dialog = document.createElement("dialog");
  dialog.className = "palette";
  dialog.setAttribute("aria-label", "Jump to a tool");
  const input = document.createElement("input");
  input.type = "search";
  input.placeholder = "Jump to a tool or action…";
  input.autocomplete = "off";
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-controls", "palette-list");
  input.setAttribute("aria-expanded", "true");
  const list = document.createElement("ul");
  list.id = "palette-list";
  list.setAttribute("role", "listbox");
  const foot = document.createElement("p");
  foot.className = "palette-foot";
  foot.textContent = "↑↓ to move · Enter to open · Esc to close · / search · C case notebook";
  dialog.append(input, list, foot);
  document.body.append(dialog);

  const actions = [
    { name: "Paste anything: detect and route", job: "home page", run: () => (location.href = `${root}#paste`) },
    { name: "Open the case notebook", job: "collected findings and IOCs", run: () => casePanel.open() },
    { name: "Switch light / dark theme", job: "theme", run: () => document.getElementById("theme-toggle")?.click() },
    { name: "Browse all tools", job: `${TOOLS.length} tools by division`, run: () => (location.href = `${root}#tools`) },
  ];
  let rows = [];
  let active = 0;

  const render = () => {
    const q = input.value.trim().toLowerCase();
    const acts = actions.filter((a) => !q || `${a.name} ${a.job}`.toLowerCase().includes(q));
    rows = [...rankTools(q).slice(0, 9).map((t) => ({ name: t.name, job: t.job, run: () => (location.href = `${root}tools/${t.slug}/`) })), ...acts];
    active = Math.min(active, Math.max(rows.length - 1, 0));
    list.replaceChildren(
      ...rows.map((r, i) => {
        const li = document.createElement("li");
        li.id = `pal-${i}`;
        li.setAttribute("role", "option");
        li.setAttribute("aria-selected", String(i === active));
        const b = document.createElement("strong");
        b.textContent = r.name;
        const small = document.createElement("small");
        small.textContent = r.job;
        li.append(b, small);
        li.addEventListener("click", () => { dialog.close(); r.run(); });
        li.addEventListener("mousemove", () => { active = i; highlight(); });
        return li;
      }),
    );
    if (!rows.length) {
      const li = document.createElement("li");
      li.className = "hint";
      li.textContent = "Nothing matches";
      list.append(li);
    }
    highlight();
  };
  const highlight = () => {
    [...list.children].forEach((li, i) => li.setAttribute("aria-selected", String(i === active)));
    input.setAttribute("aria-activedescendant", rows.length ? `pal-${active}` : "");
    list.children[active]?.scrollIntoView({ block: "nearest" });
  };
  input.addEventListener("input", () => { active = 0; render(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" && rows.length) { active = (active + 1) % rows.length; highlight(); e.preventDefault(); }
    else if (e.key === "ArrowUp" && rows.length) { active = (active - 1 + rows.length) % rows.length; highlight(); e.preventDefault(); }
    else if (e.key === "Enter" && rows[active]) { e.preventDefault(); dialog.close(); rows[active].run(); }
  });
  dialog.addEventListener("click", (e) => { if (e.target === dialog) dialog.close(); });
  const open = () => {
    if (dialog.open) return dialog.close();
    input.value = "";
    active = 0;
    render();
    dialog.showModal();
    input.focus();
  };
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); open(); }
  });
  for (const k of document.querySelectorAll("[data-palette-open]")) k.addEventListener("click", open);
}

// Offline use: a service worker caches the whole site on first visit, so it keeps working with no network.
function registerOffline() {
  if (!("serviceWorker" in navigator) || !/^(https:|http:\/\/(localhost|127\.0\.0\.1))/.test(location.href)) return;
  // The cache is cache-first, so after a deploy this page is the old build. When the new worker takes over,
  // offer a reload instead of forcing one, so nothing the analyst has typed is lost.
  const hadController = !!navigator.serviceWorker.controller;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (!hadController || document.querySelector(".update-bar")) return;
    const bar = document.createElement("div");
    bar.className = "update-bar";
    bar.setAttribute("role", "status");
    const text = document.createElement("span");
    text.textContent = "SOCkit has been updated.";
    const reload = document.createElement("button");
    reload.type = "button";
    reload.className = "small primary";
    reload.textContent = "Reload";
    reload.addEventListener("click", () => location.reload());
    const later = document.createElement("button");
    later.type = "button";
    later.className = "small ghost";
    later.textContent = "Later";
    later.addEventListener("click", () => bar.remove());
    bar.append(text, reload, later);
    document.body.append(bar);
  });
  navigator.serviceWorker.register(`${root}sw.js`, { scope: root }).catch(() => { /* offline mode is a bonus; ignore failures */ });
}

// Backspace goes back a page, like older browsers did, but never while typing or in an open dialog.
// Remember the last few tools opened, newest first, for the home page's "Recently opened" row.
function rememberTool() {
  const slug = location.pathname.match(/\/tools\/([a-z0-9-]+)\/?$/)?.[1];
  if (!slug) return;
  try {
    const list = JSON.parse(localStorage.getItem("sockit-recent") ?? "[]");
    const next = [slug, ...(Array.isArray(list) ? list : []).filter((s) => s !== slug)].slice(0, 4);
    localStorage.setItem("sockit-recent", JSON.stringify(next));
  } catch {
    /* storage blocked: nothing to remember */
  }
}

// Top bar: mark the current section, open the case notebook, and show how many items the case holds.
function setupTopNav(casePanel) {
  const here = location.pathname.match(/\/(?:tools\/)?([a-z0-9-]+)\/?$/)?.[1] ?? "home";
  const key = location.pathname.replace(/\/$/, "") === new URL(root, location.href).pathname.replace(/\/$/, "") ? "home" : here;
  const current = document.querySelector(`.tn[data-tn="${key}"]`) ?? (location.pathname.includes("/tools/") ? document.querySelector('.tn[data-tn="tools"]') : null);
  current?.setAttribute("aria-current", "page");
  document.querySelectorAll("[data-case-open]").forEach((b) => b.addEventListener("click", () => casePanel.open()));
  const badge = document.getElementById("tn-case-count");
  const sync = (items = caseItems()) => {
    if (!badge) return;
    badge.textContent = items.length > 99 ? "99+" : String(items.length);
    badge.hidden = !items.length;
  };
  onCaseChange(sync);
  sync();
}

function setupBackKey() {
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Backspace" || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
    const el = document.activeElement;
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(el?.tagName) || el?.isContentEditable;
    if (typing || document.querySelector("dialog[open]")) return;
    e.preventDefault();
    const cameFromSite = document.referrer && new URL(document.referrer).origin === location.origin;
    if (cameFromSite && history.length > 1) history.back();
    else if (new URL(root, location.href).pathname !== location.pathname) location.href = root;
  });
}


// ---- Ops-floor touches. Everything here is decoration: it respects prefers-reduced-motion and never blocks a tool.
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

// UTC wall clock in the status strip, like the clocks on a SOC's wall.
function setupClock() {
  const el = document.getElementById("utc-clock");
  if (!el) return;
  const tick = () => { el.textContent = new Date().toISOString().slice(11, 19); };
  tick();
  setInterval(tick, 1000);
}

// Page titles "decrypt" from random glyphs into the real text once, on load. Screen readers get the real text.
function decryptTitles() {
  if (calm) return;
  const LOWER = "abcdefghknopqrsuvxyz", UPPER = "ABCDEFGHKNOPRSUVXYZ";
  for (const h1 of document.querySelectorAll(".hero h1, .tool-head h1")) {
    h1.setAttribute("aria-label", h1.textContent.replace(/\s+/g, " ").trim());
    const walker = document.createTreeWalker(h1, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push({ node: walker.currentNode, text: walker.currentNode.nodeValue });
    const total = nodes.reduce((n, x) => n + x.text.length, 0);
    h1.style.minHeight = `${h1.offsetHeight}px`;
    h1.style.maxHeight = `${h1.offsetHeight}px`;
    const start = performance.now();
    const DURATION = 700;
    const frame = (now) => {
      const done = Math.min(1, (now - start) / DURATION);
      let seen = 0;
      for (const n of nodes) {
        n.node.nodeValue = [...n.text]
          .map((ch, i) => (/[\s.,]/.test(ch) || (seen + i) / total < done ? ch : (ch === ch.toUpperCase() ? UPPER : LOWER)[(Math.random() * 19) | 0]))
          .join("");
        seen += n.text.length;
      }
      if (done < 1) requestAnimationFrame(frame);
      else {
        for (const n of nodes) n.node.nodeValue = n.text;
        h1.style.minHeight = h1.style.maxHeight = "";
      }
    };
    requestAnimationFrame(frame);
  }
}

// Cards tilt towards the pointer with a soft glare; the hero's grid lights up under the pointer.
function setupPointerFx() {
  if (calm || !matchMedia("(hover: hover) and (pointer: fine)").matches) return;
  document.addEventListener("pointermove", (e) => {
    const card = e.target.closest?.(".card");
    if (card) {
      const r = card.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
      card.style.setProperty("--rx", `${((0.5 - y) * 9).toFixed(2)}deg`);
      card.style.setProperty("--ry", `${((x - 0.5) * 11).toFixed(2)}deg`);
      card.style.setProperty("--gx", `${(x * 100).toFixed(1)}%`);
      card.style.setProperty("--gy", `${(y * 100).toFixed(1)}%`);
      card.classList.add("tilting");
    }
    const hero = e.target.closest?.(".hero, .tool-head");
    if (hero) {
      const r = hero.getBoundingClientRect();
      hero.style.setProperty("--mx", `${e.clientX - r.left}px`);
      hero.style.setProperty("--my", `${e.clientY - r.top}px`);
    }
  }, { passive: true });
  document.addEventListener("pointerout", (e) => {
    const card = e.target.closest?.(".card");
    if (card && !card.contains(e.relatedTarget)) card.classList.remove("tilting");
  });
}

// Night-shift CRT look: the footer button, or type "night" anywhere outside a text field ("c" is taken by the case notebook).
function setupCrt() {
  const html = document.documentElement;
  const btn = document.getElementById("crt-toggle");
  const sync = () => btn?.setAttribute("aria-pressed", String(html.dataset.crt === "on"));
  const toggle = () => {
    if (html.dataset.crt === "on") delete html.dataset.crt;
    else html.dataset.crt = "on";
    try {
      if (html.dataset.crt === "on") localStorage.setItem("sockit-crt", "on");
      else localStorage.removeItem("sockit-crt");
    } catch { /* storage blocked: still switches for this page */ }
    sync();
  };
  btn?.addEventListener("click", toggle);
  let typed = "";
  document.addEventListener("keydown", (e) => {
    const el = document.activeElement;
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(el?.tagName) || el?.isContentEditable || e.ctrlKey || e.metaKey || e.altKey) return;
    typed = (typed + e.key.toLowerCase()).slice(-5);
    if (typed === "night") { typed = ""; toggle(); }
  });
  sync();
}

// The home radar is SMIL-animated; hold it still for people who asked for less motion.
if (calm) document.querySelector(".radar")?.pauseAnimations?.();

setupSearch();
setupDrawer();
setupBackKey();
rememberTool();
setupClock();
decryptTitles();
setupPointerFx();
setupCrt();
setupTheme();
const casePanel = setupCasePanel({ copyText, download: saveFile });
setupPalette(casePanel);
setupTopNav(casePanel);
registerOffline();
// Page scripts are modules that run after this one; take any hand-off once they have wired their inputs.
document.addEventListener("DOMContentLoaded", applyHandoff);
