// Site-wide behaviour: tool search ("/" to focus) and copy buttons.

import { TOOLS } from "./tools.js";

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

setupSearch();
setupDrawer();
setupTheme();
