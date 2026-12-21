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

setupSearch();
