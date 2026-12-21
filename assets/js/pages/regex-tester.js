import { runRegex, segments } from "../lib/regex.js";
import { $, h, live } from "../ui.js";

function render() {
  const flags = ["i", "m", "s"].filter((f) => $(`#flag-${f}`).checked).join("");
  const text = $("#text").value;
  const r = runRegex($("#pattern").value, flags, text);
  if (r.error) {
    $("#status").replaceChildren(h("span.error-text", {}, r.error));
    $("#highlight").replaceChildren(text);
    $("#head").replaceChildren();
    $("#rows").replaceChildren();
    return;
  }
  $("#status").textContent = `${r.matches.length}${r.truncated ? "+" : ""} match${r.matches.length === 1 ? "" : "es"}`;
  $("#highlight").replaceChildren(...segments(text, r.matches).map((s) => (s.match ? h("mark", {}, s.text) : s.text)));
  const groupCount = Math.max(0, ...r.matches.map((m) => m.groups.length));
  const names = r.matches[0]?.named ? Object.keys(r.matches[0].named) : [];
  const groupLabel = (i) => names[i] ?? `Group ${i + 1}`;
  $("#head").replaceChildren(h("tr", {}, h("th", {}, "#"), h("th", {}, "Match"), h("th", {}, "Index"), ...Array.from({ length: groupCount }, (_, i) => h("th", {}, groupLabel(i)))));
  $("#rows").replaceChildren(...r.matches.slice(0, 300).map((m, n) => h("tr", {}, h("td", {}, String(n + 1)), h("td.mono", {}, m.text), h("td", {}, String(m.index)), ...Array.from({ length: groupCount }, (_, i) => h("td.mono", {}, m.groups[i] ?? "")))));
}

document.querySelectorAll("[data-pattern]").forEach((b) => b.addEventListener("click", () => { $("#pattern").value = b.dataset.pattern; render(); }));
live([$("#pattern"), $("#text"), $("#flag-i"), $("#flag-m"), $("#flag-s")], render);
