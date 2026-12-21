import { analyzeDomain } from "../lib/domains.js";
import { $, copyButton, empty, findingsList, h, live, pill } from "../ui.js";

function render() {
  const raw = $("#input").value.trim();
  if (!raw) {
    $("#results").replaceChildren(empty("Enter a domain above."));
    return;
  }
  const r = analyzeDomain(raw);
  const row = (k, v) => [h("dt", {}, k), h("dd", {}, v, " ", copyButton(v))];
  $("#results").replaceChildren(
    h(
      "div.cols",
      {},
      h("div.panel", {}, h("h2", {}, "Verdict"), findingsList(r.flags.map((f) => ({ ...f, title: f.message })))),
      h("div.panel", {}, h("h2", {}, "Forms"), h("dl.kv", {}, row("Displayed as", r.unicode), row("Punycode (what DNS sees)", r.ascii), row("Visually reads as", r.skeleton)), h("p.hint", {}, `Scripts: ${r.scripts.join(", ") || "none"}`)),
    ),
    h(
      "div.panel",
      {},
      h("h2", {}, "Characters"),
      h(
        "div.table-wrap",
        {},
        h(
          "table.data",
          {},
          h("thead", {}, h("tr", {}, h("th", {}, "Char"), h("th", {}, "Code point"), h("th", {}, "Script"), h("th", {}, "Imitates"))),
          h("tbody", {}, r.chars.map((c) => h("tr", {}, h("td.mono", {}, c.ch), h("td.mono", {}, c.code), h("td", {}, c.script === "Latin" || c.script === "Common" ? c.script : pill("high", c.script)), h("td", {}, c.looksLike ? pill("medium", `looks like "${c.looksLike}"`) : "—")))),
        ),
      ),
    ),
  );
}

$("#sample").addEventListener("click", () => { $("#input").value = "xn--80ak6aa92e.com"; render(); });
live([$("#input")], render);
