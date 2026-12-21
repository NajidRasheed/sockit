import { lookalikes } from "../lib/domains.js";
import { defangIndicator } from "../lib/ioc.js";
import { $, copyText, download, h, live, pill } from "../ui.js";

const KIND_COLOR = { Homoglyph: "high", "Keyword added": "high", "TLD swap": "medium", Omission: "low", Repetition: "low", Transposition: "low", "Keyboard typo": "low", Hyphenation: "medium" };
let rows = [];

function visible() {
  const kind = $("#kind").value;
  return rows.filter((r) => !kind || r.kind === kind);
}
const show = (d) => ($("#defang").checked ? defangIndicator(d) : d);

function render() {
  const domain = $("#input").value.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  rows = /\./.test(domain) ? lookalikes(domain) : [];
  const kinds = [...new Set(rows.map((r) => r.kind))];
  const current = $("#kind").value;
  $("#kind").replaceChildren(h("option", { value: "" }, `All techniques (${rows.length})`), ...kinds.map((k) => h("option", { value: k, selected: k === current }, `${k} (${rows.filter((r) => r.kind === k).length})`)));
  const list = visible();
  $("#count").textContent = rows.length ? `${list.length} look-alike domains` : "Enter a domain such as example.com";
  $("#rows").replaceChildren(...list.map((r) => h("tr", {}, h("td.mono", {}, show(r.domain)), h("td", {}, pill(KIND_COLOR[r.kind] ?? "neutral", r.kind)))));
}

$("#copy").addEventListener("click", () => copyText(visible().map((r) => show(r.domain)).join("\n")));
$("#csv").addEventListener("click", () => download("lookalikes.csv", ["domain,technique", ...visible().map((r) => `${show(r.domain)},${r.kind}`)].join("\n"), "text/csv"));
live([$("#input"), $("#kind"), $("#defang")], render);
