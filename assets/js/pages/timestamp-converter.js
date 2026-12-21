import { formatAll, interpretTimestamp } from "../lib/time.js";
import { $, copyButton, empty, h, live } from "../ui.js";

function table(date) {
  return h(
    "div.table-wrap",
    {},
    h("table.data", {}, h("tbody", {}, formatAll(date).map(([k, v]) => h("tr", {}, h("th", { scope: "row" }, k), h("td.mono", {}, v), h("td", {}, copyButton(v)))))),
  );
}

function render() {
  const raw = $("#input").value.trim();
  if (!raw) {
    $("#results").replaceChildren(empty("Enter a timestamp above."));
    return;
  }
  const options = interpretTimestamp(raw);
  if (!options.length) {
    $("#results").replaceChildren(empty("Not a timestamp format this tool knows, or it falls outside 1990–2100."));
    return;
  }
  $("#results").replaceChildren(...options.map((o) => h("div.panel", {}, h("h2", {}, `As ${o.format}`), table(o.date))));
}

$("#now").addEventListener("click", () => { $("#input").value = String(Math.floor(Date.now() / 1000)); render(); });
live([$("#input")], render);
