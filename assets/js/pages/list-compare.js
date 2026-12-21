import { compareCsv, compareLists } from "../lib/listcompare.js";
import { $, copyButton, download, empty, h, live } from "../ui.js";

const SAMPLE_A = `# Current proxy blocklist
invoices-portal.example
203.0.113.45
cdn-update.example
198.51.100.23
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`;
const SAMPLE_B = `# Vendor report, defanged
Invoices-Portal[.]example
203.0.113[.]45
login-secure-check[.]example
192.0.2.200
9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08`;

const a = $("#list-a");
const b = $("#list-b");
let current = null;

const options = () => ({
  separators: $("#separators").value,
  refang: $("#refang").checked,
  caseInsensitive: $("#nocase").checked,
  trim: $("#trim").checked,
  skipComments: $("#comments").checked,
});

function column(title, list) {
  return h(
    "div.ioc-group",
    {},
    h("h3", {}, title, h("span.count", {}, `(${list.length})`), list.length ? copyButton(() => list.join("\n")) : null),
    list.length ? h("ul.ioc-list", {}, list.map((v) => h("li", {}, h("span", {}, v)))) : empty("None"),
  );
}

function render() {
  if (!a.value.trim() && !b.value.trim()) {
    current = null;
    $("#summary").textContent = "Paste two lists to compare them";
    $("#results").replaceChildren(empty("Results appear here as you type."));
    return;
  }
  current = compareLists(a.value, b.value, options());
  $("#summary").textContent = `A: ${current.a} items, B: ${current.b} items. ${current.onlyA.length} only in A, ${current.onlyB.length} only in B, ${current.both.length} in both`;
  $("#results").replaceChildren(
    h("div.cols", {}, column("Only in A", current.onlyA), column("Only in B", current.onlyB)),
    h("div.label-gap", {}, column("In both", current.both)),
  );
}

$("#csv").addEventListener("click", () => current && download("list-compare.csv", compareCsv(current), "text/csv"));
$("#sample").addEventListener("click", () => { a.value = SAMPLE_A; b.value = SAMPLE_B; render(); });
$("#clear").addEventListener("click", () => { a.value = ""; b.value = ""; render(); a.focus(); });
live([a, b, $("#separators"), $("#refang"), $("#nocase"), $("#trim"), $("#comments")], render);
