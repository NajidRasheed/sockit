import { inspectFile } from "../lib/fileinspect.js";
import { PAGE_SIZE, findAll, hexdump, needleBytes, pageOf, parseOffset } from "../lib/hexdump.js";
import { $, empty, errorBox, h, live } from "../ui.js";

const MATCH_LIMIT = 500;
let bytes = new Uint8Array(0);
let name = "";
let page = 0;
let highlight = -1;

const pages = () => Math.max(1, Math.ceil(bytes.length / PAGE_SIZE));
const hexOff = (n) => "0x" + n.toString(16).padStart(8, "0");

function setData(data, label) {
  bytes = data;
  name = label;
  page = 0;
  highlight = -1;
  $("#matches").replaceChildren();
  $("#error").replaceChildren();
  const type = bytes.length ? inspectFile(bytes, label).type : "";
  $("#info").textContent = bytes.length ? `${label}: ${bytes.length.toLocaleString()} bytes${type ? ` · ${type}` : ""}` : "No data";
  renderDump();
}

function renderDump() {
  $("#prev").disabled = page <= 0;
  $("#next").disabled = page >= pages() - 1;
  $("#page-label").textContent = bytes.length ? `page ${page + 1} of ${pages()}` : "";
  const start = page * PAGE_SIZE;
  const lines = hexdump(bytes, start, PAGE_SIZE);
  if (!lines.length) return $("#dump").replaceChildren("Open a file or type text to see its bytes.");
  const hlLine = highlight >= start && highlight < start + PAGE_SIZE ? Math.floor((highlight - start) / 16) : -1;
  $("#dump").replaceChildren(...lines.map((l, i) => (i === hlLine ? h("mark", {}, l + "\n") : l + "\n")));
  if (hlLine >= 0) $("#dump mark")?.scrollIntoView({ block: "center" });
}

function goTo(offset) {
  if (!bytes.length) return;
  if (!(offset >= 0) || offset >= bytes.length) {
    $("#error").replaceChildren(errorBox(`Offset must be between 0 and ${bytes.length - 1} (${hexOff(bytes.length - 1)}).`));
    return;
  }
  $("#error").replaceChildren();
  page = pageOf(offset);
  highlight = offset;
  renderDump();
}

function search() {
  const term = $("#search").value;
  if (!term || !bytes.length) return $("#matches").replaceChildren();
  let needle;
  try {
    needle = needleBytes(term, $("#search-mode").value);
  } catch (e) {
    return $("#matches").replaceChildren(errorBox(e.message));
  }
  const hits = findAll(bytes, needle, MATCH_LIMIT);
  if (!hits.length) return $("#matches").replaceChildren(empty("No matches."));
  $("#matches").replaceChildren(
    h("p.hint", {}, hits.length >= MATCH_LIMIT ? `First ${MATCH_LIMIT} matches` : `${hits.length} match${hits.length === 1 ? "" : "es"}`),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Offset (hex)"), h("th", { scope: "col" }, "Decimal"), h("th", { scope: "col" }, ""))),
        h("tbody", {}, hits.map((o) => h("tr", {}, h("td.mono", {}, hexOff(o)), h("td", {}, String(o)), h("td", {}, h("button.small.ghost", { type: "button", onclick: () => goTo(o) }, "Show"))))),
      ),
    ),
  );
}

$("#file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    $("#text").value = "";
    setData(new Uint8Array(await file.arrayBuffer()), file.name);
    search();
  } catch (err) {
    $("#error").replaceChildren(errorBox(`Could not read the file: ${err.message}`));
  }
});

live([$("#text")], () => {
  if ($("#file").files?.length && !$("#text").value) return;
  if ($("#text").value) $("#file").value = "";
  setData(new TextEncoder().encode($("#text").value), "Text");
  search();
});

$("#sample").addEventListener("click", () => {
  $("#file").value = "";
  $("#text").value = "MZ\u0090 This program cannot be run in DOS mode.\r\nGET /update/check HTTP/1.1\r\nHost: updates.example\r\nUser-Agent: Mozilla/5.0 (compatible; ExampleBot)\r\n\r\nC:\\Users\\Public\\invoice.pdf.exe";
  setData(new TextEncoder().encode($("#text").value), "Sample text");
  $("#search").value = "This program";
  $("#search-mode").value = "text";
  search();
});

$("#prev").addEventListener("click", () => { if (page > 0) { page--; highlight = -1; renderDump(); } });
$("#next").addEventListener("click", () => { if (page < pages() - 1) { page++; highlight = -1; renderDump(); } });
$("#go").addEventListener("click", () => goTo(parseOffset($("#jump").value)));
$("#jump").addEventListener("keydown", (e) => { if (e.key === "Enter") goTo(parseOffset($("#jump").value)); });
$("#find").addEventListener("click", search);
$("#search").addEventListener("keydown", (e) => { if (e.key === "Enter") search(); });
$("#search-mode").addEventListener("change", search);
