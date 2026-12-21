import { csvToRecords, jsonToCsv } from "../lib/jsoncsv.js";
import { $, download, empty, errorBox, h, live } from "../ui.js";

const SAMPLES = {
  json: JSON.stringify(
    [
      { timestamp: "2026-11-03T09:04:12Z", user: "alice", action: "login", src: { ip: "192.0.2.15", geo: "Example City" }, tags: ["vpn", "mfa"] },
      { timestamp: "2026-11-03T09:06:40Z", user: "bob", action: "login_failed", src: { ip: "203.0.113.77" }, reason: 'bad password, "locked"' },
    ],
    null,
    2,
  ),
  ndjson: [
    '{"ts":"2026-11-03T10:00:01Z","host":"WKS-EXAMPLE-01","proc":"powershell.exe","cmd":"powershell -nop -c \\"Get-Date\\""}',
    '{"ts":"2026-11-03T10:00:05Z","host":"WKS-EXAMPLE-02","proc":"cmd.exe","cmd":"whoami /all","parent":{"name":"winword.exe","pid":4120}}',
  ].join("\n"),
  csv: 'host,ip,port,blocked,note\r\nweb01.example,198.51.100.10,443,true,"allowlisted, reviewed"\r\nvpn.example,203.0.113.5,1194,false,"multi-line\r\nnote with ""quotes"""\r\n',
};

let current = { text: "", ext: "txt", mime: "text/plain" };

function detect(text) {
  const t = text.trimStart().replace(/^\uFEFF/, "");
  return t.startsWith("{") || t.startsWith("[") ? "json2csv" : "csv2json";
}

function render() {
  const text = $("#input").value;
  $("#error").replaceChildren();
  $("#results").replaceChildren();
  $("#output").value = "";
  $("#summary").textContent = "";
  current = { text: "", ext: "txt", mime: "text/plain" };
  if (!text.trim()) return $("#results").replaceChildren(empty("Paste JSON, NDJSON or CSV, open a file, or load a sample."));
  const dir = $("#direction").value === "auto" ? detect(text) : $("#direction").value;
  try {
    if (dir === "json2csv") {
      const r = jsonToCsv(text);
      current = { text: r.csv, ext: "csv", mime: "text/csv" };
      $("#summary").textContent = `CSV: ${r.rowCount.toLocaleString()} rows × ${r.columns.length} columns`;
    } else {
      const recs = csvToRecords(text, { types: $("#types").checked });
      current = { text: JSON.stringify(recs, null, 2), ext: "json", mime: "application/json" };
      $("#summary").textContent = `JSON: ${recs.length.toLocaleString()} records`;
      if (recs.length) $("#results").replaceChildren(preview(recs));
    }
    $("#output").value = current.text;
  } catch (e) {
    $("#error").replaceChildren(errorBox(e.message));
  }
}

function preview(recs) {
  const cols = Object.keys(recs[0]);
  return h(
    "div.panel",
    {},
    h("h2", {}, `Preview (first ${Math.min(recs.length, 50)} rows)`),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, cols.map((c) => h("th", { scope: "col" }, c)))),
        h("tbody", {}, recs.slice(0, 50).map((r) => h("tr", {}, cols.map((c) => h("td", {}, r[c] == null ? "" : String(r[c])))))),
      ),
    ),
  );
}

$("#download").addEventListener("click", () => {
  if (current.text) download(`converted.${current.ext}`, current.text, current.mime);
});

$("#file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  $("#input").value = new TextDecoder().decode(await file.arrayBuffer());
  if (/\.csv$/i.test(file.name)) $("#direction").value = "csv2json";
  else if (/\.(json|ndjson|jsonl)$/i.test(file.name)) $("#direction").value = "json2csv";
  render();
});

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = SAMPLES[b.dataset.sample];
    $("#direction").value = "auto";
    render();
  }),
);

live([$("#input"), $("#direction"), $("#types")], render);
