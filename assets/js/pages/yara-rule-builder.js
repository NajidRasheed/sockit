import { MODIFIERS, buildYara, sanitizeIdentifier } from "../lib/yara.js";
import { $, copyText, download, findingsList, h, live } from "../ui.js";

const TYPES = { text: "Text", hex: "Hex", regex: "Regex" };
let rows = [];
let nextId = 1;

const metaIds = ["author", "description", "reference", "date", "hash"];
const today = () => new Date().toISOString().slice(0, 10);
$("#date").value = today();

function addRow(value = "", type = "text", modifiers = type === "text" ? ["ascii"] : []) {
  rows.push({ id: nextId++, value, type, modifiers });
}

function rowView(row, index) {
  const valueId = `str-${row.id}`;
  const typeId = `type-${row.id}`;
  const value = h("input.mono", { type: "text", id: valueId, spellcheck: "false", autocomplete: "off", value: row.value, placeholder: row.type === "hex" ? "4D 5A ?? 00 [2-4] ( 6A | 6B )" : row.type === "regex" ? "evil[0-9]+\\.example/gate" : "text to match", oninput: (e) => { row.value = e.target.value; render(); } });
  const type = h(
    "select.inline-select",
    { id: typeId, onchange: (e) => { row.type = e.target.value; row.modifiers = row.modifiers.filter((m) => MODIFIERS[row.type].includes(m)); drawRows(); } },
    Object.entries(TYPES).map(([v, label]) => h("option", { value: v, selected: v === row.type }, label)),
  );
  const mods = MODIFIERS[row.type].map((m) =>
    h("label.check", {}, h("input", { type: "checkbox", checked: row.modifiers.includes(m), onchange: (e) => { row.modifiers = e.target.checked ? [...row.modifiers, m] : row.modifiers.filter((x) => x !== m); render(); } }), m),
  );
  return h(
    "div.label-gap",
    {},
    h("label", { for: valueId }, `String ${index + 1}`),
    value,
    h(
      "div.toolbar",
      {},
      h("label.visually-hidden", { for: typeId }, `String ${index + 1} type`),
      type,
      mods.length ? mods : h("span.hint", {}, "no modifiers for hex strings"),
      h("span.spacer"),
      h("button.small.ghost", { type: "button", onclick: () => { rows = rows.filter((r) => r !== row); drawRows(); } }, "Remove"),
    ),
  );
}

function drawRows() {
  $("#rows").replaceChildren(...rows.map(rowView));
  render();
}

function spec() {
  return {
    name: $("#name").value,
    tags: $("#tags").value,
    meta: Object.fromEntries(metaIds.map((k) => [k, $(`#${k}`).value])),
    strings: rows.map(({ value, type, modifiers }) => ({ value, type, modifiers })),
    condition: { preset: $("#preset").value, n: Number($("#n").value), custom: $("#custom").value },
    peOnly: $("#pe").checked,
    filesize: $("#filesize").value,
  };
}

let current = { text: "", errors: [] };
function render() {
  $("#n").hidden = $("#preset").value !== "n";
  $("#custom-wrap").hidden = $("#preset").value !== "custom";
  current = buildYara(spec());
  const name = sanitizeIdentifier($("#name").value);
  const notes = current.errors.map((e) => ({ severity: "high", title: e.row != null ? `String ${e.row + 1}` : e.field === "condition" ? "Condition" : "Filesize", detail: e.message }));
  if ($("#name").value.trim() && name !== $("#name").value.trim()) notes.push({ severity: "info", title: `Rule name written as ${name}`, detail: "YARA identifiers use letters, digits and underscores and cannot start with a digit." });
  $("#errors").replaceChildren(...(notes.length ? [findingsList(notes), h("div.label-gap")] : []));
  $("#output").textContent = current.text;
}

const SAMPLE = {
  name: "Invoice Loader Nov26",
  tags: "loader phishing",
  author: "a.analyst",
  description: "PowerShell loader dropped by the fake invoice campaign",
  reference: "INC-2026-1103",
  hash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
};

$("#add").addEventListener("click", () => { addRow(); drawRows(); $(`#str-${nextId - 1}`).focus(); });
$("#sample").addEventListener("click", () => {
  for (const [k, v] of Object.entries(SAMPLE)) $(`#${k}`).value = v;
  rows = [];
  addRow("cdn.invoices-portal.example/stage.ps1", "text", ["ascii", "wide", "nocase"]);
  addRow('-nop -w hidden -c "IEX', "text", ["ascii", "wide"]);
  addRow("4D 5A 90 00 [4-16] 50 45 00 00", "hex", []);
  addRow("https?://[a-z0-9.-]+\\.example/gate\\.php", "regex", ["nocase"]);
  $("#preset").value = "n";
  $("#n").value = 2;
  $("#pe").checked = true;
  $("#filesize").value = "2MB";
  drawRows();
});
$("#clear").addEventListener("click", () => {
  for (const id of ["name", "tags", ...metaIds, "custom", "filesize"]) $(`#${id}`).value = "";
  $("#date").value = today();
  $("#preset").value = "any";
  $("#pe").checked = false;
  rows = [];
  addRow();
  drawRows();
});
$("#copy").addEventListener("click", () => copyText(current.text));
$("#download").addEventListener("click", () => download(`${sanitizeIdentifier($("#name").value)}.yar`, current.text, "text/plain"));

addRow();
$("#rows").replaceChildren(...rows.map(rowView));
live(["name", "tags", ...metaIds, "preset", "n", "custom", "pe", "filesize"].map((id) => $(`#${id}`)), render);
