import { UAC_FLAGS, decodeUac, encodeUac } from "../lib/winsec.js";
import { $, h, live, pill, copyButton, empty, errorBox, findingsList, ticketButton } from "../ui.js";

const hex = (n) => "0x" + n.toString(16).toUpperCase();

function decodeBlock(line) {
  const r = decodeUac(line);
  if (r.error) return h("div.stack", {}, h("h3.mono", {}, line), errorBox(r.error));
  return h(
    "div.stack",
    {},
    h("div.toolbar.top", {}, h("h3.mono", {}, `${r.value} = ${r.hex}`), h("span.spacer"), ticketButton(() => ({
      summary: `userAccountControl ${r.value} (${r.hex}): ${r.flags.map((f) => f.name).join(", ") || "no flags"}`,
      findings: r.findings,
    }))),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, h("th", {}, "Bit"), h("th", {}, "Flag"), h("th", {}, "Meaning"))),
        h(
          "tbody",
          {},
          r.flags.length
            ? r.flags.map((f) => h("tr", {}, h("td.mono", {}, hex(f.bit)), h("td.mono", {}, f.risk ? [pill(f.risk), " "] : null, f.name), h("td", {}, f.note || "—")))
            : h("tr", {}, h("td", { colspan: "3" }, "No flags set.")),
          r.unknown ? h("tr", {}, h("td.mono", {}, hex(r.unknown)), h("td", {}, pill("medium", "unknown")), h("td", {}, "Undocumented bits.")) : null,
        ),
      ),
    ),
    r.findings.length ? findingsList(r.findings) : null,
  );
}

function render() {
  const lines = $("#input").value.split(/\n/).map((l) => l.trim()).filter(Boolean);
  $("#out").replaceChildren(...(lines.length ? lines.map(decodeBlock) : [empty("Enter a userAccountControl value above.")]));
}

// Encode mode: one checkbox per flag.
const boxes = UAC_FLAGS.map((f) => {
  const id = `f-${f.name}`;
  const box = h("input", { type: "checkbox", id, value: f.name });
  return { box, label: h("label.check", { for: id }, box, " ", h("span.mono", {}, f.name), h("span.hint", {}, ` ${hex(f.bit)}`)) };
});
$("#checks").replaceChildren(...boxes.map((b) => b.label));

function renderEncode() {
  const v = encodeUac(boxes.filter((b) => b.box.checked).map((b) => b.box.value));
  $("#encoded").replaceChildren(`${v} = ${hex(v)} `, copyButton(() => String(v), "Copy decimal"), " ", copyButton(() => hex(v), "Copy hex"));
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = b.dataset.sample;
    render();
  }),
);
live([$("#input")], render);
live(boxes.map((b) => b.box), renderEncode, 0);
