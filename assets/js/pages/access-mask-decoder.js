import { decodeMask, parseAccessCodes } from "../lib/winsec.js";
import { $, h, live, pill, empty, errorBox, findingsList, ticketButton } from "../ui.js";

const hex = (n) => "0x" + n.toString(16).toUpperCase();

function render() {
  const text = $("#input").value.trim();
  const type = $("#type").value;
  if (!text) {
    $("#out").replaceChildren(empty("Enter an access mask above."));
    return;
  }
  const parts = [];
  let value = text;
  if (text.includes("%%")) {
    const p = parseAccessCodes(text);
    value = p.mask;
    parts.push(
      h(
        "p.hint",
        {},
        `Access list: ${p.codes.map((c) => `%%${c.code} ${c.name}`).join(", ") || "none recognised"}`,
        p.unknown.length ? `. Not mapped: ${p.unknown.map((c) => "%%" + c).join(", ")}` : "",
        ". These codes are the file-object rights; the mask below is rebuilt from them.",
      ),
    );
  }
  const r = decodeMask(value, type);
  if (r.error) {
    $("#out").replaceChildren(errorBox(r.error));
    return;
  }
  parts.push(
    h("div.toolbar.top", {}, h("h3.mono", {}, `${r.hex} (${r.value})`, r.named ? [" = ", h("strong", {}, r.named)] : null), h("span.spacer"), ticketButton(() => ({
      summary: `Access mask ${r.hex} (${type}): ${r.named ?? r.rights.map((x) => x.name).join(", ")}`,
      findings: r.findings,
    }))),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, h("th", {}, "Bit"), h("th", {}, "Right"))),
        h(
          "tbody",
          {},
          r.rights.length ? r.rights.map((x) => h("tr", {}, h("td.mono", {}, hex(x.bit)), h("td.mono", {}, x.name))) : h("tr", {}, h("td", { colspan: "2" }, "No rights set.")),
          r.unknown ? h("tr", {}, h("td.mono", {}, hex(r.unknown)), h("td", {}, pill("neutral", "not decoded for this type"))) : null,
        ),
      ),
    ),
    r.findings.length ? findingsList(r.findings) : null,
  );
  $("#out").replaceChildren(...parts);
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    const [value, type] = b.dataset.sample.split("|");
    $("#input").value = value;
    $("#type").value = type;
    render();
  }),
);
live([$("#input"), $("#type")], render);
