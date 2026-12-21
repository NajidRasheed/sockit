import { describeSids } from "../lib/winsec.js";
import { $, h, live, pill, copyButton, empty } from "../ui.js";

const SAMPLE = [
  "S-1-5-18",
  "S-1-5-32-544",
  "S-1-5-32-551",
  "S-1-5-21-3623811015-3361044348-30300820-500",
  "S-1-5-21-3623811015-3361044348-30300820-519",
  "S-1-5-21-3623811015-3361044348-30300820-1107",
  "S-1-16-12288",
  "0105000000000005150000001c00d1bcd181f1492bdfc236f6010000",
].join("\n");

function render() {
  const items = describeSids($("#input").value);
  if (!items.length) {
    $("#out").replaceChildren(empty("Paste a SID or hex objectSid above."));
    return;
  }
  $("#out").replaceChildren(
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, h("th", {}, "SID"), h("th", {}, "Name"), h("th", {}, "Notes"))),
        h(
          "tbody",
          {},
          items.map((d) =>
            d.error
              ? h("tr", {}, h("td.mono", {}, d.input), h("td", {}, pill("neutral", "invalid")), h("td.error-text", {}, d.error))
              : h(
                  "tr",
                  {},
                  h(
                    "td.mono",
                    {},
                    h("strong", {}, d.sid),
                    " ",
                    copyButton(d.sid),
                    d.input.toUpperCase() !== d.sid ? h("div.hint", {}, "from hex") : null,
                  ),
                  h("td", {}, d.privileged ? [pill("high", "privileged"), " "] : null, h("strong", {}, d.name), h("div.hint", {}, d.kind)),
                  h(
                    "td",
                    {},
                    d.note || "—",
                    d.domainSid ? h("div.hint", {}, `Domain/machine SID ${d.domainSid}, RID ${d.rid}`) : null,
                    h("div.hint.mono", {}, `hex ${d.hex}`),
                  ),
                ),
          ),
        ),
      ),
    ),
  );
}

$("#sample").addEventListener("click", () => {
  $("#input").value = SAMPLE;
  render();
});
$("#clear").addEventListener("click", () => {
  $("#input").value = "";
  render();
});
live([$("#input")], render);
