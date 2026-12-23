import { OFFSETS, buildTimeline, timelineCsv, timelineText } from "../lib/timeline.js";
import { $, caseButton, copyText, download, empty, h, live } from "../ui.js";
import { sendTo } from "../handoff.js";

const SAMPLE = `mail | 2026-11-03T09:01:55Z Delivered "Invoice 4471" from billing@invoices-portal.example to j.doe
EDR | 2026-11-03T09:04:12Z WKS-FIN-07 winword.exe spawned powershell.exe -nop -w hidden
proxy | 2026-11-03 12:04:20 WKS-FIN-07 GET http://cdn.invoices-portal.example/stage.ps1 200
FW | Nov  3 12:05:02 fw01 allow tcp 192.0.2.44:51522 -> 203.0.113.45:443
web | 198.51.100.7 - - [03/Nov/2026:12:31:40 +0300] "POST /auth HTTP/1.1" 302 0
SIEM | 1793698620 rule=Impossible travel user=j.doe src=198.51.100.7
helpdesk | Ticket opened by j.doe: "I think I clicked something"`;

const input = $("#input");
const offset = $("#offset");
offset.replaceChildren(...OFFSETS.map((o) => h("option", { value: o, selected: o === "+00:00" }, o === "+00:00" ? "UTC (+00:00)" : `UTC${o}`)));
$("#year").value = new Date().getFullYear();

let current = { events: [], unparsed: [] };
const options = () => ({ offset: offset.value, slashOrder: $("#slash").value, syslogYear: Number($("#year").value) });

function render() {
  current = buildTimeline(input.value, options());
  const { events, unparsed } = current;
  const hasSource = [...events, ...unparsed].some((e) => e.source);
  $("#summary").textContent = events.length || unparsed.length
    ? `${events.length} event${events.length === 1 ? "" : "s"}${unparsed.length ? `, ${unparsed.length} without a timestamp` : ""}`
    : "No events yet";
  if (!events.length && !unparsed.length) {
    $("#results").replaceChildren(empty("Paste log lines above. The sorted timeline appears here."));
    return;
  }
  const table = events.length
    ? h(
        "div.table-wrap",
        {},
        h(
          "table.data",
          {},
          h("thead", {}, h("tr", {}, h("th", {}, "UTC time"), h("th", {}, "Delta"), hasSource ? h("th", {}, "Source") : null, h("th", {}, "Line"))),
          h(
            "tbody",
            {},
            events.map((e) =>
              h("tr", {}, h("td.mono", {}, e.iso), h("td.mono", {}, e.deltaText || "start"), hasSource ? h("td", {}, e.source) : null, h("td.mono", {}, e.line)),
            ),
          ),
        ),
      )
    : empty("No timestamps recognised. Check the formats listed below.");
  const rest = unparsed.length
    ? [h("h3.label-gap", {}, `No timestamp found (${unparsed.length})`), h("pre.output", {}, unparsed.map((u) => (u.source ? `[${u.source}] ${u.line}` : u.line)).join("\n"))]
    : [];
  $("#results").replaceChildren(table, ...rest);
}

$("#copy").before(
  h("button.small.ghost", { type: "button", title: "Open the incident note builder with this timeline as evidence", onclick: () => current.events?.length && sendTo("incident-note-builder", timelineText(current)) }, "Incident note →"),
  caseButton(() => (current.events?.length ? { kind: "note", text: `Timeline (${current.events.length} events, ${current.events[0].iso} to ${current.events[current.events.length - 1].iso}):\n${timelineText(current)}` } : []), "+ Case"),
);
$("#copy").addEventListener("click", () => copyText(timelineText(current)));
$("#csv").addEventListener("click", () => download("timeline.csv", timelineCsv(current), "text/csv"));
$("#sample").addEventListener("click", () => {
  input.value = SAMPLE;
  offset.value = "+03:00";
  $("#year").value = 2026;
  render();
});
$("#clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
live([input, offset, $("#slash"), $("#year")], render);
