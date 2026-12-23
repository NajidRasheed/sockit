import { convertIp } from "../lib/ipformats.js";
import { $, copyButton, empty, errorBox, findingsList, h, iocActions, live, pill, ticketButton } from "../ui.js";

const KIND_PILL = { public: "medium", private: "neutral", loopback: "neutral" };

function render() {
  const raw = $("#input").value.trim();
  if (!raw) {
    $("#results").replaceChildren(empty("Enter an IP address in any notation, or a URL that contains one."));
    return;
  }
  const r = convertIp(raw);
  if (r.error) {
    $("#results").replaceChildren(errorBox(r.error));
    return;
  }
  const c = r.classification;
  $("#results").replaceChildren(
    h(
      "div.panel",
      {},
      h("div.toolbar.top", {}, h("h2", {}, r.canonical), h("span.spacer"), ticketButton(() => ({
        summary: `${r.host} (${r.form}) is ${r.canonical}${c ? `, ${c.label}` : ""}`,
        findings: r.findings,
        iocs: [{ type: "ipv4", value: r.canonical }],
      }))),
      c?.kind === "public" ? h("p", {}, iocActions(r.canonical, "ipv4")) : null,
      h(
        "dl.kv",
        {},
        h("dt", {}, "Input host"),
        h("dd.mono", {}, r.host),
        h("dt", {}, "Notation"),
        h("dd", {}, r.form),
        h("dt", {}, "Address type"),
        h("dd", {}, c ? pill(KIND_PILL[c.kind] ?? "info", c.label) : "unknown", c?.range ? h("span.hint", {}, ` ${c.range}`) : null),
      ),
      findingsList(r.findings.length ? r.findings : [{ severity: "info", title: "Already in canonical dotted-decimal form" }]),
    ),
    h(
      "div.panel",
      {},
      h("h2", {}, "Equivalent notations"),
      h("div.table-wrap", {}, h("table.data", {}, h("thead", {}, h("tr", {}, h("th", {}, "Format"), h("th", {}, "Value"), h("th", {}, h("span.visually-hidden", {}, "Copy")))), h("tbody", {}, r.formats.map((f) => h("tr", {}, h("td", {}, f.label), h("td.mono", {}, f.value), h("td", {}, copyButton(f.value))))))),
      h("p.hint", {}, "Copy the whole list to search logs for every spelling at once: ", copyButton(() => r.formats.map((f) => f.value).join("\n"), "Copy all")),
    ),
  );
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = b.dataset.sample;
    render();
  }),
);
live([$("#input")], render);
