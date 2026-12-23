import { defangIndicator } from "../lib/ioc.js";
import { analyzeUrl, unwrapUrl } from "../lib/url.js";
import { $, copyButton, empty, errorBox, findingsList, h, iocActions, live, ticketButton } from "../ui.js";

const SAMPLE =
  "https://nam02.safelinks.protection.outlook.com/?url=" +
  encodeURIComponent("https://urldefense.com/v3/__https://login-acmecloud.support.example/common/oauth2*authorize?client=x__;Lw!!AbC123!xyz$") +
  "&data=05%7C02%7Cj.doe%40corp.example&reserved=0";

function render() {
  const raw = $("#input").value.trim();
  if (!raw) {
    $("#results").replaceChildren(empty("Paste a link above."));
    return;
  }
  const { steps, final } = unwrapUrl(raw);
  const info = analyzeUrl(final);
  if (!info) {
    $("#results").replaceChildren(errorBox("That does not look like a complete URL. Include the scheme, e.g. https://"));
    return;
  }
  const chain = steps.length
    ? h("ol.hops", {}, steps.map((s) => h("li", {}, h("strong", {}, s.via), h("div.meta.mono", {}, s.url))))
    : h("p.hint", {}, "Not a known wrapper. Showing the URL as given.");
  const field = (k, v) => (v ? [h("dt", {}, k), h("dd", {}, v)] : []);
  $("#results").replaceChildren(
    h(
      "div.panel",
      {},
      h("h2", {}, "Real destination"),
      h("pre.output", { id: "final" }, final),
      h("div.toolbar", {}, copyButton(final, "Copy URL"), copyButton(defangIndicator(final), "Copy defanged"), h("span.spacer"), ticketButton(() => ticket(final, info, steps))),
      h("p.hint", {}, "URL: ", iocActions(final, "url")),
      info.host ? h("p.hint", {}, `Host ${info.host}: `, iocActions(info.host.replace(/^\[|\]$/g, ""), hostType(info.host))) : null,
    ),
    h(
      "div.cols",
      {},
      h("div.panel", {}, h("h2", {}, "Risk signals"), findingsList(info.flags.map((f) => ({ ...f, title: f.message }))) ),
      h(
        "div.panel",
        {},
        h("h2", {}, "Parts"),
        h("dl.kv", {}, field("Scheme", info.protocol), field("Host", info.host), field("Port", info.port), field("Path", info.path), field("Fragment", info.fragment)),
        info.params.length
          ? h("div.table-wrap", {}, h("table.data", {}, h("thead", {}, h("tr", {}, h("th", {}, "Parameter"), h("th", {}, "Value"))), h("tbody", {}, info.params.map(([k, v]) => h("tr", {}, h("td.mono", {}, k), h("td.mono", {}, v))))))
          : null,
      ),
    ),
    h("div.panel", {}, h("h2", {}, `Unwrapping (${steps.length} layer${steps.length === 1 ? "" : "s"})`), chain),
  );
}

const hostType = (host) => (/^[\d.]+$/.test(host) ? "ipv4" : host.startsWith("[") ? "ipv6" : "domain");

function ticket(final, info, steps) {
  const high = info.flags.filter((f) => f.severity === "high").length;
  const medium = info.flags.filter((f) => f.severity === "medium").length;
  const verdict = high ? "High-risk link" : medium ? "Suspicious link" : "No strong risk signals";
  return {
    summary: `${verdict}: real destination ${info.host}${steps.length ? ` (unwrapped ${steps.length} layer${steps.length === 1 ? "" : "s"}: ${steps.map((s) => s.via).join(" → ")})` : ""}`,
    findings: info.flags.map((f) => ({ ...f, title: f.message })),
    iocs: [{ type: "url", value: final }, info.host && { type: hostType(info.host), value: info.host.replace(/^\[|\]$/g, "") }].filter(Boolean),
  };
}

$("#sample").addEventListener("click", () => { $("#input").value = SAMPLE; render(); });
$("#clear").addEventListener("click", () => { $("#input").value = ""; render(); });
live([$("#input")], render);
