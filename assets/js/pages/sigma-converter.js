import { allQueriesText, convertAll, mappingRows, parseSigma, SAMPLES, SigmaError } from "../lib/sigma.js";
import { $, attackTag, copyButton, empty, errorBox, findingsList, h, live, pill, ticketButton } from "../ui.js";

const SEVERITY = { critical: "high", high: "high", medium: "medium", low: "low", informational: "info" };

function kv(rows) {
  return h("dl.kv", {}, rows.filter(Boolean).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}

function logsourceText(rule) {
  const ls = rule.logsource;
  const parts = ["product", "category", "service"].filter((k) => ls[k]).map((k) => `${k}: ${ls[k]}`);
  return parts.length ? parts.join(", ") : "(none)";
}

function summaryPanel(rule, results) {
  const sev = SEVERITY[rule.level] ?? "neutral";
  const available = results.filter((r) => r.available);
  return h(
    "div.panel",
    {},
    h(
      "div.toolbar",
      {},
      h("h2", {}, rule.title || "(untitled rule)"),
      pill(sev, rule.level || "no level"),
      h("span.spacer"),
      ticketButton(() => ({
        summary: `Sigma rule "${rule.title || "untitled"}" (${rule.level || "no level"}) converted to ${available.length} quer${available.length === 1 ? "y" : "ies"}`,
        findings: [{ severity: sev === "neutral" ? "info" : sev, title: rule.title || "Sigma rule", detail: rule.description, attack: rule.techniques.join(", ") || undefined }],
        notes: [
          `Logsource: ${logsourceText(rule)}`,
          `Condition: ${rule.condition}`,
          ...rule.warnings.map((w) => `Warning: ${w}`),
          "",
          allQueriesText(results),
        ].join("\n"),
      })),
      copyButton(() => allQueriesText(results), "Copy all queries"),
    ),
    rule.description ? h("p", {}, rule.description) : null,
    kv([
      rule.id ? ["ID", h("span.mono", {}, rule.id)] : null,
      rule.status ? ["Status", rule.status] : null,
      rule.author || rule.date ? ["Author", [rule.author, rule.date].filter(Boolean).join(", ")] : null,
      ["Logsource", logsourceText(rule)],
      rule.techniques.length ? ["ATT&CK", h("span", {}, attackTag(rule.techniques.join(", ")))] : null,
      rule.tactics.length ? ["Tactics", rule.tactics.map((t) => t.replace(/_/g, " ")).join(", ")] : null,
      rule.otherTags.length ? ["Other tags", rule.otherTags.join(", ")] : null,
      ["Condition", h("span.mono", {}, rule.condition)],
      rule.aggregation ? ["Aggregation", `count${rule.aggregation.field ? ` distinct ${rule.aggregation.field}` : ""}${rule.aggregation.groupBy ? ` by ${rule.aggregation.groupBy}` : ""} ${rule.aggregation.op} ${rule.aggregation.value}${rule.timeframe ? ` within ${rule.timeframe}` : ""}`] : null,
      rule.falsepositives.length ? ["False positives", h("ul", {}, rule.falsepositives.map((f) => h("li", {}, f)))] : null,
      rule.references.length ? ["References", h("ul", {}, rule.references.map((r) => h("li.mono", {}, r)))] : null,
    ]),
    rule.warnings.length ? [h("h3", {}, "Rule warnings"), findingsList(rule.warnings.map((w) => ({ severity: "medium", title: w })), { case: false })] : null,
  );
}

function queryPanel(r) {
  if (!r.available) {
    return h("div.panel", {}, h("h2", {}, r.label), h("p.hint", {}, r.warnings.join(" ")));
  }
  return h(
    "div.panel",
    {},
    h("div.toolbar", {}, h("h2", {}, r.label), h("span.spacer"), copyButton(() => r.query, "Copy query")),
    h("pre.output.scroll", {}, r.query),
    r.warnings.length ? findingsList(r.warnings.map((w) => ({ severity: "low", title: w })), { case: false }) : null,
    r.notes.length ? h("p.hint", {}, r.notes.join(" ")) : null,
  );
}

function render() {
  const text = $("#input").value;
  if (!text.trim()) {
    $("#results").replaceChildren(empty("Paste a Sigma rule above, or load a sample."));
    return;
  }
  let rule;
  try {
    rule = parseSigma(text);
  } catch (e) {
    if (!(e instanceof SigmaError)) throw e;
    $("#results").replaceChildren(errorBox(`Cannot convert this rule. ${e.message}`));
    return;
  }
  const backend = $("#backend").value;
  const results = convertAll(rule).filter((r) => !backend || r.backend === backend);
  $("#results").replaceChildren(summaryPanel(rule, results), ...results.map(queryPanel));
}

function mappingTable() {
  const cols = [
    ["field", "Sigma field"],
    ["defender", "Defender XDR"],
    ["sentinel", "Sentinel"],
    ["splunk", "Splunk"],
    ["elastic", "Elastic (ECS)"],
  ];
  const groups = new Map();
  for (const row of mappingRows()) {
    if (!groups.has(row.logsource)) groups.set(row.logsource, []);
    groups.get(row.logsource).push(row);
  }
  return [...groups.values()].map((rows) => [
    h("h3", {}, `${rows[0].label} (${rows[0].logsource})`),
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, cols.map(([, label]) => h("th", { scope: "col" }, label)))),
      h("tbody", {}, rows.map((row) => h("tr", {}, cols.map(([key]) => h("td.mono", {}, row[key]))))),
    ),
  ]);
}

$("#mapping").replaceChildren(...mappingTable().flat());
document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = SAMPLES[b.dataset.sample];
    render();
  }),
);
$("#clear").addEventListener("click", () => {
  $("#input").value = "";
  render();
  $("#input").focus();
});
live([$("#input"), $("#backend")], render);
