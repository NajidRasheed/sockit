import { scoreDomains } from "../lib/dga.js";
import { $, attackTag, download, empty, h, iocActions, live, pill, ticketButton } from "../ui.js";

const SAMPLE = `# DNS queries from one host (fictional)
mail.example.com
cdn.example.net
xjw9q2kd7v3lmz.com
qkzvbxjwtrpl.net
hxxp://kq3v9zpx7wmt[.]info/gate.php
portal.example.org
updates.example
brightlake-coffee.example
zrtbmnqwxk.biz
c8f2a9d71e4b.example`;

const FEATURES = [
  ["entropy", "Entropy", (f) => f.entropy.toFixed(2)],
  ["length", "Length", (f) => f.length],
  ["digits", "Digit ratio", (f) => f.digitRatio.toFixed(2)],
  ["consonantRun", "Consonant run", (f) => f.consonantRun],
  ["vowels", "Vowel ratio", (f) => f.vowelRatio.toFixed(2)],
  ["bigrams", "Rare bigrams", (f) => f.rareBigramRatio.toFixed(2)],
];

let last = [];

function render() {
  const raw = $("#input").value;
  last = scoreDomains(raw);
  if (!last.length) {
    $("#results").replaceChildren(empty("Paste domains above, one per line, or load the sample."));
    return;
  }
  const counts = { high: 0, medium: 0, low: 0 };
  for (const r of last) counts[r.level]++;
  $("#results").replaceChildren(
    h(
      "div.panel",
      {},
      h(
        "div.toolbar.top",
        {},
        h("p.hint", {}, `${last.length} domain${last.length === 1 ? "" : "s"} · `, pill("high", `${counts.high} high`), " ", pill("medium", `${counts.medium} medium`), " ", pill("ok", `${counts.low} low`), counts.high ? [" · ", ...attackTag("T1568.002")] : null),
        h("span.spacer"),
        ticketButton(() => ticket(counts)),
      ),
      h(
        "div.table-wrap",
        {},
        h(
          "table.data",
          {},
          h("thead", {}, h("tr", {}, h("th", {}, "Domain"), h("th", {}, "Label scored"), h("th", {}, "Score"), ...FEATURES.map(([, label]) => h("th", {}, label)))),
          h(
            "tbody",
            {},
            last.map((r) =>
              h(
                "tr",
                {},
                h("td", {}, h("span.mono", {}, r.host), r.level === "low" ? null : h("div", {}, iocActions(r.host, "domain"))),
                h("td.mono", {}, r.label),
                h("td", {}, pill(r.level === "low" ? "ok" : r.level, String(r.score))),
                ...FEATURES.map(([key, , fmt]) => h("td.mono", { title: `${r.points[key]} points` }, `${fmt(r.features)} `, h("span.hint", {}, `+${r.points[key]}`))),
              ),
            ),
          ),
        ),
      ),
      h("p.hint", {}, "Each feature shows its raw value and the points it added. Hover a cell for details."),
    ),
  );
}

function ticket(counts) {
  const flagged = last.filter((r) => r.level !== "low").sort((a, b) => b.score - a.score);
  return {
    summary: `${counts.high} of ${last.length} domain${last.length === 1 ? "" : "s"} score high for DGA-like names (${counts.medium} medium)`,
    findings: flagged.map((r) => ({ severity: r.level, title: `${r.host} scores ${r.score}`, detail: `Label "${r.label}", entropy ${r.features.entropy.toFixed(2)}`, attack: r.level === "high" ? "T1568.002" : undefined })),
    iocs: flagged.map((r) => ({ type: "domain", value: r.host })),
  };
}

$("#sample").addEventListener("click", () => {
  $("#input").value = SAMPLE;
  render();
});
$("#csv").addEventListener("click", () => {
  if (!last.length) return;
  const rows = [["domain", "label", "score", "level", "entropy", "length", "digit_ratio", "consonant_run", "vowel_ratio", "rare_bigram_ratio"]];
  for (const r of last) rows.push([r.host, r.label, r.score, r.level, r.features.entropy, r.features.length, r.features.digitRatio, r.features.consonantRun, r.features.vowelRatio, r.features.rareBigramRatio]);
  download("dga-scores.csv", rows.map((row) => row.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n"), "text/csv");
});
live([$("#input")], render);
