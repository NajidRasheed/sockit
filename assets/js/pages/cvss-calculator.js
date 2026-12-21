import { METRICS, baseScore, parseVector, toVector } from "../lib/cvss.js";
import { $, copyText, h } from "../ui.js";

const SEVERITY_PILL = { None: "neutral", Low: "low", Medium: "medium", High: "high", Critical: "high" };
let current = parseVector($("#vector").value);

function buildMetricControls() {
  $("#metrics").replaceChildren(
    ...Object.entries(METRICS).map(([key, m]) =>
      h(
        "fieldset.metric",
        {},
        h("legend", {}, m.name),
        h(
          "div.seg",
          {},
          Object.entries(m.values).map(([code, [label]]) =>
            h("label", {}, h("input", { type: "radio", name: key, value: code, onchange: () => { current[key] = code; $("#vector").value = toVector(current); show(); } }), h("span", {}, label)),
          ),
        ),
      ),
    ),
  );
}

function show() {
  for (const [key, code] of Object.entries(current)) {
    const input = document.querySelector(`input[name="${key}"][value="${code}"]`);
    if (input) input.checked = true;
  }
  const r = baseScore(current);
  $("#score").textContent = r.score.toFixed(1);
  $("#severity").textContent = r.severity;
  $("#severity").className = `pill ${SEVERITY_PILL[r.severity]}`;
  $("#impact").textContent = r.impact.toFixed(1);
  $("#exploit").textContent = r.exploitability.toFixed(1);
  $("#out-vector").textContent = toVector(current);
}

$("#vector").addEventListener("input", () => {
  try {
    current = parseVector($("#vector").value);
    $("#vector-error").textContent = "";
    show();
  } catch (err) {
    $("#vector-error").textContent = err.message;
  }
});
$("#copy").addEventListener("click", () => copyText(toVector(current)));
buildMetricControls();
show();
