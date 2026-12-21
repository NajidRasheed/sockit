import { OPERATIONS, runRecipe, suggest } from "../lib/decoder.js";
import { $, errorBox, h, live } from "../ui.js";

let recipe = [];

function render() {
  const result = runRecipe(recipe, $("#input").value);
  $("#output").value = result.output;
  const failed = result.steps.find((s) => s.error);
  $("#error").replaceChildren(...(failed ? [errorBox(`${OPERATIONS[failed.op]?.label ?? failed.op}: ${failed.error}`)] : []));

  $("#steps").replaceChildren(
    ...(recipe.length
      ? recipe.map((op, i) =>
          h(
            `li${result.steps[i]?.error ? ".failed" : ""}`,
            {},
            OPERATIONS[op].label,
            h("button", { type: "button", "aria-label": `Remove ${OPERATIONS[op].label}`, onclick: () => { recipe.splice(i, 1); render(); } }, "×"),
          ),
        )
      : [h("li.hint", {}, "empty: output equals input")]),
  );

  const hints = new Set(suggest(failed ? "" : result.output));
  $("#ops").replaceChildren(
    ...Object.entries(OPERATIONS).map(([id, op]) =>
      h(`button.small${hints.has(id) ? ".suggested" : ""}`, { type: "button", onclick: () => { recipe.push(id); render(); } }, op.label),
    ),
  );
}

$("#reset").addEventListener("click", () => { recipe = []; render(); });
$("#to-input").addEventListener("click", () => { $("#input").value = $("#output").value; recipe = []; render(); });
live([$("#input")], render);
