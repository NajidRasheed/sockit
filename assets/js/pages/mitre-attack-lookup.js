import { TACTICS, TECHNIQUES, searchTechniques, techniqueUrl } from "../lib/attack.js";
import { $, h, live, pill } from "../ui.js";

const select = $("#tactic");
for (const t of TACTICS) select.append(h("option", { value: t }, t));

const params = new URLSearchParams(location.search);
const fromUrl = params.get("q") || decodeURIComponent(location.hash.slice(1));
if (fromUrl) $("#q").value = fromUrl;

function render() {
  const rows = searchTechniques($("#q").value, select.value);
  $("#count").textContent = `${rows.length} of ${TECHNIQUES.length} techniques`;
  $("#rows").replaceChildren(
    ...(rows.length
      ? rows.map((x) =>
          h(
            "tr",
            {},
            h("td.mono", {}, h("a", { href: techniqueUrl(x.id), target: "_blank", rel: "noopener" }, h("strong", {}, x.id))),
            h("td", {}, x.id.includes(".") ? h("span.hint", {}, "↳ ") : null, x.name),
            h("td", {}, ...x.tactics.flatMap((t) => [pill("neutral", t), " "])),
            h("td", {}, x.hint),
          ),
        )
      : [h("tr", {}, h("td", { colspan: "4" }, "Nothing matches. Try an ID prefix like T1059 or a broader word."))]),
  );
}

live([$("#q"), select], render, 80);
