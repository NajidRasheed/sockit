import { ENTRIES, SOURCES, searchEntries } from "../lib/winref.js";
import { $, attackTag, h, live } from "../ui.js";

// Allow deep links: ?q=4625
const params = new URLSearchParams(location.search);
if (params.get("q")) $("#q").value = params.get("q");
$("#source").append(...SOURCES.map((s) => h("option", {}, s)));

function render() {
  const rows = searchEntries($("#q").value, $("#kind").value, $("#source").value);
  $("#count").textContent = `${rows.length} of ${ENTRIES.length} entries`;
  $("#rows").replaceChildren(
    ...(rows.length
      ? rows.map((e) =>
          h(
            "tr",
            {},
            h("td.mono", {}, h("strong", {}, e.code), h("div.hint", {}, e.kind)),
            h("td", {}, e.source || "—"),
            h("td", {}, h("strong", {}, e.name), e.attack ? attackTag(e.attack) : null, e.detail ? h("div.hint", {}, e.detail) : null),
            h("td", {}, e.check || "—"),
          ),
        )
      : [h("tr", {}, h("td", { colspan: "4" }, "Nothing matches. Try a broader word."))]),
  );
}

live([$("#q"), $("#kind"), $("#source")], render, 80);
