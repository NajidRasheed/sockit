import { searchPorts } from "../lib/ports.js";
import { $, h, live, pill } from "../ui.js";

const RISKY = /ransomware|brute|unauthenticated|lateral|C2|backdoor|Cobalt|reverse-shell|never expose|amplification|Metasploit/i;

function render() {
  const list = searchPorts($("#q").value);
  $("#count").textContent = `${list.length} port${list.length === 1 ? "" : "s"}`;
  $("#rows").replaceChildren(
    ...list.map((p) => h("tr", {}, h("td.mono", {}, h("strong", {}, String(p.port))), h("td", {}, p.proto), h("td", {}, p.service), h("td", {}, RISKY.test(p.note) ? pill("medium", "watch") : null, " ", p.note))),
  );
}

const fromHash = decodeURIComponent(location.hash.slice(1));
if (fromHash) $("#q").value = fromHash;
live([$("#q")], render);
render();
