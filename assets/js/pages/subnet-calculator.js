import { extractIocs } from "../lib/ioc.js";
import { cidrContains, classifyIPv4, formatIPv4, parseCidr } from "../lib/ip.js";
import { $, empty, errorBox, h, live, pill } from "../ui.js";

const KIND_SEVERITY = { public: "medium", private: "ok", loopback: "neutral", "link-local": "neutral", documentation: "low", multicast: "neutral", reserved: "neutral" };

function render() {
  const c = parseCidr($("#cidr").value);
  if (!c) {
    $("#cidr-out").replaceChildren(errorBox("Enter an IPv4 network like 192.168.1.0/24"));
  } else {
    const row = (k, v) => [h("dt", {}, k), h("dd", {}, v)];
    const cls = classifyIPv4(formatIPv4(c.network));
    $("#cidr-out").replaceChildren(
      h(
        "dl.kv",
        {},
        row("Network", `${formatIPv4(c.network)}/${c.prefix}`),
        row("Netmask", formatIPv4(c.mask)),
        row("Wildcard", formatIPv4(c.wildcard)),
        row("Broadcast", c.prefix >= 31 ? "n/a" : formatIPv4(c.broadcast)),
        row("Host range", `${formatIPv4(c.firstHost)} – ${formatIPv4(c.lastHost)}`),
        row("Usable hosts", c.usable.toLocaleString()),
        row("Total addresses", c.total.toLocaleString()),
        row("Type", cls.label),
      ),
    );
  }

  const ips = extractIocs($("#ips").value).ipv4;
  if (!ips.length) {
    $("#ips-out").replaceChildren(empty("No IPv4 addresses found."));
    return;
  }
  const checkMembership = c && $("#in-cidr").checked;
  $("#ips-out").replaceChildren(
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, h("th", {}, "IP"), h("th", {}, "Type"), checkMembership ? h("th", {}, `In ${formatIPv4(c.network)}/${c.prefix}`) : null)),
        h(
          "tbody",
          {},
          ips.map((ip) => {
            const cls = classifyIPv4(ip);
            return h(
              "tr",
              {},
              h("td.mono", {}, ip),
              h("td", {}, pill(KIND_SEVERITY[cls.kind], cls.kind), " ", h("span.hint", {}, cls.label)),
              checkMembership ? h("td", {}, cidrContains(c, ip) ? "yes" : "no") : null,
            );
          }),
        ),
      ),
    ),
  );
}

live([$("#cidr"), $("#ips"), $("#in-cidr")], render);
