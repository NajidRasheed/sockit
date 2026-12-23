import { parseUserAgent } from "../lib/useragent.js";
import { $, empty, findingsList, h, live, ticketButton } from "../ui.js";

const SAMPLES = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.4648",
  "python-requests/2.31.0",
  "sqlmap/1.7.2#stable (https://sqlmap.org)",
];

function card(ua) {
  const r = parseUserAgent(ua);
  const kv = (k, v) => [h("dt", {}, k), h("dd", {}, v || "—")];
  return h(
    "div.panel",
    {},
    h("div.toolbar.top", {}, h("p.mono.ua-line", {}, ua), h("span.spacer"), ticketButton(() => ({
      summary: `User-Agent: ${r.client ?? [r.browser, r.version].filter(Boolean).join(" ")} on ${[r.os, r.osVersion].filter(Boolean).join(" ") || "unknown OS"}`,
      findings: r.flags.map((f) => ({ ...f, title: f.message })),
      notes: ua,
    }))),
    h(
      "div.cols",
      {},
      h("dl.kv", {}, kv("Browser / client", r.client ?? [r.browser, r.version].filter(Boolean).join(" ")), kv("Operating system", [r.os, r.osVersion].filter(Boolean).join(" ")), kv("Device", r.device), kv("Engine", r.engine)),
      findingsList(r.flags.map((f) => ({ ...f, title: f.message }))),
    ),
  );
}

function render() {
  const lines = $("#input").value.split("\n").map((l) => l.trim()).filter(Boolean).slice(0, 50);
  $("#results").replaceChildren(...(lines.length ? lines.map(card) : [empty("Paste a User-Agent above, or load the samples.")]));
}

$("#sample").addEventListener("click", () => { $("#input").value = SAMPLES.join("\n"); render(); });
live([$("#input")], render);
