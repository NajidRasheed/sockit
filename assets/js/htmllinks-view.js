// Shared rendering of an inspectHtml() report (lib/htmllinks.js), used by the HTML Link Inspector and the EML Attachment Extractor.
// Builds DOM nodes only; the inspected HTML itself is never rendered.

import { copyButton, empty, findingsList, h, iocActions, pill } from "./ui.js";

const SEV = { high: 0, medium: 1, low: 2, info: 3 };
const isIp = (host) => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
const hostType = (host) => (host.startsWith("[") || host.includes(":") ? "ipv6" : isIp(host) ? "ipv4" : "domain");
const bare = (host) => host.replace(/^\[|\]$/g, "");
const hostActions = (host) => iocActions(bare(host), hostType(host));
const clip = (s, n = 220) => (s.length > n ? `${s.slice(0, n)}… (${s.length.toLocaleString()} characters)` : s);

export function summaryText(r) {
  const parts = [`${r.counts.anchors} link${r.counts.anchors === 1 ? "" : "s"}`, `${r.counts.links - r.counts.anchors} other URL${r.counts.links - r.counts.anchors === 1 ? "" : "s"}`, `${r.counts.forms} form${r.counts.forms === 1 ? "" : "s"}`, `${r.counts.hosts} host${r.counts.hosts === 1 ? "" : "s"}`];
  for (const s of ["high", "medium", "low"]) if (r.counts[s]) parts.push(`${r.counts[s]} ${s}`);
  return parts.join(" · ");
}

/** formatTicket() input for an inspectHtml() report: verdict line, findings, and every host and http(s) URL as indicators. */
export function htmlTicket(r, label = "") {
  const verdict = r.counts.high ? "Likely phishing / malicious HTML" : r.counts.medium ? "Suspicious HTML" : "No strong signals in the HTML";
  const urls = [...new Set(r.links.map((l) => l.url).filter((u) => u && /^https?:/i.test(u)))];
  return {
    summary: `${verdict}${label ? ` (${label})` : ""}: ${summaryText(r)}`,
    findings: r.findings.filter((f) => f.severity !== "info"),
    iocs: [...r.hosts.map((x) => ({ type: hostType(x.host), value: bare(x.host) })), ...urls.slice(0, 50).map((value) => ({ type: "url", value }))],
  };
}

/** Plain-text report for copying into a ticket. */
export function reportText(r) {
  const lines = [];
  if (r.title) lines.push(`Title: ${r.title}`);
  lines.push(summaryText(r), "", "Findings:");
  for (const f of [...r.findings].sort((a, b) => SEV[a.severity] - SEV[b.severity])) lines.push(`  [${f.severity}] ${f.title}: ${f.detail}`);
  lines.push("", "Links:");
  for (const l of r.links) lines.push(`  <${l.tag}> ${l.text ? `"${l.text}" -> ` : ""}${l.url ?? l.raw}${l.flags.length ? `  [${l.flags.map((f) => f.label).join("; ")}]` : ""}`);
  return lines.join("\n");
}

function linkRow(l, i) {
  const dest = l.url ?? l.raw;
  const worst = l.flags.reduce((w, f) => (SEV[f.severity] < SEV[w] ? f.severity : w), "info");
  return h(
    "tr",
    {},
    h("td", {}, String(i + 1)),
    h("td.mono", {}, `<${l.tag}${l.attr === "href" ? "" : ` ${l.attr}`}>`),
    h("td", {}, l.text ? clip(l.text, 140) : h("span.hint", {}, l.tag === "a" ? "(no text)" : "–")),
    h("td", {}, h("span.mono", {}, clip(dest || "(empty)")), " ", dest ? copyButton(dest) : null, l.url && /^https?:/i.test(l.url) ? h("div", {}, iocActions(l.url, "url")) : null),
    h(
      "td",
      {},
      l.host ? h("span.mono", {}, l.hostUnicode !== l.host ? `${l.host} (${l.hostUnicode})` : l.host) : h("span.hint", {}, l.scheme ? `${l.scheme}:` : "relative"),
      l.host ? h("div", {}, hostActions(l.host)) : null,
    ),
    h("td", {}, l.flags.length ? h("div.stack", {}, l.flags.map((f) => h("span", { title: f.detail }, pill(f.severity, f.label)))) : pill(worst === "info" ? "ok" : worst, "none")),
  );
}

export function linksTable(links) {
  if (!links.length) return empty("No links or URLs found.");
  const MAX_ROWS = 1000;
  return h(
    "div.stack",
    {},
    links.length > MAX_ROWS ? h("p.hint", {}, `Showing the first ${MAX_ROWS.toLocaleString()} of ${links.length.toLocaleString()} URLs. Use “Copy report” for all of them.`) : null,
    h(
    "div.table-wrap",
    {},
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "#"), h("th", {}, "Element"), h("th", {}, "Text shown"), h("th", {}, "Real destination"), h("th", {}, "Host"), h("th", {}, "Flags"))),
      h("tbody", {}, links.slice(0, MAX_ROWS).map(linkRow)),
    ),
    ),
  );
}

export function formsTable(forms) {
  return h(
    "div.table-wrap",
    {},
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "Method"), h("th", {}, "Submits to"), h("th", {}, "Fields"), h("th", {}, "Verdict"))),
      h(
        "tbody",
        {},
        forms.map((f) =>
          h(
            "tr",
            {},
            h("td.mono", {}, f.method.toUpperCase()),
            h("td", {}, h("span.mono", {}, f.link.url ?? (f.action || "(this page / script)")), f.link.host ? h("div", {}, hostActions(f.link.host)) : null),
            h("td.mono", {}, f.inputs.map((x) => `${x.name || "(unnamed)"}:${x.type}`).join(", ") || "–"),
            h("td", {}, f.hasPassword ? pill("high", "asks for a password") : pill("neutral", "no password field")),
          ),
        ),
      ),
    ),
  );
}

export function hostsList(hosts) {
  return h(
    "div.table-wrap",
    {},
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "Host"), h("th", {}, "URLs"), h("th", {}, "Reputation"))),
      h("tbody", {}, hosts.map((x) => h("tr", {}, h("td.mono", {}, x.hostUnicode !== x.host ? `${x.host} (${x.hostUnicode})` : x.host), h("td", {}, String(x.count)), h("td", {}, hostActions(x.host))))),
    ),
  );
}

/** Panels for a full report. `heading` prefixes the panel titles (e.g. "HTML body"). */
export function htmlReportPanels(r, heading = "") {
  const pre = heading ? `${heading}: ` : "";
  return [
    h("div.panel", {}, h("h2", {}, `${pre}Findings`), r.findings.length ? findingsList(r.findings) : findingsList([{ severity: "info", title: "Nothing suspicious found", detail: "Still check where each link really goes before trusting it." }])),
    r.forms.length ? h("div.panel", {}, h("h2", {}, `${pre}Forms (${r.forms.length})`), formsTable(r.forms)) : null,
    h("div.panel", {}, h("h2", {}, `${pre}Links and URLs (${r.links.length})`), linksTable(r.links)),
    r.hosts.length ? h("div.panel", {}, h("h2", {}, `${pre}Hosts (${r.hosts.length})`), hostsList(r.hosts)) : null,
  ].filter(Boolean);
}
