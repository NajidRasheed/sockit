import { analyzeSigninLog, ipScope, LOGON_TYPES, reportText, rowsToCsv, SAMPLES } from "../lib/signins.js";
import { $, attackTag, caseButton, copyButton, download, empty, errorBox, h, live, pill, pivotLinks, sendToMenu, ticketButton } from "../ui.js";

const MAX_FINDINGS = 100;
const MAX_TABLE = 100;
const MAX_ROWS = 300;


const n = (v) => String(v ?? 0);
const dash = (v) => (v == null || v === "" ? "–" : String(v));

function ipCell(ip) {
  if (!ip) return h("td", {}, "–");
  const type = ip.includes(":") ? "ipv6" : "ipv4";
  if (ipScope(ip) !== "external") return h("td.mono", {}, ip);
  return h("td.mono", {}, ip, " ", pivotLinks(ip, type), " ", sendToMenu(ip, type));
}

function evidenceTable(rows, total) {
  const hasCountry = rows.some((r) => r.country);
  const hasCode = rows.some((r) => r.code);
  const hasClient = rows.some((r) => r.client);
  const hasType = rows.some((r) => r.logonType != null);
  const head = ["Time", "User", "IP", hasCountry && "Location", "Result", hasCode && "Code", "Reason / MFA", hasClient && "Client", hasType && "Logon type"].filter(Boolean);
  return h(
    "details.evidence",
    {},
    h("summary", {}, `Evidence (${total > rows.length ? `first ${rows.length} of ${total}` : rows.length})`),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, head.map((t) => h("th", {}, t)))),
        h(
          "tbody",
          {},
          rows.map((r) =>
            h(
              "tr",
              {},
              h("td.mono", {}, dash(r.time)),
              h("td.mono", {}, dash(r.user)),
              h("td.mono", {}, dash(r.ip)),
              hasCountry ? h("td", {}, [r.city, r.country].filter(Boolean).join(", ") || "–") : null,
              h("td", {}, resultPill(r.result)),
              hasCode ? h("td.mono", {}, dash(r.code)) : null,
              h("td", {}, [r.reason, r.mfa].filter(Boolean).join(" · ") || "–"),
              hasClient ? h("td", {}, dash(r.client)) : null,
              hasType ? h("td", {}, r.logonType != null ? `${r.logonType} ${LOGON_TYPES[r.logonType] ?? ""}` : "–") : null,
            ),
          ),
        ),
      ),
    ),
  );
}

function resultPill(result) {
  if (result === "success") return pill("ok", "success");
  if (result === "failure") return pill("medium", "failure");
  return pill("neutral", result ?? "?");
}

function findingsPanel(r) {
  const list = r.findings.slice(0, MAX_FINDINGS);
  const ticket = () => ({
    summary: `${r.counts.rows} sign-ins (${r.formatName}): ${r.counts.failure} failures, ${r.counts.success} successes, ${r.counts.users} users, ${r.counts.ips} IPs.`,
    findings: r.findings.map(({ severity, title, detail, attack }) => ({ severity, title, detail, attack })),
    iocs: [...new Set(r.findings.flatMap((f) => f.evidence.filter((e) => e.result === "failure" || f.severity === "high").map((e) => e.ip)).filter(Boolean))]
      .slice(0, 50)
      .map((ip) => ({ value: ip, type: ip.includes(":") ? "ipv6" : "ipv4" })),
  });
  return h(
    "div.panel",
    {},
    h("div.toolbar.top", {}, h("h2", {}, `Findings (${r.findings.length})`), h("span.spacer"), ticketButton(ticket)),
    list.length
      ? h(
        "ul.findings",
        {},
        list.map((f) =>
          h(
            "li",
            {},
            pill(f.severity),
            h("div", {}, h("strong", {}, f.title), f.attack ? attackTag(f.attack) : null, h("span.detail", {}, f.detail), f.evidence.length ? evidenceTable(f.evidence, f.count) : null),
            caseButton(() => ({ kind: "finding", severity: f.severity, title: f.title, detail: f.detail, attack: f.attack })),
          ),
        ),
      )
      : empty("No spray, brute force, MFA fatigue, impossible travel or other account-attack pattern found. Still check unfamiliar IPs and countries in the tables below."),
    r.findings.length > list.length ? h("p.hint", {}, `Showing the first ${list.length} findings; the copied report has all ${r.findings.length}.`) : null,
  );
}

function summaryPanel(r) {
  const c = r.counts;
  const kv = [
    ["Format", r.formatName],
    ["Sign-ins", n(c.rows)],
    ["Successful", n(c.success)],
    ["Failed", n(c.failure)],
    ["Interrupted", n(c.interrupted)],
    ["Users", n(c.users)],
    ["Source IPs", n(c.ips)],
  ];
  if (r.skipped) kv.push(["Lines not used", n(r.skipped)]);
  if (c.untimed) kv.push(["Rows without a readable time", n(c.untimed)]);
  return h(
    "div.panel",
    {},
    h("div.toolbar.top", {}, h("h2", {}, "Summary"), h("span.spacer"), copyButton(() => reportText(r), "Copy report"), h("button.small.ghost", { type: "button", onclick: () => download("signins-normalised.csv", rowsToCsv(r.rows), "text/csv") }, "Download CSV")),
    h("dl.kv", {}, kv.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
    r.truncated ? h("p.hint", {}, "Input truncated at 200,000 rows.") : null,
  );
}

function usersPanel(r) {
  const rows = r.users.slice(0, MAX_TABLE);
  return h(
    "div.panel",
    {},
    h("h2", {}, "Per user"),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, ["User", "Sign-ins", "Failures", "MFA denied", "Distinct IPs", "Countries", "Last success"].map((t) => h("th", {}, t)))),
        h(
          "tbody",
          {},
          rows.map((u) =>
            h(
              "tr",
              {},
              h("td.mono", {}, u.user),
              h("td", {}, n(u.total)),
              h("td", {}, u.failures ? pill(u.failures >= 10 ? "high" : "medium", n(u.failures)) : "0"),
              h("td", {}, u.mfaFails ? pill(u.mfaFails >= 3 ? "high" : "low", n(u.mfaFails)) : "0"),
              h("td", {}, n(u.ips)),
              h("td", {}, u.countries.length ? u.countries.join(", ") : "–"),
              h("td.mono", {}, u.lastSuccess ? `${u.lastSuccess}${u.lastSuccessIp ? ` from ${u.lastSuccessIp}` : ""}` : "–"),
            ),
          ),
        ),
      ),
    ),
    r.users.length > rows.length ? h("p.hint", {}, `Showing ${rows.length} of ${r.users.length} users (most failures first).`) : null,
  );
}

function ipsPanel(r) {
  const rows = r.ips.slice(0, MAX_TABLE);
  return h(
    "div.panel",
    {},
    h("h2", {}, "Per source IP"),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, ["IP", "Sign-ins", "Failures", "Successes", "Users", "Countries", "First → last", "Notes"].map((t) => h("th", {}, t)))),
        h(
          "tbody",
          {},
          rows.map((i) =>
            h(
              "tr",
              {},
              ipCell(i.ip),
              h("td", {}, n(i.total)),
              h("td", {}, i.failures ? pill(i.failures >= 10 ? "high" : "medium", n(i.failures)) : "0"),
              h("td", {}, i.successes && i.failures ? pill("high", n(i.successes)) : n(i.successes)),
              h("td", { title: i.userList.join(", ") }, n(i.users)),
              h("td", {}, i.countries.length ? i.countries.join(", ") : "–"),
              h("td.mono", {}, i.first ? `${i.first} → ${i.last}` : "–"),
              h("td", {}, [i.scope === "internal" ? "internal" : null, ...i.tools].filter(Boolean).join(", ") || "–"),
            ),
          ),
        ),
      ),
    ),
    r.ips.length > rows.length ? h("p.hint", {}, `Showing ${rows.length} of ${r.ips.length} IPs (most failures first).`) : null,
  );
}

function histogramPanel(r) {
  const { unit, buckets, capped } = r.histogram;
  if (!buckets.length) return null;
  const max = Math.max(1, ...buckets.map((b) => b.failures));
  return h(
    "div.panel",
    {},
    h("h2", {}, `Failures per ${unit} (UTC)`),
    h(
      "div.signin-histo",
      {},
      buckets.map((b) => {
        const bar = h("span");
        bar.style.width = `${(b.failures / max) * 100}%`;
        return h(
          "div.signin-histo-row",
          { title: `${b.label}: ${b.failures} failed, ${b.successes} successful` },
          h("span.mono.signin-histo-label", {}, b.label),
          h("div.meter", { role: "img", "aria-label": `${b.failures} failures` }, bar),
          h("span.mono.signin-histo-count", {}, `${b.failures} ✗ · ${b.successes} ✓`),
        );
      }),
    ),
    capped ? h("p.hint", {}, "The time range is long; only the first 400 buckets are shown.") : null,
  );
}

function rowsPanel(r) {
  const rows = r.rows.slice(0, MAX_ROWS);
  return h(
    "details.panel",
    {},
    h("summary", {}, `Normalised rows (${r.rows.length})`),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, ["Line", "Time", "User", "IP", "Location", "Result", "Code", "App / client", "User agent"].map((t) => h("th", {}, t)))),
        h(
          "tbody",
          {},
          rows.map((x) =>
            h(
              "tr",
              {},
              h("td", {}, n(x.n)),
              h("td.mono", {}, dash(x.time)),
              h("td.mono", {}, dash(x.user)),
              h("td.mono", {}, dash(x.ip)),
              h("td", {}, [x.city, x.country].filter(Boolean).join(", ") || "–"),
              h("td", {}, resultPill(x.result)),
              h("td.mono", {}, dash(x.code)),
              h("td", {}, [x.app, x.client].filter(Boolean).join(" · ") || "–"),
              h("td", {}, dash(x.ua)),
            ),
          ),
        ),
      ),
    ),
    r.rows.length > rows.length ? h("p.hint", {}, `Showing the first ${rows.length}; download the CSV for all ${r.rows.length}.`) : null,
  );
}

function render() {
  const raw = $("#input").value;
  if (!raw.trim()) {
    $("#results").replaceChildren(empty("Paste a sign-in log above, open a file, or load a sample."));
    return;
  }
  let r;
  try {
    r = analyzeSigninLog(raw);
  } catch (e) {
    $("#results").replaceChildren(errorBox(`Could not read this log: ${e.message}`));
    return;
  }
  if (!r.rows.length) {
    $("#results").replaceChildren(errorBox("No sign-in events found. Supported: Entra ID sign-in CSV / JSON, Windows Security 4624/4625/4771/4776 as XML or CSV, Linux sshd lines, or a CSV with a header row naming time, user, IP and result columns."));
    return;
  }
  $("#results").replaceChildren(summaryPanel(r), findingsPanel(r), histogramPanel(r), usersPanel(r), ipsPanel(r), rowsPanel(r));
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = SAMPLES[b.dataset.sample]();
    render();
  }),
);
$("#clear").addEventListener("click", () => {
  $("#input").value = "";
  $("#file").value = "";
  render();
});
$("#file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  $("#input").value = new TextDecoder().decode(await file.arrayBuffer());
  render();
});
live([$("#input")], render, 250);
