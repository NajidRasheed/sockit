import { gradeHeaders } from "../lib/secheaders.js";
import { $, empty, findingsList, h, live, pill, ticketButton } from "../ui.js";

const SAMPLES = {
  weak: `HTTP/1.1 200 OK
Date: Tue, 03 Nov 2026 09:00:00 GMT
Server: Apache/2.4.41 (Ubuntu)
X-Powered-By: PHP/7.4.3
Content-Type: text/html; charset=UTF-8
Set-Cookie: PHPSESSID=0f3c1d8a9b; path=/
X-Frame-Options: SAMEORIGIN`,
  strong: `HTTP/2 200
content-type: text/html; charset=utf-8
strict-transport-security: max-age=63072000; includeSubDomains; preload
content-security-policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
set-cookie: session=7d1e; Path=/; Secure; HttpOnly; SameSite=Lax
server: nginx`,
};
const GRADE_COLOR = { A: "ok", B: "low", C: "medium", D: "high", F: "high" };

function render() {
  const raw = $("#input").value;
  if (!raw.trim()) {
    $("#results").replaceChildren(empty("Paste response headers above, or load a sample."));
    return;
  }
  const r = gradeHeaders(raw);
  if (!r.headerCount) {
    $("#results").replaceChildren(empty("No headers recognised. Each line should look like Name: value."));
    return;
  }
  $("#results").replaceChildren(
    h(
      "div.panel.grade-panel",
      {},
      h("div", { class: `grade grade-${r.grade}` }, r.grade),
      h("div", {}, h("h2", {}, `Score ${r.score} / 100`), h("p.hint", {}, `${r.headerCount} headers${r.status ? ` · ${r.status}` : ""}`), pill(GRADE_COLOR[r.grade], r.grade === "A" ? "well protected" : "needs work")),
    ),
    h(
      "div.panel",
      {},
      h("div.toolbar.top", {}, h("h2", {}, "Checks"), h("span.spacer"), ticketButton(() => ({
        summary: `Security headers grade ${r.grade} (${r.score}/100)${r.status ? `, ${r.status}` : ""}`,
        findings: r.checks.filter((c) => c.severity !== "info").map((c) => ({ severity: c.severity, title: c.header, detail: c.message })),
        notes: r.cookies.length ? `Cookies missing flags: ${r.cookies.map((c) => c.name).join(", ")}` : "",
      }))),
      findingsList(r.checks.map((c) => ({ severity: c.severity, title: c.header, detail: c.message }))),
    ),
    r.cookies.length
      ? h("div.panel", {}, h("h2", {}, "Cookies"), h("div.table-wrap", {}, h("table.data", {}, h("thead", {}, h("tr", {}, h("th", {}, "Cookie"), h("th", {}, "Missing flags"))), h("tbody", {}, r.cookies.map((c) => h("tr", {}, h("td.mono", {}, c.name), h("td", {}, c.missing.length ? c.missing.map((m) => pill("medium", m)) : pill("ok", "all set"))))))))
      : null,
  );
}

document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", () => { $("#input").value = SAMPLES[b.dataset.sample]; render(); }));
live([$("#input")], render);
render();
