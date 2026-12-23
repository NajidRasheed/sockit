import { checkRecord } from "../lib/emailauth.js";
import { $, empty, errorBox, findingsList, h, live, pill, ticketButton } from "../ui.js";

const SAMPLES = {
  spf: `"v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.17 include:_spf.mail.example include:spf.crm.example " "include:mailgun.example a mx ptr ~all"`,
  dmarc: "v=DMARC1; p=none; sp=none; pct=50; rua=mailto:dmarc-reports@example.com; ruf=mailto:forensics@example.com; adkim=r; aspf=s; fo=1",
  dkim: "v=DKIM1; k=rsa; t=y; h=sha1:sha256; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCsNbmD7S1IOZbbIGf3jIT7OYg9NEgDvYFlSxEIre6ml0r5z/BhQdeLf3znTCb5oj8pK52cT1KCUWnWaTK63hv4Fq11oImZpWCl2jZ3qHeYBYrhG37Zbj1v0NC6z8/v7fFO4mq7uEuBrhJ3iNuBuPWH+5wEk0LkvHPcdj5UoOlsFwIDAQAB",
};
const RESULT_PILL = { pass: "ok", fail: "high", softfail: "medium", neutral: "low" };

function tagTable(tags) {
  return h(
    "div.table-wrap",
    {},
    h("table.data", {}, h("thead", {}, h("tr", {}, h("th", {}, "Tag"), h("th", {}, "Value"), h("th", {}, "Meaning"))), h("tbody", {}, tags.map((t) => h("tr", {}, h("td.mono", {}, t.name), h("td.mono", {}, t.value.length > 80 ? `${t.value.slice(0, 80)}… (${t.value.length} chars)` : t.value), h("td", {}, t.meaning))))),
  );
}

function spfView(r) {
  return h(
    "div.panel",
    {},
    h("h2", {}, "SPF terms"),
    h("p.hint", {}, `${r.terms.length} terms · ${r.lookups} DNS-lookup term${r.lookups === 1 ? "" : "s"} at the top level`),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, h("th", {}, "Term"), h("th", {}, "Mechanism"), h("th", {}, "Value"), h("th", {}, "Result on match"), h("th", {}, "DNS lookup"))),
        h(
          "tbody",
          {},
          r.terms.map((t) =>
            h(
              "tr",
              {},
              h("td.mono", {}, t.raw),
              h("td.mono", {}, t.mechanism),
              h("td.mono", {}, t.value || "–"),
              h("td", {}, t.kind === "mechanism" ? pill(RESULT_PILL[t.result], `${t.qualifier} ${t.result}`) : t.kind === "invalid" ? pill("high", "invalid") : pill("neutral", "modifier")),
              h("td", {}, t.lookup ? "yes" : ""),
            ),
          ),
        ),
      ),
    ),
  );
}

function dmarcView(r) {
  const e = r.effective;
  return h(
    "div.panel",
    {},
    h("h2", {}, "DMARC tags"),
    h("dl.kv", {}, h("dt", {}, "Policy"), h("dd", {}, e.p ?? "missing"), h("dt", {}, "Subdomain policy"), h("dd", {}, e.sp ?? "missing"), h("dt", {}, "Applies to"), h("dd", {}, `${e.pct}% of failing mail`), h("dt", {}, "Alignment"), h("dd", {}, `DKIM ${e.adkim}, SPF ${e.aspf}`)),
    tagTable(r.tags),
  );
}

function dkimView(r) {
  return h(
    "div.panel",
    {},
    h("h2", {}, "DKIM key"),
    h("dl.kv", {}, h("dt", {}, "Key type"), h("dd", {}, r.keyType), h("dt", {}, "Key size"), h("dd", {}, r.keyBits ? `${r.keyBits} bits` : r.keyType === "ed25519" ? "256 bits (Ed25519)" : "unknown")),
    tagTable(r.tags),
  );
}

const NAMES = { spf: "SPF record", dmarc: "DMARC record", dkim: "DKIM key record" };

function render() {
  const raw = $("#input").value;
  if (!raw.trim()) {
    $("#results").replaceChildren(empty("Paste an SPF, DMARC or DKIM TXT record above, or load a sample."));
    return;
  }
  const r = checkRecord(raw);
  if (!r) {
    $("#results").replaceChildren(errorBox("Not recognised. SPF records start with v=spf1, DMARC with v=DMARC1 and DKIM with v=DKIM1 (or k=/p= tags)."));
    return;
  }
  const view = r.type === "spf" ? spfView(r) : r.type === "dmarc" ? dmarcView(r) : dkimView(r);
  const problems = r.findings.filter((f) => f.severity !== "info");
  const worst = ["high", "medium", "low"].find((s) => problems.some((f) => f.severity === s));
  const ticket = () => ({
    summary: `${NAMES[r.type]}: ${worst ? `${problems.length} issue${problems.length === 1 ? "" : "s"} (worst: ${worst})` : "no issues found"}`,
    findings: problems,
    notes: `Record: ${r.record}`,
  });
  $("#results").replaceChildren(
    h("div.panel", {}, h("div.toolbar.top", {}, h("h2", {}, `${NAMES[r.type]}: checks`), h("span.spacer"), ticketButton(ticket)), h("pre.big-output.scroll", {}, r.record), findingsList(r.findings)),
    view,
  );
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = SAMPLES[b.dataset.sample];
    render();
  }),
);
live([$("#input")], render);
