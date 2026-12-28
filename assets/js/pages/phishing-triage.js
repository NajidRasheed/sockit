import { MAX_EML } from "../lib/eml.js";
import { sampleEmails, ticketData, triageEmail, BANDS } from "../lib/phishtriage.js";
import { formatTicket } from "../lib/ticket.js";
import { defangIndicator } from "../lib/ioc.js";
import { $, caseButton, copyButton, download, empty, errorBox, findingsList, h, iocActions, live, pill, sendToMenu, ticketButton } from "../ui.js";

const root = document.body.dataset.root ?? "./";
const SAMPLES = Object.fromEntries(sampleEmails().map((s) => [s.id, s]));
const MAX_ROWS = 300;
const PREVIEW_CHARS = 20_000;
const SECTION = { auth: "Authentication", sender: "Sender", links: "Links", attachments: "Attachments", body: "Body" };
const IOC_LABELS = { url: "URLs", domain: "Domains", ipv4: "IPv4 addresses", ipv6: "IPv6 addresses", email: "Email addresses", sha256: "SHA-256", sha1: "SHA-1", md5: "MD5" };

const fmtSize = (n) => (n < 1024 ? `${n.toLocaleString()} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
const safeName = (name, i) => `${(name || `attachment-${i + 1}`).replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\\/:*?"<>|]+/g, "_").slice(0, 150)}.bin`;
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const authPill = (v) => {
  const x = String(v || "").toLowerCase();
  if (x === "pass") return pill("ok", "pass");
  if (["fail", "hardfail", "permerror"].includes(x)) return pill("high", x);
  if (["softfail", "temperror", "neutral", "none"].includes(x)) return pill("medium", x);
  return pill("neutral", "not recorded");
};
const sectionPanel = (title, ...children) => h("details.panel", { open: true }, h("summary", {}, title), ...children);
const reasonsFor = (r, section) => r.reasons.filter((x) => x.section === section);
const reasonFindings = (list) => list.map((x) => ({ severity: x.severity, title: `${x.title} (+${x.points})`, detail: x.evidence.slice(0, 4).join(" · ") + (x.evidence.length > 4 ? ` (+${x.evidence.length - 4} more)` : ""), attack: x.attack }));
const flatIocs = (r) => Object.entries(r.iocs).flatMap(([type, values]) => values.map((value) => ({ type, value })));

// ---------------------------------------------------------------- panels

function banner(r, label) {
  const sev = r.verdict.severity;
  const top = r.reasons.slice(0, 3).map((x) => x.title);
  const line = r.reasons.length
    ? `${plural(r.reasons.length, "signal")} add up to ${r.rawScore} point${r.rawScore === 1 ? "" : "s"}${r.rawScore > 100 ? " (capped at 100)" : ""}. Strongest: ${top.join("; ")}.`
    : "No scored signals. That is not proof of safety: check the sender and the request with the user.";
  const bar = h("span");
  bar.style.width = `${r.score}%`;
  return h(
    "div.panel.score-panel",
    {},
    h("div.score-big", {}, h("span", { id: "score" }, String(r.score)), h("span.hint", {}, "score out of 100")),
    h(
      "div",
      {},
      h("h2", {}, pill(sev, r.verdict.label), " ", r.summary.subject ? `“${r.summary.subject}”` : "(no subject)"),
      h("p", {}, line),
      h("div.meter", { title: `Bands: suspicious ${BANDS.suspicious}+, phishing ${BANDS.phishing}+, malicious payload ${BANDS.malicious}+` }, bar),
      h("p.hint", {}, `${label} · ${fmtSize(r.size)} · ${plural(r.links.length, "link")} · ${plural(r.attachments.length, "attachment")}`),
      h(
        "div.toolbar",
        {},
        ticketButton(() => ticketData(r)),
        copyButton(() => formatTicket({ tool: "Phishing Triage Report", ...ticketData(r), defangIocs: false }), "Copy note (live IOCs)"),
        h("button.small.ghost", { type: "button", onclick: () => download("phishing-triage.json", JSON.stringify(r, (k, v) => (k === "bytes" ? undefined : v), 2), "application/json") }, "Download JSON"),
        caseButton(() => [
          { kind: "finding", severity: r.verdict.severity === "ok" ? "info" : r.verdict.severity, title: `${r.verdict.label} (score ${r.score}/100): ${r.summary.subject || "(no subject)"}`, detail: r.reasons.slice(0, 5).map((x) => x.title).join("; ") },
          ...flatIocs(r).filter((i) => !["sha1", "md5"].includes(i.type)).map((i) => ({ kind: "ioc", ...i })),
        ], "+ Case (verdict + IOCs)"),
      ),
    ),
  );
}

function breakdown(r) {
  const rows = r.reasons.map((x) =>
    h(
      "tr",
      {},
      h("td", {}, h("strong", {}, `+${x.points}`)),
      h("td", {}, pill(x.severity), " ", h("strong", {}, x.title), x.attack ? [" ", h("a.attack-tag", { href: `${root}tools/mitre-attack-lookup/#${x.attack}` }, x.attack)] : null),
      h("td", {}, x.evidence.slice(0, 3).map((e) => h("div", {}, e)), x.evidence.length > 3 ? h("div.hint", {}, `+${x.evidence.length - 3} more`) : null),
      h("td", {}, SECTION[x.section] ?? x.section),
    ),
  );
  return sectionPanel(
    `Score breakdown (${r.score}/100)`,
    r.reasons.length
      ? h(
          "div.table-wrap",
          {},
          h(
            "table.data",
            {},
            h("thead", {}, h("tr", {}, h("th", {}, "Points"), h("th", {}, "Signal"), h("th", {}, "Why"), h("th", {}, "Area"))),
            h("tbody", {}, rows, h("tr", {}, h("td", {}, h("strong", {}, String(r.rawScore))), h("td", {}, h("strong", {}, `Total${r.rawScore > 100 ? " (shown as 100)" : ""}`)), h("td", {}, `Verdict: ${r.verdict.label}${r.payload ? " · a dangerous payload signal is present" : ""}`), h("td", {}, ""))),
          ),
        )
      : empty("No signals scored points."),
    r.positives.length ? h("div.stack", {}, h("h3", {}, "Context (no points)"), h("ul", {}, r.positives.map((p) => h("li", {}, p)))) : null,
  );
}

function kvRows(rows) {
  return h("dl.kv", {}, rows.filter(Boolean).flatMap(([k, v, extra]) => [h("dt", {}, k), h("dd", {}, h("span.mono", {}, v), extra ? [" ", extra] : null)]));
}

function senderPanel(r) {
  const s = r.summary;
  const addr = (a) => (a?.address ? `${a.display ? `${a.display} ` : ""}<${a.address}>` : "");
  const hopRows = r.hops.slice(0, MAX_ROWS).map((x, i) =>
    h(
      "tr",
      {},
      h("td", {}, String(i + 1)),
      h("td.mono", {}, x.from || "–"),
      h("td.mono", {}, x.by || "–"),
      h("td.mono", {}, x.ip || "–", x.ip && x.ipKind ? [" ", pill("neutral", x.ipKind)] : null, x.ip && ["public", "documentation"].includes(x.ipKind) ? h("div", {}, iocActions(x.ip, x.ip.includes(":") ? "ipv6" : "ipv4")) : null),
      h("td.mono", {}, x.date ? x.date.replace("T", " ").replace(/\.\d{3}Z$/, "Z") : "–"),
      h("td", {}, x.delaySeconds == null ? "" : `${x.delaySeconds}s`),
    ),
  );
  const headerFindings = r.headerFindings.filter((f) => f.severity !== "info" && !/^(SPF|DKIM|DMARC)\b|^No (SPF|DKIM|DMARC)/.test(f.title));
  return sectionPanel(
    "Sender & authentication",
    h("div.toolbar.top", {}, h("span", {}, "SPF "), authPill(r.auth.spf), h("span", {}, " DKIM "), authPill(r.auth.dkim), h("span", {}, " DMARC "), authPill(r.auth.dmarc)),
    kvRows([
      s.from?.address ? ["From", addr(s.from), iocActions(s.from.address, "email")] : ["From", "(missing)"],
      s.replyTo ? ["Reply-To", addr(s.replyTo), iocActions(s.replyTo.address, "email")] : null,
      s.returnPath ? ["Return-Path", s.returnPath.address] : null,
      s.to ? ["To", s.to] : null,
      s.subject ? ["Subject", s.subject, copyButton(s.subject)] : null,
      s.date ? ["Date", s.date] : null,
      s.messageId ? ["Message-ID", s.messageId, copyButton(s.messageId)] : null,
      s.originIp ? ["First external hop", s.originIp, iocActions(s.originIp, s.originIp.includes(":") ? "ipv6" : "ipv4")] : null,
      s.xOriginatingIp ? ["X-Originating-IP", s.xOriginatingIp] : null,
      s.xMailer ? ["Mailer", s.xMailer] : null,
    ]),
    reasonsFor(r, "auth").length || reasonsFor(r, "sender").length ? h("h3", {}, "Scored signals") : null,
    reasonsFor(r, "auth").length || reasonsFor(r, "sender").length ? findingsList(reasonFindings([...reasonsFor(r, "auth"), ...reasonsFor(r, "sender")])) : null,
    headerFindings.length ? h("details", {}, h("summary", {}, `Other header notes (${headerFindings.length})`), findingsList(headerFindings, { case: false })) : null,
    h("h3", {}, `Delivery path (${r.hops.length} hop${r.hops.length === 1 ? "" : "s"}, oldest first)`),
    r.hops.length
      ? h("div.table-wrap", {}, h("table.data", {}, h("thead", {}, h("tr", {}, h("th", {}, "#"), h("th", {}, "From"), h("th", {}, "By"), h("th", {}, "IP"), h("th", {}, "Time"), h("th", {}, "Delay"))), h("tbody", {}, hopRows)))
      : empty("No Received headers."),
    h("p.hint", {}, "Received headers below your own mail servers can be forged by the sender; trust the hops your servers added."),
  );
}

function linksPanel(r) {
  const rows = r.links.slice(0, MAX_ROWS).map((l, i) =>
    h(
      "tr",
      {},
      h("td", {}, String(i + 1)),
      h("td", {}, l.text ? h("span.mono", {}, l.text) : h("span.hint", {}, l.source === "text body" ? "(plain-text URL)" : "(no text)"), h("div.hint", {}, l.source)),
      h(
        "td.mono",
        {},
        defangIndicator(l.final),
        l.hostUnicode && l.hostUnicode !== l.host ? h("div.hint", {}, `shows as ${l.hostUnicode}`) : null,
        l.wrappedBy.length ? h("div.hint", {}, `unwrapped from ${l.wrappedBy.join(" → ")}`) : null,
        /^https?:/i.test(l.final) ? h("div", {}, iocActions(l.final, "url")) : null,
      ),
      h("td", {}, l.traits.length ? l.traits.map((t) => h("div", {}, pill(t.severity), " ", t.label, t.detail ? h("div.hint", {}, t.detail) : null)) : pill("ok", "no flags")),
    ),
  );
  return sectionPanel(
    `Links (${r.links.length})`,
    reasonsFor(r, "links").length ? findingsList(reasonFindings(reasonsFor(r, "links"))) : null,
    r.links.length
      ? h("div.table-wrap", {}, h("table.data", {}, h("thead", {}, h("tr", {}, h("th", {}, "#"), h("th", {}, "Shown text"), h("th", {}, "Real destination (defanged)"), h("th", {}, "Flags"))), h("tbody", {}, rows)))
      : empty("No web links in the message."),
    r.links.length > MAX_ROWS ? h("p.hint", {}, `Showing the first ${MAX_ROWS} links.`) : null,
  );
}

function attachmentsPanel(r) {
  return sectionPanel(
    `Attachments (${r.attachments.length})`,
    reasonsFor(r, "attachments").length ? findingsList(reasonFindings(reasonsFor(r, "attachments"))) : null,
    r.attachments.length
      ? r.attachments.map((a, i) =>
          h(
            "div.panel",
            {},
            h(
              "div.toolbar.top",
              {},
              h("h3", {}, `${i + 1}. ${a.name || "(no file name)"}`),
              a.flags.length ? pill(a.flags.some((f) => f.severity === "high") ? "high" : a.flags.some((f) => f.severity === "medium") ? "medium" : "low", "flagged") : pill("ok", "no flags"),
              h("span.spacer"),
              a.bytes?.length ? h("button.small", { type: "button", title: "Saved with a .bin extension so it cannot be opened by an accidental double-click", onclick: () => download(safeName(a.name, i), a.bytes, "application/octet-stream") }, "Save as .bin") : null,
            ),
            kvRows([
              ["Declared type", a.declaredType],
              ["Detected type", a.detectedType],
              ["Size", fmtSize(a.size)],
              a.sha256 ? ["SHA-256", a.sha256, h("span", {}, copyButton(a.sha256), " ", iocActions(a.sha256, "sha256"))] : null,
              a.md5 ? ["MD5", a.md5, copyButton(a.md5)] : null,
              a.html ? ["HTML content", `${a.html.forms} form(s)${a.html.credentialForm ? " incl. a password form" : ""}, ${a.html.links} link(s)${a.html.title ? `, title "${a.html.title}"` : ""}`] : null,
            ]),
            a.flags.length ? findingsList(a.flags.map((f) => ({ severity: f.severity, title: f.message, attack: f.attack })), { case: false }) : null,
            a.zip ? h("details", {}, h("summary", {}, `Inside the ZIP (${a.zip.length})`), h("pre.scroll", {}, a.zip.slice(0, MAX_ROWS).map((e) => `${e.encrypted ? "[encrypted] " : ""}${e.name}  (${e.size.toLocaleString()} bytes)`).join("\n"))) : null,
            a.isEmail ? h("p.hint", {}, "This is an attached email: save it as .bin, rename it to .eml and triage it on its own.") : null,
          ),
        )
      : empty("No attachments."),
    h("p.hint", {}, "For every MIME part and the decoded body text, use the ", h("a", { href: `${root}tools/eml-attachment-extractor/` }, "EML Attachment Extractor"), "."),
  );
}

function bodyPanel(r) {
  const preview = r.bodyText.length > PREVIEW_CHARS ? `${r.bodyText.slice(0, PREVIEW_CHARS)}\n… (${(r.bodyText.length - PREVIEW_CHARS).toLocaleString()} more characters)` : r.bodyText;
  return sectionPanel(
    "Body signals",
    reasonsFor(r, "body").length ? findingsList(reasonFindings(reasonsFor(r, "body"))) : findingsList([{ severity: "info", title: "No pressure, credential, payment, gift-card or MFA language found", detail: "The phrase list is short on purpose; read the message yourself too." }]),
    r.hiddenChars.length
      ? h("details", {}, h("summary", {}, `Invisible / look-alike characters (${r.hiddenChars.length}${r.hiddenChars.length >= 50 ? "+" : ""})`), h("ul", {}, r.hiddenChars.map((c) => h("li", {}, h("span.mono", {}, c.code), ` ${c.name} · ${c.category} · line ${c.line}, column ${c.col}`))), h("p.hint", {}, "Clean the text with the ", h("a", { href: `${root}tools/hidden-character-detector/` }, "Hidden Character Detector"), "."))
      : null,
    r.bodyText ? h("details", {}, h("summary", {}, "Body text as the reader sees it (scripts and styles removed)"), h("div.toolbar.top", {}, copyButton(r.bodyText, "Copy text")), h("pre.scroll", {}, preview)) : empty("No readable body text."),
  );
}

function iocPanel(r) {
  const groups = Object.entries(r.iocs).filter(([, v]) => v.length);
  const all = flatIocs(r);
  const allText = all.map((i) => i.value).join("\n");
  return sectionPanel(
    `IOCs (${all.length})`,
    all.length
      ? h(
          "div.toolbar.top",
          {},
          copyButton(allText, "Copy all"),
          copyButton(() => all.map((i) => defangIndicator(i.value)).join("\n"), "Copy defanged"),
          caseButton(() => all.filter((i) => !["sha1", "md5"].includes(i.type)).map((i) => ({ kind: "ioc", ...i })), "+ Case (all)"),
          sendToMenu(allText, "text", "Send all to"),
        )
      : null,
    groups.length
      ? groups.map(([type, values]) =>
          h("div.ioc-group", {}, h("h3", {}, IOC_LABELS[type] ?? type, h("span.count", {}, ` ${values.length}`)), h("ul.ioc-list", {}, values.slice(0, MAX_ROWS).map((v) => h("li", {}, h("span", {}, v), iocActions(v, type))))),
        )
      : empty("No external indicators."),
    r.ownDomainLeftOut ? h("p.hint", {}, `Indicators on your own domain (${r.ownDomainLeftOut}) are left out so they are not blocked by mistake.`) : null,
  );
}

function actionsPanel(r) {
  return sectionPanel(
    "Recommended actions",
    h("ol", {}, r.actions.map((a) => h("li", {}, h("strong", {}, a.step), h("div.hint", {}, a.detail)))),
    r.queries.map((q) =>
      h(
        "div.stack",
        {},
        h("div.toolbar.top", {}, h("h3", {}, q.title), h("span.spacer"), copyButton(q.query)),
        h("pre.scroll", {}, q.query),
        q.notes ? h("p.hint", {}, q.notes) : null,
      ),
    ),
    h("p.hint", {}, "More platforms (Splunk, Elastic) for these IOCs: ", h("a", { href: `${root}tools/hunt-query-generator/` }, "Hunt Query Generator"), " (use “Send all to” in the IOC section)."),
  );
}

// ---------------------------------------------------------------- run

let runId = 0;
let currentLabel = "";

async function show(input, label) {
  const id = ++runId;
  const r = await triageEmail(input);
  if (id !== runId) return;
  const warn = [...r.warnings];
  if (r.incomplete) warn.unshift("No email headers found: the verdict below uses the body only. Paste the full source (headers, blank line, body).");
  $("#results").replaceChildren(
    ...[
      warn.length ? errorBox(warn.join(" · ")) : null,
      banner(r, label),
      breakdown(r),
      senderPanel(r),
      linksPanel(r),
      attachmentsPanel(r),
      bodyPanel(r),
      iocPanel(r),
      actionsPanel(r),
    ].filter(Boolean),
  );
}

function fail(err) {
  $("#results").replaceChildren(errorBox(`Could not read the message: ${err.message}`));
}

async function readFile(file) {
  if (!file) return;
  if (file.size > MAX_EML) {
    $("#results").replaceChildren(errorBox(`Files over ${MAX_EML / 1048576} MB are too large for this tool.`));
    return;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const ole = bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0;
  if (/\.msg$/i.test(file.name) || ole) {
    $("#results").replaceChildren(errorBox("Outlook .msg files are not supported. In Outlook, drag the message to a folder or use File › Save As and choose .eml, then drop that file here."));
    return;
  }
  $("#input").value = "";
  currentLabel = file.name;
  $("#results").replaceChildren(empty(`Reading ${file.name}…`));
  await show(bytes, file.name);
}

$("#file").addEventListener("change", () => readFile($("#file").files[0]).catch(fail));

const drop = $("#drop");
drop.addEventListener("dragover", (e) => {
  if (![...(e.dataTransfer?.types ?? [])].includes("Files")) return;
  e.preventDefault();
  drop.classList.add("dragging");
});
drop.addEventListener("dragleave", (e) => {
  if (!drop.contains(e.relatedTarget)) drop.classList.remove("dragging");
});
drop.addEventListener("drop", (e) => {
  drop.classList.remove("dragging");
  const file = e.dataTransfer?.files?.[0];
  if (!file) return;
  e.preventDefault();
  $("#file").value = "";
  readFile(file).catch(fail);
});

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    const s = SAMPLES[b.dataset.sample];
    $("#file").value = "";
    $("#input").value = s.eml;
    currentLabel = `Sample: ${s.label}`;
    show(s.eml, currentLabel).catch(fail);
  }),
);

$("#clear").addEventListener("click", () => {
  $("#file").value = "";
  $("#input").value = "";
  currentLabel = "";
  runId++;
  $("#results").replaceChildren(empty("Drop an .eml file, paste a raw message, or load a sample."));
});

live(
  [$("#input")],
  () => {
    const text = $("#input").value;
    if (!text.trim()) {
      if (!$("#file").files.length) $("#results").replaceChildren(empty("Drop an .eml file, paste a raw message, or load a sample."));
      return;
    }
    $("#file").value = "";
    show(text, currentLabel.startsWith("Sample") ? currentLabel : "Pasted message").catch(fail);
  },
  300,
);
$("#input").addEventListener("input", () => {
  currentLabel = "";
});
