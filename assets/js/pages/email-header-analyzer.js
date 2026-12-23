import { analyzeHeaders } from "../lib/email.js";
import { $, empty, findingsList, h, iocActions, live, pill, ticketButton } from "../ui.js";

const SAMPLE = `Received: from mail.corp.example (mail.corp.example [10.0.0.25])
	by mx01.corp.example with ESMTPS; Mon, 3 Nov 2026 09:00:40 +0000
Received: from sender.bulk-host.example (unknown [203.0.113.66])
	by mail.corp.example with ESMTP id 4f1c; Mon, 3 Nov 2026 09:00:05 +0000
Authentication-Results: mx01.corp.example; spf=fail smtp.mailfrom=bulk-host.example;
 dkim=none; dmarc=fail action=quarantine header.from=acmebank-secure.example
From: "Acme Bank <service@acmebank.example>" <alerts@acmebank-secure.example>
Reply-To: billing@another-domain.example
Return-Path: <bounce@bulk-host.example>
To: j.doe@corp.example
Subject: Your account has been limited
Date: Mon, 3 Nov 2026 09:00:00 +0000
Message-ID: <a81f@bulk-host.example>
X-Mailer: PHPMailer 6.1.4`;

const AUTH_SEVERITY = { pass: "ok", fail: "high", hardfail: "high", permerror: "high", softfail: "medium", neutral: "medium", temperror: "medium", none: "medium", "": "neutral" };

function render() {
  const raw = $("#input").value;
  if (!raw.trim()) {
    $("#results").replaceChildren(empty("Paste headers above to analyse them."));
    return;
  }
  const r = analyzeHeaders(raw);
  const auth = h(
    "div.toolbar.top",
    {},
    Object.entries(r.auth).map(([k, v]) => h("span", {}, h("strong", {}, `${k.toUpperCase()} `), pill(AUTH_SEVERITY[v] ?? "neutral", v || "not found"))),
  );
  const field = (label, value) => (value ? [h("dt", {}, label), h("dd", {}, value)] : []);
  const addr = (a) => (a ? h("span", {}, `${a} `, iocActions(a, "email")) : null);
  const summary = h(
    "dl.kv",
    {},
    field("From", r.from.address ? h("span", {}, r.from.display ? `${r.from.display} <${r.from.address}> ` : `${r.from.address} `, iocActions(r.from.address, "email")) : r.from.display),
    field("Reply-To", addr(r.replyTo?.address)),
    field("Return-Path", addr(r.returnPath?.address)),
    field("To", r.to),
    field("Subject", r.subject),
    field("Date", r.date),
    field("Message-ID", r.messageId),
    field("Mailer", r.xMailer),
    field("Origin IP", r.origin ? h("span", {}, `${r.origin.ip} (first public hop) `, iocActions(r.origin.ip, "ipv4")) : r.xOriginatingIp),
  );
  const hops = r.hops.length
    ? h(
        "ol.hops",
        {},
        r.hops.map((hop) =>
          h(
            "li",
            {},
            h("div", {}, h("strong", {}, hop.from || "unknown"), " → ", hop.by || "unknown", hop.ip ? h("span.mono", {}, `  [${hop.ip}] `) : "", hop.ipKind ? pill(hop.ipKind === "public" ? "medium" : "neutral", hop.ipKind) : ""),
            h("div.meta", {}, [hop.date ? hop.date.toISOString().replace("T", " ").replace(".000Z", " UTC") : "no date", hop.delaySeconds != null ? ` · +${hop.delaySeconds}s` : ""].join("")),
          ),
        ),
      )
    : empty("No Received headers found.");

  $("#results").replaceChildren(
    h("div.panel", {}, h("div.toolbar.top", {}, h("h2", {}, "Findings"), h("span.spacer"), ticketButton(() => ticket(r))), auth, findingsList(r.findings)),
    h("div.cols", {}, h("div.panel", {}, h("h2", {}, "Message"), summary), h("div.panel", {}, h("h2", {}, `Delivery path (${r.hops.length} hops, oldest first)`), hops)),
  );
}

function ticket(r) {
  const n = (sev) => r.findings.filter((f) => f.severity === sev).length;
  const authLine = Object.entries(r.auth).map(([k, v]) => `${k.toUpperCase()}=${v || "none"}`).join(" ");
  const verdict = n("high") ? "Likely spoofed / phishing" : n("medium") ? "Suspicious" : "No strong phishing signals";
  const iocs = [
    r.from.address && { type: "email", value: r.from.address },
    r.replyTo?.address && { type: "email", value: r.replyTo.address },
    r.returnPath?.address && { type: "email", value: r.returnPath.address },
    r.origin && { type: "ipv4", value: r.origin.ip },
  ].filter(Boolean);
  return {
    summary: `${verdict}: "${r.subject || "(no subject)"}" from ${r.from.address || "unknown sender"} (${authLine})`,
    findings: r.findings.filter((f) => f.severity !== "info"),
    iocs,
  };
}

$("#sample").addEventListener("click", () => { $("#input").value = SAMPLE; render(); });
$("#clear").addEventListener("click", () => { $("#input").value = ""; render(); });
live([$("#input")], render, 200);
