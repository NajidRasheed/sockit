import { test } from "node:test";
import assert from "node:assert/strict";
import { routesFor, ROUTE_TYPES } from "../assets/js/lib/routes.js";
import { formatTicket, formatCase } from "../assets/js/lib/ticket.js";
import { TOOLS } from "../assets/js/tools.js";

const when = new Date("2026-12-23T08:00:00.123Z");

test("every route points at a real tool", () => {
  const slugs = new Set(TOOLS.map((t) => t.slug));
  for (const type of ROUTE_TYPES) for (const r of routesFor(type)) assert.ok(slugs.has(r.slug), `${type} -> ${r.slug}`);
});

test("routes skip the page you are on and unknown types give none", () => {
  assert.ok(routesFor("ipv4").some((r) => r.slug === "hunt-query-generator"));
  assert.ok(!routesFor("ipv4", "hunt-query-generator").some((r) => r.slug === "hunt-query-generator"));
  assert.deepEqual(routesFor("nonsense"), []);
});

test("ticket sorts findings by severity and lists ATT&CK ids once", () => {
  const t = formatTicket({
    tool: "PowerShell Decoder",
    summary: "Encoded download cradle",
    findings: [
      { severity: "low", title: "Hidden window", attack: "T1564.003" },
      { severity: "high", title: "Download cradle", detail: "IEX (New-Object Net.WebClient)", attack: "T1105" },
      { severity: "high", title: "Second cradle", attack: "T1105" },
    ],
    when,
  });
  assert.match(t, /^\[SOCkit\] PowerShell Decoder\nGenerated: 2026-12-23T08:00:00Z\n/);
  assert.ok(t.indexOf("Download cradle") < t.indexOf("Hidden window"));
  assert.match(t, /- \[HIGH\] Download cradle \[ATT&CK T1105\]\n {4}IEX/);
  assert.match(t, /ATT&CK: T1105, T1564\.003\n/);
});

test("ticket defangs network indicators, leaves hashes, and de-duplicates", () => {
  const t = formatTicket({
    tool: "IOC Extractor",
    iocs: [
      { type: "url", value: "https://login.acmebank.example/a" },
      { type: "ipv4", value: "203.0.113.66" },
      { type: "ipv4", value: "203.0.113.66" },
      { type: "email", value: "billing@acmebank-support.example" },
      { type: "sha256", value: "a".repeat(64) },
    ],
    when,
  });
  assert.match(t, /- url: hxxps:\/\/login\[\.\]acmebank\[\.\]example\/a/);
  assert.equal(t.match(/203\[\.\]0\[\.\]113\[\.\]66/g).length, 1);
  assert.match(t, /billing\[@\]acmebank-support\[\.\]example/);
  assert.match(t, new RegExp(`sha256: ${"a".repeat(64)}`));
});

test("ticket can keep indicators live and omits empty sections", () => {
  const t = formatTicket({ tool: "X", iocs: [{ type: "domain", value: "a.example" }], defangIocs: false, when });
  assert.match(t, /Indicators:\n- domain: a\.example/);
  assert.doesNotMatch(t, /Findings|Summary|Notes|ATT&CK/);
});

test("case merges items from several tools", () => {
  const t = formatCase(
    [
      { kind: "ioc", type: "ipv4", value: "198.51.100.7", tool: "IOC Extractor" },
      { kind: "finding", severity: "medium", title: "Reply-To mismatch", tool: "Email Header Analyzer", attack: "T1566.002" },
      { kind: "note", text: "User reported at 09:10", tool: "Incident Note Builder" },
    ],
    when,
  );
  assert.match(t, /Case notes \(IOC Extractor, Email Header Analyzer, Incident Note Builder\)/);
  assert.match(t, /\[MEDIUM\] Reply-To mismatch \(Email Header Analyzer\) \[ATT&CK T1566\.002\]/);
  assert.match(t, /198\[\.\]51\[\.\]100\[\.\]7/);
  assert.match(t, /Notes:\n- User reported at 09:10 \(Incident Note Builder\)/);
});
