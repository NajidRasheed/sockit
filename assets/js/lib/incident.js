// Incident note builder: turns form fields into a consistent ticket note (plain text or Markdown).

import { defangIndicator, defangText, extractIocs } from "./ioc.js";

export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];
export const STATUSES = ["New", "Investigating", "Contained", "Resolved", "False positive"];

const IOC_LABELS = { url: "URLs", domain: "Domains", ipv4: "IPv4 addresses", ipv6: "IPv6 addresses", email: "Email addresses", sha256: "SHA-256", sha1: "SHA-1", md5: "MD5", cve: "CVEs" };
const DEFANGABLE = new Set(["url", "domain", "ipv4", "email"]);

/** "2026-11-03T09:00" (datetime-local, read as UTC) -> "2026-11-03T09:00:00Z". Other text is returned trimmed. */
export function toUtcIso(value) {
  const v = String(value ?? "").trim();
  const m = v.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::(\d{2}))?/);
  return m ? `${m[1]}T${m[2]}:${m[3] ?? "00"}Z` : v;
}

/** Group defanged IOCs found in free text: [{ type, label, values }]. Domains already inside URLs or emails are dropped. */
export function evidenceIocs(text) {
  const r = extractIocs(text ?? "");
  const hosts = new Set([
    ...r.url.map((u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } }),
    ...r.email.map((e) => e.split("@")[1].toLowerCase()),
  ]);
  r.domain = r.domain.filter((d) => !hosts.has(d));
  return Object.entries(r)
    .filter(([, list]) => list.length)
    .map(([type, list]) => ({ type, label: IOC_LABELS[type], values: list.map((v) => (DEFANGABLE.has(type) ? defangIndicator(v) : v)) }));
}

const clean = (v) => String(v ?? "").replace(/\r\n?/g, "\n").trim();

/**
 * Build the note. fields: { title, severity, status, source, firstSeen, lastSeen, hosts, users, summary,
 * evidence, actions, recommendations, analyst }. format: "text" | "markdown". Empty fields are omitted.
 */
export function buildNote(fields = {}, format = "text") {
  const f = Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, clean(v)]));
  const md = format === "markdown";
  const facts = [
    ["Severity", f.severity],
    ["Status", f.status],
    ["Detection source", f.source],
    ["First seen (UTC)", f.firstSeen && toUtcIso(f.firstSeen)],
    ["Last seen (UTC)", f.lastSeen && toUtcIso(f.lastSeen)],
    ["Affected hosts", f.hosts],
    ["Affected users", f.users],
    ["Analyst", f.analyst],
  ].filter(([, v]) => v);

  const iocs = evidenceIocs(f.evidence);
  const out = [];
  const title = f.title || "Incident note";
  if (md) out.push(`# ${title}`, "");
  else out.push(title.toUpperCase(), "=".repeat(Math.min(title.length, 72)), "");

  if (facts.length) {
    const width = Math.max(...facts.map(([k]) => k.length));
    for (const [k, v] of facts) {
      const val = v.replace(/\n+/g, ", ");
      out.push(md ? `- **${k}:** ${val}` : `${(k + ":").padEnd(width + 1)} ${val}`);
    }
    out.push("");
  }

  const section = (name, body) => {
    if (!body) return;
    out.push(md ? `## ${name}` : `${name.toUpperCase()}\n${"-".repeat(name.length)}`, body, "");
  };
  section("Summary", f.summary);
  section("Evidence", f.evidence && defangText(f.evidence));
  if (iocs.length) {
    const lines = [];
    for (const g of iocs) {
      lines.push(md ? `**${g.label}**` : `${g.label}:`);
      for (const v of g.values) lines.push(md ? `- \`${v}\`` : `  - ${v}`);
      if (md) lines.push("");
    }
    if (md) lines.pop();
    section("Indicators (defanged)", lines.join("\n"));
  }
  section("Actions taken", f.actions);
  section("Recommendations / next steps", f.recommendations);
  while (out.length && out[out.length - 1] === "") out.pop();
  return out.join("\n") + "\n";
}
