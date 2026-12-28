// One plain-text ticket-note format for every tool, so a paste into ServiceNow, Jira or a SIEM case looks the same
// whichever tool produced it. Plain text on purpose: those fields often render Markdown badly or not at all.

export const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const SEV_LABEL = { high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };

export const defang = (v) =>
  String(v)
    .replace(/^http/i, "hxxp")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");

export const DEFANG_TYPES = new Set(["ipv4", "ipv6", "domain", "url", "email"]);

/**
 * formatTicket({ tool, summary?, findings?: [{ severity, title, detail?, attack? }], iocs?: [{ value, type }],
 *                notes?: string, when?: Date, defangIocs = true }) -> string
 */
export function formatTicket({ tool, summary = "", findings = [], iocs = [], notes = "", when = new Date(), defangIocs = true }) {
  const out = [];
  out.push(`[SOCkit] ${tool}`);
  out.push(`Generated: ${when.toISOString().replace(/\.\d{3}Z$/, "Z")}`);
  if (summary) out.push("", `Summary: ${summary}`);

  const sorted = [...findings].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  if (sorted.length) {
    out.push("", "Findings:");
    for (const f of sorted) {
      const tag = f.attack ? ` [ATT&CK ${f.attack}]` : "";
      out.push(`- [${SEV_LABEL[f.severity] ?? String(f.severity).toUpperCase()}] ${f.title ?? f.message}${tag}`);
      if (f.detail) out.push(`    ${String(f.detail).replace(/\s*\n\s*/g, " ")}`);
    }
  }

  const techniques = [...new Set(sorted.map((f) => f.attack).filter(Boolean))];
  if (techniques.length) out.push("", `ATT&CK: ${techniques.join(", ")}`);

  const seen = new Set();
  const uniq = iocs.filter((i) => i?.value && !seen.has(`${i.type}|${i.value}`) && seen.add(`${i.type}|${i.value}`));
  if (uniq.length) {
    out.push("", `Indicators${defangIocs ? " (defanged)" : ""}:`);
    for (const i of uniq) {
      const v = defangIocs && DEFANG_TYPES.has(i.type) ? defang(i.value) : i.value;
      out.push(`- ${i.type}: ${v}`);
    }
  }
  if (notes) out.push("", "Notes:", notes.trim());
  return out.join("\n") + "\n";
}

/** Merge case items [{ kind: "finding"|"ioc"|"note", tool, ... }] into one ticket. */
export function formatCase(items, when = new Date()) {
  const tools = [...new Set(items.map((i) => i.tool).filter(Boolean))];
  return formatTicket({
    tool: `Case notes${tools.length ? ` (${tools.join(", ")})` : ""}`,
    findings: items.filter((i) => i.kind === "finding").map((i) => ({ ...i, title: `${i.title} (${i.tool})` })),
    iocs: items.filter((i) => i.kind === "ioc"),
    notes: items
      .filter((i) => i.kind === "note")
      .map((i) => `- ${i.text}${i.tool ? ` (${i.tool})` : ""}`)
      .join("\n"),
    when,
  });
}
