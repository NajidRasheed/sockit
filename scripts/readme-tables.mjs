// Prints the README's generated tool tables from the registry, so the README can't drift from the site.
// Usage: node scripts/readme-tables.mjs
import { CATEGORIES, INTENTS, TOOLS } from "../assets/js/tools.js";

const SITE = "https://najidrasheed.github.io/sockit/";
const link = (t) => `[${t.name}](${SITE}tools/${t.slug}/)`;
const cell = (s) => s.replace(/\|/g, "\\|");
const out = [];

out.push("<!-- tables:start -->");
out.push("### What are you holding?\n");
out.push("| You have… | Reach for |");
out.push("|---|---|");
for (const i of INTENTS) out.push(`| **${i.label}** | ${TOOLS.filter((t) => t.finds.includes(i.id)).map(link).join(" · ")} |`);

for (const [n, c] of CATEGORIES.entries()) {
  const tools = TOOLS.filter((t) => t.category === c.id);
  out.push(`\n### DIV ${"ABCDE"[n]} · ${c.name} (${tools.length})\n`);
  out.push(`${c.blurb}\n`);
  out.push("| Tool | In → out | What it does |");
  out.push("|---|---|---|");
  for (const t of tools) out.push(`| ${link(t)} | \`${cell(t.job)}\` | ${cell(t.description)} |`);
}
out.push("<!-- tables:end -->");
console.log(out.join("\n"));
