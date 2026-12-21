// Build the static site into dist/: one page per tool from src/template.html, plus home, privacy, 404 and sitemap.
// Usage: node build.mjs

import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { CATEGORIES, TOOLS, categoryOf } from "./assets/js/tools.js";

export const SITE_URL = "https://najidrasheed.github.io/sockit/";
const OUT = "dist";
const template = readFileSync("src/template.html", "utf8");

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function page({ path, title, description, body, script = "", bodyClass = "" }) {
  const depth = path ? path.split("/").filter(Boolean).length : 0;
  const root = depth ? "../".repeat(depth) : "./";
  const html = template
    .replaceAll("{{title}}", esc(title))
    .replaceAll("{{description}}", esc(description))
    .replaceAll("{{canonical}}", SITE_URL + path)
    .replaceAll("{{script}}", script ? `<script type="module" src="${root}${script}"></script>` : "")
    .replaceAll("{{root}}", root)
    .replaceAll("{{bodyClass}}", bodyClass)
    .replace("{{body}}", () => body.replaceAll("{{root}}", root));
  const dir = `${OUT}/${path}`;
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}index.html`.replace(/\/\//g, "/"), html);
}

const caseId = (tool) => `SK-${String(TOOLS.indexOf(tool) + 1).padStart(2, "0")}`;
const division = (cat) => "ABCDEFGH"[CATEGORIES.indexOf(cat)];

function card(tool, root = "{{root}}") {
  const cat = categoryOf(tool);
  return `<a class="card c-${cat.color}" href="${root}tools/${tool.slug}/">
      <span class="case">${caseId(tool)} · DIV ${division(cat)}</span>
      <span class="tri" aria-hidden="true"></span>
      <h3>${esc(tool.name)}</h3>
      <p>${esc(tool.description)}</p>
      <span class="open" aria-hidden="true">Open file →</span>
    </a>`;
}
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT);
cpSync("assets", `${OUT}/assets`, { recursive: true });

// ---- home
const featured = TOOLS.filter((t) => t.featured);
const sections = CATEGORIES.map((c) => {
  const tools = TOOLS.filter((t) => t.category === c.id);
  return `<section class="section c-${c.color}" aria-labelledby="cat-${c.id}">
    <div class="section-head"><h2 id="cat-${c.id}"><span class="tri" aria-hidden="true"></span><span class="div-code">DIV ${division(c)}</span>${esc(c.name)}</h2><p>${esc(c.blurb)}</p></div>
    <div class="grid">${tools.map((t) => card(t)).join("")}</div>
  </section>`;
}).join("\n");
page({
  path: "",
  title: "SOCkit: free browser tools for SOC analysts",
  description: `${TOOLS.length} free tools for alert triage: IOC extraction, PowerShell decoding, email header analysis, Windows event lookup and more. Everything runs in your browser; nothing is uploaded.`,
  body: `<div class="wrap">
  <section class="hero">
    <div class="hero-text">
      <p class="kicker">Field kit for SOC analysts</p>
      <h1>Triage the alert.<br><span class="hl">Keep the evidence local.</span></h1>
      <p class="lede">Extract indicators, decode payloads, read email headers, inspect files and look up event codes. Every tool runs entirely in your browser, so logs, emails and payloads never leave your machine.</p>
      <ul class="specs">
        <li class="c-coral"><b>${TOOLS.length}</b> tools</li>
        <li class="c-mint"><b>0</b> uploads (CSP-enforced)</li>
        <li class="c-lavender">no account</li>
        <li class="c-sky">no tracking</li>
      </ul>
    </div>
    <div class="hero-art">
    <svg class="eye-art" viewBox="0 0 200 180" aria-hidden="true">
      <path d="M100 8 192 172H8Z" fill="none" stroke="#ff7a59" stroke-width="7" stroke-linejoin="round"/>
      <path d="M100 40.8 164.4 155.6H35.6Z" fill="none" stroke="#9b7bff" stroke-width="7" stroke-linejoin="round"/>
      <path d="M100 71.4 138.6 140.3H61.4Z" fill="#fff" stroke="#4b9bff" stroke-width="7" stroke-linejoin="round"/>
      <path d="M78 118Q100 98 122 118 100 138 78 118Z" fill="#1d2b4f"/>
      <circle cx="100" cy="118" r="9" fill="#ffd23f"/><circle cx="100" cy="118" r="4" fill="#1d2b4f"/>
      <path d="M84 150h32" stroke="#2fd3a0" stroke-width="6" stroke-linecap="round"/>
    </svg>
      <span class="stamp">Local only</span>
    </div>
  </section>
  <nav class="index" aria-label="Divisions">
    ${CATEGORIES.map((c) => `<a class="c-${c.color}" href="#cat-${c.id}"><span class="div-code">DIV ${division(c)}</span>${esc(c.name)}<span class="n">${TOOLS.filter((t) => t.category === c.id).length}</span></a>`).join("")}
  </nav>
  <section class="section c-lemon" aria-labelledby="featured">
    <div class="section-head"><h2 id="featured"><span class="tri" aria-hidden="true"></span><span class="div-code">P1</span>Priority queue</h2><p>Open these first when a new alert lands.</p></div>
    <div class="grid">${featured.map((t) => card(t)).join("")}</div>
  </section>
  <div id="tools">${sections}</div>
</div>`,
});

// ---- tool pages
for (const tool of TOOLS) {
  const srcFile = `src/tools/${tool.slug}.html`;
  if (!existsSync(srcFile)) throw new Error(`missing ${srcFile}`);
  const category = CATEGORIES.find((c) => c.id === tool.category);
  const related = TOOLS.filter((t) => t.category === tool.category && t.slug !== tool.slug)
    .concat(TOOLS.filter((t) => t.featured && t.category !== tool.category && t.slug !== tool.slug))
    .slice(0, 3);
  page({
    path: `tools/${tool.slug}/`,
    title: `${tool.name}: free, runs in your browser | SOCkit`,
    description: tool.description,
    script: `assets/js/pages/${tool.slug}.js`,
    bodyClass: `c-${category.color}`,
    body: `<div class="wrap">
  <nav class="crumbs" aria-label="Breadcrumb"><a href="{{root}}">SOCkit</a> / <a href="{{root}}#cat-${category.id}">${esc(category.name)}</a></nav>
  <div class="tool-head">
    <p class="file-meta">CASE ${caseId(tool)} <span>/</span> DIV ${division(category)} · ${esc(category.name)}</p>
    <h1>${esc(tool.name)}</h1>
    <p class="lede">${esc(tool.description)}</p>
    <span class="stamp">Local only · nothing uploaded</span>
  </div>
  ${readFileSync(srcFile, "utf8")}
  <section class="section" aria-labelledby="related-h">
    <div class="section-head"><h2 id="related-h"><span class="tri" aria-hidden="true"></span>Related files</h2></div>
    <div class="grid">${related.map((t) => card(t)).join("")}</div>
  </section>
</div>`,
  });
}

// ---- privacy and 404
page({
  path: "privacy/",
  title: "Privacy | SOCkit",
  description: "SOCkit processes everything in your browser. No uploads, no cookies, no analytics.",
  body: readFileSync("src/privacy.html", "utf8"),
});
page({ path: "404/", title: "Not found | SOCkit", description: "Page not found.", body: `<div class="wrap"><section class="hero"><h1>Page not found</h1><p class="lede">That page does not exist. <a href="{{root}}">Browse all tools</a>.</p></section></div>` });
// GitHub Pages serves /404.html for unknown paths; links in it must be absolute.
writeFileSync(`${OUT}/404.html`, readFileSync(`${OUT}/404/index.html`, "utf8").replaceAll('="../', `="${SITE_URL}`));

writeFileSync(
  `${OUT}/sitemap.xml`,
  `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    ["", "privacy/", ...TOOLS.map((t) => `tools/${t.slug}/`)].map((p) => `  <url><loc>${SITE_URL}${p}</loc></url>`).join("\n") +
    "\n</urlset>\n",
);
writeFileSync(`${OUT}/robots.txt`, `User-agent: *\nAllow: /\nSitemap: ${SITE_URL}sitemap.xml\n`);
writeFileSync(`${OUT}/.nojekyll`, "");
console.log(`Built ${TOOLS.length} tool pages into ${OUT}/`);
