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

function card(tool, root = "{{root}}") {
  const cat = categoryOf(tool);
  return `<a class="card c-${cat.color}${tool.featured ? " featured" : ""}" href="${root}tools/${tool.slug}/">
      <span class="icon" aria-hidden="true">${esc(tool.icon)}</span>
      <span class="tag">${esc(cat.name.split(" ")[0])}</span>
      <h3>${esc(tool.name)}</h3>
      <p>${esc(tool.description)}</p>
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
    <div class="section-head"><h2 id="cat-${c.id}"><span class="dot" aria-hidden="true"></span>${esc(c.name)}</h2><p>${esc(c.blurb)}</p></div>
    <div class="grid">${tools.map((t) => card(t)).join("")}</div>
  </section>`;
}).join("\n");
page({
  path: "",
  title: "SOCkit: free browser tools for SOC analysts",
  description: `${TOOLS.length} free tools for alert triage: IOC extraction, PowerShell decoding, email header analysis, Windows event lookup and more. Everything runs in your browser; nothing is uploaded.`,
  body: `<div class="wrap">
  <section class="hero">
    <h1>The colourful toolkit for <span class="hl">alert triage</span>.</h1>
    <p class="lede">Extract indicators, decode payloads, read email headers, inspect files and look up event codes. Every tool runs entirely in your browser, so logs, emails and payloads never leave your machine.</p>
    <div class="chips">
      <span class="chip c-coral"><b>${TOOLS.length}</b> free tools</span>
      <span class="chip c-mint"><b>0</b> uploads, enforced by CSP</span>
      <span class="chip c-lavender">No sign-up</span>
      <span class="chip c-sky">No tracking</span>
    </div>
    <div class="blobs" aria-hidden="true"><span>IO</span><span>PS</span><span>EV</span><span>MZ</span></div>
  </section>
  <nav class="cat-nav" aria-label="Categories">
    ${CATEGORIES.map((c) => `<a class="c-${c.color}" href="#cat-${c.id}">${esc(c.name)} <span>${TOOLS.filter((t) => t.category === c.id).length}</span></a>`).join("")}
  </nav>
  <section class="section c-lemon" aria-labelledby="featured">
    <div class="section-head"><h2 id="featured"><span class="dot" aria-hidden="true"></span>Start here</h2><p>The tools analysts reach for first.</p></div>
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
    <span class="icon" aria-hidden="true">${esc(tool.icon)}</span>
    <div>
    <h1>${esc(tool.name)}</h1>
    <p class="lede">${esc(tool.description)}</p>
    <span class="local-badge">Runs locally · nothing is uploaded</span>
    </div>
  </div>
  ${readFileSync(srcFile, "utf8")}
  <section class="section" aria-labelledby="related-h">
    <div class="section-head"><h2 id="related-h"><span class="dot" aria-hidden="true"></span>Related tools</h2></div>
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
