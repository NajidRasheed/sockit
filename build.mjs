// Build the static site into dist/: one page per tool from src/template.html, plus home, privacy, 404 and sitemap.
// Usage: node build.mjs

import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { CATEGORIES, INTENTS, TOOLS, categoryOf } from "./assets/js/tools.js";
import { icon } from "./src/icons.mjs";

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
    .replace("{{drawer}}", () => DRAWER.replace(`href="{{root}}${path}"`, `href="{{root}}${path}" aria-current="page"`))
    .replaceAll("{{root}}", root)
    .replaceAll("{{bodyClass}}", bodyClass)
    .replace("{{body}}", () => body.replaceAll("{{root}}", root));
  const dir = `${OUT}/${path}`;
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}index.html`.replace(/\/\//g, "/"), html);
}

// Case numbers run through the divisions in display order: SK-01 is the first tool of DIV A.
const ORDERED = CATEGORIES.flatMap((c) => TOOLS.filter((t) => t.category === c.id));
const caseId = (tool) => `SK-${String(ORDERED.indexOf(tool) + 1).padStart(2, "0")}`;
const division = (cat) => "ABCDEFGH"[CATEGORIES.indexOf(cat)];

// Slide-out side index listing every tool; links keep {{root}} so page() can resolve them.
const DRAWER = `<button class="side-tab" type="button" data-drawer-open aria-controls="drawer" aria-expanded="false"><span>▲ All tools</span></button>
<div class="drawer-backdrop" data-drawer-close hidden></div>
<aside class="drawer" id="drawer" aria-label="All tools" inert>
  <div class="drawer-head"><strong>Field index</strong><span>${TOOLS.length} tools</span><button type="button" class="small ghost" data-drawer-close aria-label="Close the tools panel">✕</button></div>
  <label class="visually-hidden" for="drawer-filter">Filter tools</label>
  <input id="drawer-filter" type="search" placeholder="Filter tools…" autocomplete="off">
  ${CATEGORIES.map((c) => `<section class="drawer-div c-${c.color}">
    <h3><span class="tri" aria-hidden="true"></span><span class="div-code">DIV ${division(c)}</span>${esc(c.name)}</h3>
    <ul>${TOOLS.filter((t) => t.category === c.id).map((t) => `<li><a class="mini-card" href="{{root}}tools/${t.slug}/">${icon(t.slug, "ico mini")}<span class="mini-text">${esc(t.name)}<small>${esc(t.job)}</small></span></a></li>`).join("")}</ul>
  </section>`).join("\n  ")}
</aside>`;

function card(tool, root = "{{root}}") {
  const cat = categoryOf(tool);
  return `<a class="card c-${cat.color}" href="${root}tools/${tool.slug}/" data-finds="${tool.finds.join(" ")}">
      <span class="card-band"><span class="card-icon">${icon(tool.slug)}</span>${tool.isNew ? '<span class="new-tag">New</span>' : ""}<span class="case">${caseId(tool)}</span></span>
      <span class="card-body">
        <h3>${esc(tool.name)}</h3>
        <span class="job">${esc(tool.job)}</span>
        <p>${esc(tool.description)}</p>
      </span>
    </a>`;
}
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT);
cpSync("assets", `${OUT}/assets`, { recursive: true });

// Home hero art: a threat radar. A sweep turns every 6 s (SMIL, so no inline styles under the CSP); each blip
// lights up the moment the sweep passes its bearing. The CIA triad sits in the middle as the thing being defended.
const RADAR = (() => {
  const C = 160, PERIOD = 6;
  const BLIPS = [[22, 108, "4625"], [62, 104, "T1110.003"], [112, 130, "DGA"], [158, 98, "4688"], [204, 128, "beacon"], [248, 112, "50074"], [296, 126, "T1566"], [336, 96, "SNI"]];
  const pt = (deg, r) => [C + r * Math.cos((deg * Math.PI) / 180), C + r * Math.sin((deg * Math.PI) / 180)].map((n) => n.toFixed(1));
  const blips = BLIPS.map(([deg, r, label], i) => {
    const [x, y] = pt(deg, r);
    const begin = ((deg / 360) * PERIOD).toFixed(2);
    const out = (x > C) === (r < 120); // near the rim, labels point inwards so they stay on the scope
    const anchor = out ? "start" : "end";
    const lx = (Number(x) + (out ? 9 : -9)).toFixed(1);
    return `<g class="blip b${i % 5}"><circle cx="${x}" cy="${y}" r="4.5" opacity="0.2"><animate attributeName="opacity" values="1;0.2" dur="${PERIOD}s" begin="${begin}s" repeatCount="indefinite"/><animate attributeName="r" values="8;4.5;4.5" keyTimes="0;0.2;1" dur="${PERIOD}s" begin="${begin}s" repeatCount="indefinite"/></circle><text x="${lx}" y="${(Number(y) + 3.5).toFixed(1)}" text-anchor="${anchor}" opacity="0.25">${label}<animate attributeName="opacity" values="0.95;0.25" dur="${PERIOD}s" begin="${begin}s" repeatCount="indefinite"/></text></g>`;
  }).join("");
  const [wx, wy] = pt(-38, 150);
  return `<svg class="radar" viewBox="0 0 320 320" role="img" aria-label="A threat radar sweeping around the CIA triad: confidentiality, integrity and availability">
      <defs><radialGradient id="rg-sweep" cx="160" cy="160" r="150" gradientUnits="userSpaceOnUse"><stop offset="0" class="sweep-a"/><stop offset="1" class="sweep-b"/></radialGradient></defs>
      <circle class="radar-face" cx="160" cy="160" r="150"/>
      <g class="radar-rings"><circle cx="160" cy="160" r="37.5"/><circle cx="160" cy="160" r="75"/><circle cx="160" cy="160" r="112.5"/><path d="M160 10v300M10 160h300M54 54l212 212M266 54 54 266"/></g>
      <g class="radar-sweep"><path d="M160 160L310 160A150 150 0 0 0 ${wx} ${wy}Z" fill="url(#rg-sweep)"/><path class="sweep-edge" d="M160 160H310"/><animateTransform attributeName="transform" type="rotate" from="0 160 160" to="360 160 160" dur="${PERIOD}s" repeatCount="indefinite"/></g>
      ${blips}
      <g class="radar-triad"><path d="M160 104 210 190H110Z"/><text class="triad-core" x="160" y="166" text-anchor="middle">SOC</text>
      <circle class="v-c" cx="160" cy="104" r="15"/><circle class="v-i" cx="110" cy="190" r="15"/><circle class="v-a" cx="210" cy="190" r="15"/>
      <text class="triad-letter" x="160" y="110" text-anchor="middle">C</text><text class="triad-letter" x="110" y="196" text-anchor="middle">I</text><text class="triad-letter" x="210" y="196" text-anchor="middle">A</text></g>
    </svg>`;
})();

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
  script: "assets/js/pages/home.js",
  title: "SOCkit: free browser tools for SOC analysts",
  description: `${TOOLS.length} free tools for alert triage: IOC extraction, PowerShell decoding, email header analysis, Windows event lookup and more. Everything runs in your browser; nothing is uploaded.`,
  body: `<div class="wrap">
  <section class="hero">
    <div class="hero-text">
      <p class="kicker">Field kit for SOC analysts · built on the CIA triad</p>
      <h1>Triage the alert.<br><span class="hl">Keep the evidence local.</span></h1>
      <p class="lede">Extract indicators, decode payloads, read email headers, inspect files and look up event codes. Every tool runs entirely in your browser, so logs, emails and payloads never leave your machine.</p>
      <ul class="specs">
        <li class="c-coral"><b>${TOOLS.length}</b> tools</li>
        <li class="c-mint"><b>0</b> uploads (CSP-enforced)</li>
        <li class="c-lavender">no account</li>
        <li class="c-sky">no tracking</li>
      </ul>
      <div class="hero-actions">
        <a class="btn primary" href="#tools">Browse all ${TOOLS.length} tools ↓</a>
        <button type="button" class="ghost" data-drawer-open>Open the side index</button>
      </div>
    </div>
    <div class="feed" aria-labelledby="feed-h">
      <div class="feed-head"><span class="led" aria-hidden="true"></span><strong id="feed-h">Demo alert queue</strong><span>fictional alerts · click one to open its tool</span></div>
      <ol class="feed-list" id="feed"></ol>
    </div>
    <div class="hero-art">
    ${RADAR}
      <span class="stamp">Local only</span>
    </div>
  </section>
  <nav class="index" aria-label="Divisions">
    ${CATEGORIES.map((c) => `<a class="c-${c.color}" href="#cat-${c.id}"><span class="div-code">DIV ${division(c)}</span>${esc(c.name)}<span class="n">${TOOLS.filter((t) => t.category === c.id).length}</span></a>`).join("")}
  </nav>
  <section class="section recent" id="recent" aria-labelledby="recent-h" hidden>
    <div class="section-head"><h2 id="recent-h"><span class="tri" aria-hidden="true"></span>Recently opened</h2><p>Saved in this browser only. <button type="button" class="small ghost" id="recent-clear">Clear</button></p></div>
    <div class="grid" id="recent-grid"></div>
  </section>
  <div class="start">
  <section class="paste" id="paste" aria-labelledby="paste-h">
    <h2 id="paste-h">Paste anything</h2>
    <p class="hint">An alert, email headers, a log line, a URL, a hash, a command… SOCkit recognises it and suggests the right tool.</p>
    <textarea id="paste-input" class="paste-input" spellcheck="false" autocomplete="off" aria-labelledby="paste-h" aria-describedby="paste-privacy paste-status" placeholder="Paste anything: an alert, email headers, a log line, a URL, a hash, a command…"></textarea>
    <p class="paste-privacy hint" id="paste-privacy"><span aria-hidden="true">🔒</span> Detection runs in your browser; nothing is uploaded. <kbd>Ctrl</kbd>+<kbd>Enter</kbd> opens the top match.</p>
    <p class="paste-status hint" id="paste-status" aria-live="polite"></p>
    <ol class="paste-matches" id="paste-matches" aria-label="Suggested tools" hidden></ol>
  </section>
  <section class="finder" aria-labelledby="finder-h">
    <h2 id="finder-h">What are you holding?</h2>
    <p class="hint">Pick what landed on your desk and SOCkit shows the tools for it.</p>
    <div class="finder-chips" role="group" aria-label="Filter tools by what you have">
      ${INTENTS.map((i) => `<button type="button" class="finder-chip" data-intent="${i.id}" aria-pressed="false">${esc(i.label)}</button>`).join("")}
    </div>
    <p class="finder-status hint" id="finder-status" aria-live="polite"></p>
  </section>
  </div>
  <div class="grid" id="finder-results" hidden>${TOOLS.map((t) => card(t)).join("")}</div>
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
    <span class="head-icon">${icon(tool.slug)}</span>
    <p class="file-meta">CASE ${caseId(tool)} <span>/</span> DIV ${division(category)} · ${esc(category.name)}</p>
    <h1>${esc(tool.name)}</h1>
    <p class="lede">${esc(tool.description)}</p>
    <span class="stamp">Local only · nothing uploaded</span>
  </div>
  ${readFileSync(srcFile, "utf8")}
  <section class="section related" aria-labelledby="related-h">
    <div class="section-head"><h2 id="related-h"><span class="tri" aria-hidden="true"></span>Related files</h2></div>
    <div class="grid">${related.map((t) => card(t)).join("")}</div>
  </section>
</div>`,
  });
}

// ---- about
page({
  path: "about/",
  title: "About SOCkit | free browser tools for SOC analysts",
  description: "Why SOCkit exists, how it keeps your data on your machine, and how its tools map to the CIA triad.",
  body: readFileSync("src/about.html", "utf8").replaceAll("{{toolCount}}", String(TOOLS.length)),
});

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
    ["", "about/", "privacy/", ...TOOLS.map((t) => `tools/${t.slug}/`)].map((p) => `  <url><loc>${SITE_URL}${p}</loc></url>`).join("\n") +
    "\n</urlset>\n",
);
writeFileSync(`${OUT}/robots.txt`, `User-agent: *\nAllow: /\nSitemap: ${SITE_URL}sitemap.xml\n`);
writeFileSync(`${OUT}/.nojekyll`, "");

// ---- installable app + offline cache
writeFileSync(
  `${OUT}/manifest.webmanifest`,
  JSON.stringify(
    {
      name: "SOCkit: browser tools for SOC analysts",
      short_name: "SOCkit",
      description: `${TOOLS.length} alert-triage tools that run entirely in your browser, online or offline.`,
      start_url: "./",
      scope: "./",
      display: "standalone",
      background_color: "#fbfaf6",
      theme_color: "#fbfaf6",
      icons: [
        { src: "assets/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any maskable" },
        { src: "assets/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any maskable" },
        { src: "assets/icon.svg", sizes: "any", type: "image/svg+xml" },
      ],
      shortcuts: TOOLS.filter((t) => t.featured).slice(0, 4).map((t) => ({ name: t.name, url: `tools/${t.slug}/` })),
    },
    null,
    2,
  ),
);
const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(`${dir}/${e.name}`) : [`${dir}/${e.name}`]));
const cached = walk(OUT)
  .map((f) => f.slice(OUT.length + 1))
  .filter((f) => !/^(sw\.js|\.nojekyll|robots\.txt|sitemap\.xml)$/.test(f))
  .sort();
const version = createHash("sha256");
for (const f of cached) version.update(f).update(readFileSync(`${OUT}/${f}`));
writeFileSync(
  `${OUT}/sw.js`,
  readFileSync("src/sw.js", "utf8")
    .replace("{{version}}", version.digest("hex").slice(0, 12))
    .replace("{{files}}", () => JSON.stringify(cached.map((f) => (f === "index.html" ? "./" : f.replace(/index\.html$/, ""))))),
);
console.log(`Built ${TOOLS.length} tool pages into ${OUT}/`);
