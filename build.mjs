// Build the static site into dist/: one page per tool from src/template.html, plus home, privacy, 404 and sitemap.
// Usage: node build.mjs

import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { CATEGORIES, INTENTS, TOOLS, categoryOf } from "./assets/js/tools.js";
import { icon } from "./src/icons.mjs";
import { homeBody } from "./src/pages/home.mjs";
import { toolBody } from "./src/pages/tool.mjs";

export const SITE_URL = "https://najidrasheed.github.io/sockit/";
const OUT = process.env.SOCKIT_OUT || "dist";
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

// Everything the page modules in src/pages/ need to build their markup.
const ctx = { TOOLS, CATEGORIES, INTENTS, categoryOf, icon, esc, card, caseId, division, RADAR };

// ---- home

page({
  path: "",
  script: "assets/js/pages/home.js",
  title: "SOCkit: free browser tools for SOC analysts",
  description: `${TOOLS.length} free tools for alert triage: IOC extraction, PowerShell decoding, email header analysis, Windows event lookup and more. Everything runs in your browser; nothing is uploaded.`,
  body: homeBody(ctx),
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
    body: toolBody(ctx, { tool, category, related, content: readFileSync(srcFile, "utf8") }),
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
