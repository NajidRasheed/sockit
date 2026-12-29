// Tool page markup (one per tool). Called by build.mjs with ctx and { tool, category, related, content },
// where content is the tool's own body fragment from src/tools/<slug>.html.
// Layout: a main column (profile-style top card, then the tool itself) and a sticky right rail of compact cards.

// One compact rail row: small icon, name, one line of detail (the tool's job unless given).
function railRow({ esc, icon, categoryOf }, t, detail = t.job) {
  return `<li><a class="tp-row c-${categoryOf(t).color}" href="{{root}}tools/${t.slug}/"><span class="tp-row-ico">${icon(t.slug, "ico mini")}</span><span class="tp-row-text"><b>${esc(t.name)}</b><small>${esc(detail)}</small></span></a></li>`;
}

const PRACTICE = [
  { slug: "triage-playbooks", pitch: "Step-by-step runbooks that say which tool to open next." },
  { slug: "soc-training-lab", pitch: "Fictional alerts to practise a verdict before a real one lands." },
  { slug: "soc-shift-simulator", pitch: "A timed L1 shift: queue, SLAs, tickets and a scored review." },
];

export function toolBody(ctx, { tool, category, related, content }) {
  const { esc, icon, caseId, division, INTENTS, TOOLS } = ctx;
  const div = division(category);
  const inputs = tool.finds.map((id) => INTENTS.find((i) => i.id === id)).filter(Boolean);
  const inCat = TOOLS.filter((t) => t.category === tool.category);
  const siblings = inCat.filter((t) => t.slug !== tool.slug && !related.includes(t) && !PRACTICE.some((p) => p.slug === t.slug)).slice(0, 6);
  const practice = PRACTICE.filter((p) => p.slug !== tool.slug)
    .map((p) => ({ ...p, t: TOOLS.find((t) => t.slug === p.slug) })).filter((p) => p.t);
  const rows = (list) => `<ul class="tp-rows">${list.map((t) => railRow(ctx, t)).join("")}</ul>`;

  return `<div class="wrap tool-page">
  <nav class="crumbs" aria-label="Breadcrumb"><a href="{{root}}">SOCkit</a> / <a href="{{root}}#cat-${category.id}">${esc(category.name)}</a> / <span aria-current="page">${esc(tool.name)}</span></nav>
  <div class="tp-grid">
    <div class="tp-main">
      <header class="tp-top surface-card">
        <div class="tp-banner" aria-hidden="true"><span class="tp-banner-code">DIV ${div} · ${caseId(tool)}</span></div>
        <div class="tp-top-body">
          <span class="tp-avatar">${icon(tool.slug)}</span>
          <span class="stamp tp-stamp">Local only · nothing uploaded</span>
          <h1>${esc(tool.name)}</h1>
          <p class="tp-headline">${esc(tool.job)}</p>
          <p class="file-meta">CASE ${caseId(tool)} <span>·</span> DIV ${div} <span>·</span> ${esc(category.name)}</p>
          <div class="tp-actions">
            <a class="tp-pill primary" href="#workbench">Start using it ↓</a>
            <button type="button" class="tp-pill" data-case-open>Open case notebook</button>
            <a class="tp-pill" href="{{root}}#tools">All ${TOOLS.length} tools</a>
          </div>
        </div>
      </header>
      <div class="tp-work" id="workbench">
${content}
      </div>
      <div class="tp-next" aria-label="Keep going">
        ${practice.length ? `<section class="surface-card tp-card" aria-labelledby="tp-prac-h">
          <h2 class="rail-title" id="tp-prac-h">Playbooks &amp; practice</h2>
          <ul class="tp-rows">${practice.map((p) => railRow(ctx, p.t, p.pitch)).join("")}</ul>
        </section>` : ""}
        <section class="surface-card tp-card" aria-labelledby="tp-keys-h">
          <h2 class="rail-title" id="tp-keys-h">Keyboard</h2>
          <dl class="tp-keys">
            <div><dt><kbd>/</kbd></dt><dd>Search tools</dd></div>
            <div><dt><kbd>Ctrl</kbd> <kbd>K</kbd></dt><dd>Jump to any tool</dd></div>
            <div><dt><kbd>C</kbd></dt><dd>Case notebook</dd></div>
            <div><dt><kbd>Backspace</kbd></dt><dd>Go back</dd></div>
            <div><dt><kbd>Esc</kbd></dt><dd>Close panels</dd></div>
          </dl>
        </section>
      </div>
    </div>
    <aside class="tp-rail" aria-label="About ${esc(tool.name)} and related tools">
      <div class="tp-rail-inner">
        <section class="surface-card tp-card" aria-labelledby="tp-about-h">
          <h2 class="rail-title" id="tp-about-h">About this tool</h2>
          <p class="tp-desc">${esc(tool.description)}</p>
          ${inputs.length ? `<p class="tp-sub">Works on</p><ul class="tp-tags">${inputs.map((i) => `<li>${esc(i.label)}</li>`).join("")}</ul>` : ""}
        </section>
        ${related.length ? `<section class="surface-card tp-card" aria-labelledby="tp-rel-h">
          <h2 class="rail-title" id="tp-rel-h">Related tools</h2>
          ${rows(related)}
        </section>` : ""}
        ${siblings.length ? `<section class="surface-card tp-card" aria-labelledby="tp-more-h">
          <h2 class="rail-title" id="tp-more-h">More in DIV ${div} · ${esc(category.name)}</h2>
          ${rows(siblings)}
          <a class="tp-more" href="{{root}}#cat-${category.id}">All ${inCat.length} in this division →</a>
        </section>` : ""}

        <div class="tp-stick">
        <section class="surface-card tp-card tp-privacy" aria-labelledby="tp-priv-h">
          <h2 class="rail-title" id="tp-priv-h"><span class="led" aria-hidden="true"></span>Privacy</h2>
          <p>This page's Content Security Policy sets <code>connect-src 'none'</code>: the browser blocks every network request from its scripts, so what you paste never leaves this tab.</p>
          <a class="tp-more" href="{{root}}privacy/">How SOCkit handles data →</a>
        </section>

        </div>
      </div>
    </aside>
  </div>
</div>`;
}
