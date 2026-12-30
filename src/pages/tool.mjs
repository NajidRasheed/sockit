// Tool page markup (one per tool). Called by build.mjs with ctx and { tool, category, related, content },
// where content is the tool's own body fragment from src/tools/<slug>.html.
// Layout: a main column (profile-style top card, then the tool itself) and a sticky right rail of compact cards;
// tools flagged wide: true get the full-width app layout from wideBody() instead.

// One compact rail row: small icon, name, one line of detail (the tool's job unless given).
function railRow({ esc, icon, categoryOf }, t, detail = t.job) {
  return `<li><a class="tp-row c-${categoryOf(t).color}" href="{{root}}tools/${t.slug}/"><span class="tp-row-ico">${icon(t.slug, "ico mini")}</span><span class="tp-row-text"><b>${esc(t.name)}</b><small>${esc(detail)}</small></span></a></li>`;
}

const PRACTICE = [
  { slug: "triage-playbooks", pitch: "Step-by-step runbooks that say which tool to open next." },
  { slug: "soc-training-lab", pitch: "Fictional alerts to practise a verdict before a real one lands." },
  { slug: "soc-shift-simulator", pitch: "A timed L1 shift: queue, SLAs, tickets and a scored review." },
  { slug: "soc-flashcards", pitch: "Spaced-repetition cards: event IDs, ports, ATT&CK and more." },
  { slug: "soc-interview-prep", pitch: "Interview questions with the points a strong answer covers." },
  { slug: "soc-cheat-sheets", pitch: "Printable one-page references for the console." },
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

  // Side cards, built once. Normal tools put them in the right rail (and practice/keys under the tool);
  // wide "app" tools (tool.wide) put them all in a card grid below the tool.
  const practiceCard = practice.length ? `<section class="surface-card tp-card" aria-labelledby="tp-prac-h">
          <h2 class="rail-title" id="tp-prac-h">Playbooks &amp; practice</h2>
          <ul class="tp-rows">${practice.map((p) => railRow(ctx, p.t, p.pitch)).join("")}</ul>
        </section>` : "";
  const keysCard = `<section class="surface-card tp-card" aria-labelledby="tp-keys-h">
          <h2 class="rail-title" id="tp-keys-h">Keyboard</h2>
          <dl class="tp-keys">
            <div><dt><kbd>/</kbd></dt><dd>Search tools</dd></div>
            <div><dt><kbd>Ctrl</kbd> <kbd>K</kbd></dt><dd>Jump to any tool</dd></div>
            <div><dt><kbd>C</kbd></dt><dd>Case notebook</dd></div>
            <div><dt><kbd>Backspace</kbd></dt><dd>Go back</dd></div>
            <div><dt><kbd>Esc</kbd></dt><dd>Close panels</dd></div>
          </dl>
        </section>`;
  const aboutCard = `<section class="surface-card tp-card" aria-labelledby="tp-about-h">
          <h2 class="rail-title" id="tp-about-h">About this tool</h2>
          <p class="tp-desc">${esc(tool.description)}</p>
          ${inputs.length ? `<p class="tp-sub">Works on</p><ul class="tp-tags">${inputs.map((i) => `<li>${esc(i.label)}</li>`).join("")}</ul>` : ""}
        </section>`;
  const relCard = related.length ? `<section class="surface-card tp-card" aria-labelledby="tp-rel-h">
          <h2 class="rail-title" id="tp-rel-h">Related tools</h2>
          ${rows(related)}
        </section>` : "";
  const moreCard = siblings.length ? `<section class="surface-card tp-card" aria-labelledby="tp-more-h">
          <h2 class="rail-title" id="tp-more-h">More in DIV ${div} · ${esc(category.name)}</h2>
          ${rows(siblings)}
          <a class="tp-more" href="{{root}}#cat-${category.id}">All ${inCat.length} in this division →</a>
        </section>` : "";
  const privacyCard = `<section class="surface-card tp-card tp-privacy" aria-labelledby="tp-priv-h">
          <h2 class="rail-title" id="tp-priv-h"><span class="led" aria-hidden="true"></span>Privacy</h2>
          <p>This page's Content Security Policy sets <code>connect-src 'none'</code>: the browser blocks every network request from its scripts, so what you paste never leaves this tab.</p>
          <a class="tp-more" href="{{root}}privacy/">How SOCkit handles data →</a>
        </section>`;
  const crumbs = `<nav class="crumbs" aria-label="Breadcrumb"><a href="{{root}}">SOCkit</a> / <a href="{{root}}#cat-${category.id}">${esc(category.name)}</a> / <span aria-current="page">${esc(tool.name)}</span></nav>`;
  const pills = (start) => `${start ? `<a class="tp-pill primary" href="#workbench">Start using it ↓</a>
            ` : ""}<button type="button" class="tp-pill" data-case-open>Open case notebook</button>
            <a class="tp-pill" href="{{root}}#tools">All ${TOOLS.length} tools</a>`;

  if (tool.wide) return wideBody(ctx, { tool, content, crumbs, pills, cards: [aboutCard, relCard, moreCard, privacyCard, practiceCard, keysCard] });

  return `<div class="wrap tool-page">
  ${crumbs}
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
            ${pills(true)}
          </div>
        </div>
      </header>
      <div class="tp-work" id="workbench">
${content}
      </div>
      <div class="tp-next" aria-label="Keep going">
        ${practiceCard}
        ${keysCard}
      </div>
    </div>
    <aside class="tp-rail" aria-label="About ${esc(tool.name)} and related tools">
      <div class="tp-rail-inner">
        ${aboutCard}
        ${relCard}
        ${moreCard}

        <div class="tp-stick">
        ${privacyCard}

        </div>
      </div>
    </aside>
  </div>
</div>`;
}

// Full-width "app" layout for tools flagged wide: true (e.g. the shift simulator): a compact one-row header so the
// app starts high on the screen, the tool across the whole viewport, then the side cards as a grid below it.
function wideBody({ esc, icon }, { tool, content, crumbs, pills, cards }) {
  return `<div class="wrap tool-page tool-wide">
  ${crumbs}
  <header class="tp-bar surface-card">
    <span class="tp-bar-ico">${icon(tool.slug, "ico mini")}</span>
    <div class="tp-bar-text">
      <h1>${esc(tool.name)}</h1>
      <p class="tp-headline">${esc(tool.job)}</p>
    </div>
    <span class="stamp tp-stamp">Local only · nothing uploaded</span>
    <div class="tp-actions">
            ${pills(false)}
    </div>
  </header>
  <div class="tp-work" id="workbench">
${content}
  </div>
  <div class="tp-below" aria-label="About ${esc(tool.name)} and related tools">
        ${cards.filter(Boolean).join("\n        ")}
  </div>
</div>`;
}
