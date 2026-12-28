// Home page markup. Called by build.mjs with ctx = { TOOLS, CATEGORIES, INTENTS, categoryOf, icon, esc, card, caseId, division, RADAR }.
// Keep {{root}} placeholders as they are: page() in build.mjs resolves them.
//
// Layout: three columns of cards. The centre feed comes first in the DOM (and first on phones); CSS grid areas
// put the analyst rail on the left and the desk rail on the right on wide screens.

// The SOCkit triad, used as the analyst "avatar" (colours follow the theme, see home.css).
const TRIAD = `<svg class="hm-triad" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 5 27.5 25H4.5Z"/><circle class="v-c" cx="16" cy="5" r="3.6"/><circle class="v-i" cx="4.5" cy="25" r="3.6"/><circle class="v-a" cx="27.5" cy="25" r="3.6"/></svg>`;

const COLLAPSE_AT = 6; // feed sections show this many cards until "See all" is pressed

// Start-of-shift checklist in the left rail: ticks are kept per UTC day in localStorage (see home.js).
const CHECKLIST = [
  ["queue", "Skim the overnight queue", "triage-playbooks"],
  ["signins", "Sweep sign-ins for spray and MFA fatigue", "signin-log-analyzer"],
  ["phish", "Work the reported-phish inbox", "phishing-triage"],
  ["handover", "Write the shift handover", "incident-note-builder"],
];

export function homeBody({ TOOLS, CATEGORIES, INTENTS, categoryOf, icon, esc, card, division, RADAR }) {
  const featured = TOOLS.filter((t) => t.featured);
  const fresh = TOOLS.filter((t) => t.isNew);
  const count = (c) => TOOLS.filter((t) => t.category === c.id).length;
  const miniRow = (t) =>
    `<li class="hm-mini c-${categoryOf(t).color}"><a href="{{root}}tools/${t.slug}/"><span class="hm-mini-ico">${icon(t.slug, "ico")}</span><span class="hm-mini-text"><b>${esc(t.name)}</b><small>${esc(t.job)}</small></span><span class="hm-pill" aria-hidden="true">Open</span></a></li>`;

  const feedSection = ({ id, color, code, name, blurb, tools }) => {
    const more = tools.length > COLLAPSE_AT;
    return `<section class="surface-card hm-sec c-${color}" aria-labelledby="${id}"${more ? " data-collapsible" : ""}>
      <header class="hm-sec-head">
        <span class="hm-dot" aria-hidden="true"></span>
        <div class="hm-sec-title">
          <h2 id="${id}"><span class="div-code">${code}</span>${esc(name)}</h2>
          <p>${esc(blurb)}</p>
        </div>
        ${more ? `<button type="button" class="hm-see" data-expand aria-expanded="true">See all ${tools.length}</button>` : `<span class="hm-see-n">${tools.length} tools</span>`}
      </header>
      <div class="grid hm-grid">${tools.map((t) => card(t)).join("")}</div>
      ${more ? `<button type="button" class="hm-more" data-expand aria-expanded="true" hidden>Show all ${tools.length} tools <span aria-hidden="true">↓</span></button>` : ""}
    </section>`;
  };

  const sections = CATEGORIES.map((c) =>
    feedSection({ id: `cat-${c.id}`, color: c.color, code: `DIV ${division(c)}`, name: c.name, blurb: c.blurb, tools: TOOLS.filter((t) => t.category === c.id) }),
  ).join("\n      ");

  return `<div class="wrap hm">
  <div class="hm-center">
    <section class="surface-card hm-composer" id="paste" aria-labelledby="paste-h">
      <div class="hm-composer-row">
        <span class="hm-avatar" aria-hidden="true">${TRIAD}</span>
        <div class="hm-composer-main">
          <p class="hm-composer-title" id="paste-h"><b>Paste anything</b> <span>an alert, email headers, a log line, a URL, a hash, a command…</span></p>
          <textarea id="paste-input" class="paste-input" rows="2" spellcheck="false" autocomplete="off" aria-labelledby="paste-h" aria-describedby="paste-privacy paste-status" placeholder="Drop it here and SOCkit suggests the right tool"></textarea>
        </div>
      </div>
      <p class="paste-status hint" id="paste-status" aria-live="polite"></p>
      <ol class="paste-matches" id="paste-matches" aria-label="Suggested tools" hidden></ol>
      <div class="hm-holding">
        <span class="hm-holding-label" id="finder-h">Holding</span>
        <div class="finder-chips" role="group" aria-labelledby="finder-h">
          ${INTENTS.map((i) => `<button type="button" class="finder-chip" data-intent="${i.id}" aria-pressed="false">${esc(i.label.replace(/^(An|A) /, ""))}</button>`).join("")}
        </div>
      </div>
      <p class="paste-privacy hint" id="paste-privacy"><span aria-hidden="true">🔒</span> Detected in your browser, never uploaded · <kbd>Ctrl</kbd>+<kbd>Enter</kbd> opens the top match</p>
    </section>

    <section class="surface-card hm-sec hm-results c-sky" id="finder-panel" aria-labelledby="finder-status" hidden>
      <header class="hm-sec-head">
        <span class="hm-dot" aria-hidden="true"></span>
        <div class="hm-sec-title"><h2 class="finder-status" id="finder-status" aria-live="polite">Tools</h2><p>Matched to what you are holding. Pick another chip, or close to see the full feed.</p></div>
        <button type="button" class="hm-see" id="finder-close">Close <span aria-hidden="true">✕</span></button>
      </header>
      <div class="grid hm-grid" id="finder-results" hidden>${TOOLS.map((t) => card(t)).join("")}</div>
    </section>

    <section class="surface-card hero hm-hero" aria-labelledby="hm-h1">
      <div class="hm-hero-text">
        <p class="kicker">Field kit for SOC analysts · built on the CIA triad</p>
        <h1 id="hm-h1">Triage the alert.<br><span class="hl">Keep the evidence local.</span></h1>
        <p class="lede">Extract indicators, decode payloads, read headers, inspect files and look up event codes. Logs, emails and payloads never leave your machine.</p>
        <ul class="specs">
          <li class="c-coral"><b>${TOOLS.length}</b> tools</li>
          <li class="c-mint"><b>0</b> uploads</li>
          <li class="c-lavender">no account</li>
          <li class="c-sky">no tracking</li>
        </ul>
      </div>
      <div class="hm-hero-art">${RADAR}<span class="stamp">Local only</span></div>
    </section>

    <div class="hm-feed" id="tools">
      ${feedSection({ id: "featured", color: "lemon", code: "P1", name: "Priority queue", blurb: "Open these first when a new alert lands.", tools: featured })}
      ${sections}
    </div>
  </div>

  <aside class="hm-left" aria-label="Your shift">
    <section class="surface-card hm-profile" aria-labelledby="hm-shift-h">
      <div class="hm-banner" aria-hidden="true"><span class="c-coral"></span><span class="c-lavender"></span><span class="c-sky"></span><span class="c-mint"></span><span class="c-lemon"></span></div>
      <span class="hm-avatar hm-avatar-lg" aria-hidden="true">${TRIAD}</span>
      <h2 id="hm-shift-h">Your shift</h2>
      <p class="hm-sub">Browser-only · nothing uploaded</p>
      <ul class="hm-stats">
        <li><a class="hm-stat" href="#recent"><span>Tools opened</span><b id="stat-recent">0</b></a></li>
        <li><button type="button" class="hm-stat" data-case-open><span>In your case</span><b id="stat-case">0</b></button></li>
        <li><a class="hm-stat" href="{{root}}tools/soc-training-lab/"><span>Scenarios cleared</span><b id="stat-train">0</b></a></li>
      </ul>
      <a class="hm-profile-foot" href="{{root}}privacy/"><span class="led" aria-hidden="true"></span>Storage stays in this browser</a>
    </section>
    <section class="surface-card hm-check" aria-labelledby="hm-check-h">
      <div class="hm-card-head"><h2 class="rail-title" id="hm-check-h">Shift checklist</h2><span class="hm-check-n" id="hm-check-n">0/${CHECKLIST.length}</span></div>
      <div class="hm-meter" aria-hidden="true"><span id="hm-check-bar"></span></div>
      <ul class="hm-check-list">
        ${CHECKLIST.map(([id, label, slug]) => `<li><input type="checkbox" id="chk-${id}" data-check="${id}"><label for="chk-${id}">${esc(label)}</label><a href="{{root}}tools/${slug}/" aria-label="Open the tool for: ${esc(label)}" title="Open the tool">→</a></li>`).join("")}
      </ul>
      <p class="hm-empty">Resets every UTC day.</p>
    </section>
    <div class="rail-sticky hm-stack">
      <section class="surface-card hm-recent" id="recent" aria-labelledby="recent-h">
        <div class="hm-card-head"><h2 class="rail-title" id="recent-h">Recently opened</h2><button type="button" class="hm-link" id="recent-clear" hidden>Clear</button></div>
        <ul class="hm-minis hm-minis-sm" id="recent-grid"></ul>
        <p class="hm-empty" id="recent-empty">Tools you open show up here, saved in this browser only.</p>
      </section>
      <nav class="surface-card hm-divs" aria-labelledby="hm-divs-h">
        <h2 class="rail-title" id="hm-divs-h">Divisions</h2>
        <ul>
          <li class="c-lemon"><a href="#featured"><span class="hm-dot" aria-hidden="true"></span><span class="hm-divs-name">Priority queue</span><span class="n">${featured.length}</span></a></li>
          ${CATEGORIES.map((c) => `<li class="c-${c.color}"><a href="#cat-${c.id}"><span class="hm-dot" aria-hidden="true"></span><span class="hm-divs-name"><small>DIV ${division(c)}</small>${esc(c.name)}</span><span class="n">${count(c)}</span></a></li>`).join("")}
        </ul>
        <button type="button" class="hm-link hm-divs-all" data-drawer-open>Open the field index →</button>
      </nav>
    </div>
  </aside>

  <aside class="hm-right" aria-label="SOCkit desk">
    <section class="surface-card hm-desk" aria-labelledby="feed-h">
      <div class="hm-card-head"><h2 class="rail-title" id="feed-h"><span class="led" aria-hidden="true"></span>SOCkit desk</h2><span class="hm-tag">demo</span></div>
      <p class="hm-desk-sub">Fictional alerts rolling in. Open one to see the tool that triages it.</p>
      <ol class="feed-list" id="feed"></ol>
    </section>
    <section class="surface-card hm-new" aria-labelledby="hm-new-h">
      <h2 class="rail-title" id="hm-new-h">New in SOCkit</h2>
      <ul class="hm-minis">${fresh.map(miniRow).join("")}</ul>
    </section>
    <div class="rail-sticky hm-stack">
      <section class="surface-card hm-add" aria-labelledby="hm-add-h">
        <h2 class="rail-title" id="hm-add-h">Add to your toolkit</h2>
        <ul class="hm-minis" id="hm-suggest">${featured.slice(0, 3).map(miniRow).join("")}</ul>
      </section>
      <section class="surface-card hm-keys" aria-labelledby="hm-keys-h">
        <h2 class="rail-title" id="hm-keys-h">Shortcuts</h2>
        <dl>
          <div><dt><kbd>Ctrl</kbd><kbd>K</kbd></dt><dd>Jump to any tool</dd></div>
          <div><dt><kbd>/</kbd></dt><dd>Search tools</dd></div>
          <div><dt><kbd>C</kbd></dt><dd>Case notebook</dd></div>
          <div><dt><kbd>Ctrl</kbd><kbd>Enter</kbd></dt><dd>Route a paste</dd></div>
          <div><dt><kbd>Backspace</kbd></dt><dd>Back a page</dd></div>
          <div><dt><kbd>night</kbd></dt><dd>Type it for CRT mode</dd></div>
        </dl>
      </section>
      <nav class="hm-foot" aria-label="About SOCkit">
        <a href="{{root}}about/">About</a><a href="{{root}}privacy/">Privacy</a><a href="https://github.com/NajidRasheed/sockit" rel="noopener">Source</a><a href="https://github.com/NajidRasheed/sockit/blob/main/LICENSE" rel="noopener">MIT licence</a>
        <span class="hm-foot-brand">${TRIAD}<span>SOC<b>kit</b> © 2026</span></span>
      </nav>
    </div>
  </aside>
</div>`;
}
