// Guided tour ("coach marks"): a dimmed backdrop with a spotlight cut out around a target, a tooltip card
// beside it and, for "click" steps, an animated hand that shows where to click. The backdrop never blocks
// the page (pointer-events: none), so the user can click and type into the real UI while the tour runs.
// Positions are set through CSSOM (el.style), which a strict `style-src 'self'` CSP allows. Styles: tour.css.
import { h } from "./ui.js";

let active = null; // only one tour at a time
const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const narrow = () => matchMedia("(max-width: 639px)").matches;
const isField = (el) => !!el && (el.matches?.("input, textarea, select, [contenteditable]:not([contenteditable='false'])") ?? false);
const kindOf = (s) => (s.advance === "click" ? "click" : s.advance && typeof s.advance === "object" ? "event" : "next");
const clamp = (v, lo, hi) => (hi < lo ? lo : Math.min(hi, Math.max(lo, v)));

// A hand cursor drawn as an SVG (no external asset), so it inherits the theme through CSS.
const HAND_SVG = `<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false"><path d="M12.5 3.5c1.4 0 2.5 1.1 2.5 2.5v8.2l1-.1c.4-1.1 1.4-1.8 2.5-1.8 1.2 0 2.2.8 2.5 1.9.4-.3 1-.5 1.5-.5 1.3 0 2.4.9 2.6 2.1.3-.1.6-.2 1-.2 1.4 0 2.5 1.1 2.5 2.5v4.4c0 4.7-3.3 8-8 8h-2.3c-2.3 0-4.4-1.1-5.8-2.9l-5.1-6.7c-.8-1.1-.6-2.6.5-3.4 1-.7 2.4-.6 3.2.3l1.4 1.5V6c0-1.4 1.1-2.5 2.5-2.5z"/></svg>`;

/** Start a tour. Returns a controller { stop(), next(), back(), index }. onEnd(completed) fires exactly once. */
export function startTour(steps, { onEnd } = {}) {
  if (active) active.stop();
  steps = (steps || []).filter(Boolean);
  let index = -1, ended = false, seq = 0, target = null, observed = null, raf = 0;
  const offs = [];   // tour-wide cleanups
  let stepOffs = []; // cleanups for the current step only
  const prevFocus = document.activeElement;
  const on = (t, type, fn, opt, list = offs) => { t.addEventListener(type, fn, opt); list.push(() => t.removeEventListener(type, fn, opt)); };

  // --- DOM ---------------------------------------------------------------------------------------
  const spot = h("div.tour-spot");
  const hand = h("div.tour-hand", { "aria-hidden": "true" }, h("div.tour-hand-i"));
  hand.firstChild.innerHTML = HAND_SVG; // static markup, no user content
  const counter = h("p.tour-count");
  const title = h("h2.tour-title", { id: "tour-title-" + Date.now() });
  const body = h("div.tour-body", { "aria-live": "polite" });
  const hint = h("p.tour-hint");
  const bar = h("span.tour-bar");
  const btnBack = h("button.small.ghost.tour-back", { type: "button", onclick: () => api.back() }, "Back");
  const btnNext = h("button.small.primary.tour-next", { type: "button", onclick: () => api.next() }, "Next");
  const btnSkip = h("button.linklike.tour-skip", { type: "button", onclick: () => api.stop() }, "Skip tutorial");
  const content = h("div.tour-content", {}, counter, title, body, hint);
  const arrow = h("div.tour-arrow", { "aria-hidden": "true" });
  const card = h("div.tour-card", { role: "dialog", "aria-modal": "false", "aria-labelledby": title.id, tabindex: "-1" },
    arrow, content, h("div.tour-progress", { "aria-hidden": "true" }, bar),
    h("div.tour-actions", {}, btnSkip, h("span.tour-spacer"), btnBack, btnNext));
  const root = h("div.tour", {}, spot, hand, card);
  document.body.append(root);
  requestAnimationFrame(() => root.classList.add("is-in"));

  const resolve = (s) => {
    if (!s || s.target == null) return null;
    try { const el = typeof s.target === "function" ? s.target() : document.querySelector(s.target); return el?.isConnected ? el : null; }
    catch { return null; }
  };

  // Wait up to ~3 s (polling each frame) for a target that the page has not rendered yet.
  const waitFor = (s, token) => new Promise((done) => {
    if (s.target == null) return done(null);
    const t0 = performance.now();
    const tick = () => {
      if (token !== seq || ended) return done(null);
      const el = resolve(s);
      if (el || performance.now() - t0 > 3000) return done(el);
      raf = requestAnimationFrame(tick);
    };
    tick();
  });

  // --- positioning --------------------------------------------------------------------------------
  const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => schedule()) : null;
  let pending = 0;
  const schedule = () => { if (!pending && !ended) pending = requestAnimationFrame(() => { pending = 0; position(); }); };

  function position() {
    const s = steps[index];
    if (!s || ended) return;
    const fresh = s.target == null ? null : resolve(s);
    if (fresh) target = fresh;                 // the page may have re-rendered (replaceChildren): follow the new node
    else if (target && !target.isConnected) target = null;
    if (ro && observed !== target) { if (observed) ro.unobserve(observed); if (target) ro.observe(target); observed = target; }

    const vw = document.documentElement.clientWidth, vh = window.innerHeight;
    const docked = narrow();
    card.classList.toggle("is-docked", docked);
    if (!target) {                            // centred card, everything dimmed
      root.classList.add("is-center");
      Object.assign(spot.style, { left: vw / 2 + "px", top: vh / 2 + "px", width: "0px", height: "0px" });
      if (!docked) { card.style.left = Math.max(8, (vw - card.offsetWidth) / 2) + "px"; card.style.top = Math.max(8, (vh - card.offsetHeight) / 2) + "px"; }
      card.dataset.place = "center";
      return;
    }
    root.classList.remove("is-center");
    const pad = s.pad ?? 6, r = target.getBoundingClientRect();
    const x = r.left - pad, y = r.top - pad, w = r.width + pad * 2, ht = r.height + pad * 2;
    Object.assign(spot.style, { left: x + "px", top: y + "px", width: w + "px", height: ht + "px" });
    Object.assign(hand.style, { left: r.left + r.width / 2 + "px", top: r.top + r.height / 2 + "px" });
    if (docked) { card.style.left = card.style.top = ""; card.dataset.place = "dock"; return; }

    // Pick a side: the requested one if it fits, else the first that fits, else the roomiest. Then clamp.
    const cw = card.offsetWidth, ch = card.offsetHeight, gap = 14, m = 8;
    const room = { bottom: vh - (y + ht), top: y, right: vw - (x + w), left: x };
    const fits = (p) => (p === "top" || p === "bottom" ? room[p] >= ch + gap + m : room[p] >= cw + gap + m);
    const order = ["bottom", "top", "right", "left"];
    let place = s.placement && s.placement !== "auto" && fits(s.placement) ? s.placement : order.find(fits);
    if (!place) place = order.reduce((a, b) => (room[b] > room[a] ? b : a));
    let left, top;
    if (place === "bottom" || place === "top") {
      left = clamp(x + w / 2 - cw / 2, m, vw - cw - m);
      top = place === "bottom" ? y + ht + gap : y - ch - gap;
      top = clamp(top, m, vh - ch - m);
      arrow.style.left = clamp(x + w / 2 - left, 18, cw - 18) + "px"; arrow.style.top = "";
    } else {
      left = place === "right" ? x + w + gap : x - cw - gap;
      left = clamp(left, m, vw - cw - m);
      top = clamp(y + ht / 2 - ch / 2, m, vh - ch - m);
      arrow.style.top = clamp(y + ht / 2 - top, 18, ch - 18) + "px"; arrow.style.left = "";
    }
    card.style.left = left + "px"; card.style.top = top + "px";
    card.dataset.place = place;
  }

  // --- steps --------------------------------------------------------------------------------------
  function clearStep() { stepOffs.forEach((f) => f()); stepOffs = []; }

  async function show(i) {
    const token = ++seq;
    clearStep();
    cancelAnimationFrame(raf);
    const s = steps[i];
    try { await s.before?.(); } catch (err) { console.error("tour: step.before failed", err); }
    if (token !== seq || ended) return;
    const el = await waitFor(s, token);
    if (token !== seq || ended) return;
    index = i; target = el;
    const kind = kindOf(s);

    // content (cross-fades via the .tour-swap animation)
    counter.textContent = `Step ${i + 1} of ${steps.length}`;
    title.textContent = s.title || "";
    body.replaceChildren(s.body instanceof Node ? s.body : document.createTextNode(s.body ?? ""));
    hint.textContent = kind === "click" ? "Click the highlighted item to continue" : kind === "event" ? "Do it now" : "";
    hint.hidden = kind === "next";
    hint.dataset.kind = kind;
    bar.style.width = ((i + 1) / steps.length) * 100 + "%";
    btnBack.hidden = !(i > 0 && kindOf(steps[i - 1]) === "next");
    btnNext.hidden = kind !== "next";
    btnNext.textContent = i === steps.length - 1 ? "Finish" : "Next";
    content.classList.remove("tour-swap"); void content.offsetWidth; content.classList.add("tour-swap");
    root.dataset.kind = kind;
    spot.classList.toggle("is-pulse", kind === "click" && !!el);

    if (el) {
      el.scrollIntoView({ behavior: reduced() ? "auto" : "smooth", block: "center", inline: "nearest" });
    }
    // hand: jump to the card first, then glide to the target (CSS transition on left/top)
    hand.classList.remove("is-on");
    if (kind === "click" && el) {
      const c = card.getBoundingClientRect();
      hand.classList.add("no-anim");
      Object.assign(hand.style, { left: c.left + c.width / 2 + "px", top: c.top + c.height / 2 + "px" });
      void hand.offsetWidth;
      hand.classList.remove("no-anim");
      hand.classList.add("is-on");
    }
    position();
    // smooth scrolling moves the target for a while: follow it for ~600 ms
    const t0 = performance.now();
    const follow = () => { if (token === seq && !ended && performance.now() - t0 < 700) { position(); raf = requestAnimationFrame(follow); } };
    raf = requestAnimationFrame(follow);

    // how this step advances
    if (kind === "click") {
      let timer = 0;
      on(document, "click", (e) => {
        const t = resolve(s) || target;
        if (timer || !t || !t.contains(e.target)) return;
        timer = setTimeout(() => { if (token === seq) api.next(); }, 250);
      }, true, stepOffs);
      stepOffs.push(() => clearTimeout(timer));
    } else if (kind === "event") {
      on(document, "tour:" + s.advance.event, () => { if (token === seq) api.next(); }, false, stepOffs);
    }
    // focus: Next on "next" steps; never pull focus out of a field the user must type into
    if (kind === "next") btnNext.focus({ preventScroll: true });
    else if (!isField(el) && !(el && el.contains(document.activeElement) && isField(document.activeElement))) card.focus({ preventScroll: true });
  }

  function finish(completed) {
    if (ended) return;
    ended = true;
    seq++;
    clearStep();
    offs.forEach((f) => f());
    cancelAnimationFrame(raf); cancelAnimationFrame(pending);
    ro?.disconnect();
    if (active === api) active = null;
    root.classList.remove("is-in");
    root.classList.add("is-out");
    setTimeout(() => root.remove(), reduced() ? 0 : 220);
    if (prevFocus && prevFocus.isConnected && typeof prevFocus.focus === "function") prevFocus.focus({ preventScroll: true });
    try { onEnd?.(completed); } catch (err) { console.error("tour: onEnd failed", err); }
  }

  // --- global listeners ---------------------------------------------------------------------------
  on(window, "resize", schedule);
  on(window, "scroll", schedule, true); // capture: catches scrolling in any ancestor, not just the window
  const poll = setInterval(() => { if (target && !target.isConnected) schedule(); }, 400); // re-rendered targets
  offs.push(() => clearInterval(poll));
  on(document, "keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); api.stop(); return; }
    const s = steps[index];
    if (!s || kindOf(s) !== "next") return;
    const el = e.target;
    if (isField(el) || (el?.closest?.("button, a") && e.key === "Enter")) return; // let fields/buttons behave normally
    if (e.key === "Enter" || e.key === "ArrowRight") { e.preventDefault(); api.next(); }
    else if (e.key === "ArrowLeft" && !btnBack.hidden) { e.preventDefault(); api.back(); }
  });

  const api = {
    stop() { finish(false); },
    next() { if (ended) return; if (index >= steps.length - 1) finish(true); else show(index + 1); },
    back() { if (!ended && index > 0) show(index - 1); },
    get index() { return index; },
  };
  active = api;
  if (!steps.length) finish(true); else show(0);
  return api;
}
