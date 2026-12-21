// Heuristic scoring of domain names for DGA (domain generation algorithm) traits. Pure logic, no DOM.

import { refang } from "./ioc.js";

// Common English letter pairs. Real words are mostly built from these; random strings mostly are not.
const BIGRAMS = new Set(
  ("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur " +
    "ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh " +
    "ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa " +
    "ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru ug ds lt pi rc rr eg au ck ew mu br bi pt ak pu ui rg ib tl ny ki rk ys " +
    "ob mm fu ph og ms ye ud mb ip ub oi rl gu dr hr cc tw ft wn nu af hu nn eo vo rv nf xp gn sm fl iz ok nl my gl aw ju oa eq sy sl ps jo ja nk ka kn " +
    "oh ks ah ze za zi zo ya xi ox ix ax ek ik dy ky py vy ym yp yt gy oy uy")
    .split(" "),
);

// Second-level public suffixes, so "shop.example.co.uk" scores "example", not "co".
const SLD_SUFFIXES = new Set("co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk com.au net.au org.au edu.au gov.au co.nz org.nz co.jp ne.jp or.jp ac.jp co.kr or.kr com.br net.br org.br com.cn net.cn org.cn com.mx com.tr com.sa com.qa com.eg co.in net.in org.in co.za com.sg com.my com.hk com.tw co.id com.ar com.pk com.ng co.il".split(" "));

const VOWELS = new Set("aeiouy");

export function shannonEntropy(s) {
  if (!s) return 0;
  const counts = {};
  for (const c of s) counts[c] = (counts[c] ?? 0) + 1;
  let h = 0;
  for (const n of Object.values(counts)) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Normalise a line to a hostname: refang, strip scheme, path, port, trailing dot. */
export function toHost(input) {
  let s = refang(String(input).trim()).toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/^[^@/]*@/, "");
  s = s.split(/[/?#\s]/)[0].replace(/:\d+$/, "").replace(/\.$/, "");
  return s;
}

/** The registrable label: the part just left of the public suffix. */
export function registrableLabel(host) {
  const parts = host.split(".").filter(Boolean);
  if (parts.length < 2) return parts[0] ?? "";
  const last2 = parts.slice(-2).join(".");
  if (parts.length >= 3 && SLD_SUFFIXES.has(last2)) return parts[parts.length - 3];
  return parts[parts.length - 2];
}

const clamp01 = (x) => Math.max(0, Math.min(1, x));

/** Score one label. Returns { score, features, points }. */
export function scoreLabel(label) {
  const s = label.toLowerCase();
  const letters = s.replace(/[^a-z]/g, "");
  const digits = (s.match(/\d/g) || []).length;
  const len = s.length;
  const entropy = shannonEntropy(s);
  const digitRatio = len ? digits / len : 0;
  const vowelRatio = letters.length ? [...letters].filter((c) => VOWELS.has(c)).length / letters.length : 0;
  let consonantRun = 0;
  let run = 0;
  for (const c of s) {
    if (/[a-z0-9]/.test(c) && !VOWELS.has(c)) consonantRun = Math.max(consonantRun, ++run);
    else run = 0;
  }
  const pairs = [];
  for (const chunk of s.split(/[^a-z]+/)) for (let i = 0; i + 1 < chunk.length; i++) pairs.push(chunk.slice(i, i + 2));
  const rareBigramRatio = pairs.length ? pairs.filter((p) => !BIGRAMS.has(p)).length / pairs.length : 0;

  const points = {
    entropy: 25 * clamp01((entropy - 2.5) / 1.5),
    length: 10 * clamp01((len - 8) / 12),
    digits: letters.length && digits ? 15 * clamp01(digitRatio * 2.5) : 0,
    consonantRun: 20 * clamp01((consonantRun - 3) / 4),
    vowels: letters.length >= 4 ? 15 * clamp01((0.3 - vowelRatio) / 0.3) : 0,
    bigrams: 20 * clamp01((rareBigramRatio - 0.2) / 0.6),
  };
  let score = Object.values(points).reduce((a, b) => a + b, 0);
  if (len < 6) score *= 0.6; // short labels carry too little signal
  score = Math.round(Math.min(100, score));
  for (const k of Object.keys(points)) points[k] = Math.round(points[k] * 10) / 10;
  return {
    score,
    features: { length: len, entropy: Math.round(entropy * 100) / 100, digitRatio: Math.round(digitRatio * 100) / 100, vowelRatio: Math.round(vowelRatio * 100) / 100, consonantRun, rareBigramRatio: Math.round(rareBigramRatio * 100) / 100 },
    points,
  };
}

export const levelOf = (score) => (score >= 70 ? "high" : score >= 45 ? "medium" : "low");

/** Score one domain (defanged and URL input accepted). */
export function scoreDomain(input) {
  const host = toHost(input);
  const label = registrableLabel(host);
  if (!label || !/[a-z0-9]/.test(label)) return null;
  const r = scoreLabel(label);
  return { input: String(input).trim(), host, label, ...r, level: levelOf(r.score), punycode: label.startsWith("xn--") };
}

/** Score every line (blank lines and # comments skipped, duplicates removed), highest score first. */
export function scoreDomains(text) {
  const seen = new Set();
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const r = scoreDomain(t);
    if (!r || seen.has(r.host)) continue;
    seen.add(r.host);
    out.push(r);
  }
  return out.sort((a, b) => b.score - a.score || a.host.localeCompare(b.host));
}
