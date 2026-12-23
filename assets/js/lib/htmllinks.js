// Inspect the HTML of an email or phishing page without rendering it: every link, form and redirect, plus phishing tells.
// Pure logic (no DOM): a tolerant tag/attribute scanner, because Node has no DOMParser and the page must never render the HTML.

import { toUnicode } from "./domains.js";
import { orgDomain } from "./email.js";

export const MAX_HTML = 10 * 1024 * 1024;

const VOID = new Set("area base br col embed hr img input link meta param source track wbr keygen".split(" "));
const RAW_TEXT = new Set(["script", "style", "textarea", "title", "xmp", "noembed", "noframes"]);

const SHORTENERS = new Set(
  "bit.ly t.co tinyurl.com goo.gl ow.ly is.gd buff.ly cutt.ly rebrand.ly s.id t.ly rb.gy shorturl.at tiny.cc bl.ink lnkd.in qrco.de v.gd shorte.st adf.ly tiny.one rb.gy t2m.io surl.li u.to clck.ru".split(" "),
);
// Free hosting, site builders and file/storage services that phishing kits abuse. Suffix match on the host.
const FREE_HOSTS = (
  "000webhostapp.com weebly.com weeblysite.com wixsite.com wix.com firebaseapp.com web.app pages.dev workers.dev netlify.app vercel.app github.io gitlab.io " +
  "glitch.me herokuapp.com onrender.com fly.dev blogspot.com sites.google.com storage.googleapis.com firebasestorage.googleapis.com r2.dev ipfs.io dweb.link " +
  "cloudflare-ipfs.com square.site godaddysites.com webflow.io ngrok.io ngrok-free.app ngrok.app trycloudflare.com loca.lt surge.sh repl.co replit.app " +
  "azurewebsites.net blob.core.windows.net web.core.windows.net s3.amazonaws.com amplifyapp.com forms.gle jotform.com typeform.com formspree.io " +
  "mystrikingly.com strikingly.com yolasite.com webnode.page carrd.co notion.site framer.app"
).split(" ");
const RISKY_TLDS = new Set("zip mov xyz top click icu cyou buzz rest bond sbs cfd lol tk ml ga cf gq pw support work".split(" "));
const FILE_EXTS = new Set("pdf doc docx docm xls xlsx xlsm ppt pptx txt csv rtf zip rar 7z html htm shtml png jpg jpeg gif svg bmp webp exe msi js vbs iso img lnk eml msg mp3 mp4 wav json xml".split(" "));
const PAYLOAD_EXT = /\.(exe|scr|js|jse|vbs|vbe|wsf|hta|iso|img|vhdx?|lnk|zip|rar|7z|msi|ps1|bat|cmd|docm|xlsm|pptm|one|jar|apk)$/i;

const NAMED = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", sol: "/", colon: ":", period: ".", comma: ",", commat: "@", at: "@",
  equals: "=", quest: "?", num: "#", percnt: "%", lpar: "(", rpar: ")", lowbar: "_", hyphen: "-", dash: "-", plus: "+", excl: "!", semi: ";",
  bsol: "\\", tab: "\t", newline: "\n", copy: "©", reg: "®", trade: "™", hellip: "…", ndash: "–", mdash: "—", lsquo: "‘", rsquo: "’",
  ldquo: "“", rdquo: "”", bull: "•", middot: "·", euro: "€", pound: "£", yen: "¥", cent: "¢", shy: "\u00ad", zwj: "\u200d", zwnj: "\u200c",
  lrm: "\u200e", rlm: "\u200f", ensp: "\u2002", emsp: "\u2003", thinsp: "\u2009",
};
const LEGACY = new Set(["amp", "lt", "gt", "quot", "nbsp", "copy", "reg"]); // accepted by browsers without the semicolon

/** Decode HTML character references (&amp; &#47; &#x2F; &colon; ...), tolerant of missing semicolons on numeric ones. */
export function decodeEntities(text, inAttr = false) {
  if (!text || !text.includes("&")) return text ?? "";
  return text.replace(/&(#[xX][0-9a-fA-F]{1,8}|#[0-9]{1,9}|[a-zA-Z][a-zA-Z0-9]{1,31});?/g, (m, body, offset, all) => {
    if (body[0] === "#") {
      const cp = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(cp) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return "\ufffd";
      if (cp === 0) return "\ufffd";
      return String.fromCodePoint(cp);
    }
    // entity names are case-sensitive
    if (m.endsWith(";")) return Object.hasOwn(NAMED, body) ? NAMED[body] : m;
    // In attribute values "&copy=2" stays literal (query strings); in text browsers decode legacy names.
    if (inAttr && /[=a-zA-Z0-9]/.test(all[offset + m.length] ?? "")) return m;
    if (LEGACY.has(body)) return NAMED[body];
    if (!inAttr) {
      const legacy = [...LEGACY].find((k) => body.startsWith(k)); // "&ampx" -> "&x", as browsers do in text
      if (legacy) return NAMED[legacy] + body.slice(legacy.length);
    }
    return m;
  });
}

function parseAttrs(html, i, attrs) {
  // Returns the index just after the closing ">" (or the end of input) and whether the tag self-closed.
  const n = html.length;
  let selfClose = false;
  while (i < n) {
    let c = html[i];
    if (c === ">") return { end: i + 1, selfClose };
    if (c === "/" ) {
      selfClose = html[i + 1] === ">";
      i++;
      continue;
    }
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    // attribute name (may begin with "=" per the spec)
    let start = i;
    i++;
    while (i < n && !/[\s/>=]/.test(html[i])) i++;
    const name = html.slice(start, i).toLowerCase();
    while (i < n && /\s/.test(html[i])) i++;
    let value = "";
    if (html[i] === "=") {
      i++;
      while (i < n && /\s/.test(html[i])) i++;
      c = html[i];
      if (c === '"' || c === "'") {
        const close = html.indexOf(c, i + 1);
        const stop = close === -1 ? n : close;
        value = html.slice(i + 1, stop);
        i = stop + 1;
      } else {
        start = i;
        while (i < n && !/[\s>]/.test(html[i])) i++;
        value = html.slice(start, i);
      }
    }
    if (name && !Object.hasOwn(attrs, name)) attrs[name] = decodeEntities(value, true);
    selfClose = false;
  }
  return { end: n, selfClose };
}

/**
 * Tokenise HTML into { type: "start"|"end"|"text"|"comment", ... } without building a tree.
 * Handles quoted/unquoted attributes, uppercase tags, newlines inside tags, comments and raw-text elements.
 */
export function tokenize(html) {
  const tokens = [];
  const n = html.length;
  let i = 0;
  let textStart = 0;
  const flush = (to) => {
    if (to > textStart) tokens.push({ type: "text", text: decodeEntities(html.slice(textStart, to)) });
  };
  while (i < n) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    const next = html[lt + 1];
    if (html.startsWith("<!--", lt)) {
      flush(lt);
      const close = html.indexOf("-->", lt + 4);
      tokens.push({ type: "comment", text: html.slice(lt + 4, close === -1 ? n : close) });
      i = textStart = close === -1 ? n : close + 3;
      continue;
    }
    if (next === "!" || next === "?") {
      flush(lt);
      const close = html.indexOf(">", lt);
      i = textStart = close === -1 ? n : close + 1;
      continue;
    }
    if (next === "/" && /[a-zA-Z]/.test(html[lt + 2] ?? "")) {
      flush(lt);
      let j = lt + 2;
      while (j < n && !/[\s/>]/.test(html[j])) j++;
      const name = html.slice(lt + 2, j).toLowerCase();
      const close = html.indexOf(">", j);
      tokens.push({ type: "end", name });
      i = textStart = close === -1 ? n : close + 1;
      continue;
    }
    if (next && /[a-zA-Z]/.test(next)) {
      flush(lt);
      let j = lt + 1;
      while (j < n && !/[\s/>]/.test(html[j])) j++;
      const name = html.slice(lt + 1, j).toLowerCase();
      const attrs = {};
      const { end, selfClose } = parseAttrs(html, j, attrs);
      tokens.push({ type: "start", name, attrs, selfClose, offset: lt });
      i = textStart = end;
      if (RAW_TEXT.has(name) && !selfClose) {
        const re = new RegExp(`</${name}[\\s/>]`, "ig");
        re.lastIndex = i;
        const m = re.exec(html);
        const stop = m ? m.index : n;
        const raw = html.slice(i, stop);
        tokens.push({ type: "text", text: name === "title" || name === "textarea" ? decodeEntities(raw) : raw, raw: name });
        if (m) {
          const close = html.indexOf(">", m.index);
          tokens.push({ type: "end", name });
          i = textStart = close === -1 ? n : close + 1;
        } else i = textStart = n;
      }
      continue;
    }
    i = lt + 1; // a literal "<"
  }
  flush(n);
  return tokens;
}

/** Strip characters browsers ignore in URLs (tabs, newlines, leading control chars), e.g. "java\tscript:". */
function cleanUrl(href) {
  return String(href ?? "").replace(/[\t\n\r]/g, "").replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "");
}

function hostMatches(host, suffix) {
  return host === suffix || host.endsWith("." + suffix);
}

function isIPv4(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

/** Pull a domain/URL that link text claims to go to, or null. */
export function claimedHost(text) {
  const t = String(text ?? "").replace(/[\u200b-\u200f\u00ad\u2060\ufeff]/g, "").trim();
  if (!t) return null;
  const url = t.match(/\b(?:https?|hxxps?):\/\/([^\s/?#"'<>]+)/i);
  if (url) return hostOf(url[1]);
  const www = t.match(/\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+/i);
  if (www) return www[0].toLowerCase();
  const whole = t.match(/^[<(\[]?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,24}|xn--[a-z0-9-]+))(?::\d+)?(?:[/?#]\S*)?[>)\]]?$/i);
  if (whole && !FILE_EXTS.has(whole[2].toLowerCase()) && !t.includes("@")) return whole[1].toLowerCase();
  return null;
}

function hostOf(authority) {
  const a = authority.replace(/^.*@/, "").replace(/:\d+$/, "").replace(/\.$/, "").toLowerCase();
  try {
    return new URL(`http://${a}/`).hostname;
  } catch {
    return a;
  }
}

function sameSite(a, b) {
  if (!a || !b) return false;
  const x = a.replace(/^www\./, "");
  const y = b.replace(/^www\./, "");
  return x === y || orgDomain(x) === orgDomain(y);
}

/** Analyse one URL (as found in an attribute) and return { url, scheme, host, hostUnicode, flags }. */
export function analyzeLink(href, base) {
  const raw = cleanUrl(href);
  const flags = [];
  const add = (severity, label, detail) => flags.push({ severity, label, detail });
  const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";
  const out = { raw, url: null, scheme: scheme || (raw.startsWith("//") ? "https" : ""), host: "", hostUnicode: "", flags };

  if (scheme === "javascript" || scheme === "vbscript") {
    add("high", `${scheme}: link`, "Runs script when clicked instead of opening a page");
    return out;
  }
  if (scheme === "data") {
    const meta = raw.slice(5, raw.indexOf(",") === -1 ? undefined : raw.indexOf(","));
    out.dataType = (meta.split(";")[0] || "text/plain").toLowerCase();
    out.base64 = /;base64/i.test(meta);
    return out;
  }
  if (scheme && !["http", "https", "ftp"].includes(scheme)) return out; // mailto:, tel:, cid: ...
  let u;
  try {
    u = base ? new URL(raw, base) : new URL(raw.startsWith("//") ? `https:${raw}` : raw);
  } catch {
    return out; // relative link with no <base>, or unparseable
  }
  out.url = u.href;
  out.scheme = u.protocol.replace(":", "");
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  out.host = host;
  out.hostUnicode = host.includes("xn--") ? toUnicode(host) : host;

  if (u.username || u.password) {
    add("high", "user@host trick", `Text before "@" (${decodeURIComponent(u.username)}) is a username, the real host is ${host}`);
  }
  if (isIPv4(host) || host.startsWith("[")) {
    const authority = (raw.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i)?.[1] ?? "").replace(/^.*@/, "").replace(/:\d+$/, "");
    const obfuscated = isIPv4(host) && authority && authority.toLowerCase() !== host;
    add("medium", obfuscated ? "obfuscated IP host" : "raw IP host", obfuscated ? `"${authority}" is the IP address ${host} in disguise` : `Links to an IP address (${host}) instead of a domain`);
  }
  if (host.split(".").some((l) => l.startsWith("xn--"))) add("medium", "punycode host", `${host} displays as ${out.hostUnicode}: check for look-alike characters`);
  if (SHORTENERS.has(host)) add("medium", "URL shortener", `${host} hides the final destination`);
  const free = FREE_HOSTS.find((s) => hostMatches(host, s));
  if (free && !SHORTENERS.has(host)) add("medium", "free / abused hosting", `${free} lets anyone publish a page: commonly abused for phishing`);
  const tld = host.split(".").pop();
  if (RISKY_TLDS.has(tld)) add("low", `.${tld} TLD`, `.${tld} is heavily used for abuse`);
  if (PAYLOAD_EXT.test(u.pathname)) add("medium", "direct file download", `Links straight to a .${u.pathname.split(".").pop().toLowerCase()} file`);
  if (u.protocol === "http:" && /login|signin|verify|account|password|secure|auth/i.test(u.pathname + u.search)) add("low", "credentials over HTTP", "Login-themed page over unencrypted HTTP");
  return out;
}

const HIDDEN_STYLE = /(?:^|;)\s*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*(?:!important)?\s*(?:;|$)|opacity\s*:\s*0(?:\.0+)?\s*(?:!important)?\s*(?:;|$)|max-height\s*:\s*0(?:px)?\s*(?:!important)?\s*(?:;|$))/i;

function hiddenReason(attrs) {
  if (Object.hasOwn(attrs, "hidden")) return "hidden attribute";
  const m = (attrs.style ?? "").replace(/\/\*[\s\S]*?\*\//g, "").match(HIDDEN_STYLE);
  return m ? m[1].replace(/\s+/g, "").replace(/;$/, "") : null;
}

const SCRIPT_TELLS = [
  [/\batob\s*\(/, "atob() Base64 decoding"],
  [/\beval\s*\(/, "eval()"],
  [/document\.write\s*\(/, "document.write()"],
  [/\bunescape\s*\(/, "unescape()"],
  [/(?:window\.|document\.|top\.)?location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(/, "redirect via location"],
  [/new\s+Blob\s*\(|msSaveOrOpenBlob|createObjectURL/, "builds a file in the browser (HTML smuggling)"],
  [/fetch\s*\(|XMLHttpRequest|\$\.(?:ajax|post)\s*\(|sendBeacon/, "sends data with fetch/XHR"],
  [/api\.telegram\.org|discord(?:app)?\.com\/api\/webhooks/i, "posts to a Telegram/Discord bot"],
];

/**
 * Inspect HTML source: returns { links, forms, findings, hosts, counts, title, truncated }.
 * links: [{ tag, attr, text, href, url, scheme, host, hostUnicode, flags: [{severity,label,detail}] }]
 */
export function inspectHtml(input) {
  let html = String(input ?? "");
  const truncated = html.length > MAX_HTML;
  if (truncated) html = html.slice(0, MAX_HTML);
  const tokens = tokenize(html);

  // A <base href> changes how every relative link resolves.
  let base = null;
  const baseTok = tokens.find((t) => t.type === "start" && t.name === "base" && t.attrs.href);
  if (baseTok) {
    try {
      base = new URL(cleanUrl(baseTok.attrs.href)).href;
    } catch {
      base = null;
    }
  }

  const links = [];
  const forms = [];
  const findings = [];
  const seen = new Set();
  const find = (severity, title, detail, attack) => {
    const key = `${severity}|${title}|${detail}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(attack ? { severity, title, detail, attack } : { severity, title, detail });
  };

  const stack = []; // open elements: { name, link?, hidden?, form? }
  let title = "";
  let inlineScripts = 0;
  const scriptTells = new Set();
  const handlers = new Set();

  const addLink = (tag, attr, value, extra = {}) => {
    const info = analyzeLink(value, base);
    if (!["a", "area", "meta", "iframe", "frame", "form", "input", "button"].includes(tag)) info.flags = info.flags.filter((f) => f.label !== "direct file download");
    const link = { tag, attr, text: "", href: info.raw, ...info, ...extra };
    links.push(link);
    return link;
  };

  const currentForm = () => [...stack].reverse().find((e) => e.form)?.form ?? null;

  for (const t of tokens) {
    if (t.type === "text") {
      if (t.raw === "script") {
        if (t.text.trim()) {
          inlineScripts++;
          for (const [re, label] of SCRIPT_TELLS) if (re.test(t.text)) scriptTells.add(label);
        }
        continue;
      }
      if (t.raw === "style") continue;
      if (t.raw === "title") {
        title = t.text.trim();
        continue;
      }
      for (const e of stack) {
        if (e.link) e.link.text += t.text;
        if (e.hidden) e.hiddenText += t.text;
      }
      continue;
    }
    if (t.type === "end") {
      const idx = stack.findLastIndex((e) => e.name === t.name);
      if (idx !== -1) for (const e of stack.splice(idx)) close(e);
      continue;
    }
    if (t.type !== "start") continue;

    const { name, attrs } = t;
    for (const k of Object.keys(attrs)) if (/^on[a-z]+$/.test(k)) handlers.add(k);
    const entry = { name };

    if ((name === "a" || name === "area") && Object.hasOwn(attrs, "href")) {
      if (name === "a") {
        const open = stack.findLastIndex((e) => e.name === "a"); // <a> inside <a> closes the first
        if (open !== -1) for (const e of stack.splice(open)) close(e);
      }
      entry.link = addLink(name, "href", attrs.href, { title: attrs.title ?? "" });
      if (name === "area") entry.link.text = attrs.alt ?? "";
    } else if (name === "img") {
      const a = [...stack].reverse().find((e) => e.link);
      if (a && attrs.alt) a.link.text += ` [image: ${attrs.alt}]`;
      else if (a) a.link.text += " [image]";
      if (attrs.src && /^\s*data:/i.test(attrs.src)) addLink("img", "src", attrs.src);
      else if (attrs.src && /^\s*(https?:)?\/\//i.test(attrs.src)) addLink("img", "src", attrs.src);
    } else if (name === "form") {
      const form = { action: attrs.action ?? "", method: (attrs.method ?? "get").toLowerCase(), inputs: [], hasPassword: false, link: null };
      form.link = addLink("form", "action", attrs.action ?? "");
      forms.push(form);
      entry.form = form;
    } else if (name === "input" || name === "select" || name === "textarea" || name === "button") {
      const type = (attrs.type ?? (name === "input" ? "text" : name)).toLowerCase();
      const field = { name: attrs.name ?? attrs.id ?? "", type };
      let form = currentForm();
      if (!form && attrs.form) form = forms.find((f) => f.id === attrs.form) ?? null;
      if (form) {
        form.inputs.push(field);
        if (type === "password") form.hasPassword = true;
      } else if (type === "password") {
        find("high", "Password field outside a form", "A script probably reads and sends what is typed into it", "T1056.003");
      }
      if (attrs.formaction) addLink(name, "formaction", attrs.formaction);
    } else if (name === "meta" && /^refresh$/i.test(attrs["http-equiv"] ?? "")) {
      const content = attrs.content ?? "";
      const m = content.match(/url\s*=\s*['"]?([^'"]+)['"]?/i) ?? content.match(/^\s*\d+\s*[;,]\s*['"]?([^'"]+)/);
      const link = m ? addLink("meta", "refresh", m[1].trim()) : null;
      find("medium", "Meta refresh redirect", link ? `Sends the browser to ${link.url ?? link.raw} after ${parseInt(content, 10) || 0} s` : `content="${content}"`);
    } else if (name === "iframe" || name === "frame" || name === "embed" || name === "object") {
      const src = attrs.src ?? attrs.data ?? "";
      const link = src ? addLink(name, attrs.src != null ? "src" : "data", src) : null;
      find("medium", `<${name}> embeds another page`, link ? link.url ?? link.raw : "no source attribute");
    } else if (name === "script" && attrs.src) {
      const link = addLink("script", "src", attrs.src);
      if (link.host || link.scheme === "data") find("medium", "External script", link.url ?? link.raw);
    } else if (name === "link" && attrs.href && /stylesheet|icon|preload|prefetch/i.test(attrs.rel ?? "")) {
      addLink("link", "href", attrs.href);
    } else if (name === "base" && attrs.href) {
      find("medium", "<base href> rewrites every relative link", `Relative links resolve against ${base ?? attrs.href}`);
    }
    if (name === "form" && attrs.id) entry.form.id = attrs.id;

    const hidden = hiddenReason(attrs);
    if (hidden) {
      entry.hidden = hidden;
      entry.hiddenText = "";
    }
    if (!VOID.has(name) && !t.selfClose && !RAW_TEXT.has(name)) {
      if (stack.length < 4000) stack.push(entry);
    } else close(entry);
  }
  for (const e of stack.splice(0)) close(e);

  function close(e) {
    if (e.hidden) {
      const text = e.hiddenText.replace(/\s+/g, " ").trim();
      if (text) find("low", `Hidden text (${e.hidden})`, text.length > 160 ? `${text.slice(0, 160)}…` : text);
    }
  }

  // Per-link findings
  for (const l of links) {
    l.text = l.text.replace(/\s+/g, " ").trim();
    const where = l.url ?? l.raw;
    if (l.scheme === "data") {
      if (l.tag === "a" || l.tag === "area" || l.tag === "iframe" || l.tag === "meta" || l.tag === "form" || l.tag === "object" || l.tag === "embed") {
        l.flags.push({ severity: "high", label: "data: URL", detail: `Opens content embedded in the link itself (${l.dataType})` });
      }
      if (l.base64) {
        const imageOnly = l.tag === "img" && /^image\/(png|jpe?g|gif|webp)$/.test(l.dataType);
        l.flags.push({ severity: imageOnly ? "low" : "medium", label: "base64 data URI", detail: `${l.dataType}, ${l.raw.length.toLocaleString()} characters of embedded data` });
      }
    }
    for (const f of l.flags) find(f.severity, `${f.label}${l.tag === "a" ? "" : ` (<${l.tag} ${l.attr}>)`}`, `${f.detail}: ${short(where)}`, LINK_FLAG_ATTACK[f.label]);

    if ((l.tag === "a" || l.tag === "area") && l.text) {
      const claimed = claimedHost(l.text);
      if (claimed && (l.scheme === "javascript" || l.scheme === "data" || l.scheme === "vbscript" || (l.host && !sameSite(claimed, l.host)))) {
        const f = { severity: "high", label: "text shows a different destination", detail: `Text shows ${claimed} but the link goes to ${l.host || l.scheme + ":"}` };
        l.flags.unshift(f);
        l.mismatch = claimed;
        find("high", "Link text shows a different destination", `"${short(l.text, 80)}" actually goes to ${short(where)}`, "T1566.002");
      }
    }
  }

  for (const f of forms) {
    const target = f.link.url ?? (f.action ? f.link.raw : "(no action: submits to the page itself or is sent by script)");
    if (f.hasPassword) {
      f.link.flags.unshift({ severity: "high", label: "credential form", detail: "Form asks for a password" });
      find("high", "Credential form (password field)", `${f.method.toUpperCase()} to ${short(target)} · fields: ${f.inputs.map((i) => i.name || i.type).join(", ") || "none named"}`, "T1056.003");
    }
    if (/^mailto:/i.test(f.action)) find("medium", "Form submits by email", f.action);
  }
  if (inlineScripts) {
    const tells = [...scriptTells];
    find(tells.length ? "medium" : "low", `Inline script${inlineScripts > 1 ? `s (${inlineScripts})` : ""}${tells.length ? " with suspicious calls" : ""}`, tells.length ? tells.join(", ") : "Email clients block scripts, but a saved .html attachment runs them");
  }
  if (handlers.size) find("low", "Event-handler attributes", [...handlers].sort().join(", "));
  if (truncated) find("info", "Input truncated", `Only the first ${MAX_HTML.toLocaleString()} characters were inspected`);

  const hostCount = new Map();
  for (const l of links) if (l.host) hostCount.set(l.host, (hostCount.get(l.host) ?? 0) + 1);
  const hosts = [...hostCount].map(([host, count]) => ({ host, count, hostUnicode: host.includes("xn--") ? toUnicode(host) : host })).sort((a, b) => b.count - a.count || a.host.localeCompare(b.host));

  const counts = { links: links.length, anchors: links.filter((l) => l.tag === "a" || l.tag === "area").length, forms: forms.length, hosts: hosts.length, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return { links, forms, findings, hosts, counts, title, base, truncated };
}

function short(s, max = 140) {
  const t = String(s);
  return t.length > max ? `${t.slice(0, max)}…` : t;
}

// ATT&CK techniques for per-link flags, by label (used when they are rolled up into findings).
const LINK_FLAG_ATTACK = {
  "data: URL": "T1027.006",
  "user@host trick": "T1566.002",
  "punycode host": "T1583.001",
  "direct file download": "T1204.001",
};
