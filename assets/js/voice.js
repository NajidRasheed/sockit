// Voice input for search boxes and answer drafts, using the browser's Web Speech API.
//
// Privacy: SOCkit's promise is that nothing you type leaves the device, and the page CSP blocks the page's own
// network requests. Speech recognition is different: it is run by the browser, and most browsers (Chrome
// included) send the audio to their vendor's speech service unless on-device recognition is available. So:
//   1. if the browser can recognise speech on this device, we use that (nothing leaves the device);
//   2. if it can download an on-device model, we offer that download first;
//   3. only otherwise, and only after the user agrees in a prompt that says where audio goes, do we use the
//      browser's online service. "Always allow" is remembered in localStorage under VOICE_CLOUD_KEY.

import { h } from "./ui.js";

const SR = globalThis.SpeechRecognition || globalThis.webkitSpeechRecognition;
export const VOICE_CLOUD_KEY = "sockit-voice-cloud";
export const voiceSupported = () => typeof SR === "function";

const lang = () => document.documentElement.lang && document.documentElement.lang.includes("-") ? document.documentElement.lang : navigator.language || "en-US";
const canForceLocal = () => !!SR && ("processLocally" in SR.prototype || "mode" in SR.prototype);

/** "available" | "downloadable" | "downloading" | "unavailable" for on-device recognition in `language`. */
async function localStatus(language) {
  if (!canForceLocal()) return "unavailable";
  try {
    if (typeof SR.available === "function") return await SR.available({ langs: [language], processLocally: true });
    if (typeof SR.availableOnDevice === "function") return await SR.availableOnDevice(language);
  } catch {
    /* fall through */
  }
  return "unavailable";
}

async function installLocal(language) {
  try {
    if (typeof SR.install === "function") return await SR.install({ langs: [language], processLocally: true });
    if (typeof SR.installOnDevice === "function") return await SR.installOnDevice(language);
  } catch {
    /* fall through */
  }
  return false;
}

const cloudAllowed = () => {
  try {
    return localStorage.getItem(VOICE_CLOUD_KEY) === "1";
  } catch {
    return false;
  }
};

const ERRORS = {
  "not-allowed": "Microphone blocked. Allow it for this site in the browser's address-bar settings.",
  "service-not-allowed": "This browser doesn't allow speech recognition here.",
  "no-speech": "Didn't catch anything. Click the mic and try again.",
  "audio-capture": "No microphone found.",
  network: "The browser's speech service couldn't be reached.",
  "language-not-supported": "Voice input isn't available for this language here.",
};

let current = null; // only one microphone session at a time

/**
 * A mic button for `target` (an <input> or <textarea>). Returns null when the browser has no speech recognition,
 * so callers can skip it. Options:
 *   append: add what you say to the existing text (answer drafts) instead of replacing it (search boxes)
 *   continuous: keep listening through pauses until the button is pressed again
 *   label: visible text next to the icon (default: icon only)
 *   onFinal(text): called after each final phrase
 */
export function micButton(target, { append = false, continuous = false, label = "", onFinal } = {}) {
  if (!voiceSupported()) return null;
  const status = h("span.mic-status", { role: "status", "aria-live": "polite" });
  const panel = h("div.mic-panel", { hidden: true });
  const btn = h(`button.mic-btn${label ? ".with-label" : ""}`, { type: "button", "aria-pressed": "false", title: label || "Speak instead of typing", "aria-label": label || "Voice input" },
    micIcon(), label ? h("span", {}, label) : null);
  const wrap = h("span.mic", {}, btn, panel, status);
  let rec = null;
  let base = "";
  let finals = "";

  const say = (text, kind = "") => {
    status.textContent = text;
    status.className = `mic-status${kind ? ` ${kind}` : ""}`;
  };
  const setOn = (on) => {
    btn.setAttribute("aria-pressed", String(on));
    wrap.classList.toggle("on", on);
  };
  const write = (interim) => {
    const spoken = `${finals}${interim}`.trim();
    if (append) target.value = base + (base && spoken && !/\s$/.test(base) ? " " : "") + spoken;
    else target.value = spoken;
    target.dispatchEvent(new Event("input", { bubbles: true }));
  };

  function stop() {
    rec?.stop();
  }

  function begin(local) {
    current?.stop();
    rec = new SR();
    rec.lang = lang();
    rec.continuous = continuous;
    rec.interimResults = true;
    if (local) {
      if ("processLocally" in rec) rec.processLocally = true;
      else if ("mode" in rec) rec.mode = "ondevice-only";
    }
    base = append ? target.value : "";
    finals = "";
    rec.onresult = (e) => {
      let interim = "";
      for (let i = e.resultIndex; i < e.results.length; i++) {
        const r = e.results[i];
        if (r.isFinal) {
          const text = r[0].transcript.trim();
          finals += (finals ? " " : "") + text;
          onFinal?.(text);
        } else interim += r[0].transcript;
      }
      write(interim ? (finals ? " " : "") + interim : "");
    };
    rec.onerror = (e) => say(ERRORS[e.error] ?? `Voice input stopped (${e.error}).`, "bad");
    rec.onend = () => {
      setOn(false);
      if (status.textContent.startsWith("Listening")) say("");
      if (current === controller) current = null;
      if (finals || append) write("");
      rec = null;
    };
    const controller = { stop };
    current = controller;
    try {
      rec.start();
      setOn(true);
      say(local ? "Listening… (on this device)" : "Listening… (browser speech service)");
      target.focus({ preventScroll: true });
    } catch {
      say("Couldn't start the microphone.", "bad");
    }
  }

  const ask = (text, buttons) => {
    panel.replaceChildren(h("p", {}, text), h("div.mic-panel-actions", {}, buttons));
    panel.hidden = false;
    panel.querySelector("button")?.focus();
  };
  const close = () => {
    panel.hidden = true;
    btn.focus();
  };
  const askCloud = () => ask(
    "On-device speech recognition isn't available in this browser. Voice input would send your audio to the browser's speech service (in Chrome, Google's) to turn it into text. Everything else stays on this device.",
    [
      h("button.small", { type: "button", onclick: () => { panel.hidden = true; begin(false); } }, "Allow once"),
      h("button.small.ghost", { type: "button", onclick: () => { try { localStorage.setItem(VOICE_CLOUD_KEY, "1"); } catch { /* ignore */ } panel.hidden = true; begin(false); } }, "Always allow"),
      h("button.small.ghost", { type: "button", onclick: close }, "Cancel"),
    ]);

  btn.addEventListener("click", async () => {
    if (rec) return stop();
    if (!panel.hidden) return close();
    say("");
    const state = await localStatus(lang());
    if (state === "available") return begin(true);
    if (state === "downloadable" || state === "downloading") {
      return ask("Your browser can download an on-device speech model so voice input never leaves this device. It's a one-time download from your browser's vendor.", [
        h("button.small", { type: "button", onclick: async () => {
          panel.hidden = true;
          say("Downloading the speech model…");
          const ok = await installLocal(lang());
          if (ok !== false && (await localStatus(lang())) === "available") begin(true);
          else { say("The download didn't finish.", "bad"); if (cloudAllowed()) begin(false); else askCloud(); }
        } }, "Download (recommended)"),
        h("button.small.ghost", { type: "button", onclick: () => { panel.hidden = true; if (cloudAllowed()) begin(false); else askCloud(); } }, "Use the online service"),
        h("button.small.ghost", { type: "button", onclick: close }, "Cancel"),
      ]);
    }
    if (cloudAllowed()) return begin(false);
    askCloud();
  });
  panel.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.stopPropagation(); close(); }
  });
  return wrap;
}

function micIcon() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "mic-ico");
  for (const d of ["M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3z", "M5 11a7 7 0 0 0 14 0", "M12 18v3"]) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}
