import { decodeJwt } from "../lib/jwt.js";
import { relative } from "../lib/time.js";
import { $, copyButton, empty, errorBox, findingsList, h, live, ticketButton } from "../ui.js";

const b64u = (o) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const now = Math.floor(Date.now() / 1000);
const SAMPLE = `${b64u({ alg: "HS256", typ: "JWT" })}.${b64u({ sub: "j.doe@corp.example", name: "J Doe", roles: ["helpdesk"], iat: now - 7200, exp: now - 3600, iss: "https://sso.corp.example" })}.c2lnbmF0dXJlLW5vdC12ZXJpZmllZA`;

function ticket(r) {
  const p = r.payload ?? {};
  const who = [p.sub && `sub=${p.sub}`, p.iss && `iss=${p.iss}`, p.aud && `aud=${[p.aud].flat().join(",")}`].filter(Boolean).join(" ");
  const high = r.warnings.some((w) => w.severity === "high");
  return {
    summary: `JWT ${r.header?.alg ?? "?"}${who ? ` ${who}` : ""}: ${high ? "unsafe token" : r.warnings.length ? `${r.warnings.length} warning${r.warnings.length === 1 ? "" : "s"}` : "no issues in the claims"} (signature not verified)`,
    findings: r.warnings.map((w) => ({ ...w, title: w.message })),
    notes: r.times.map((t) => `${t.claim}: ${t.date.toISOString().replace(".000Z", "Z")}`).join("\n"),
  };
}

function render() {
  const raw = $("#input").value.trim();
  if (!raw) {
    $("#results").replaceChildren(empty("Paste a token above."));
    return;
  }
  let r;
  try {
    r = decodeJwt(raw);
  } catch (err) {
    $("#results").replaceChildren(errorBox(err.message));
    return;
  }
  const json = (o) => JSON.stringify(o, null, 2);
  $("#results").replaceChildren(
    h("div.panel", {}, h("div.toolbar.top", {}, h("h2", {}, "Checks"), h("span.spacer"), ticketButton(() => ticket(r))), findingsList(r.warnings.length ? r.warnings.map((w) => ({ ...w, title: w.message })) : [{ severity: "info", title: "No issues in the claims (signature not verified)" }])),
    h(
      "div.cols",
      {},
      h("div.panel", {}, h("div.layer-label", {}, "Header", copyButton(json(r.header))), h("pre.output", {}, json(r.header))),
      h("div.panel", {}, h("div.layer-label", {}, "Payload", copyButton(json(r.payload))), h("pre.output", {}, json(r.payload))),
    ),
    r.times.length
      ? h(
          "div.panel",
          {},
          h("h2", {}, "Times"),
          h("dl.kv", {}, r.times.map((t) => [h("dt", {}, t.claim), h("dd", {}, `${t.date.toISOString().replace(".000Z", "Z")} (${relative(t.date.getTime())})`)])),
        )
      : null,
  );
}

$("#sample").addEventListener("click", () => { $("#input").value = SAMPLE; render(); });
$("#clear").addEventListener("click", () => { $("#input").value = ""; render(); });
live([$("#input")], render);
