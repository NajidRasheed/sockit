import { fingerprints, loadCertificates, parseCertificate } from "../lib/x509.js";
import { $, copyButton, empty, errorBox, findingsList, h, iocActions, live, ticketButton } from "../ui.js";

// Fictional sample: CN=intranet.acme.example, issued by a made-up internal CA.
const SAMPLE = `-----BEGIN CERTIFICATE-----
MIIDmzCCA0KgAwIBAgIGGis8TV5vMAoGCCqGSM49BAMCMGMxCzAJBgNVBAYTAlVT
MRkwFwYDVQQKDBBBY21lIEV4YW1wbGUgTHRkMREwDwYDVQQLDAhTZWN1cml0eTEm
MCQGA1UEAwwdQWNtZSBFeGFtcGxlIEludGVybmFsIFJvb3QgQ0EwHhcNMjYxMjIx
MTEyNDEzWhcNMjkwMzI1MTEyNDEzWjB2MQswCQYDVQQGEwJVUzEWMBQGA1UECAwN
RXhhbXBsZSBTdGF0ZTEUMBIGA1UEBwwLU3ByaW5nZmllbGQxGTAXBgNVBAoMEEFj
bWUgRXhhbXBsZSBMdGQxHjAcBgNVBAMMFWludHJhbmV0LmFjbWUuZXhhbXBsZTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKAbynKXxJKJVG0vsQD6Ddjv
KE++au2sLDJJmsRRUPTEMVlJhV149fNC5czXEaOxTaVXdB4twFNuReLfzBWHJ/qz
1jhpxV9dqQ1IHUsTLEg+0CL2KyA+nl9FiTfAmYn7hBG0BtFXsqn7fnH7/kg7AeoD
jY8no+rFf0R1RShNKpIkERCq8btUgohdHjSM6mwlvaSqikCk08mH3RbWkR2/rlcf
HPD0sF0fFacPh3kKzFINtINu1n+HM5yUnGnRzHcWBS75rTBkTFsO9P+ENpSt0ca4
eQuqRWUDPGQSE/RRRb8jgd7HvRrXK6czIKZ7cihXecATCONwOafr9SD38l+bmCcC
AwEAAaOCAQIwgf8wCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYw
FAYIKwYBBQUHAwEGCCsGAQUFBwMCMIGCBgNVHREEezB5ghVpbnRyYW5ldC5hY21l
LmV4YW1wbGWCEyouYXBwcy5hY21lLmV4YW1wbGWHBMAAAgqHECABDbgAAAAAAAAA
AAAAABCBE2l0LW9wc0BhY21lLmV4YW1wbGWGHmh0dHBzOi8vaW50cmFuZXQuYWNt
ZS5leGFtcGxlLzAdBgNVHQ4EFgQU5l5IoIs9JIYURdCqkH5yDU53NzMwHwYDVR0j
BBgwFoAUDOJ+sCC9bZiazTmOOI2q9+mbkbowCgYIKoZIzj0EAwIDRwAwRAIgczsT
Y6XxCV8fTHl9Ya7Z80507mF01VarygY5Gh2r5DACIEWaOgIJVDVEEO/ORjdmiIAo
/rGxtgvO5koIxTpbyY/d
-----END CERTIFICATE-----`;

let fileBytes = null;
let runId = 0;

function kv(rows) {
  return h("dl.kv", {}, rows.filter(Boolean).flatMap(([k, v, copy]) => [h("dt", {}, k), h("dd", {}, h("span.mono", {}, v), copy ? [" ", copyButton(v)] : null)]));
}

function nameRows(name) {
  return name.attrs.length ? name.attrs.map((a) => [a.type, a.value]) : [["(empty)", ""]];
}

// A SAN entry as an indicator: DNS names (wildcards trimmed) and IP addresses.
function sanIoc(s) {
  if (/dns/i.test(s.type)) return { type: "domain", value: s.value.replace(/^\*\./, "") };
  if (/ip/i.test(s.type)) return { type: s.value.includes(":") ? "ipv6" : "ipv4", value: s.value };
  return null;
}

function ticket(c, fp, title) {
  const problems = c.flags.filter((f) => f.severity !== "info");
  return {
    summary: `Certificate ${title}: ${problems.length ? `${problems.length} issue${problems.length === 1 ? "" : "s"}` : "no issues found"}, valid ${c.notBefore.iso} to ${c.notAfter.iso}`,
    findings: problems,
    iocs: c.extensions.san.map(sanIoc).filter(Boolean),
    notes: [`Subject: ${c.subject.text}`, `Issuer: ${c.issuer.text}`, `Serial: ${c.serialColon}`, `SHA-256 fingerprint: ${fp.sha256}`, `SHA-1 fingerprint: ${fp.sha1}`].join("\n"),
  };
}

async function certPanel(der, index, total) {
  const c = parseCertificate(der, { now: new Date() });
  const fp = await fingerprints(der);
  const e = c.extensions;
  const keyText = c.publicKey.algorithm === "RSA" ? `RSA ${c.publicKey.bits} bits (e=${c.publicKey.exponent})` : c.publicKey.algorithm === "EC" ? `EC ${c.publicKey.curve ?? "unknown curve"}${c.publicKey.bits ? ` (${c.publicKey.bits} bits)` : ""}` : `${c.publicKey.algorithm}${c.publicKey.bits ? ` (${c.publicKey.bits} bits)` : ""}`;
  const title = c.subject.get("CN")[0] ?? c.subject.text ?? "Certificate";
  return h(
    "div.stack",
    {},
    total > 1 ? h("h2", {}, `Certificate ${index + 1} of ${total}: ${title}`) : null,
    h(
      "div.cols",
      {},
      h("div.panel", {}, h("div.toolbar.top", {}, h("h2", {}, "Findings"), h("span.spacer"), ticketButton(() => ticket(c, fp, title))), findingsList(c.flags)),
      h(
        "div.panel",
        {},
        h("h2", {}, "Summary"),
        kv([
          ["Subject", c.subject.text],
          ["Issuer", c.issuer.text],
          ["Version", `v${c.version}`],
          ["Serial", c.serialColon, true],
          ["Signature", c.signatureAlgorithm.name],
          ["Public key", keyText],
          ["Not before", `${c.notBefore.iso} (${c.notBefore.type})`],
          ["Not after", `${c.notAfter.iso} (${c.notAfter.type})`],
          ["Validity", `${c.validityDays.toLocaleString()} days`],
          ["CA", c.isCA ? `yes${e.basicConstraints?.pathLen != null ? `, path length ${e.basicConstraints.pathLen}` : ""}` : "no"],
          ["Self-signed", c.selfSigned ? "yes (issuer = subject)" : "no"],
        ]),
      ),
    ),
    h(
      "div.cols",
      {},
      h("div.panel", {}, h("h2", {}, "Subject"), kv(nameRows(c.subject))),
      h("div.panel", {}, h("h2", {}, "Issuer"), kv(nameRows(c.issuer))),
    ),
    h(
      "div.panel",
      {},
      h("h2", {}, `Subject alternative names (${e.san.length})`),
      e.san.length
        ? h(
            "div.table-wrap",
            {},
            h("table.data", {}, h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Type"), h("th", { scope: "col" }, "Value"))), h("tbody", {}, e.san.map((s) => h("tr", {}, h("td", {}, s.type), h("td", {}, h("span.mono", {}, s.value), sanIoc(s) ? [" ", iocActions(sanIoc(s).value, sanIoc(s).type)] : null))))),
          )
        : empty("No subjectAltName extension."),
    ),
    h(
      "div.panel",
      {},
      h("h2", {}, "Extensions"),
      kv([
        e.keyUsage && ["Key usage", e.keyUsage.join(", ") || "(none)"],
        e.extKeyUsage && ["Extended key usage", e.extKeyUsage.map((x) => (x.name === x.oid ? x.oid : `${x.name} (${x.oid})`)).join("\n")],
        e.basicConstraints && ["Basic constraints", `CA: ${e.basicConstraints.ca}${e.basicConstraints.pathLen != null ? `, pathLen: ${e.basicConstraints.pathLen}` : ""}`],
        ["All extensions", e.list.length ? e.list.map((x) => `${x.name === x.oid ? x.oid : x.name}${x.critical ? " (critical)" : ""}`).join("\n") : "(none)"],
      ]),
    ),
    h("div.panel", {}, h("h2", {}, "Fingerprints"), kv([["SHA-256", fp.sha256, true], ["SHA-1", fp.sha1, true]])),
  );
}

async function render() {
  const id = ++runId;
  const text = $("#input").value;
  const source = fileBytes ?? (text.trim() ? text : null);
  if (!source) return $("#results").replaceChildren(empty("Paste a certificate or open a .crt/.cer/.pem/.der file."));
  try {
    const ders = loadCertificates(source).slice(0, 10);
    const panels = [];
    for (let i = 0; i < ders.length; i++) {
      try {
        panels.push(await certPanel(ders[i], i, ders.length));
      } catch (err) {
        panels.push(errorBox(`Certificate ${i + 1}: could not decode (${err.message}). Is it a certificate rather than a key or CSR?`));
      }
    }
    if (id === runId) $("#results").replaceChildren(...panels);
  } catch (err) {
    if (id === runId) $("#results").replaceChildren(errorBox(err.message));
  }
}

$("#file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  fileBytes = new Uint8Array(await file.arrayBuffer());
  $("#input").value = "";
  render();
});
$("#sample").addEventListener("click", () => {
  fileBytes = null;
  $("#file").value = "";
  $("#input").value = SAMPLE;
  render();
});
$("#clear").addEventListener("click", () => {
  fileBytes = null;
  $("#file").value = "";
  $("#input").value = "";
  render();
});
live([$("#input")], () => {
  if ($("#input").value.trim()) {
    fileBytes = null;
    $("#file").value = "";
  }
  render();
});
