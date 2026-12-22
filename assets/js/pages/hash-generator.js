import { hashAll, identifyHash } from "../lib/hash.js";
import { $, copyButton, errorBox, h, live, pill, pivotLinks } from "../ui.js";

const MAX_BYTES = 512 * 1024 * 1024;
let lastHashes = null;
let runId = 0;

function show(hashes) {
  lastHashes = hashes;
  const want = $("#compare").value.trim().toLowerCase();
  const alg = identifyHash(want);
  $("#results").replaceChildren(
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h(
          "tbody",
          {},
          Object.entries(hashes).map(([name, value]) =>
            h(
              "tr",
              {},
              h("th", { scope: "row" }, name),
              h("td.mono", {}, value, alg === name ? " " : "", alg === name ? pill(value === want ? "ok" : "high", value === want ? "match" : "no match") : ""),
              h("td", {}, copyButton(value), " ", pivotLinks(value, { MD5: "md5", "SHA-1": "sha1", "SHA-256": "sha256" }[name])),
            ),
          ),
        ),
      ),
    ),
    want && !alg ? errorBox("The comparison value is not a valid MD5, SHA-1, SHA-256 or SHA-512 hex digest.") : "",
  );
}

async function hashBytes(bytes, label) {
  const id = ++runId;
  $("#source").textContent = `Hashing ${label}…`;
  const hashes = await hashAll(bytes);
  if (id !== runId) return;
  $("#source").textContent = `Hashes of ${label}`;
  show(hashes);
}

$("#file").addEventListener("change", async () => {
  const file = $("#file").files[0];
  if (!file) return;
  if (file.size > MAX_BYTES) {
    $("#results").replaceChildren(errorBox("Files over 512 MB are too large to hash in the browser."));
    return;
  }
  $("#text").value = "";
  await hashBytes(new Uint8Array(await file.arrayBuffer()), `${file.name} (${file.size.toLocaleString()} bytes)`);
});

live([$("#text")], () => {
  const text = $("#text").value;
  if (!text && lastHashes && $("#file").files.length) return; // keep the file's hashes
  $("#file").value = "";
  hashBytes(new TextEncoder().encode(text), text ? `the text (${text.length.toLocaleString()} characters)` : "empty text");
}, 150);

$("#compare").addEventListener("input", () => lastHashes && show(lastHashes));
