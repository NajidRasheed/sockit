import { extractIocs } from "../lib/ioc.js";
import { extractStrings, inspectFile } from "../lib/fileinspect.js";
import { hashAll } from "../lib/hash.js";
import { $, copyButton, download, empty, findingsList, h } from "../ui.js";

const MAX_STRINGS_BYTES = 20 * 1024 * 1024;

function kv(rows) {
  return h("dl.kv", {}, rows.filter(Boolean).flatMap(([k, v, copy]) => [h("dt", {}, k), h("dd", {}, h("span.mono", {}, v), copy ? [" ", copyButton(v)] : null)]));
}

async function inspect(file) {
  $("#results").replaceChildren(empty(`Reading ${file.name}…`));
  const bytes = new Uint8Array(await file.arrayBuffer());
  const r = inspectFile(bytes, file.name);
  const hashes = await hashAll(bytes);
  const strings = extractStrings(bytes.subarray(0, MAX_STRINGS_BYTES), 6);
  const iocs = extractIocs(strings.join("\n"));
  const iocRows = Object.entries(iocs).filter(([, v]) => v.length);

  $("#results").replaceChildren(
    h(
      "div.cols",
      {},
      h("div.panel", {}, h("h2", {}, "Verdict"), findingsList(r.flags.map((f) => ({ ...f, title: f.message })))),
      h(
        "div.panel",
        {},
        h("h2", {}, "File"),
        kv([
          ["Name", file.name],
          ["Size", `${bytes.length.toLocaleString()} bytes`],
          ["Detected type", r.type],
          ["Entropy", `${r.entropy.toFixed(2)} / 8 bits per byte`],
          r.pe && ["Architecture", r.pe.architecture],
          r.pe && ["PE kind", `${r.pe.kind}, ${r.pe.sections} sections`],
          r.pe && ["Compiled (header)", r.pe.compiled.toISOString().replace(".000", "")],
        ]),
      ),
    ),
    h("div.panel", {}, h("h2", {}, "Hashes"), kv(Object.entries(hashes).map(([k, v]) => [k, v, true]))),
    h("div.panel", {}, h("h2", {}, "First 64 bytes"), h("pre.big-output", {}, r.headHex.match(/.{1,32}/g)?.map((l) => l.match(/../g).join(" ")).join("\n") ?? "")),
    h(
      "div.panel",
      {},
      h("h2", {}, `Indicators in strings (${iocRows.reduce((n, [, v]) => n + v.length, 0)})`),
      iocRows.length ? h("dl.kv", {}, iocRows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, h("span.mono", {}, v.slice(0, 50).join("\n")))])) : empty("No URLs, IPs, domains or hashes found in the strings."),
    ),
    h(
      "div.panel",
      {},
      h("div.toolbar.top", {}, h("h2", {}, `Strings (${strings.length.toLocaleString()})`), h("span.spacer"), h("button.small", { type: "button", onclick: () => download(`${file.name}.strings.txt`, strings.join("\n")) }, "Download all")),
      h("pre.big-output.scroll", {}, strings.slice(0, 400).join("\n")),
    ),
  );
}

$("#file").addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (file) inspect(file).catch((err) => $("#results").replaceChildren(empty(`Could not read the file: ${err.message}`)));
});
$("#results").replaceChildren(empty("Choose a file to inspect."));
