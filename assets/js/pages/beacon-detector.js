import { analyzeBeacons, fmtDuration, isIPv4, reportText, resultsCsv } from "../lib/c2timing.js";
import { $, copyButton, download, empty, errorBox, findingsList, h, live, pill, pivotLinks, sendToMenu } from "../ui.js";

// ---------------------------------------------------------------- fictional samples (seeded, so they never change)

function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const START = Date.UTC(2026, 11, 20, 8, 0, 0);
const pickOf = (r, arr) => arr[Math.floor(r() * arr.length)];
const isoS = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

/** Normal browsing: short bursty sessions at random times. */
function browsing(r, hosts, sites, endMs, sessions, emit) {
  for (let s = 0; s < sessions; s++) {
    let t = START + r() * (endMs - START);
    const src = pickOf(r, hosts);
    const site = pickOf(r, sites);
    const n = 3 + Math.floor(r() * 25);
    for (let i = 0; i < n && t < endMs; i++) {
      emit(t, src, site);
      t += (r() < 0.7 ? r() * 4 : 5 + r() * 90) * 1000;
    }
  }
}

function proxySample() {
  const r = prng(2312);
  const end = START + 12 * 3600e3;
  const rows = [];
  const add = (t, src, host, port, method, path, status, out, inn, ua = BROWSER) => rows.push([t, src, host, port, method, path, status, Math.round(out), Math.round(inn), ua]);
  // The beacon: 60 s ±10%, the odd missed check-in, near-identical request sizes.
  for (let t = START + 37e3; t < end; t += 60e3 * (0.9 + 0.2 * r())) {
    if (r() < 0.03) continue;
    add(t, "10.0.5.23", "cdn-update.example", 443, "POST", "/api/v2/sync", 200, 410 + r() * 24, 180 + r() * 40, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  }
  // Benign but regular: an hourly update check.
  for (let t = START + 125e3; t < end; t += 3600e3 + r() * 2e3) add(t, "10.0.5.40", "updates.vendor.example", 443, "GET", "/check?product=editor&ver=4.2", 200, 320, 950, "VendorUpdater/4.2");
  const hosts = ["10.0.5.11", "10.0.5.14", "10.0.5.17", "10.0.5.23", "10.0.5.29", "10.0.5.40", "10.0.5.52"];
  const sites = ["news-portal.example", "intranet.northwind-trading.example", "wiki.northwind-trading.example", "search.example", "video-stream.example", "static.cdn-assets.example", "webmail.acmebank.example", "shop.fabrikam-outdoor.example"];
  browsing(r, hosts, sites, end, 110, (t, src, site) => add(t, src, site, 443, "GET", pickOf(r, ["/", "/index.html", "/img/logo.png", "/css/main.css", "/api/feed", "/search?q=report"]), 200, 300 + r() * 900, 500 + r() * 90000));
  rows.sort((a, b) => a[0] - b[0]);
  const q = (v) => (/[",]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
  return ["timestamp,src_ip,dst_host,dst_port,method,url_path,status,bytes_out,bytes_in,user_agent"]
    .concat(rows.map(([t, ...rest]) => [isoS(t), ...rest].map(q).join(",")))
    .join("\n");
}

function zeekSample() {
  const r = prng(77);
  const end = START + 12 * 3600e3;
  const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const uid = () => "C" + Array.from({ length: 17 }, () => ALNUM[Math.floor(r() * ALNUM.length)]).join("");
  const rows = [];
  const add = (t, src, dst, port, proto, svc, dur, ob, rb, state = "SF") =>
    rows.push([t, src, 49152 + Math.floor(r() * 16000), dst, port, proto, svc, dur, ob, rb, state]);
  // The beacon: 300 s ±5% to an external IP over TLS.
  for (let t = START + 211e3; t < end; t += 300e3 * (0.95 + 0.1 * r())) add(t, "10.0.7.14", "203.0.113.77", 443, "tcp", "ssl", (0.4 + r() * 0.3).toFixed(6), 220 + Math.floor(r() * 30), 1100 + Math.floor(r() * 400));
  // Benign but regular: NTP every 1024 s.
  for (let t = START + 64e3; t < end; t += 1024e3 + r() * 50) add(t, "10.0.7.20", "192.0.2.123", 123, "udp", "ntp", "0.012000", 48, 48);
  // Noise: web sessions and DNS lookups at random times.
  const hosts = ["10.0.7.11", "10.0.7.14", "10.0.7.18", "10.0.7.20", "10.0.7.26", "10.0.7.31"];
  const dsts = ["198.51.100.10", "198.51.100.24", "198.51.100.73", "203.0.113.15", "203.0.113.140", "192.0.2.80"];
  browsing(r, hosts, dsts, end, 90, (t, src, dst) => add(t, src, dst, r() < 0.85 ? 443 : 80, "tcp", r() < 0.85 ? "ssl" : "http", (r() * 20).toFixed(6), 300 + Math.floor(r() * 2000), 800 + Math.floor(r() * 200000)));
  for (let i = 0; i < 500; i++) add(START + r() * (end - START), pickOf(r, hosts), "10.0.0.53", 53, "udp", "dns", "0.002000", 40 + Math.floor(r() * 30), 60 + Math.floor(r() * 200));
  rows.sort((a, b) => a[0] - b[0]);
  const fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state"];
  const head = [
    "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tconn", "#open\t2026-12-20-08-00-00",
    `#fields\t${fields.join("\t")}`, "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring",
  ];
  return head.concat(rows.map(([t, src, sp, dst, dp, proto, svc, dur, ob, rb, st]) => [(t / 1000).toFixed(6), uid(), src, sp, dst, dp, proto, svc, dur, ob, rb, st].join("\t"))).join("\n");
}

function dnsSample() {
  const r = prng(4040);
  const end = START + 3 * 3600e3;
  const ev = [];
  const add = (t, src, name, type) => ev.push({ t, src, name, type });
  const hex = (n) => Array.from({ length: n }, () => "0123456789abcdef"[Math.floor(r() * 16)]).join("");
  // The beacon: every 30 s, a fresh random label under t.data-sync.example, TXT record.
  for (let t = START + 9e3; t < end; t += 30e3 * (0.95 + 0.1 * r())) add(t, "10.0.9.31", `${hex(10 + Math.floor(r() * 12))}.t.data-sync.example`, "TXT");
  const hosts = ["10.0.9.12", "10.0.9.17", "10.0.9.31", "10.0.9.44", "10.0.9.58"];
  const names = ["intranet.northwind-trading.example", "news-portal.example", "www.search.example", "login.acmebank.example", "static.cdn-assets.example", "mail.northwind-trading.example", "video-stream.example"];
  browsing(r, hosts, names, end, 70, (t, src, name) => add(t, src, name, r() < 0.8 ? "A" : "AAAA"));
  ev.sort((a, b) => a.t - b.t);
  return ev
    .map((e) => JSON.stringify({
      "@timestamp": new Date(e.t).toISOString(),
      event: { category: "network", dataset: "dns" },
      source: { ip: e.src, port: 50000 + Math.floor(r() * 15000) },
      destination: { ip: "10.0.0.53", port: 53 },
      dns: { question: { name: e.name, type: e.type } },
    }))
    .join("\n");
}

const SAMPLES = { proxy: proxySample, zeek: zeekSample, dns: dnsSample };
const MAX_ROWS = 300;

// ---------------------------------------------------------------- rendering

const iocType = (v) => (isIPv4(v) ? "ipv4" : /^[0-9a-f:]+$/i.test(v) && v.includes(":") ? "ipv6" : "domain");
const pct = (x) => `${Math.round(x * 100)}%`;
const iso = (ms) => new Date(ms).toISOString().replace("T", " ").replace(".000Z", "Z");

function scorePill(r) {
  return pill(r.severity, String(r.score));
}

function histogramView(r) {
  const bins = r.histogram;
  if (!bins.length) return null;
  const max = Math.max(...bins.map((b) => b.count));
  return h(
    "div",
    {},
    h("p.hint", {}, `Interval histogram (${r.stats.n} intervals${bins.at(-1)?.overflow ? `; last bar = gaps above ${fmtDuration(bins.at(-1).from)}` : ""})`),
    h(
      "div.beacon-hist",
      { role: "img", "aria-label": `Histogram of ${r.stats.n} intervals` },
      bins.map((b) => {
        const bar = h(`span${b.overflow ? ".gap" : ""}`, { title: `${fmtDuration(b.from)} – ${fmtDuration(b.to)}: ${b.count}` });
        bar.style.height = `${Math.max(2, (b.count / max) * 100)}%`;
        return bar;
      }),
    ),
    h("div.beacon-hist-axis", {}, h("span", {}, fmtDuration(bins[0].from)), h("span", {}, fmtDuration(bins.at(-1).to))),
  );
}

function detailsView(r) {
  const st = r.stats;
  const stamps = r.times.slice(0, 50).map((t, i) => `${iso(t)}${i ? `  +${fmtDuration((t - r.times[i - 1]) / 1000)}` : ""}`);
  return h(
    "details",
    {},
    h("summary", {}, "Why this score, intervals and timestamps"),
    h(
      "div.stack",
      {},
      h("dl.kv", {}, r.components.flatMap((c) => [h("dt", {}, `${c.label} (${Math.round(c.weight * 100)}%)`), h("dd", {}, h("strong", {}, pct(c.value)), " · ", c.detail)]),
        h("dt", {}, "Evidence factor"), h("dd", {}, `${pct(r.confidence)} (${st.n} intervals; full weight from 20)`)),
      h("p.mono.small", {}, `mean ${fmtDuration(st.mean)} · median ${fmtDuration(st.median)} · stdev ${fmtDuration(st.stdev)} · MAD ${fmtDuration(st.mad)} · CV ${st.cv.toFixed(2)} · Bowley ${st.bowley.toFixed(2)} · min ${fmtDuration(st.min)} · max ${fmtDuration(st.max)}`),
      r.notes.length ? h("ul", {}, r.notes.map((n) => h("li", {}, n))) : null,
      r.sampleNames.length ? h("p", {}, "Example names: ", h("code.mono", {}, r.sampleNames.join("  "))) : null,
      histogramView(r),
      h("p.hint", {}, `First ${stamps.length} of ${r.times.length} check-ins (UTC):`),
      h("pre.mono", {}, stamps.join("\n")),
    ),
  );
}

function resultsTable(res) {
  if (!res.results.length) {
    return h("div.panel", {}, h("h2", {}, "Pairs"), empty(res.pairs ? `None of the ${res.pairs} source/destination pairs had ${res.options.minEvents} check-ins${res.options.minSpan ? ` over ${fmtDuration(res.options.minSpan)}` : ""}. Lower the minimum or paste a longer log.` : "No events were parsed."));
  }
  const rows = res.results.slice(0, MAX_ROWS);
  const COLS = 11;
  return h(
    "div.panel",
    {},
    h("div.toolbar.top", {}, h("h2", {}, `Scored pairs (${res.results.length})`), h("span.spacer"), h("button.small.ghost", { type: "button", onclick: () => download("beacon-results.csv", resultsCsv(res), "text/csv") }, "Download CSV")),
    h(
      "div.table-wrap",
      {},
      h(
        "table.data",
        {},
        h("thead", {}, h("tr", {}, ["Score", "Source", "Destination", "Port", "Check-ins", "Median", "Sleep ≈", "Jitter", "Span", "Bytes CV", "Verdict"].map((t) => h("th", {}, t)))),
        h(
          "tbody",
          {},
          rows.flatMap((r) => [
            h(
              "tr",
              {},
              h("td", {}, scorePill(r)),
              h("td.mono", {}, r.src),
              h("td.mono", {}, r.dst, " ", pivotLinks(r.dst, iocType(r.dst)), " ", sendToMenu(r.dst, iocType(r.dst))),
              h("td", {}, r.port ?? "–"),
              h("td", {}, String(r.checkins), r.connections !== r.checkins ? h("span.hint", {}, ` (${r.connections} events)`) : null),
              h("td", {}, fmtDuration(r.stats.median)),
              h("td", {}, fmtDuration(r.stats.dominant)),
              h("td", {}, `±${r.jitterPct}%`),
              h("td", {}, fmtDuration(r.span)),
              h("td", {}, r.bytes ? r.bytes.cv.toFixed(2) : "–"),
              h("td", {}, r.verdict),
            ),
            h("tr.beacon-more", {}, h("td", { colspan: COLS }, detailsView(r))),
          ]),
        ),
      ),
    ),
    res.results.length > rows.length ? h("p.hint", {}, `Showing the top ${rows.length}; download the CSV for all ${res.results.length}.`) : null,
  );
}

function summaryText(res) {
  const parts = [res.format, `${res.parsed.toLocaleString()} of ${res.total.toLocaleString()} lines parsed`, `${res.pairs} pair${res.pairs === 1 ? "" : "s"}`, `${res.results.length} scored`, `${res.tooFew} below the minimum`];
  if (res.allowlisted) parts.push(`${res.allowlisted} allowlisted events ignored`);
  if (res.truncated) parts.push("input cut at 200,000 lines");
  return parts.join(" · ");
}

function options() {
  return {
    minEvents: Number($("#min-events").value) || 6,
    minSpan: Math.max(0, Number($("#min-span").value) || 0) * 60,
    allowlist: $("#allowlist").value,
  };
}

function render() {
  const raw = $("#input").value;
  if (!raw.trim()) {
    $("#results").replaceChildren(empty("Paste a log above, open a file or load a sample."));
    return;
  }
  let res;
  try {
    res = analyzeBeacons(raw, options());
  } catch (e) {
    $("#results").replaceChildren(errorBox(`Could not analyse this input: ${e.message}`));
    return;
  }
  if (!res.parsed) {
    $("#results").replaceChildren(errorBox("No events found. Each event needs a timestamp, a source and a destination (see the formats below)."));
    return;
  }
  $("#results").replaceChildren(
    h("div.toolbar.top", {}, h("p.hint", {}, summaryText(res)), h("span.spacer"), copyButton(() => reportText(res), "Copy report")),
    h("div.panel", {}, h("h2", {}, "Findings"), findingsList(res.findings)),
    resultsTable(res),
  );
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = SAMPLES[b.dataset.sample]();
    render();
  }),
);
$("#clear").addEventListener("click", () => {
  $("#input").value = "";
  $("#file").value = "";
  render();
});
$("#file").addEventListener("change", async () => {
  const file = $("#file").files[0];
  if (!file) return;
  $("#input").value = await file.text();
  render();
});
live([$("#input"), $("#min-events"), $("#min-span"), $("#allowlist")], render, 250);
