import { analyzePcap, conversationsCsv, maskSecret, summaryJson } from "../lib/pcap.js";
import { buildSampleCapture } from "../lib/pcap-sample.js";
import { $, copyButton, copyText, download, empty, errorBox, findingsList, h, iocActions, pill, ticketButton } from "../ui.js";

const MAX_ROWS = 300;
const MAX_FILE = 300 * 1024 * 1024;

const n = (x) => Number(x ?? 0).toLocaleString("en-GB");

function fmtBytes(b) {
  if (b < 1024) return `${b} B`;
  const units = ["KB", "MB", "GB"];
  let v = b;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(v < 10 ? 2 : 1)} ${units[i]}`;
}

function fmtDur(s) {
  if (!Number.isFinite(s) || s <= 0) return "0 s";
  if (s < 1) return `${Math.round(s * 1000)} ms`;
  if (s < 60) return `${s.toFixed(2)} s`;
  const hh = Math.floor(s / 3600);
  const mm = Math.floor((s % 3600) / 60);
  const ss = Math.round(s % 60);
  return hh ? `${hh} h ${mm} min ${ss} s` : `${mm} min ${ss} s`;
}

const shortTime = (iso) => (iso ? iso.replace("T", " ").replace("Z", "") : "–");
const ipType = (ip) => (ip.includes(":") ? "ipv6" : "ipv4");

function table(headers, rows) {
  return h(
    "div.table-wrap",
    {},
    h("table.data", {}, h("thead", {}, h("tr", {}, headers.map((t) => h("th", {}, t)))), h("tbody", {}, rows)),
  );
}

function capNote(shown, total, what) {
  return total > shown ? h("p.hint", {}, `Showing the first ${n(shown)} of ${n(total)} ${what}.`) : null;
}

function section(title, count, body, { open = false, tools = null } = {}) {
  return h(
    "details.panel",
    { open },
    h("summary", {}, `${title}${count === null ? "" : ` (${n(count)})`}`),
    tools ? h("div.toolbar.top", {}, h("span.spacer"), tools) : null,
    body,
  );
}

function kindPill(kind) {
  if (kind === "public") return pill("medium", "public");
  if (kind === "documentation") return pill("medium", "public (doc range)");
  return pill("neutral", kind);
}

/* ---------------------------------------------------------------- sections */

function statCards(r) {
  const hosts = r.endpoints.length;
  const external = r.endpoints.filter((e) => e.kind === "public" || e.kind === "documentation").length;
  const worst = ["high", "medium", "low"].find((s) => r.findings.some((f) => f.severity === s));
  const cards = [
    ["Packets", n(r.packets)],
    ["Duration", fmtDur(r.duration)],
    ["Data", fmtBytes(r.totalBytes)],
    ["Conversations", n(r.conversationCount)],
    ["Hosts", `${n(hosts)} (${n(external)} external)`],
    ["DNS names", n(r.dns.uniqueNames)],
    ["HTTP / TLS", `${n(r.http.total)} / ${n(r.tls.total)}`],
    ["Findings", `${n(r.findings.filter((f) => f.severity !== "info").length)}${worst ? ` · worst ${worst}` : ""}`],
  ];
  return h(
    "div.pcap-stats",
    {},
    cards.map(([label, value]) => h("div.pcap-stat", {}, h("span.pcap-stat-value", {}, value), h("span.pcap-stat-label", {}, label))),
  );
}

function overview(r, name) {
  const rows = [
    ["File", name],
    ["Format", r.format],
    ["Link type", r.linktypes.join(", ") || "–"],
    ["Capture start (UTC)", r.start || "–"],
    ["Capture end (UTC)", r.end || "–"],
    ["Duration", fmtDur(r.duration)],
    ["Packets", `${n(r.packets)} (${n(r.ipPackets)} IP)`],
    ["Bytes on the wire", `${n(r.totalBytes)} (${fmtBytes(r.totalBytes)})`],
    r.capturedBytes !== r.totalBytes ? ["Bytes captured", `${n(r.capturedBytes)} (snap length cut some packets)`] : null,
    r.fragments ? ["IP fragments", n(r.fragments)] : null,
    r.vlanTagged ? ["VLAN-tagged frames", n(r.vlanTagged)] : null,
  ].filter(Boolean);
  const protoRows = r.protocols.map((p) => h("tr", {}, h("td", {}, p.name), h("td", {}, n(p.packets)), h("td", {}, fmtBytes(p.bytes)), h("td", {}, r.packets ? `${((p.packets / r.packets) * 100).toFixed(1)}%` : "–")));
  return h(
    "div.cols",
    {},
    h("div.panel", {}, h("h2", {}, "Overview"), h("dl.kv", {}, rows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]))),
    h("div.panel", {}, h("h2", {}, "Protocols"), protoRows.length ? table(["Protocol", "Packets", "Bytes", "Share"], protoRows) : empty("Nothing decoded.")),
  );
}

function conversationsSection(r, name) {
  const rows = r.conversations.slice(0, MAX_ROWS).map((c) =>
    h(
      "tr",
      {},
      h("td", {}, c.proto, c.app ? h("span.hint", {}, ` ${c.app}`) : null),
      h("td.mono", {}, c.a),
      h("td.mono", {}, c.b),
      h("td", {}, `${n(c.pktsAB)} / ${fmtBytes(c.bytesAB)}`),
      h("td", {}, `${n(c.pktsBA)} / ${fmtBytes(c.bytesBA)}`),
      h("td.mono", {}, shortTime(c.start)),
      h("td", {}, fmtDur(c.duration)),
    ),
  );
  return section(
    "Conversations",
    r.conversationCount,
    [rows.length ? table(["Proto", "A (opened it, when known)", "B", "A → B pkts / bytes", "B → A pkts / bytes", "First seen (UTC)", "Duration"], rows) : empty("No IP conversations."), capNote(rows.length, r.conversationCount, "conversations, by bytes; the CSV has them all")],
    { tools: h("button.small.ghost", { type: "button", onclick: () => download(`${name}.conversations.csv`, conversationsCsv(r), "text/csv") }, "Download CSV") },
  );
}

function endpointsSection(r) {
  const rows = r.endpoints.slice(0, MAX_ROWS).map((e) =>
    h(
      "tr",
      {},
      h("td.mono", {}, e.ip, e.kind === "public" || e.kind === "documentation" ? h("div", {}, iocActions(e.ip, ipType(e.ip))) : null),
      h("td", {}, kindPill(e.kind)),
      h("td", {}, `${n(e.packetsSent)} / ${fmtBytes(e.bytesSent)}`),
      h("td", {}, `${n(e.packetsReceived)} / ${fmtBytes(e.bytesReceived)}`),
      h("td.mono", {}, `${shortTime(e.start)} → ${shortTime(e.end)}`),
    ),
  );
  return section("Endpoints / top talkers", r.endpoints.length, [rows.length ? table(["IP", "Type", "Sent pkts / bytes", "Received pkts / bytes", "First → last seen (UTC)"], rows) : empty("No IP endpoints."), capNote(rows.length, r.endpoints.length, "endpoints, by bytes")]);
}

function dnsSection(r) {
  const d = r.dns;
  const rows = d.names.slice(0, MAX_ROWS).map((x) =>
    h(
      "tr",
      {},
      h("td.mono", {}, x.name, x.longLabel ? [" ", pill("medium", `long label · ${x.labelLength} chars, entropy ${x.entropy}`)] : null),
      h("td", {}, x.types || "–"),
      h("td", {}, `${n(x.queries)} / ${n(x.responses)}`),
      h("td", {}, x.nx ? pill("low", x.rcodes) : x.rcodes || "–"),
      h("td.mono", {}, x.answers.length ? x.answers.flatMap((a, i) => (i ? [h("br"), a] : [a])) : "–"),
    ),
  );
  return section(
    "DNS",
    d.uniqueNames,
    [
      h("p.hint", {}, `${n(d.queries)} queries, ${n(d.responses)} responses, ${n(d.txt)} TXT queries, ${n(d.nx)} NXDOMAIN answers.`),
      rows.length ? table(["Name", "Types", "Queries / responses", "Response codes", "Answers"], rows) : empty("No DNS traffic decoded."),
      capNote(rows.length, d.uniqueNames, "names, most queried first"),
    ],
    { open: d.uniqueNames > 0 && d.uniqueNames <= 60 },
  );
}

function httpSection(r) {
  const list = r.http.requests;
  const rows = list.slice(0, MAX_ROWS).map((q) =>
    h(
      "tr",
      {},
      h("td.mono", {}, shortTime(q.time)),
      h("td.mono", {}, q.client, " → ", q.server),
      h("td", {}, q.method),
      h("td.mono", {}, q.host || "–", h("br"), q.uri.length > 160 ? `${q.uri.slice(0, 160)}…` : q.uri),
      h("td", {}, q.status ?? "–", q.contentType ? h("span.hint", {}, ` ${q.contentType}`) : null),
      h("td.mono", {}, q.ua || "–"),
      h("td", {}, q.flags.length ? q.flags.map((f) => pill(/MZ|executable|content type/.test(f) ? "high" : "medium", f)) : "–"),
    ),
  );
  return section(
    "HTTP",
    list.length,
    [rows.length ? table(["Time (UTC)", "Client → server", "Method", "Host / URI", "Status", "User-agent", "Flags"], rows) : empty("No clear-text HTTP requests seen."), capNote(rows.length, list.length, "requests")],
    { open: list.length > 0 && list.length <= 40 },
  );
}

function tlsSection(r) {
  const list = r.tls.hellos;
  const rows = list.slice(0, MAX_ROWS).map((t) =>
    h(
      "tr",
      {},
      h("td.mono", {}, t.sni ?? pill("medium", "no SNI"), t.sni ? h("div", {}, iocActions(t.sni, "domain")) : null),
      h("td.mono", {}, t.port === 443 ? t.serverIp : `${t.serverIp}:${t.port}`, " ", kindPill(t.kind)),
      h("td", {}, t.version, t.alpn ? h("span.hint", {}, ` ${t.alpn}`) : null),
      h("td", {}, n(t.count)),
      h("td.mono", {}, h("span", { title: t.ja3 }, t.ja3Hash), " ", copyButton(t.ja3, "JA3 string"), t.partial ? h("span.hint", {}, " (hello cut short)") : null),
    ),
  );
  return section("TLS ClientHello", r.tls.total, [rows.length ? table(["SNI", "Server", "Version · ALPN", "Hellos", "JA3 MD5"], rows) : empty("No TLS ClientHello seen."), capNote(rows.length, list.length, "server / SNI / JA3 combinations")], { open: list.length > 0 && list.length <= 40 });
}

function credsSection(r) {
  const list = r.credentials;
  if (!list.length) return null;
  const rows = list.map((c) => {
    const pw = h("span.mono", {}, c.password === null ? "–" : maskSecret(c.password) || "(empty)");
    let shown = false;
    const toggle =
      c.password === null || c.password === ""
        ? null
        : h(
            "button.small.ghost",
            {
              type: "button",
              onclick: (e) => {
                shown = !shown;
                pw.textContent = shown ? c.password : maskSecret(c.password);
                e.currentTarget.textContent = shown ? "hide" : "show";
              },
            },
            "show",
          );
    return h("tr", {}, h("td.mono", {}, shortTime(c.time)), h("td", {}, c.proto), h("td.mono", {}, c.client, " → ", c.server), h("td.mono", {}, c.user || "–"), h("td", {}, pw, " ", toggle), h("td", {}, c.note || ""));
  });
  return section("Clear-text credentials", list.length, [h("p.hint", {}, "Passwords are masked; click show to reveal one. Handle them as sensitive data and reset the accounts."), table(["Time (UTC)", "Protocol", "Client → server", "User", "Password", "Note"], rows)], { open: true });
}

function transfersSection(r) {
  if (!r.transfers.length) return null;
  const rows = r.transfers.map((t) => h("tr", {}, h("td.mono", {}, shortTime(t.time)), h("td.mono", {}, t.from, " → ", t.to), h("td.mono", {}, t.url ?? "–"), h("td", {}, t.why)));
  return section("Executables on the wire", r.transfers.length, table(["Time (UTC)", "From → to", "URL", "Why"], rows), { open: true });
}

function beaconSection(r) {
  if (!r.beacons.length) return null;
  const rows = r.beacons.slice(0, 100).map((b) =>
    h(
      "tr",
      {},
      h("td.mono", {}, b.src, " → ", b.port === null ? b.dst : `${b.dst.includes(":") ? `[${b.dst}]` : b.dst}:${b.port}`, "/", b.proto),
      h("td", {}, n(b.starts)),
      h("td", {}, fmtDur(b.mean)),
      h("td", {}, `${b.stdev} s`),
      h("td", {}, b.regular ? pill(b.jitter <= 10 ? "high" : "medium", `${b.jitter}%`) : `${b.jitter}%`),
      h("td.mono", {}, `${shortTime(b.start)} → ${shortTime(b.end)}`),
    ),
  );
  return section(
    "Beaconing candidates",
    r.beacons.length,
    [h("p.hint", {}, "Every source → destination:port with at least 8 connection starts (TCP SYNs, or UDP after a 1 s pause). Jitter is the standard deviation of the gaps as a share of the mean; 20% or less is marked regular."), table(["Flow", "Starts", "Mean interval", "Std dev", "Jitter", "First → last (UTC)"], rows), capNote(rows.length, r.beacons.length, "flows")],
    { open: r.beacons.some((b) => b.regular) },
  );
}

function scanSection(r) {
  if (!r.scans.length) return null;
  const rows = r.scans.map((s) =>
    h("tr", {}, h("td.mono", {}, s.src), h("td", {}, n(s.syns)), h("td", {}, n(s.hosts)), h("td", {}, `${n(s.maxPorts)} on ${s.maxHost}`), h("td", {}, `${n(s.maxHosts)} on port ${s.sweepPort}`), h("td", {}, `${n(s.synAcks)} SYN-ACK · ${n(s.rsts)} RST`)),
  );
  return section("Port scan candidates", r.scans.length, table(["Source", "SYNs", "Hosts", "Most ports on one host", "Most hosts on one port", "Replies"], rows), { open: true });
}

function iocSection(r) {
  const { ips, domains, urls } = r.iocs;
  const total = ips.length + domains.length + urls.length;
  const all = () => [...ips, ...domains, ...urls].join("\n");
  const group = (label, list, type) =>
    list.length
      ? [
          h("dt", {}, `${label} (${n(list.length)})`),
          h("dd", {}, h("ul.ioc-list", {}, list.slice(0, MAX_ROWS).map((v) => h("li", {}, h("span.mono", {}, v), iocActions(v, type === "ip" ? ipType(v) : type)))), list.length > MAX_ROWS ? h("p.hint", {}, `First ${MAX_ROWS} shown; copy all for the full list.`) : null),
        ]
      : [];
  return section(
    "Indicators",
    total,
    total ? h("dl.kv", {}, group("External IPs", ips, "ip"), group("Domains", domains, "domain"), group("URLs", urls, "url")) : empty("No external IPs, domains or URLs."),
    { open: true, tools: total ? h("button.small.ghost", { type: "button", onclick: () => copyText(all()) }, "Copy all") : null },
  );
}

/* ---------------------------------------------------------------- report */

function summaryText(r, name) {
  return `${name}: ${n(r.packets)} packets over ${fmtDur(r.duration)}, ${fmtBytes(r.totalBytes)}, ${n(r.conversationCount)} conversations, ${n(r.findings.filter((f) => f.severity !== "info").length)} findings`;
}

function reportText(r, name) {
  const lines = [`PCAP triage: ${summaryText(r, name)}`, `Capture: ${r.start} → ${r.end} (UTC)`, "", "Findings:"];
  for (const f of r.findings) lines.push(`  [${f.severity}] ${f.title}${f.attack ? ` (${f.attack})` : ""}`);
  lines.push("", "Top conversations by bytes:");
  for (const c of r.conversations.slice(0, 10)) lines.push(`  ${c.proto} ${c.a} <-> ${c.b}  ${c.packets} pkts, ${c.bytes} bytes${c.app ? `, ${c.app}` : ""}`);
  return lines.join("\n");
}

function render(r, name, { sampleBytes = null } = {}) {
  const ticket = () => ({
    summary: summaryText(r, name),
    findings: r.findings.filter((f) => f.severity !== "info"),
    iocs: [...r.iocs.ips.map((value) => ({ type: ipType(value), value })), ...r.iocs.domains.slice(0, 100).map((value) => ({ type: "domain", value })), ...r.iocs.urls.slice(0, 100).map((value) => ({ type: "url", value }))],
  });
  const parts = [
    h(
      "div.toolbar.top",
      {},
      h("p.hint", {}, summaryText(r, name)),
      h("span.spacer"),
      copyButton(() => reportText(r, name), "Copy summary"),
      ticketButton(ticket),
      h("button.small.ghost", { type: "button", onclick: () => download(`${name}.summary.json`, JSON.stringify(summaryJson(r, name), null, 2), "application/json") }, "Download JSON"),
      sampleBytes ? h("button.small.ghost", { type: "button", onclick: () => download(name, sampleBytes, "application/vnd.tcpdump.pcap") }, "Download sample .pcap") : null,
    ),
    r.warnings.length ? h("div.panel", {}, h("h2", {}, "Notes on the file"), h("ul", {}, r.warnings.map((w) => h("li", {}, w)))) : null,
    statCards(r),
    h("div.panel", {}, h("h2", {}, "Findings"), findingsList(r.findings)),
    overview(r, name),
    credsSection(r),
    transfersSection(r),
    beaconSection(r),
    scanSection(r),
    dnsSection(r),
    httpSection(r),
    tlsSection(r),
    conversationsSection(r, name),
    endpointsSection(r),
    iocSection(r),
  ];
  // replaceChildren would turn a null into the text "null", so drop empty sections first
  $("#results").replaceChildren(...parts.filter(Boolean));
}

function analyse(bytes, name, opts) {
  try {
    const t = performance.now();
    const r = analyzePcap(bytes);
    render(r, name, opts);
    const ms = Math.round(performance.now() - t);
    if (ms > 1500) $("#results").prepend(h("p.hint", {}, `Analysed in ${(ms / 1000).toFixed(1)} s.`));
  } catch (err) {
    $("#results").replaceChildren(errorBox(err.message || String(err)));
  }
}

async function openFile(file) {
  if (file.size > MAX_FILE) {
    $("#results").replaceChildren(errorBox(`${file.name} is ${fmtBytes(file.size)}. This tool reads files up to about 200 MB; split bigger captures first (for example with editcap -c).`));
    return;
  }
  $("#results").replaceChildren(empty(`Reading ${file.name} (${fmtBytes(file.size)})…`));
  const buf = await file.arrayBuffer();
  // let the "Reading…" message paint before the synchronous parse
  setTimeout(() => analyse(new Uint8Array(buf), file.name), 30);
}

$("#file").addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (file) openFile(file).catch((err) => $("#results").replaceChildren(errorBox(`Could not read the file: ${err.message}`)));
});

const drop = $("#drop");
drop.addEventListener("dragover", (e) => {
  e.preventDefault();
  drop.classList.add("dragging");
});
drop.addEventListener("dragleave", () => drop.classList.remove("dragging"));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  drop.classList.remove("dragging");
  const file = e.dataTransfer?.files?.[0];
  if (file) openFile(file).catch((err) => $("#results").replaceChildren(errorBox(`Could not read the file: ${err.message}`)));
});

$("#sample").addEventListener("click", () => {
  const bytes = buildSampleCapture();
  analyse(bytes, "sample-capture.pcap", { sampleBytes: bytes });
});
$("#clear").addEventListener("click", () => {
  $("#file").value = "";
  $("#results").replaceChildren(empty("Choose or drop a .pcap / .pcapng file, or load the sample capture."));
});
$("#results").replaceChildren(empty("Choose or drop a .pcap / .pcapng file, or load the sample capture."));
