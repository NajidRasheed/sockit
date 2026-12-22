// Hunt query generator: turn extracted IOCs into ready-to-run hunting queries for
// Microsoft Sentinel / Defender XDR (KQL), Splunk (SPL, raw and CIM) and Elastic (Kibana KQL, ECS).
// Pure logic, no DOM. Every table and field name below is checked against the vendor schema docs:
//   Defender XDR advanced hunting schema (learn.microsoft.com/defender-xdr/advanced-hunting-*-table),
//   Azure Monitor table reference (learn.microsoft.com/azure/azure-monitor/reference/tables/*),
//   Splunk CIM "fields per data model", Elastic ECS generated/csv/fields.csv.

import { describeIps, extractIocs } from "./ioc.js";

export const LOOKBACK_DAYS = [1, 7, 30, 90];
export const DEFAULT_DAYS = 30;
// Defender XDR advanced hunting keeps 30 days of data; longer lookbacks need Sentinel / Log Analytics retention.
const XDR_RETENTION_DAYS = 30;

export const GROUP_LABELS = { ip: "IP addresses", domain: "Domains", url: "URLs", hash: "File hashes", email: "Email addresses" };
const HASH_TYPES = ["sha256", "sha1", "md5"];
// Internal ranges (private, loopback, link-local...) match floods of normal traffic. Documentation ranges are
// kept so worked examples (203.0.113.0/24 etc.) still produce queries.
const HUNTABLE_IP_KINDS = new Set(["public", "documentation"]);

// ------------------------------------------------------------------ escaping

const CONTROL = /[\u0000-\u001f\u007f]/g;

/** Double-quoted Kusto (KQL) string literal: escape backslash and double quote. */
export function kqlString(value) {
  return `"${String(value).replace(CONTROL, "").replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** Double-quoted Splunk SPL string: escape backslash and double quote. */
export function splString(value) {
  return `"${String(value).replace(CONTROL, "").replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** Quoted Kibana Query Language (KQL) value: inside quotes only \ and " need escaping, and * is literal. */
export function esString(value) {
  return `"${String(value).replace(CONTROL, "").replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Regex alternative for Splunk `rex` (PCRE). Metacharacters are escaped; a double quote or backslash
 * becomes "." so the pattern never needs SPL-level escaping inside the quoted rex string.
 */
export function splRegex(value) {
  return String(value)
    .replace(CONTROL, "")
    .replace(/["\\]/g, "\u0000")
    .replace(/[.*+?^${}()|[\]/#\-]/g, "\\$&")
    .replace(/\u0000/g, ".");
}

const kqlList = (values) => `dynamic([${values.map(kqlString).join(", ")}])`;
const esList = (values) => `(${values.map(esString).join(" OR ")})`;
const splOr = (values) => `(${values.map(splString).join(" OR ")})`;
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : /(?:s|sh)$/.test(word) ? "es" : "s"}`;

/** URL without its scheme, so Kusto term matching works whether or not the logged value has one. */
export function stripScheme(url) {
  return String(url).replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
}

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, "");
  } catch {
    return "";
  }
}

// ------------------------------------------------------------------ indicator collection

/**
 * Group extractIocs() output into huntable sets: { ip, domain, url, hash, email }, each [{ value, type }].
 * Private, loopback, link-local and other internal IPv4 addresses are dropped unless `privateIps` is true.
 * URL hosts are added to the domain list so the network hunt covers them.
 */
export function collectIndicators(iocs, { privateIps = false } = {}) {
  const src = iocs ?? {};
  const list = (k) => (Array.isArray(src[k]) ? src[k] : []);
  const ipv4 = privateIps ? list("ipv4") : describeIps(list("ipv4")).filter((x) => HUNTABLE_IP_KINDS.has(x.kind)).map((x) => x.ip);
  const domains = new Map(list("domain").map((d) => [d.toLowerCase(), d.toLowerCase()]));
  for (const u of list("url")) {
    const host = hostOf(u);
    if (host && !/^[\d.]+$/.test(host) && !host.includes(":") && host.includes(".") && !domains.has(host)) domains.set(host, host);
  }
  return {
    ip: [...ipv4.map((value) => ({ value, type: "ipv4" })), ...list("ipv6").map((value) => ({ value, type: "ipv6" }))],
    domain: [...domains.values()].map((value) => ({ value, type: "domain" })),
    url: list("url").map((value) => ({ value, type: "url" })),
    hash: HASH_TYPES.flatMap((t) => list(t).map((value) => ({ value: value.toLowerCase(), type: t }))),
    email: list("email").map((value) => ({ value, type: "email" })),
  };
}

// ------------------------------------------------------------------ KQL (Sentinel / Defender XDR)

// Each leg projects the same columns so `union` lines up: Timestamp, SourceTable, Entity, User, Indicator, Detail.
// Defender XDR tables are filtered on Timestamp (present in advanced hunting and in tables streamed to Sentinel);
// Sentinel-native tables (SigninLogs, CommonSecurityLog, DnsEvents) on TimeGenerated.
const xdr = (table, where, project) =>
  `    (${table}\n    | where Timestamp > ago(lookback)\n    | where ${where}\n    | project Timestamp, SourceTable = "${table}", ${project})`;
const sen = (table, where, project) =>
  `    (${table}\n    | where TimeGenerated > ago(lookback)\n    | where ${where}\n    | project Timestamp = TimeGenerated, SourceTable = "${table}", ${project})`;

function kqlQuery(header, lets, legs, days) {
  return [
    `// ${header}`,
    `let lookback = ${days}d;`,
    ...lets,
    "union isfuzzy=true",
    legs.join(",\n"),
    "| sort by Timestamp desc",
  ].join("\n");
}

function kqlIp(values, days) {
  return kqlQuery(
    `Hunt ${plural(values.length, "IP address")}, last ${days}d`,
    [`let iocs = ${kqlList(values)};`],
    [
      xdr("DeviceNetworkEvents", "RemoteIP in (iocs)", `Entity = DeviceName, User = InitiatingProcessAccountUpn, Indicator = RemoteIP, Detail = strcat(ActionType, " ", InitiatingProcessFileName, " -> ", RemoteIP, ":", tostring(RemotePort), " ", RemoteUrl)`),
      xdr("DeviceLogonEvents", "RemoteIP in (iocs)", `Entity = DeviceName, User = AccountName, Indicator = RemoteIP, Detail = strcat(ActionType, " ", LogonType, " from ", RemoteDeviceName)`),
      xdr("EmailEvents", "SenderIPv4 in (iocs) or SenderIPv6 in (iocs)", `Entity = RecipientEmailAddress, User = SenderFromAddress, Indicator = coalesce(SenderIPv4, SenderIPv6), Detail = strcat(DeliveryAction, " | ", Subject)`),
      xdr("UrlClickEvents", "IPAddress in (iocs)", `Entity = AccountUpn, User = AccountUpn, Indicator = IPAddress, Detail = strcat(ActionType, " ", Url)`),
      sen("SigninLogs", "IPAddress in (iocs)", `Entity = AppDisplayName, User = UserPrincipalName, Indicator = IPAddress, Detail = strcat("ResultType ", ResultType, " ", ResultDescription)`),
      sen("CommonSecurityLog", "SourceIP in (iocs) or DestinationIP in (iocs)", `Entity = strcat(DeviceVendor, " ", DeviceProduct), User = SourceUserName, Indicator = iff(SourceIP in (iocs), SourceIP, DestinationIP), Detail = strcat(DeviceAction, " ", SourceIP, " -> ", DestinationIP, ":", tostring(DestinationPort), " ", Activity)`),
    ],
    days,
  );
}

function kqlDomain(values, days) {
  return kqlQuery(
    `Hunt ${plural(values.length, "domain")} (subdomains match too), last ${days}d`,
    [`let iocs = ${kqlList(values)};`],
    [
      xdr("DeviceNetworkEvents", "RemoteUrl has_any (iocs)", `Entity = DeviceName, User = InitiatingProcessAccountUpn, Indicator = RemoteUrl, Detail = strcat(ActionType, " ", InitiatingProcessFileName, " -> ", RemoteIP, ":", tostring(RemotePort))`),
      xdr("UrlClickEvents", "Url has_any (iocs)", `Entity = AccountUpn, User = AccountUpn, Indicator = Url, Detail = strcat(ActionType, " via ", Workload)`),
      xdr("EmailUrlInfo", "UrlDomain has_any (iocs)", `Entity = NetworkMessageId, User = "", Indicator = UrlDomain, Detail = Url`),
      xdr("EmailEvents", "SenderFromDomain in~ (iocs) or SenderMailFromDomain in~ (iocs)", `Entity = RecipientEmailAddress, User = SenderFromAddress, Indicator = iff(SenderFromDomain in~ (iocs), SenderFromDomain, SenderMailFromDomain), Detail = strcat(DeliveryAction, " | ", Subject)`),
      sen("DnsEvents", "Name has_any (iocs)", `Entity = Computer, User = "", Indicator = Name, Detail = strcat(ClientIP, " resolved ", IPAddresses)`),
      sen("CommonSecurityLog", "DestinationHostName has_any (iocs) or RequestURL has_any (iocs)", `Entity = strcat(DeviceVendor, " ", DeviceProduct), User = SourceUserName, Indicator = coalesce(DestinationHostName, RequestURL), Detail = strcat(DeviceAction, " ", SourceIP, " -> ", RequestURL)`),
    ],
    days,
  );
}

function kqlUrl(values, days) {
  const terms = [...new Set(values.map(stripScheme).filter(Boolean))];
  return kqlQuery(
    `Hunt ${plural(values.length, "URL")} (scheme removed so values with or without http(s):// match), last ${days}d`,
    [`let iocs = ${kqlList(terms)};`],
    [
      xdr("UrlClickEvents", "Url has_any (iocs)", `Entity = AccountUpn, User = AccountUpn, Indicator = Url, Detail = strcat(ActionType, " via ", Workload, " clicked through: ", tostring(IsClickedThrough))`),
      xdr("EmailUrlInfo", "Url has_any (iocs)", `Entity = NetworkMessageId, User = "", Indicator = Url, Detail = UrlLocation`),
      xdr("DeviceNetworkEvents", "RemoteUrl has_any (iocs)", `Entity = DeviceName, User = InitiatingProcessAccountUpn, Indicator = RemoteUrl, Detail = strcat(ActionType, " ", InitiatingProcessFileName, " -> ", RemoteIP, ":", tostring(RemotePort))`),
      sen("CommonSecurityLog", "RequestURL has_any (iocs)", `Entity = strcat(DeviceVendor, " ", DeviceProduct), User = SourceUserName, Indicator = RequestURL, Detail = strcat(DeviceAction, " ", SourceIP, " -> ", DestinationIP)`),
    ],
    days,
  );
}

function kqlHash(byType, days) {
  const present = HASH_TYPES.filter((t) => byType[t].length);
  const col = { sha256: "SHA256", sha1: "SHA1", md5: "MD5" };
  const where = present.map((t) => `${col[t]} in~ (${t})`).join(" or ");
  const indicator = present.length === 1 ? col[present[0]] : `case(${present.slice(0, -1).map((t) => `${col[t]} in~ (${t}), ${col[t]}`).join(", ")}, ${col[present.at(-1)]})`;
  const legs = [
    xdr("DeviceProcessEvents", where, `Entity = DeviceName, User = AccountName, Indicator = ${indicator}, Detail = strcat(FolderPath, " | ", ProcessCommandLine)`),
    xdr("DeviceFileEvents", where, `Entity = DeviceName, User = InitiatingProcessAccountName, Indicator = ${indicator}, Detail = strcat(ActionType, " ", FolderPath)`),
  ];
  if (byType.sha256.length) legs.push(xdr("EmailAttachmentInfo", "SHA256 in~ (sha256)", `Entity = RecipientEmailAddress, User = SenderFromAddress, Indicator = SHA256, Detail = FileName`));
  const total = present.reduce((n, t) => n + byType[t].length, 0);
  return kqlQuery(`Hunt ${plural(total, "file hash")}, last ${days}d`, present.map((t) => `let ${t} = ${kqlList(byType[t])};`), legs, days);
}

function kqlEmail(values, days) {
  return kqlQuery(
    `Hunt ${plural(values.length, "email address")} as sender or recipient, last ${days}d`,
    [`let iocs = ${kqlList(values)};`],
    [
      xdr(
        "EmailEvents",
        "SenderFromAddress in~ (iocs) or SenderMailFromAddress in~ (iocs) or RecipientEmailAddress in~ (iocs)",
        `Entity = RecipientEmailAddress, User = SenderFromAddress, Indicator = case(SenderFromAddress in~ (iocs), SenderFromAddress, SenderMailFromAddress in~ (iocs), SenderMailFromAddress, RecipientEmailAddress), Detail = strcat(EmailDirection, " ", DeliveryAction, " | ", Subject)`,
      ),
      xdr("EmailAttachmentInfo", "SenderFromAddress in~ (iocs) or RecipientEmailAddress in~ (iocs)", `Entity = RecipientEmailAddress, User = SenderFromAddress, Indicator = iff(SenderFromAddress in~ (iocs), SenderFromAddress, RecipientEmailAddress), Detail = strcat(FileName, " ", SHA256)`),
    ],
    days,
  );
}

// ------------------------------------------------------------------ Splunk SPL

/** Raw-text search over all indexes: no CIM or field extractions needed. `rex` labels which indicator hit. */
function splRaw(values, days) {
  const alts = [...new Set(values.map(splRegex))].join("|");
  return [
    `index=* earliest=-${days}d latest=now ${splOr(values)}`,
    `| rex field=_raw max_match=0 "(?i)(?<![\\w-])(?<ioc>${alts})(?![\\w-])"`,
    `| fillnull value="(other match)" ioc`,
    `| stats count min(_time) as first_seen max(_time) as last_seen by ioc index sourcetype host`,
    `| convert ctime(first_seen) ctime(last_seen)`,
    `| sort - count`,
  ].join("\n");
}

const TSTATS = () => `| tstats summariesonly=false count min(_time) as first_seen max(_time) as last_seen`;
const orEq = (fields, values, wrap = (v) => v) => `(${fields.flatMap((f) => values.map((v) => `${f}=${splString(wrap(v))}`)).join(" OR ")})`;
const tail = "| convert ctime(first_seen) ctime(last_seen)\n| sort - count";

function splCim(key, values, days) {
  const when = `earliest=-${days}d latest=now`;
  const like = (v) => `*${v}*`;
  switch (key) {
    case "ip":
      return `${TSTATS()} from datamodel=Network_Traffic where ${when} ${orEq(["All_Traffic.src", "All_Traffic.dest"], values)} by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.action\n${tail}`;
    case "domain":
      return `${TSTATS()} from datamodel=Network_Resolution where ${when} ${orEq(["DNS.query"], values.flatMap((v) => [v, `*.${v}`]))} by DNS.src DNS.query DNS.answer\n${tail}`;
    case "url":
      return `${TSTATS()} from datamodel=Web where ${when} ${orEq(["Web.url"], values.map(stripScheme), like)} by Web.src Web.dest Web.url Web.action\n${tail}`;
    case "hash":
      return [
        `${TSTATS()} from datamodel=Endpoint.Processes where ${when} ${orEq(["Processes.process_hash"], values, like)} by Processes.dest Processes.user Processes.process_name Processes.process_hash`,
        `| append [${TSTATS()} from datamodel=Endpoint.Filesystem where ${when} ${orEq(["Filesystem.file_hash"], values, like)} by Filesystem.dest Filesystem.file_path Filesystem.file_hash]`,
        tail,
      ].join("\n");
    case "email":
      return `${TSTATS()} from datamodel=Email where ${when} ${orEq(["All_Email.src_user", "All_Email.recipient"], values)} by All_Email.src_user All_Email.recipient All_Email.subject\n${tail}`;
    default:
      return "";
  }
}

// ------------------------------------------------------------------ Elastic (Kibana KQL, ECS)

function esQuery(fieldValues, days) {
  const clauses = fieldValues.filter(([, values]) => values.length).map(([field, values]) => `${field}: ${esList(values)}`);
  return `@timestamp >= now-${days}d AND (\n  ${clauses.join("\n  OR ")}\n)`;
}

function esFor(key, items, days) {
  const values = items.map((i) => i.value);
  switch (key) {
    case "ip":
      return esQuery([["source.ip", values], ["destination.ip", values], ["related.ip", values]], days);
    case "domain":
      return esQuery([["dns.question.name", values], ["url.domain", values], ["destination.domain", values], ["related.hosts", values]], days);
    case "url":
      return esQuery([["url.full", values], ["url.original", values]], days);
    case "hash": {
      const by = (t) => items.filter((i) => i.type === t).map((i) => i.value);
      return esQuery(
        [
          ...HASH_TYPES.flatMap((t) => [[`file.hash.${t}`, by(t)], [`process.hash.${t}`, by(t)]]),
          ["email.attachments.file.hash.sha256", by("sha256")],
          ["related.hash", values],
        ],
        days,
      );
    }
    case "email": {
      // keyword fields are case-sensitive: search the address as given and lower-cased
      const both = [...new Set(values.flatMap((v) => [v, v.toLowerCase()]))];
      return esQuery([["email.from.address", both], ["email.sender.address", both], ["email.to.address", both]], days);
    }
    default:
      return "";
  }
}

// ------------------------------------------------------------------ public API

export const PLATFORMS = [
  { id: "kql", title: "Microsoft Sentinel / Defender XDR (KQL)" },
  { id: "spl", title: "Splunk SPL (raw search, no CIM needed)" },
  { id: "splcim", title: "Splunk SPL (CIM data models, tstats)" },
  { id: "elastic", title: "Elastic / Kibana KQL (ECS fields)" },
];

function kqlFor(key, items, days) {
  const values = items.map((i) => i.value);
  if (key === "ip") return kqlIp(values, days);
  if (key === "domain") return kqlDomain(values, days);
  if (key === "url") return kqlUrl(values, days);
  if (key === "email") return kqlEmail(values, days);
  const byType = Object.fromEntries(HASH_TYPES.map((t) => [t, items.filter((i) => i.type === t).map((i) => i.value)]));
  return kqlHash(byType, days);
}

function notesFor(key, platform, days) {
  const notes = [];
  if (platform === "kql") {
    notes.push("union isfuzzy=true skips tables your workspace does not have, so the same query runs in Defender XDR advanced hunting and in Sentinel.");
    if (days > XDR_RETENTION_DAYS) notes.push(`Defender XDR advanced hunting keeps ${XDR_RETENTION_DAYS} days; ${days} days only returns data held in Sentinel / Log Analytics.`);
    if (key === "url") notes.push("Device network logs often record only the host name: the Domains query covers each URL's host.");
  }
  if (platform === "spl" && key === "url") notes.push("An asterisk in a URL acts as a wildcard in Splunk search and cannot be escaped.");
  if (platform === "splcim") notes.push("Needs the matching CIM data model populated; summariesonly=false also searches unaccelerated data (slower).");
  if (platform === "elastic") notes.push("Paste into the Kibana search bar (KQL). Fields your data does not have simply do not match.");
  return notes;
}

/**
 * Build hunting queries for extracted IOCs.
 * @param iocs extractIocs() output ({ url, domain, ipv4, ipv6, email, sha256, sha1, md5, cve })
 * @param opts { days: 1|7|30|90, privateIps: boolean }
 * @returns { days, total, groups: [{ key, label, items: [{value,type}], queries: [{ platform, title, query, notes }] }], skipped: { cve } }
 */
export function buildQueries(iocs, { days = DEFAULT_DAYS, privateIps = false } = {}) {
  const d = LOOKBACK_DAYS.includes(Number(days)) ? Number(days) : DEFAULT_DAYS;
  const sets = collectIndicators(iocs, { privateIps });
  const groups = [];
  for (const key of ["ip", "domain", "url", "hash", "email"]) {
    const items = sets[key];
    if (!items.length) continue;
    const values = items.map((i) => i.value);
    const build = {
      kql: () => kqlFor(key, items, d),
      spl: () => splRaw(values, d),
      splcim: () => splCim(key, values, d),
      elastic: () => esFor(key, items, d),
    };
    groups.push({
      key,
      label: GROUP_LABELS[key],
      items,
      queries: PLATFORMS.map((p) => ({ platform: p.id, title: p.title, query: build[p.id](), notes: notesFor(key, p.id, d) })),
    });
  }
  const keptIpv4 = sets.ip.filter((i) => i.type === "ipv4").length;
  const skippedIps = (Array.isArray(iocs?.ipv4) ? iocs.ipv4.length : 0) - keptIpv4;
  return {
    days: d,
    total: groups.reduce((n, g) => n + g.items.length, 0),
    groups,
    skipped: { cve: Array.isArray(iocs?.cve) ? iocs.cve.length : 0, privateIps: Math.max(0, skippedIps) },
  };
}

/** Convenience: extract IOCs from free text, then build queries. */
export function huntFromText(text, opts) {
  return buildQueries(extractIocs(text), opts);
}

/** All queries as one text block, optionally limited to one platform id. */
export function allQueriesText(result, platform) {
  return result.groups
    .flatMap((g) =>
      g.queries
        .filter((q) => !platform || q.platform === platform)
        .map((q) => `${"=".repeat(8)} ${g.label} · ${q.title} ${"=".repeat(8)}\n${q.query}`),
    )
    .join("\n\n");
}
