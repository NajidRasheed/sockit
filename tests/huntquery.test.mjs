import assert from "node:assert/strict";
import { test } from "node:test";

import { extractIocs } from "../assets/js/lib/ioc.js";
import { allQueriesText, buildQueries, collectIndicators, esString, huntFromText, kqlString, splRegex, splString, stripScheme } from "../assets/js/lib/huntquery.js";

const SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const SHA1 = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
const MD5 = "5d41402abc4b2a76b9719d911017c592";
const TEXT = `C2 hxxps://cdn-update[.]example.com/api?id=1 on 203.0.113.66 and 10.20.3.15, v6 2001:db8::17
mail from billing@pay.example.net, CVE-2024-3400
SHA256 ${SHA256} SHA1 ${SHA1} MD5 ${MD5}`;

const group = (r, key) => r.groups.find((g) => g.key === key);
const query = (r, key, platform) => group(r, key).queries.find((q) => q.platform === platform).query;

test("huntquery: escaping per language", () => {
  assert.equal(kqlString(String.raw`a"b\c`), String.raw`"a\"b\\c"`);
  assert.equal(splString(String.raw`a"b\c`), String.raw`"a\"b\\c"`);
  assert.equal(esString(String.raw`a"b\c`), String.raw`"a\"b\\c"`);
  assert.equal(kqlString("a\nb"), '"ab"', "control characters are dropped");
  assert.equal(splRegex("a.b-c/d?e"), String.raw`a\.b\-c\/d\?e`);
  assert.equal(splRegex(String.raw`x"y\z`), "x.y.z", "quote and backslash become a dot so the rex string needs no escaping");
  assert.equal(stripScheme("HTTPS://a.example.com/x"), "a.example.com/x");
});

test("huntquery: collects huntable sets and drops internal IPs by default", () => {
  const sets = collectIndicators(extractIocs(TEXT));
  assert.deepEqual(sets.ip.map((i) => i.value), ["203.0.113.66", "2001:db8::17"]);
  assert.ok(sets.domain.some((d) => d.value === "cdn-update.example.com"), "URL host is hunted as a domain");
  assert.deepEqual(sets.url.map((i) => i.value), ["https://cdn-update.example.com/api?id=1"]);
  assert.deepEqual(sets.hash.map((i) => i.type), ["sha256", "sha1", "md5"]);
  assert.deepEqual(sets.email.map((i) => i.value), ["billing@pay.example.net"]);
  const withPrivate = collectIndicators(extractIocs(TEXT), { privateIps: true });
  assert.ok(withPrivate.ip.some((i) => i.value === "10.20.3.15"));
  // URL hosts are added even when the domain extractor skipped them (unknown TLD)
  assert.ok(collectIndicators({ url: ["http://c2.weird-tld-xyz/a"] }).domain.some((d) => d.value === "c2.weird-tld-xyz"));
  assert.deepEqual(collectIndicators({ url: ["http://203.0.113.5/a"] }).domain, [], "IP-literal URL host is not a domain");
});

test("huntquery: builds one block per platform per group, skipping CVEs and internal IPs", () => {
  const r = huntFromText(TEXT, { days: 7 });
  assert.equal(r.days, 7);
  assert.deepEqual(r.groups.map((g) => g.key), ["ip", "domain", "url", "hash", "email"]);
  for (const g of r.groups) assert.deepEqual(g.queries.map((q) => q.platform), ["kql", "spl", "splcim", "elastic"]);
  assert.equal(r.skipped.cve, 1);
  assert.equal(r.skipped.privateIps, 1);
  assert.equal(huntFromText(TEXT, { days: 13 }).days, 30, "unsupported lookback falls back to 30");
  assert.deepEqual(buildQueries({}).groups, []);
  assert.deepEqual(buildQueries(null).groups, []);
});

test("huntquery: KQL uses verified tables, let/dynamic, union isfuzzy and time filters", () => {
  const r = huntFromText(TEXT, { days: 7 });
  const ip = query(r, "ip", "kql");
  assert.match(ip, /^\/\/ Hunt 2 IP addresses, last 7d/);
  assert.match(ip, /let lookback = 7d;/);
  assert.match(ip, /let iocs = dynamic\(\["203\.0\.113\.66", "2001:db8::17"\]\);/);
  assert.match(ip, /union isfuzzy=true/);
  assert.match(ip, /\(DeviceNetworkEvents\n {4}\| where Timestamp > ago\(lookback\)\n {4}\| where RemoteIP in \(iocs\)/);
  assert.match(ip, /SigninLogs\n {4}\| where TimeGenerated > ago\(lookback\)\n {4}\| where IPAddress in \(iocs\)/);
  assert.match(ip, /CommonSecurityLog[\s\S]*SourceIP in \(iocs\) or DestinationIP in \(iocs\)/);
  assert.match(ip, /EmailEvents[\s\S]*SenderIPv4 in \(iocs\) or SenderIPv6 in \(iocs\)/);
  assert.match(ip, /\| sort by Timestamp desc$/);
  assert.doesNotMatch(ip, /10\.20\.3\.15/);

  const dom = query(r, "domain", "kql");
  assert.match(dom, /RemoteUrl has_any \(iocs\)/);
  assert.match(dom, /DnsEvents[\s\S]*Name has_any \(iocs\)/);
  assert.match(dom, /SenderFromDomain in~ \(iocs\) or SenderMailFromDomain in~ \(iocs\)/);

  const url = query(r, "url", "kql");
  assert.match(url, /let iocs = dynamic\(\["cdn-update\.example\.com\/api\?id=1"\]\);/, "scheme stripped for term matching");
  assert.match(url, /UrlClickEvents[\s\S]*Url has_any \(iocs\)/);

  const hash = query(r, "hash", "kql");
  assert.match(hash, new RegExp(`let sha256 = dynamic\\(\\["${SHA256}"\\]\\);`));
  assert.match(hash, /let sha1 = dynamic/);
  assert.match(hash, /let md5 = dynamic/);
  assert.match(hash, /DeviceProcessEvents[\s\S]*SHA256 in~ \(sha256\) or SHA1 in~ \(sha1\) or MD5 in~ \(md5\)/);
  assert.match(hash, /DeviceFileEvents/);
  assert.match(hash, /EmailAttachmentInfo[\s\S]*SHA256 in~ \(sha256\)/);
  assert.match(hash, /Indicator = case\(SHA256 in~ \(sha256\), SHA256, SHA1 in~ \(sha1\), SHA1, MD5\)/);

  const mail = query(r, "email", "kql");
  assert.match(mail, /SenderFromAddress in~ \(iocs\) or SenderMailFromAddress in~ \(iocs\) or RecipientEmailAddress in~ \(iocs\)/);
});

test("huntquery: hash KQL only declares the algorithms present", () => {
  const r = buildQueries({ md5: [MD5.toUpperCase()] });
  const q = query(r, "hash", "kql");
  assert.match(q, /let md5 = dynamic\(\["5d41402abc4b2a76b9719d911017c592"\]\);/, "hashes are lower-cased");
  assert.doesNotMatch(q, /let sha256|EmailAttachmentInfo/);
  assert.match(q, /where MD5 in~ \(md5\)\n/);
  assert.match(q, /Indicator = MD5,/);
});

test("huntquery: Splunk raw search, rex labelling and CIM tstats", () => {
  const r = huntFromText(TEXT, { days: 1 });
  const spl = query(r, "domain", "spl");
  assert.match(spl, /^index=\* earliest=-1d latest=now \("cdn-update\.example\.com"/);
  assert.match(spl, /\| rex field=_raw max_match=0 "\(\?i\)\(\?<!\[\\w-\]\)\(\?<ioc>cdn\\-update\\\.example\\\.com/);
  assert.match(spl, /\| stats count min\(_time\) as first_seen max\(_time\) as last_seen by ioc index sourcetype host/);
  assert.match(spl, /\| convert ctime\(first_seen\) ctime\(last_seen\)/);

  assert.match(query(r, "ip", "splcim"), /from datamodel=Network_Traffic where earliest=-1d latest=now \(All_Traffic\.src="203\.0\.113\.66" OR/);
  assert.match(query(r, "domain", "splcim"), /DNS\.query="\*\.cdn-update\.example\.com"/);
  assert.match(query(r, "url", "splcim"), /Web\.url="\*cdn-update\.example\.com\/api\?id=1\*"/);
  const hc = query(r, "hash", "splcim");
  assert.match(hc, /datamodel=Endpoint\.Processes[\s\S]*Processes\.process_hash=/);
  assert.match(hc, /\| append \[\| tstats [\s\S]*datamodel=Endpoint\.Filesystem[\s\S]*Filesystem\.file_hash=/);
  assert.match(query(r, "email", "splcim"), /All_Email\.src_user="billing@pay\.example\.net" OR All_Email\.recipient=/);

  const evil = buildQueries({ url: [String.raw`http://a.example.com/x"y\z`] });
  const s = query(evil, "url", "spl");
  assert.ok(s.includes(String.raw`("http://a.example.com/x\"y\\z")`), "quotes and backslashes escaped in SPL strings");
  assert.ok(s.includes(String.raw`x.y.z)(?![\w-])"`), "rex uses dots for quote/backslash");
  const k = query(evil, "url", "kql");
  assert.ok(k.includes(String.raw`"a.example.com/x\"y\\z"`), "and in KQL strings");
  assert.ok(query(evil, "url", "elastic").includes(String.raw`url.full: ("http://a.example.com/x\"y\\z")`), "and in Kibana KQL");
});

test("huntquery: Elastic queries use ECS fields and a date-math time filter", () => {
  const r = huntFromText(TEXT, { days: 90 });
  const ip = query(r, "ip", "elastic");
  assert.match(ip, /^@timestamp >= now-90d AND \(/);
  assert.match(ip, /source\.ip: \("203\.0\.113\.66" OR "2001:db8::17"\)/);
  assert.match(ip, /OR destination\.ip: /);
  assert.match(ip, /OR related\.ip: /);
  const dom = query(r, "domain", "elastic");
  for (const f of ["dns.question.name", "url.domain", "destination.domain", "related.hosts"]) assert.ok(dom.includes(`${f}: (`), f);
  assert.match(query(r, "url", "elastic"), /url\.full: \("https:\/\/cdn-update\.example\.com\/api\?id=1"\)\n {2}OR url\.original: /);
  const hash = query(r, "hash", "elastic");
  assert.ok(hash.includes(`file.hash.sha256: ("${SHA256}")`));
  assert.ok(hash.includes(`process.hash.sha1: ("${SHA1}")`));
  assert.ok(hash.includes(`file.hash.md5: ("${MD5}")`));
  assert.ok(hash.includes(`email.attachments.file.hash.sha256: ("${SHA256}")`));
  assert.ok(hash.includes("related.hash: ("));
  const mail = query(buildQueries({ email: ["Billing@Pay.example.net"] }), "email", "elastic");
  assert.ok(mail.includes(`email.from.address: ("Billing@Pay.example.net" OR "billing@pay.example.net")`), "keyword match is case-sensitive, so both forms");
});

test("huntquery: notes and copy-all text", () => {
  const r = huntFromText(TEXT, { days: 90 });
  assert.ok(group(r, "ip").queries[0].notes.some((n) => /keeps 30 days/.test(n)), "warns about XDR retention beyond 30 days");
  assert.ok(!huntFromText(TEXT, { days: 30 }).groups[0].queries[0].notes.some((n) => /keeps 30 days/.test(n)));
  const all = allQueriesText(r);
  assert.equal((all.match(/^={8} /gm) || []).length, r.groups.length * 4);
  const onlyKql = allQueriesText(r, "kql");
  assert.equal((onlyKql.match(/^={8} /gm) || []).length, r.groups.length);
  assert.doesNotMatch(onlyKql, /tstats|@timestamp/);
});

test("huntquery: generated text uses only allow-listed table and field names", () => {
  const r = huntFromText(TEXT, { days: 30 });
  const KQL_TABLES = new Set(["DeviceNetworkEvents", "DeviceLogonEvents", "DeviceProcessEvents", "DeviceFileEvents", "EmailEvents", "EmailUrlInfo", "EmailAttachmentInfo", "UrlClickEvents", "SigninLogs", "CommonSecurityLog", "DnsEvents"]);
  for (const g of r.groups) {
    const kql = g.queries.find((q) => q.platform === "kql").query;
    for (const m of kql.matchAll(/^ {4}\((\w+)$/gm)) assert.ok(KQL_TABLES.has(m[1]), m[1]);
    const es = g.queries.find((q) => q.platform === "elastic").query;
    for (const m of es.matchAll(/([a-z_.]+): \(/g)) assert.match(m[1], /^(source|destination|related|dns|url|file|process|email)\./, m[1]);
  }
});
