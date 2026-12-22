import assert from "node:assert/strict";
import { test } from "node:test";

import { pivotsFor } from "../assets/js/lib/pivots.js";

const names = (v, t) => pivotsFor(v, t).map((p) => p.name);

test("pivots: each indicator type gets its services", () => {
  assert.deepEqual(names("203.0.113.9", "ipv4"), ["VirusTotal", "AbuseIPDB", "Shodan", "GreyNoise"]);
  assert.deepEqual(names("2001:db8::1", "ipv6"), ["VirusTotal", "AbuseIPDB", "Shodan", "GreyNoise"]);
  assert.deepEqual(names("evil.example", "domain"), ["VirusTotal", "urlscan", "crt.sh"]);
  assert.deepEqual(names("CVE-2024-3400", "cve"), ["NVD", "CISA KEV"]);
});

test("pivots: hashes pick the right MalwareBazaar prefix and reject bad lengths", () => {
  const md5 = pivotsFor("d41d8cd98f00b204e9800998ecf8427e", "md5");
  assert.equal(md5[1].url, "https://bazaar.abuse.ch/browse.php?search=md5%3Ad41d8cd98f00b204e9800998ecf8427e");
  const sha256 = pivotsFor("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256");
  assert.match(sha256[1].url, /search=sha256%3A/);
  assert.deepEqual(pivotsFor("abc", "md5"), []);
});

test("pivots: URLs are encoded, non-http and unknown types get nothing", () => {
  const [vt, us] = pivotsFor("https://evil.example/login?next=/a b", "url");
  assert.ok(!/[\s?]/.test(vt.url.slice("https://www.virustotal.com/gui/search/".length)));
  assert.equal(us.url, "https://urlscan.io/domain/evil.example");
  assert.deepEqual(pivotsFor("ftp://evil.example/x", "url"), []);
  assert.deepEqual(pivotsFor("a@b.example", "email"), []);
  assert.deepEqual(pivotsFor("", "ipv4"), []);
});

test("pivots: values are encoded so they cannot break out of the path", () => {
  for (const p of pivotsFor("evil.example/../x?y#z", "domain")) assert.ok(!p.url.includes("../x?y#z"));
});
