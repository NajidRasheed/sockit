import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { test } from "node:test";

import { base64ToBytes, bruteforceSingleByte, bytesToHex, hexToBytes, parseBytes, scorePlaintext, xorBytes } from "../assets/js/lib/xor.js";
import { convertValue, csvField, csvToRecords, flattenRecord, jsonToCsv, parseCsv, parseJsonRecords, recordsToCsv } from "../assets/js/lib/jsoncsv.js";
import { findAll, hexdump, needleBytes, pageOf, parseOffset } from "../assets/js/lib/hexdump.js";
import { decodeOid, derToPem, fingerprints, loadCertificates, parseCertificate } from "../assets/js/lib/x509.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- XOR ----------

test("xor brute force ranks the real single-byte key first", () => {
  const plain = enc.encode("http://payload.example/stage2.bin");
  const cipher = xorBytes(plain, 0x5a);
  const top = bruteforceSingleByte(cipher, 10);
  assert.equal(top.length, 10);
  assert.equal(top[0].key, 0x5a);
  assert.equal(top[0].keyHex, "0x5a");
  assert.equal(dec.decode(top[0].bytes), "http://payload.example/stage2.bin");
  assert.ok(top[0].markers.includes("http://"));
});

test("xor brute force finds an English sentence and a PE header", () => {
  const sentence = enc.encode("The quick brown fox jumps over the lazy dog while the analyst watches the logs");
  assert.equal(bruteforceSingleByte(xorBytes(sentence, 0x13), 1)[0].key, 0x13);
  const pe = new Uint8Array(200);
  pe.set(enc.encode("MZ"), 0);
  pe.set(enc.encode("This program cannot be run in DOS mode."), 78);
  assert.equal(bruteforceSingleByte(xorBytes(pe, 0xa7), 1)[0].key, 0xa7);
});

test("multi-byte xor round trips and input parsing", () => {
  const key = parseBytes("s3cr3t", "text");
  const data = enc.encode("powershell -enc AAAA");
  const x = xorBytes(data, key);
  assert.notDeepEqual(x, data);
  assert.deepEqual(xorBytes(x, key), data);
  assert.deepEqual(hexToBytes("0x41 0x42\\x43, 44"), Uint8Array.of(0x41, 0x42, 0x43, 0x44));
  assert.throws(() => hexToBytes("abc"), /odd/);
  assert.throws(() => hexToBytes("zz"), /characters/);
  assert.equal(dec.decode(base64ToBytes("aGVsbG8")), "hello");
  assert.equal(dec.decode(parseBytes("aGVs bG8=", "base64")), "hello");
  assert.equal(bytesToHex(Uint8Array.of(0, 15, 255)), "000fff");
  assert.throws(() => xorBytes(data, new Uint8Array(0)), /empty/);
  assert.ok(scorePlaintext(enc.encode("hello world")).score > scorePlaintext(Uint8Array.of(0, 1, 2, 3, 250, 251)).score);
});

// ---------- JSON / CSV ----------

test("JSON array of objects -> CSV with flattened, unioned header", () => {
  const { csv, columns } = jsonToCsv(JSON.stringify([
    { user: "alice", src: { ip: "192.0.2.5", port: 443 }, tags: ["vpn", "mfa"] },
    { user: "bob", extra: true, src: { ip: "198.51.100.7" } },
  ]));
  assert.deepEqual(columns, ["user", "src.ip", "src.port", "tags.0", "tags.1", "extra"]);
  assert.equal(csv, "user,src.ip,src.port,tags.0,tags.1,extra\r\nalice,192.0.2.5,443,vpn,mfa,\r\nbob,198.51.100.7,,,,true\r\n");
});

test("CSV output quoting per RFC 4180", () => {
  assert.equal(csvField("plain"), "plain");
  assert.equal(csvField("a,b"), '"a,b"');
  assert.equal(csvField('say "hi"'), '"say ""hi"""');
  assert.equal(csvField("line1\nline2"), '"line1\nline2"');
  assert.equal(csvField(null), "");
  const { csv } = recordsToCsv([{ cmd: 'powershell -c "iex"', note: "a,b\r\nc" }]);
  assert.equal(csv, 'cmd,note\r\n"powershell -c ""iex""","a,b\r\nc"\r\n');
});

test("single object and NDJSON input", () => {
  assert.equal(parseJsonRecords('{"a":1}').length, 1);
  const nd = '{"event":"login","user":"alice"}\n\n{"event":"logout","user":"bob","extra":{"k":1}}\r\n';
  const recs = parseJsonRecords(nd);
  assert.equal(recs.length, 2);
  assert.deepEqual(jsonToCsv(nd).columns, ["event", "user", "extra.k"]);
  assert.throws(() => parseJsonRecords('{"a":1}\n{broken'), /line 2/);
  assert.throws(() => parseJsonRecords("{broken"), /Invalid JSON/);
  assert.deepEqual(flattenRecord({ a: [], b: {}, c: null }), [["a", "[]"], ["b", "{}"], ["c", null]]);
  assert.deepEqual(jsonToCsv("[1,2]").columns, ["value"]);
});

test("CSV parser handles quotes, embedded commas, CRLF and newlines in quotes", () => {
  const text = '\uFEFFname,cmd,note\r\nalice,"a,b","he said ""hi"""\r\nbob,"multi\r\nline",\r\n';
  assert.deepEqual(parseCsv(text), [
    ["name", "cmd", "note"],
    ["alice", "a,b", 'he said "hi"'],
    ["bob", "multi\r\nline", ""],
  ]);
  assert.deepEqual(parseCsv("a,b\nc,d"), [["a", "b"], ["c", "d"]]);
  assert.deepEqual(parseCsv('"",x'), [["", "x"]]);
  assert.throws(() => parseCsv('a,"unterminated'), /Unterminated/);
});

test("CSV -> JSON with and without type conversion", () => {
  const csv = "host,port,blocked,id,zip\nweb01,443,true,9007199254740993,007\n,,false,,\n";
  assert.deepEqual(csvToRecords(csv), [
    { host: "web01", port: "443", blocked: "true", id: "9007199254740993", zip: "007" },
    { host: "", port: "", blocked: "false", id: "", zip: "" },
  ]);
  const typed = csvToRecords(csv, { types: true });
  assert.deepEqual(typed[0], { host: "web01", port: 443, blocked: true, id: "9007199254740993", zip: "007" });
  assert.equal(convertValue("-1.5e3"), -1500);
  assert.equal(convertValue("null"), null);
  assert.equal(convertValue("1.2.3"), "1.2.3");
  assert.deepEqual(csvToRecords("a,a,\n1,2,3,4"), [{ a: "1", a_2: "2", column_3: "3", column_4: "4" }]);
});

test("JSON -> CSV -> JSON round trip keeps awkward strings", () => {
  const recs = [{ a: 'x,"y"', b: "line\nbreak", c: " padded " }, { a: "", b: "plain", c: "ü€" }];
  assert.deepEqual(csvToRecords(recordsToCsv(recs).csv), recs);
});

// ---------- Hex dump ----------

test("hexdump formats lines like hexdump -C", () => {
  const bytes = enc.encode("Hello world\n\x00\x01\x02\x03ABCDEFGH");
  const lines = hexdump(bytes);
  assert.equal(lines.length, 2);
  assert.equal(lines[0], "00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 0a 00 01 02 03  |Hello world.....|");
  assert.equal(lines[1], "00000010  41 42 43 44 45 46 47 48                           |ABCDEFGH|");
  assert.equal(lines[0].indexOf("|"), lines[1].indexOf("|"));
  const big = new Uint8Array(5000);
  const page = hexdump(big, 4096, 4096);
  assert.equal(page.length, 57); // 904 bytes left -> 56 full lines + 1 partial
  assert.ok(page[0].startsWith("00001000  "));
  assert.deepEqual(hexdump(big, 4999, 0), []);
});

test("findAll, needle parsing and offsets", () => {
  const bytes = enc.encode("MZ..MZMZ..aaaa");
  assert.deepEqual(findAll(bytes, enc.encode("MZ")), [0, 4, 6]);
  assert.deepEqual(findAll(bytes, enc.encode("aa")), [10, 11, 12]);
  assert.deepEqual(findAll(bytes, enc.encode("aa"), 2), [10, 11]);
  assert.deepEqual(findAll(bytes, enc.encode("zz")), []);
  assert.deepEqual(findAll(bytes, new Uint8Array(0)), []);
  assert.deepEqual(findAll(bytes, needleBytes("4d 5a", "hex")), [0, 4, 6]);
  assert.deepEqual(needleBytes("\\x4d\\x5a", "hex"), Uint8Array.of(0x4d, 0x5a));
  assert.throws(() => needleBytes("4", "hex"));
  assert.equal(parseOffset("0x1000"), 4096);
  assert.equal(parseOffset("1000h"), 4096);
  assert.equal(parseOffset("4096"), 4096);
  assert.ok(Number.isNaN(parseOffset("-5")));
  assert.equal(pageOf(8191), 1);
});

// ---------- X.509 ----------
// Fixtures generated once with OpenSSL for fictional names; keys were discarded.

const CA_PEM = `-----BEGIN CERTIFICATE-----
MIICLDCCAdGgAwIBAgIUIo+r1JIPDfDk3CByCGjNgXbQntcwCgYIKoZIzj0EAwIw
YzELMAkGA1UEBhMCVVMxGTAXBgNVBAoMEEFjbWUgRXhhbXBsZSBMdGQxETAPBgNV
BAsMCFNlY3VyaXR5MSYwJAYDVQQDDB1BY21lIEV4YW1wbGUgSW50ZXJuYWwgUm9v
dCBDQTAeFw0yNjEyMjExMTI0MTJaFw0zNjEyMTgxMTI0MTJaMGMxCzAJBgNVBAYT
AlVTMRkwFwYDVQQKDBBBY21lIEV4YW1wbGUgTHRkMREwDwYDVQQLDAhTZWN1cml0
eTEmMCQGA1UEAwwdQWNtZSBFeGFtcGxlIEludGVybmFsIFJvb3QgQ0EwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATQ3xXP240Hjd3KyxwQ5NBzviCnuF3aqGk3I4MQ
OLi/wNVWtZNE0pgffWautktoOJblX9L5GdlG9PyolDqfLkByo2MwYTAdBgNVHQ4E
FgQUDOJ+sCC9bZiazTmOOI2q9+mbkbowHwYDVR0jBBgwFoAUDOJ+sCC9bZiazTmO
OI2q9+mbkbowDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI
zj0EAwIDSQAwRgIhAIsGSDkiKJ1aqgs1MbhUwX1cVDdtleU0d8SOIjhj37VUAiEA
1SZpMVrWA5DNkfgRxI0t6KY9BUI5YX4MvsAPuF6tscE=
-----END CERTIFICATE-----`;
const LEAF_PEM = `-----BEGIN CERTIFICATE-----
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
const WEAK_PEM = `-----BEGIN CERTIFICATE-----
MIIC3jCCAkegAwIBAgIUToHGiELSoOxjd0br28+dV2XxD24wDQYJKoZIhvcNAQEF
BQAwbzEiMCAGA1UEAwwZVG90YWxseSBMZWdpdCBTb2Z0d2FyZSBDbzEfMB0GA1UE
CgwWRmljdGlvbmFsIEV4YW1wbGUgQ29ycDEoMCYGCSqGSIb3DQEJARYZc2lnbmlu
Z0BmaWN0aW9uYWwuZXhhbXBsZTAgFw0yNjEyMjExMTI0MTRaGA8yMDU0MDUwODEx
MjQxNFowbzEiMCAGA1UEAwwZVG90YWxseSBMZWdpdCBTb2Z0d2FyZSBDbzEfMB0G
A1UECgwWRmljdGlvbmFsIEV4YW1wbGUgQ29ycDEoMCYGCSqGSIb3DQEJARYZc2ln
bmluZ0BmaWN0aW9uYWwuZXhhbXBsZTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkC
gYEAn34vEUWqTqVRMoI2JuKCwZ79kwxhu1UlPt1Xo8Y9Wi6t9KBRyTfPNJc9oGuK
w6tqcRdtpJhK8iV7Zu82PcQ929yX4bT29QOf2W7V/qiKbMN0cX3iqahfnyO4BXoH
LdfTyJ0jfAWTprgZ9oDdTHysXCj3TWz5tbswK7z8cjWkrAECAwEAAaN1MHMwHQYD
VR0OBBYEFMNRo7Js36RO1e48rDVT2yvdEYHzMB8GA1UdIwQYMBaAFMNRo7Js36RO
1e48rDVT2yvdEYHzMA8GA1UdEwEB/wQFMAMBAf8wEwYDVR0lBAwwCgYIKwYBBQUH
AwMwCwYDVR0PBAQDAgeAMA0GCSqGSIb3DQEBBQUAA4GBAD8Q7PWGM3r7pTnKrwM8
4ov9agt704ZNjO25YvyJ3kPRSUH/oqfJl7fHNMWTvgns9W4D9Vbdas8WLyYYIUvH
KrE5XKfvr7l1woA7d0ENctR0WWKZzZ1hFRALssUUAuRRdWN1if8UuqpdhMk4IxOV
amM4fyyYIFC+yEMUGz50oVEh
-----END CERTIFICATE-----`;

const isoOf = (s) => new Date(s).toISOString().replace(".000Z", "Z");

function compareWithNode(pem) {
  const node = new X509Certificate(pem);
  const der = loadCertificates(pem)[0];
  const c = parseCertificate(der);
  assert.deepEqual(der, new Uint8Array(node.raw));
  assert.equal(c.subject.text.replace(/, /g, "\n"), node.subject.replace(/ = /g, "="));
  assert.equal(c.issuer.text.replace(/, /g, "\n"), node.issuer.replace(/ = /g, "="));
  assert.equal(c.serial.toUpperCase(), node.serialNumber.replace(/^0+(?=.)/, "").toUpperCase());
  assert.equal(c.notBefore.iso, isoOf(node.validFrom));
  assert.equal(c.notAfter.iso, isoOf(node.validTo));
  if (node.publicKey.asymmetricKeyType === "rsa") assert.equal(c.publicKey.bits, node.publicKey.asymmetricKeyDetails.modulusLength);
  if (node.publicKey.asymmetricKeyType === "ec") assert.equal(c.publicKey.curve, { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" }[node.publicKey.asymmetricKeyDetails.namedCurve]);
  const nodeSan = (node.subjectAltName ?? "").split(", ").filter(Boolean).map((s) => s.replace(/^IP Address:/, "IP:"));
  const ourSan = c.extensions.san.map((s) => `${s.type}:${s.value}`).map((s) => s.replace(/^IP:(.*:.*)$/, (_m, ip) => `IP:${expandV6(ip)}`));
  assert.deepEqual(ourSan, nodeSan.map((s) => s.replace(/^IP:(.*:.*)$/, (_m, ip) => `IP:${expandV6(ip)}`)));
  // node's `ca` also requires keyCertSign when keyUsage is present; ours reports basicConstraints as written.
  if (!c.extensions.keyUsage || c.extensions.keyUsage.includes("keyCertSign")) assert.equal(c.isCA, node.ca);
  return { c, node, der };
}

function expandV6(ip) {
  const [l, r = ""] = ip.toUpperCase().split("::");
  const L = l ? l.split(":") : [];
  const R = r ? r.split(":") : [];
  const groups = ip.includes("::") ? [...L, ...Array(8 - L.length - R.length).fill("0"), ...R] : L;
  return groups.map((g) => g.replace(/^0+(?=.)/, "")).join(":");
}

test("leaf certificate matches node:crypto and decodes extensions", async () => {
  const { c, node, der } = compareWithNode(LEAF_PEM);
  assert.equal(c.version, 3);
  assert.equal(c.serial, "1a2b3c4d5e6f");
  assert.equal(c.signatureAlgorithm.name, "ecdsa-with-SHA256");
  assert.equal(c.publicKey.algorithm, "RSA");
  assert.equal(c.publicKey.bits, 2048);
  assert.equal(c.publicKey.exponent, 65537);
  assert.deepEqual(c.subject.get("CN"), ["intranet.acme.example"]);
  assert.deepEqual(c.subject.get("ST"), ["Example State"]);
  assert.deepEqual(c.extensions.san, [
    { type: "DNS", value: "intranet.acme.example" },
    { type: "DNS", value: "*.apps.acme.example" },
    { type: "IP", value: "192.0.2.10" },
    { type: "IP", value: "2001:db8::10" },
    { type: "email", value: "it-ops@acme.example" },
    { type: "URI", value: "https://intranet.acme.example/" },
  ]);
  assert.deepEqual(c.extensions.keyUsage, ["digitalSignature", "keyEncipherment"]);
  assert.deepEqual(c.extensions.extKeyUsage.map((e) => e.name), ["serverAuth", "clientAuth"]);
  assert.equal(c.selfSigned, false);
  assert.equal(c.validityDays, 825);
  const titles = c.flags.map((f) => f.title);
  assert.ok(titles.some((t) => t.startsWith("Long validity")));
  assert.ok(titles.includes("Wildcard name"));
  assert.ok(!titles.includes("Expired"));
  const fp = await fingerprints(der);
  assert.equal(fp.sha256, node.fingerprint256);
  assert.equal(fp.sha1, node.fingerprint);
  assert.ok(new X509Certificate(LEAF_PEM).checkIssued(new X509Certificate(CA_PEM)));
});

test("EC P-256 self-signed CA", () => {
  const { c } = compareWithNode(CA_PEM);
  assert.equal(c.publicKey.algorithm, "EC");
  assert.equal(c.publicKey.curve, "P-256");
  assert.equal(c.publicKey.bits, 256);
  assert.equal(c.isCA, true);
  assert.equal(c.selfSigned, true);
  assert.deepEqual(c.extensions.keyUsage, ["keyCertSign", "cRLSign"]);
  assert.ok(c.extensions.list.find((e) => e.name === "basicConstraints").critical);
  assert.ok(!c.flags.some((f) => f.title.startsWith("Long validity")));
});

test("weak code-signing certificate: RSA 1024, SHA-1, GeneralizedTime, expiry relative to now", () => {
  const { c } = compareWithNode(WEAK_PEM);
  assert.equal(c.signatureAlgorithm.name, "sha1WithRSAEncryption");
  assert.equal(c.publicKey.bits, 1024);
  assert.equal(c.notAfter.type, "GeneralizedTime");
  assert.deepEqual(c.subject.get("emailAddress"), ["signing@fictional.example"]);
  const titles = c.flags.map((f) => f.title);
  for (const t of ["Weak RSA key (1024 bits)", "Weak signature algorithm (sha1WithRSAEncryption)", "Code-signing certificate", "Self-signed"]) assert.ok(titles.includes(t), t);
  const der = loadCertificates(WEAK_PEM)[0];
  assert.ok(parseCertificate(der, { now: new Date("2100-01-01") }).flags.some((f) => f.title === "Expired"));
  assert.ok(parseCertificate(der, { now: new Date("2000-01-01") }).flags.some((f) => f.title === "Not yet valid"));
});

test("certificate input forms and OID decoding", () => {
  const der = loadCertificates(CA_PEM)[0];
  assert.deepEqual(loadCertificates(der)[0], der);
  assert.deepEqual(loadCertificates(derToPem(der))[0], der);
  assert.equal(loadCertificates(CA_PEM + "\n" + LEAF_PEM).length, 2);
  const bare = CA_PEM.replace(/-----[^-]+-----/g, "");
  assert.deepEqual(loadCertificates(bare)[0], der);
  assert.throws(() => loadCertificates("hello"), /No certificate/);
  assert.equal(decodeOid(Uint8Array.of(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b)), "1.2.840.113549.1.1.11");
  assert.throws(() => parseCertificate(der.subarray(0, 50)));
});
