// IPv4 obfuscation decoder (inet_aton forms) and equivalent-format generator. Pure logic, no DOM.

import { classifyIPv4 } from "./ip.js";
import { refang } from "./ioc.js";

const MAX_BY_PARTS = { 1: [0xffffffff], 2: [255, 0xffffff], 3: [255, 255, 0xffff], 4: [255, 255, 255, 255] };

/** Parse one inet_aton part. Returns { value, base } or null. */
export function parsePart(s) {
  if (/^0x[0-9a-f]+$/i.test(s)) return { value: parseInt(s.slice(2), 16), base: "hex" };
  if (/^0[0-7]+$/.test(s)) return { value: parseInt(s, 8), base: "octal" };
  if (/^(?:0|[1-9]\d*)$/.test(s)) return { value: Number(s), base: "decimal" };
  return null;
}

/** inet_aton-style parse: 1 to 4 parts, each decimal, octal (leading 0) or hex (0x). Returns { value, parts } or null. */
export function parseLooseIPv4(host) {
  const parts = String(host).split(".");
  if (parts.length < 1 || parts.length > 4 || parts.some((p) => p === "")) return null;
  const parsed = parts.map(parsePart);
  if (parsed.some((p) => !p || !Number.isSafeInteger(p.value))) return null;
  const max = MAX_BY_PARTS[parts.length];
  if (parsed.some((p, i) => p.value > max[i])) return null;
  let value = 0;
  for (let i = 0; i < parsed.length - 1; i++) value += parsed[i].value * 2 ** (24 - 8 * i);
  value += parsed[parsed.length - 1].value;
  return { value: value >>> 0, parts: parsed };
}

export const dotted = (n) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".");
const octets = (n) => [24, 16, 8, 0].map((s) => (n >>> s) & 255);

/** Pull the host out of a URL-ish string: scheme://user:pass@host:port/path → host. */
export function hostFromInput(input) {
  const s = refang(String(input).trim());
  const m = s.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#\s]*)/i);
  if (!m) return { host: s, fromUrl: false, userinfo: null };
  let auth = m[1];
  let userinfo = null;
  const at = auth.lastIndexOf("@");
  if (at >= 0) {
    userinfo = auth.slice(0, at);
    auth = auth.slice(at + 1);
  }
  const host = auth.startsWith("[") ? auth.slice(1, auth.indexOf("]")) : auth.replace(/:\d*$/, "");
  return { host, fromUrl: true, userinfo };
}

function parseMapped(host) {
  const m = host.match(/^(?:::|(?:0{1,4}:){5})ffff:(.+)$/i);
  if (!m) return null;
  const tail = m[1];
  if (/^\d+\.\d+\.\d+\.\d+$/.test(tail)) return parseLooseIPv4(tail)?.value ?? null;
  const h = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  return h ? ((parseInt(h[1], 16) << 16) | parseInt(h[2], 16)) >>> 0 : null;
}

function describeForm(host, parsed) {
  if (!parsed) return "IPv4-mapped IPv6";
  const n = parsed.parts.length;
  const bases = [...new Set(parsed.parts.map((p) => p.base))];
  if (n === 4 && bases.length === 1 && bases[0] === "decimal") return "dotted decimal";
  if (n === 1) return `single ${bases[0]} integer`;
  const shape = n === 4 ? "dotted" : `${n}-part short form`;
  return `${shape} (${bases.join(" + ")})`;
}

/** Convert an obfuscated IPv4 (or URL containing one) to every equivalent notation. */
export function convertIp(input) {
  const { host, fromUrl, userinfo } = hostFromInput(input);
  const h = host.replace(/\.$/, "");
  let parsed = parseLooseIPv4(h);
  let value = parsed?.value;
  if (value === undefined) {
    value = parseMapped(h);
    if (value === null) return { error: `"${host}" is not an IPv4 address in any notation this tool understands.`, host, fromUrl };
    parsed = null;
  }
  const o = octets(value);
  const canonical = o.join(".");
  const isCanonical = h === canonical;
  const form = describeForm(h, parsed);
  const formats = [
    { label: "Dotted decimal (canonical)", value: canonical },
    { label: "Integer", value: String(value) },
    { label: "Hex integer", value: `0x${value.toString(16).toUpperCase().padStart(8, "0")}` },
    { label: "Dotted hex", value: o.map((x) => `0x${x.toString(16).padStart(2, "0")}`).join(".") },
    { label: "Dotted octal", value: o.map((x) => `0${x.toString(8)}`).join(".") },
    { label: "Short form a.b.c", value: `${o[0]}.${o[1]}.${(o[2] << 8) | o[3]}` },
    { label: "Short form a.b", value: `${o[0]}.${(o[1] << 16) | (o[2] << 8) | o[3]}` },
    { label: "IPv4-mapped IPv6", value: `::ffff:${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}` },
    { label: "IPv4-mapped IPv6 (dotted)", value: `::ffff:${canonical}` },
    { label: "URL form", value: `http://${value}/` },
  ];
  const findings = [];
  if (fromUrl && !isCanonical) findings.push({ severity: "high", title: "Obfuscated IP host in URL", detail: `The URL host "${host}" is written as ${form}. Browsers silently convert it to ${canonical}. Phishers use this to hide the real destination from users and from filters that only match dotted-decimal IPs.` });
  else if (!isCanonical) findings.push({ severity: "medium", title: `Non-standard notation: ${form}`, detail: `Resolves to ${canonical}. Search your logs for both forms: proxies and EDR usually record the canonical one.` });
  if (fromUrl && userinfo) findings.push({ severity: "high", title: `Credentials-style prefix "${userinfo}@"`, detail: "Everything before @ is a username, not the host. Attackers put a trusted-looking name there (http://trusted.example@203.0.113.9/) so the real host is easy to miss." });
  if (parsed && parsed.parts.some((p) => p.base === "octal")) findings.push({ severity: "low", title: "Leading zeros mean octal", detail: "A part like 010 is 8, not 10. Some tools treat leading zeros as decimal, so two systems can disagree about which host this is." });
  const classification = classifyIPv4(canonical);
  return { host, fromUrl, userinfo, value, canonical, isCanonical, form, formats, classification, findings };
}
