// Parse an .eml (RFC 5322 / MIME) message: headers, the MIME tree, decoded bodies and attachments.
// Pure logic (no DOM). Bytes are Uint8Array; text parts are decoded with TextDecoder using the declared charset.

export const MAX_EML = 50 * 1024 * 1024;
const MAX_DEPTH = 20;
const MAX_PARTS = 1000;

// ---------------------------------------------------------------------------
// Byte/string helpers. Internally the message is a "binary string": one char per byte (0-255).
// ---------------------------------------------------------------------------

/** Uint8Array -> binary string (latin1, byte for byte; TextDecoder("latin1") is really windows-1252). */
export function bytesToBinary(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 0x8000) out += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return out;
}

export function binaryToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

/** Normalise any input (Uint8Array, ArrayBuffer, string pasted as text) to a binary string. */
function toBinary(input) {
  if (input instanceof Uint8Array) return bytesToBinary(input);
  if (input instanceof ArrayBuffer) return bytesToBinary(new Uint8Array(input));
  const s = String(input ?? "");
  // Pasted text is already decoded: if it holds characters above 0xFF, re-encode as UTF-8 so 8-bit parts still decode.
  return /[^\x00-\xff]/.test(s) ? bytesToBinary(new TextEncoder().encode(s)) : s;
}

const B64 = new Int16Array(256).fill(-1);
for (const [i, c] of [..."ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"].entries()) B64[c.charCodeAt(0)] = i;
B64["-".charCodeAt(0)] = 62; // tolerate base64url
B64["_".charCodeAt(0)] = 63;

/** Tolerant Base64 decoder: ignores whitespace and junk characters, stops at "=" padding. */
export function decodeBase64(str) {
  const s = String(str);
  const out = new Uint8Array(Math.floor((s.length * 3) / 4) + 3);
  let buf = 0;
  let bits = 0;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 61) break; // "="
    const v = code < 256 ? B64[code] : -1;
    if (v < 0) continue;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (buf >> bits) & 0xff;
    }
  }
  return out.slice(0, n);
}

const HEX = (c) => {
  if (c >= 48 && c <= 57) return c - 48;
  if (c >= 65 && c <= 70) return c - 55;
  if (c >= 97 && c <= 102) return c - 87;
  return -1;
};

/** Quoted-printable -> bytes: "=\r\n" soft line breaks removed, "=XX" turned into bytes, trailing line whitespace dropped. */
export function decodeQuotedPrintable(str, header = false) {
  const s = String(str).replace(/[ \t]+(?=\r?\n)/g, "");
  const out = new Uint8Array(s.length);
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 61) {
      if (s[i + 1] === "\r" && s[i + 2] === "\n") { i += 2; continue; }
      if (s[i + 1] === "\n") { i += 1; continue; }
      const hi = HEX(s.charCodeAt(i + 1));
      const lo = HEX(s.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        out[n++] = (hi << 4) | lo;
        i += 2;
        continue;
      }
      out[n++] = 61; // a lone "=" is kept literally
      continue;
    }
    out[n++] = header && c === 95 ? 32 : c & 0xff; // "_" is a space in RFC 2047 Q-encoding
  }
  return out.slice(0, n);
}

/** Decode bytes with a MIME charset name, falling back to UTF-8 and then windows-1252. */
export function decodeCharset(bytes, charset = "utf-8") {
  let cs = String(charset || "utf-8").trim().replace(/^["']|["']$/g, "").replace(/\*.*$/, "").toLowerCase();
  if (cs === "us-ascii" || cs === "ascii" || cs === "ansi_x3.4-1968") cs = "utf-8"; // ASCII is a UTF-8 subset; avoids 1252 quirks
  if (cs === "utf8") cs = "utf-8";
  try {
    return new TextDecoder(cs).decode(bytes);
  } catch {
    try {
      return new TextDecoder("utf-8").decode(bytes);
    } catch {
      return bytesToBinary(bytes);
    }
  }
}

/** RFC 2047 encoded-words (=?utf-8?B?...?= / =?iso-8859-1?Q?...?=) -> text. Whitespace between adjacent words is dropped. */
export function decodeWords(value) {
  const v = String(value ?? "");
  if (!v.includes("=?")) return v;
  return v
    .replace(/(\?=)\s+(?==\?)/g, "$1")
    .replace(/=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=/g, (m, charset, enc, text) => {
      try {
        const bytes = enc.toUpperCase() === "B" ? decodeBase64(text) : decodeQuotedPrintable(text, true);
        return decodeCharset(bytes, charset);
      } catch {
        return m;
      }
    });
}

/** A header value that may hold raw 8-bit UTF-8 (common in modern mail) and/or encoded-words -> readable text. */
function headerText(binary) {
  const text = /[\x80-\xff]/.test(binary) ? decodeCharset(binaryToBytes(binary), "utf-8") : binary;
  return decodeWords(text);
}

// ---------------------------------------------------------------------------
// Headers and parameters
// ---------------------------------------------------------------------------

/** Split a raw entity into header lines and body. Tolerates LF or CRLF and an mbox "From " line. */
function splitEntity(raw) {
  const lead = /^\r?\n/.exec(raw); // blank first line: no headers at all
  if (lead) return { head: "", body: raw.slice(lead[0].length) };
  const m = /\r?\n\r?\n/.exec(raw);
  let head = m ? raw.slice(0, m.index) : raw;
  let body = m ? raw.slice(m.index + m[0].length) : "";
  if (!m && !/^[!-9;-~]+:/.test(raw)) {
    // no header block at all: treat everything as body
    head = "";
    body = raw;
  }
  return { head, body };
}

/** Parse a header block into [{ name, value }] (raw binary values, unfolded). */
export function parseHeaderBlock(head) {
  const headers = [];
  for (const line of String(head).split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && headers.length) {
      headers[headers.length - 1].value += " " + line.trim();
      continue;
    }
    if (!headers.length && /^From /.test(line)) continue; // mbox separator
    const m = line.match(/^([!-9;-~]+):[ \t]*(.*)$/);
    if (m) headers.push({ name: m[1], value: m[2].trim() });
  }
  return headers;
}

function header(headers, name) {
  const n = name.toLowerCase();
  return headers.find((x) => x.name.toLowerCase() === n)?.value ?? "";
}

/** Split on ";" outside quotes. */
function splitParams(value) {
  const parts = [];
  let cur = "";
  let q = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === '"' && value[i - 1] !== "\\") q = !q;
    if (c === ";" && !q) {
      parts.push(cur);
      cur = "";
    } else cur += c;
  }
  parts.push(cur);
  return parts.map((p) => p.trim()).filter(Boolean);
}

function percentBytes(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "%" && HEX(s.charCodeAt(i + 1)) >= 0 && HEX(s.charCodeAt(i + 2)) >= 0) {
      out.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else out.push(s.charCodeAt(i) & 0xff);
  }
  return new Uint8Array(out);
}

/**
 * "text/plain; charset=utf-8; name*=UTF-8''r%C3%A9sum%C3%A9.pdf" -> { value: "text/plain", params: { charset, name } }.
 * Handles quoted values, RFC 2231 continuations (name*0*=, name*1=) and charset'lang'percent-encoding, and RFC 2047 words.
 */
export function parseParams(raw) {
  const [first, ...rest] = splitParams(String(raw ?? ""));
  const params = {};
  const pieces = {}; // name -> [{ index, value, encoded }]
  for (const p of rest) {
    const eq = p.indexOf("=");
    if (eq === -1) continue;
    const key = p.slice(0, eq).trim().toLowerCase();
    let val = p.slice(eq + 1).trim();
    if (val.startsWith('"')) val = val.replace(/^"([\s\S]*?)"?$/, "$1").replace(/\\(.)/g, "$1");
    const m = key.match(/^([^*]+)(?:\*(\d+))?(\*)?$/);
    if (!m) continue;
    const [, name, index, star] = m;
    if (index === undefined && !star) {
      if (!(name in params)) params[name] = val;
    } else (pieces[name] ??= []).push({ index: Number(index ?? 0), value: val, encoded: !!star });
  }
  for (const [name, list] of Object.entries(pieces)) {
    list.sort((a, b) => a.index - b.index);
    let charset = "utf-8";
    const bytes = [];
    for (const [i, piece] of list.entries()) {
      let v = piece.value;
      if (piece.encoded) {
        if (i === 0) {
          const m = v.match(/^([^']*)'[^']*'([\s\S]*)$/);
          if (m) {
            charset = m[1] || "utf-8";
            v = m[2];
          }
        }
        bytes.push(...percentBytes(v));
      } else bytes.push(...binaryToBytes(v));
    }
    params[name] = decodeCharset(new Uint8Array(bytes), charset); // RFC 2231 value wins over a plain one
  }
  for (const k of Object.keys(params)) if (params[k].includes("=?")) params[k] = decodeWords(params[k]);
  return { value: (first ?? "").trim().toLowerCase(), params };
}

// ---------------------------------------------------------------------------
// MIME tree
// ---------------------------------------------------------------------------

function decodeBody(body, encoding) {
  const enc = encoding.toLowerCase();
  if (enc === "base64") return decodeBase64(body);
  if (enc === "quoted-printable") return decodeQuotedPrintable(body);
  return binaryToBytes(body);
}

/** Split a multipart body on its boundary. Returns { parts: [binary], closed }. */
function splitMultipart(body, boundary) {
  const delim = "--" + boundary;
  const parts = [];
  let closed = false;
  let start = -1;
  let pos = 0;
  while (pos <= body.length) {
    const idx = body.indexOf(delim, pos);
    if (idx === -1) break;
    const atLineStart = idx === 0 || body[idx - 1] === "\n";
    const after = idx + delim.length;
    if (!atLineStart) {
      pos = after;
      continue;
    }
    const isEnd = body.startsWith("--", after);
    const eol = body.indexOf("\n", after);
    const tail = body.slice(after + (isEnd ? 2 : 0), eol === -1 ? body.length : eol);
    if (tail.trim() !== "") {
      pos = after; // "--boundaryXYZ": a different, longer boundary
      continue;
    }
    if (start !== -1) {
      let end = idx;
      if (body[end - 1] === "\n") end--;
      if (body[end - 1] === "\r") end--;
      parts.push(body.slice(start, Math.max(start, end)));
    }
    if (isEnd) {
      closed = true;
      break;
    }
    start = eol === -1 ? body.length : eol + 1;
    pos = start;
    if (parts.length >= MAX_PARTS) break;
  }
  if (!closed && start !== -1 && start < body.length) parts.push(body.slice(start)); // truncated message: keep the last part
  return { parts, closed };
}

/** File name from Content-Disposition filename / filename*, or Content-Type name. */
function fileNameOf(dispParams, typeParams) {
  const n = dispParams.filename ?? typeParams.name ?? "";
  return n.replace(/[\r\n]/g, "").trim();
}

function parseEntity(raw, ctx, path, depth, defaultType = "text/plain") {
  const { head, body } = splitEntity(raw);
  const headers = parseHeaderBlock(head);
  const ct = parseParams(header(headers, "content-type") || defaultType);
  let type = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(ct.value) ? ct.value : defaultType;
  const cd = parseParams(header(headers, "content-disposition"));
  const encoding = (header(headers, "content-transfer-encoding").split(";")[0] || "7bit").trim().toLowerCase();
  const node = {
    path,
    depth,
    type,
    params: ct.params,
    charset: ct.params.charset ?? "",
    encoding,
    disposition: cd.value,
    filename: fileNameOf(cd.params, ct.params),
    contentId: header(headers, "content-id").replace(/^<|>$/g, ""),
    description: headerText(header(headers, "content-description")),
    headers,
    children: [],
    size: 0,
    rawSize: body.length,
  };
  ctx.count++;
  if (ctx.count > MAX_PARTS) {
    ctx.warnings.push(`More than ${MAX_PARTS} MIME parts: the rest were skipped`);
    return node;
  }

  if (type.startsWith("multipart/")) {
    const boundary = ct.params.boundary;
    if (!boundary) {
      ctx.warnings.push(`Part ${path || "root"} is ${type} but has no boundary: treated as text`);
      node.type = type = "text/plain";
    } else if (depth >= MAX_DEPTH) {
      ctx.warnings.push(`MIME nesting deeper than ${MAX_DEPTH} levels: stopped at part ${path}`);
      return node;
    } else {
      const { parts, closed } = splitMultipart(body, boundary);
      if (!closed) ctx.warnings.push(`Closing boundary of part ${path || "root"} is missing: the message may be truncated`);
      if (!parts.length) ctx.warnings.push(`No parts found for boundary "${boundary}" in part ${path || "root"}`);
      const childDefault = type === "multipart/digest" ? "message/rfc822" : "text/plain";
      parts.forEach((p, i) => node.children.push(parseEntity(p, ctx, path ? `${path}.${i + 1}` : String(i + 1), depth + 1, childDefault)));
      node.size = node.children.reduce((n, c) => n + c.size, 0);
      return node;
    }
  }

  const bytes = decodeBody(body, encoding);
  node.bytes = bytes;
  node.size = bytes.length;
  if (encoding === "base64" && body.replace(/[\s=]/g, "").length % 4 === 1) ctx.warnings.push(`Base64 data of part ${path} is malformed or truncated`);

  const isMessage = type === "message/rfc822" || type === "message/global";
  const attachmentLike = node.disposition === "attachment" || (!!node.filename && node.disposition !== "inline") || (!!node.filename && !type.startsWith("text/"));
  if (isMessage && depth < MAX_DEPTH) {
    node.message = parseMessageTree(bytesToBinary(bytes), ctx, path ? `${path}.1` : "1", depth + 1);
    node.children.push(node.message.root);
  }
  if (isMessage || attachmentLike || !type.startsWith("text/")) {
    node.isAttachment = true;
    ctx.attachments.push(node);
  } else {
    node.text = decodeCharset(bytes, node.charset || "utf-8");
    ctx.bodies.push(node);
  }
  return node;
}

function parseMessageTree(raw, ctx, path, depth) {
  const root = parseEntity(raw, ctx, path, depth);
  return { root, headers: root.headers };
}

const KEY_HEADERS = ["From", "To", "Cc", "Subject", "Date", "Message-ID", "Return-Path", "Reply-To"];

/**
 * Parse an .eml. Accepts a Uint8Array (preferred: keeps 8-bit bytes exact) or a string.
 * Returns { headers, key, headerText, root, attachments, bodies, warnings, size, truncated }.
 * Never throws on malformed input.
 */
export function parseEml(input) {
  let raw = toBinary(input);
  const warnings = [];
  const truncated = raw.length > MAX_EML;
  if (truncated) {
    raw = raw.slice(0, MAX_EML);
    warnings.push(`Message is larger than ${MAX_EML / 1024 / 1024} MB: only the first part was parsed`);
  }
  const ctx = { attachments: [], bodies: [], warnings, count: 0 };
  let root;
  try {
    root = parseEntity(raw, ctx, "", 0);
  } catch (err) {
    warnings.push(`Could not parse the message: ${err.message}`);
    root = { path: "", depth: 0, type: "text/plain", params: {}, charset: "", encoding: "7bit", disposition: "", filename: "", headers: [], children: [], size: 0 };
  }
  const headers = root.headers.map((x) => ({ name: x.name, value: headerText(x.value), raw: x.value }));
  const key = {};
  for (const name of KEY_HEADERS) {
    const v = headers.find((x) => x.name.toLowerCase() === name.toLowerCase());
    if (v) key[name] = v.value;
  }
  if (!root.headers.length) warnings.push("No header block found: this does not look like a full .eml message");
  const m = /\r?\n\r?\n/.exec(raw);
  return {
    headers,
    key,
    headerText: m ? raw.slice(0, m.index) : "",
    root,
    attachments: ctx.attachments,
    bodies: ctx.bodies,
    warnings,
    size: raw.length,
    truncated,
  };
}

/** Flatten the MIME tree into rows [{ path, depth, type, encoding, size, filename, disposition, charset, node }]. */
export function flattenTree(root) {
  const rows = [];
  const walk = (n, depth) => {
    rows.push({ path: n.path || "root", depth, type: n.type, encoding: n.encoding, size: n.size, filename: n.filename, disposition: n.disposition, charset: n.charset, node: n });
    for (const c of n.children ?? []) walk(c, depth + 1);
  };
  walk(root, 0);
  return rows;
}

// ---------------------------------------------------------------------------
// Attachment risk
// ---------------------------------------------------------------------------

const RISK = [
  [/^(html?|shtml|xhtml|mht|mhtml|svg|svgz)$/, "high", "HTML/SVG attachment: opens in the browser and is the most common credential-phishing and HTML-smuggling lure"],
  [/^(iso|img|vhd|vhdx|udf)$/, "high", "Disk image: mounts with one double-click and has been used to slip payloads past Mark-of-the-Web"],
  [/^(lnk|url|website|library-ms|search-ms|settingcontent-ms|scf)$/, "high", "Shortcut file: can launch commands or fetch remote content when opened"],
  [/^(one|onepkg)$/, "high", "OneNote file: used to embed scripts and executables behind fake buttons"],
  [/^(js|jse|vbs|vbe|wsf|wsh|wsc|hta|sct)$/, "high", "Windows script: runs with Windows Script Host or mshta when double-clicked"],
  [/^(exe|scr|com|pif|cpl|msi|msix|msp|appx|appxbundle|bat|cmd|ps1|psm1|psd1|dll|jar|reg|chm|xll|gadget|application|appref-ms|inf|hlp)$/, "high", "Executable, installer or script: should never arrive by email"],
  [/^(iqy|slk|dqy|rqy)$/, "high", "Excel web-query/SYLK file: abused to fetch and run remote content"],
  [/^(docm|dotm|xlsm|xltm|xlam|pptm|potm|ppam|ppsm|sldm)$/, "high", "Macro-enabled Office document"],
  [/^(zip|7z|rar|gz|tgz|tar|bz2|xz|cab|ace|arj|lzh|z|zipx|uue|xxe)$/, "medium", "Archive: may hide an executable from mail filters (check the names inside)"],
  [/^(doc|xls|ppt|dot|xlt|rtf|wbk)$/, "medium", "Legacy Office/RTF format: can carry macros or exploits"],
  [/^(pdf)$/, "low", "PDF: check for embedded links, QR codes and attachments"],
];
const DECOYS = /^(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|jpeg|png|gif|csv|rtf|mp3|mp4|wav|eml|msg)$/;

/** Risk entry for a bare extension, or null. */
export function extensionRisk(ext) {
  const e = String(ext ?? "").toLowerCase();
  const hit = RISK.find(([re]) => re.test(e));
  return hit ? { severity: hit[1], message: hit[2] } : null;
}

/**
 * Names inside a ZIP archive, read from its central directory: [{ name, encrypted, size }], or null when not a ZIP.
 * No decompression is done.
 */
export function zipEntries(bytes, limit = 2000) {
  if (bytes.length < 22 || bytes[0] !== 0x50 || bytes[1] !== 0x4b) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 0xffff); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  const entries = [];
  const latin = (o, n) => bytesToBinary(bytes.subarray(o, o + n));
  const nameOf = (o, n, flags) => (flags & 0x800 ? decodeCharset(bytes.subarray(o, o + n), "utf-8") : latin(o, n));
  if (eocd !== -1) {
    let p = dv.getUint32(eocd + 16, true);
    const count = dv.getUint16(eocd + 10, true);
    for (let k = 0; k < count && k < limit && p + 46 <= bytes.length; k++) {
      if (dv.getUint32(p, true) !== 0x02014b50) break;
      const flags = dv.getUint16(p + 8, true);
      const size = dv.getUint32(p + 24, true);
      const nlen = dv.getUint16(p + 28, true);
      const xlen = dv.getUint16(p + 30, true);
      const clen = dv.getUint16(p + 32, true);
      entries.push({ name: nameOf(p + 46, nlen, flags), encrypted: !!(flags & 1), size });
      p += 46 + nlen + xlen + clen;
    }
    if (entries.length) return entries;
  }
  // Fallback: walk local file headers (truncated archive)
  let p = 0;
  while (p + 30 <= bytes.length && entries.length < limit && dv.getUint32(p, true) === 0x04034b50) {
    const flags = dv.getUint16(p + 6, true);
    const csize = dv.getUint32(p + 18, true);
    const size = dv.getUint32(p + 22, true);
    const nlen = dv.getUint16(p + 26, true);
    const xlen = dv.getUint16(p + 28, true);
    entries.push({ name: nameOf(p + 30, nlen, flags), encrypted: !!(flags & 1), size });
    if (flags & 8 && !csize) break; // sizes are in a trailing data descriptor: cannot skip safely
    p += 30 + nlen + xlen + csize;
  }
  return entries.length ? entries : null;
}

/**
 * Extra phishing-specific flags for an attachment, beyond what inspectFile() reports.
 * Returns [{ severity, message }].
 */
export function attachmentFlags(name, declaredType, bytes, inspected = null) {
  const flags = [];
  const add = (severity, message, attack) => flags.push(attack ? { severity, message, attack } : { severity, message });
  const lower = String(name ?? "").toLowerCase().replace(/[\s.]+$/, "");
  const parts = lower.split(".");
  const ext = parts.length > 1 ? parts.pop() : "";
  const prev = parts.length > 1 ? parts[parts.length - 1] : "";
  const risk = extensionRisk(ext);
  if (risk) add(risk.severity, `.${ext}: ${risk.message}`, risk.severity === "high" ? "T1566.001" : undefined);
  const alreadyDouble = inspected?.flags?.some((f) => /double extension/i.test(f.message));
  if (risk && risk.severity !== "low" && DECOYS.test(prev) && !alreadyDouble) add("high", `Double extension: "${prev}.${ext}" makes a .${ext} file look like a .${prev}`, "T1036.007");
  if (!name) add("low", "No file name given");
  if (/ {5,}|_{8,}/.test(name ?? "")) add("medium", "Long run of spaces/underscores in the name can push the real extension out of view", "T1036");

  const dt = String(declaredType ?? "").toLowerCase();
  const typeExt = { "application/pdf": ["pdf"], "image/png": ["png"], "image/jpeg": ["jpg", "jpeg", "jfif"], "image/gif": ["gif"], "text/plain": ["txt", "log", "csv"] };
  if (typeExt[dt] && ext && !typeExt[dt].includes(ext)) add("medium", `Declared as ${dt} but the name ends in .${ext}`);

  const zip = /^(zip|zipx|jar)$/.test(ext) || (bytes?.[0] === 0x50 && bytes?.[1] === 0x4b && !/^(docx|xlsx|pptx|docm|xlsm|pptm|odt|ods|odp|vsdx|apk|nupkg|epub)$/.test(ext)) ? zipEntries(bytes ?? new Uint8Array()) : null;
  if (zip) {
    if (zip.some((e) => e.encrypted)) add("high", "Password-protected ZIP: mail gateways cannot scan inside it (the password is usually in the email body)", "T1027.013");
    const risky = zip.filter((e) => {
      const ee = e.name.toLowerCase().split(".");
      const r = ee.length > 1 ? extensionRisk(ee.pop()) : null;
      return r && r.severity === "high";
    });
    if (risky.length) add("high", `Archive contains risky files: ${risky.slice(0, 8).map((e) => e.name).join(", ")}${risky.length > 8 ? ` (+${risky.length - 8} more)` : ""}`, "T1566.001");
    if (zip.some((e) => /\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]{2,4}$/i.test(e.name) && extensionRisk(e.name.split(".").pop())?.severity === "high")) {
      add("high", "A file inside the archive uses a double extension", "T1036.007");
    }
  }
  if (bytes && bytes.length === 0) add("low", "Attachment is empty");
  return { flags, zip };
}
