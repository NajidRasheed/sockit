// Tiny packet and capture-file builders. Used by the PCAP Analyzer's "Load sample capture" button and by its tests.
// Everything here is fictional: documentation IP ranges, private LAN addresses and .example domains.
// Checksums are left as zero; the analyzer does not validate them.

const te = new TextEncoder();

/** Concatenate byte arrays (or strings, encoded as UTF-8). */
export function concat(...parts) {
  const arrs = parts.flat().map((p) => (typeof p === "string" ? te.encode(p) : p));
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}

const u16 = (v) => new Uint8Array([(v >>> 8) & 255, v & 255]);
const u24 = (v) => new Uint8Array([(v >>> 16) & 255, (v >>> 8) & 255, v & 255]);
const u32 = (v) => new Uint8Array([(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]);

export function ipv4Bytes(ip) {
  return new Uint8Array(ip.split(".").map(Number));
}

export function ipv6Bytes(ip) {
  const [head, tail] = ip.includes("::") ? ip.split("::") : [ip, null];
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = tail === null ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  return concat(groups.map((g) => u16(parseInt(g, 16))));
}

const MAC_A = new Uint8Array([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const MAC_B = new Uint8Array([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]);

/** Ethernet II frame. `vlan` adds one 802.1Q tag. */
export function ethernet(payload, { ethertype = 0x0800, vlan = null, src = MAC_A, dst = MAC_B } = {}) {
  return vlan === null ? concat(dst, src, u16(ethertype), payload) : concat(dst, src, u16(0x8100), u16(vlan & 0x0fff), u16(ethertype), payload);
}

/** IPv4 header + payload. `mf` / `fragOffset` (in 8-byte units) make fragments. */
export function ipv4({ src, dst, proto, payload, id = 1, ttl = 64, mf = false, fragOffset = 0, options = null }) {
  const opt = options ?? new Uint8Array(0);
  const ihl = 5 + opt.length / 4;
  const total = ihl * 4 + payload.length;
  return concat(
    new Uint8Array([0x40 | ihl, 0]),
    u16(total),
    u16(id),
    u16((mf ? 0x2000 : 0) | fragOffset),
    new Uint8Array([ttl, proto]),
    u16(0),
    ipv4Bytes(src),
    ipv4Bytes(dst),
    opt,
    payload,
  );
}

/** IPv6 header + payload (put any extension headers at the start of `payload` and set `proto` to the first one). */
export function ipv6({ src, dst, proto, payload, hopLimit = 64 }) {
  return concat(new Uint8Array([0x60, 0, 0, 0]), u16(payload.length), new Uint8Array([proto, hopLimit]), ipv6Bytes(src), ipv6Bytes(dst), payload);
}

export function udp({ sport, dport, payload = new Uint8Array(0) }) {
  return concat(u16(sport), u16(dport), u16(8 + payload.length), u16(0), payload);
}

export const TCP = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16 };

export function tcp({ sport, dport, flags = TCP.ACK, seq = 1, ack = 0, payload = new Uint8Array(0) }) {
  return concat(u16(sport), u16(dport), u32(seq), u32(ack), new Uint8Array([0x50, flags]), u16(65535), u16(0), u16(0), payload);
}

function dnsName(name) {
  return concat(...name.split(".").filter(Boolean).map((l) => concat(new Uint8Array([l.length]), l)), new Uint8Array([0]));
}

export const QTYPE = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

export function dnsQuery({ id = 1, name, qtype = 1 }) {
  return concat(u16(id), u16(0x0100), u16(1), u16(0), u16(0), u16(0), dnsName(name), u16(qtype), u16(1));
}

/** DNS response. Answers use a compression pointer back to the question name (offset 12).
 *  answers: [{ type: "A"|"AAAA"|"CNAME", value }]; a CNAME target is written in full. */
export function dnsResponse({ id = 1, name, qtype = 1, rcode = 0, answers = [] }) {
  const ans = answers.map((a) => {
    let rdata;
    if (a.type === "A") rdata = ipv4Bytes(a.value);
    else if (a.type === "AAAA") rdata = ipv6Bytes(a.value);
    else rdata = dnsName(a.value);
    return concat(u16(0xc00c), u16(QTYPE[a.type]), u16(1), u32(300), u16(rdata.length), rdata);
  });
  return concat(u16(id), u16(0x8180 | rcode), u16(1), u16(answers.length), u16(0), u16(0), dnsName(name), u16(qtype), u16(1), ...ans);
}

/** TLS 1.2-style record holding a ClientHello with SNI, supported groups, point formats and ALPN. */
export function tlsClientHello({
  sni = null,
  version = 0x0303,
  ciphers = [0x1301, 0x1302, 0xc02b, 0xc02f, 0x009c],
  groups = [0x001d, 0x0017, 0x0018],
  pointFormats = [0],
  alpn = ["h2", "http/1.1"],
  grease = false,
} = {}) {
  const ext = (type, body) => concat(u16(type), u16(body.length), body);
  const exts = [];
  if (grease) exts.push(ext(0x0a0a, new Uint8Array(0)));
  if (sni) {
    const n = te.encode(sni);
    exts.push(ext(0, concat(u16(n.length + 3), new Uint8Array([0]), u16(n.length), n)));
  }
  exts.push(ext(10, concat(u16(groups.length * 2), ...groups.map(u16))));
  exts.push(ext(11, concat(new Uint8Array([pointFormats.length]), new Uint8Array(pointFormats))));
  if (alpn.length) {
    const list = concat(...alpn.map((p) => concat(new Uint8Array([p.length]), p)));
    exts.push(ext(16, concat(u16(list.length), list)));
  }
  const extBytes = concat(...exts);
  const cs = grease ? [0x2a2a, ...ciphers] : ciphers;
  const body = concat(
    u16(version),
    new Uint8Array(32).fill(7),
    new Uint8Array([0]),
    u16(cs.length * 2),
    ...cs.map(u16),
    new Uint8Array([1, 0]),
    u16(extBytes.length),
    extBytes,
  );
  const hs = concat(new Uint8Array([1]), u24(body.length), body);
  return concat(new Uint8Array([0x16, 0x03, 0x01]), u16(hs.length), hs);
}

/** Classic libpcap file. packets: [{ ts (seconds, may be fractional), data }]. */
export function writePcap(packets, { linktype = 1, bigEndian = false, nano = false } = {}) {
  const le = !bigEndian;
  const size = 24 + packets.reduce((n, p) => n + 16 + p.data.length, 0);
  const buf = new Uint8Array(size);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, le);
  dv.setUint16(4, 2, le);
  dv.setUint16(6, 4, le);
  dv.setUint32(16, 262144, le);
  dv.setUint32(20, linktype, le);
  let o = 24;
  const scale = nano ? 1e9 : 1e6;
  for (const p of packets) {
    const sec = Math.floor(p.ts);
    const frac = Math.round((p.ts - sec) * scale);
    dv.setUint32(o, sec, le);
    dv.setUint32(o + 4, frac, le);
    dv.setUint32(o + 8, p.data.length, le);
    dv.setUint32(o + 12, p.origLen ?? p.data.length, le);
    buf.set(p.data, o + 16);
    o += 16 + p.data.length;
  }
  return buf;
}

/** pcapng file: one SHB, one IDB (optional if_tsresol), then EPBs (or SPBs with simple: true). */
export function writePcapng(packets, { linktype = 1, tsresol = null, bigEndian = false, simple = false } = {}) {
  const le = !bigEndian;
  const blocks = [];
  const block = (type, body) => {
    const pad = (4 - (body.length % 4)) % 4;
    const len = 12 + body.length + pad;
    const b = new Uint8Array(len);
    const dv = new DataView(b.buffer);
    dv.setUint32(0, type, le);
    dv.setUint32(4, len, le);
    b.set(body, 8);
    dv.setUint32(len - 4, len, le);
    blocks.push(b);
  };
  const shb = new Uint8Array(16);
  const sdv = new DataView(shb.buffer);
  sdv.setUint32(0, 0x1a2b3c4d, le);
  sdv.setUint16(4, 1, le);
  sdv.setUint16(6, 0, le);
  sdv.setInt32(8, -1, le);
  sdv.setInt32(12, -1, le);
  block(0x0a0d0d0a, shb);
  // a block type the reader must skip (Name Resolution Block, empty)
  const idb = new Uint8Array(tsresol === null ? 8 : 8 + 8 + 4);
  const idv = new DataView(idb.buffer);
  idv.setUint16(0, linktype, le);
  idv.setUint32(4, 262144, le);
  if (tsresol !== null) {
    idv.setUint16(8, 9, le);
    idv.setUint16(10, 1, le);
    idb[12] = tsresol;
    idv.setUint16(16, 0, le); // opt_endofopt
  }
  block(1, idb);
  block(4, new Uint8Array([0, 0, 0, 0]));
  const units = tsresol === null ? 1e6 : tsresol & 0x80 ? 2 ** (tsresol & 0x7f) : 10 ** tsresol;
  for (const p of packets) {
    const pad = (4 - (p.data.length % 4)) % 4;
    if (simple) {
      const body = new Uint8Array(4 + p.data.length + pad);
      new DataView(body.buffer).setUint32(0, p.data.length, le);
      body.set(p.data, 4);
      block(3, body);
      continue;
    }
    const body = new Uint8Array(20 + p.data.length + pad);
    const dv = new DataView(body.buffer);
    const t = Math.round(p.ts * units);
    dv.setUint32(0, 0, le);
    dv.setUint32(4, Math.floor(t / 4294967296), le);
    dv.setUint32(8, t % 4294967296, le);
    dv.setUint32(12, p.data.length, le);
    dv.setUint32(16, p.data.length, le);
    body.set(p.data, 20);
    block(6, body);
  }
  return concat(...blocks);
}

/** Small helper to write a TCP conversation: handshake, data segments each way, FIN. */
export function tcpSession(out, { t, client, server, sport, dport, request = null, response = null, segments = null, gap = 0.02 }) {
  let cs = 1000;
  let ss = 5000;
  const c2s = (flags, payload) => {
    out.push({ ts: t, data: ethernet(ipv4({ src: client, dst: server, proto: 6, payload: tcp({ sport, dport, flags, seq: cs, ack: ss, payload }) })) });
    cs += payload?.length ?? 0;
    t += gap;
  };
  const s2c = (flags, payload) => {
    out.push({ ts: t, data: ethernet(ipv4({ src: server, dst: client, proto: 6, payload: tcp({ sport: dport, dport: sport, flags, seq: ss, ack: cs, payload }) }), { src: MAC_B, dst: MAC_A }) });
    ss += payload?.length ?? 0;
    t += gap;
  };
  c2s(TCP.SYN);
  s2c(TCP.SYN | TCP.ACK);
  c2s(TCP.ACK);
  const segs = segments ?? [request && ["c", request], response && ["s", response]].filter(Boolean);
  for (const [dir, data] of segs) {
    const bytes = typeof data === "string" ? te.encode(data) : data;
    if (dir === "c") c2s(TCP.PSH | TCP.ACK, bytes);
    else s2c(TCP.PSH | TCP.ACK, bytes);
  }
  c2s(TCP.FIN | TCP.ACK);
  s2c(TCP.FIN | TCP.ACK);
  return t;
}

function dnsPair(out, t, client, resolver, name, answers, { id, qtype = 1, rcode = 0 } = {}) {
  const sport = 50000 + (id % 10000);
  out.push({ ts: t, data: ethernet(ipv4({ src: client, dst: resolver, proto: 17, payload: udp({ sport, dport: 53, payload: dnsQuery({ id, name, qtype }) }) })) });
  out.push({ ts: t + 0.012, data: ethernet(ipv4({ src: resolver, dst: client, proto: 17, payload: udp({ sport: 53, dport: sport, payload: dnsResponse({ id, name, qtype, rcode, answers }) }) })) });
}

/** A fictional capture (classic pcap bytes) showing DNS, an .exe download, a ~60 s TLS beacon,
 *  an FTP login, a port scan and DNS-tunnel-like lookups. */
export function buildSampleCapture() {
  const out = [];
  const T0 = Date.UTC(2026, 11, 20, 9, 0, 0) / 1000;
  const ws = "10.20.30.41";
  const resolver = "10.20.30.2";
  let id = 100;

  dnsPair(out, T0 + 1, ws, resolver, "intranet.northwind-trading.example", [{ type: "A", value: "10.20.0.15" }], { id: id++ });
  dnsPair(out, T0 + 2, ws, resolver, "www.acmebank.example", [{ type: "CNAME", value: "edge.acmebank.example" }, { type: "A", value: "192.0.2.80" }], { id: id++ });
  dnsPair(out, T0 + 3, ws, resolver, "files.fabrikam-logistics.example", [{ type: "A", value: "203.0.113.50" }], { id: id++ });
  tcpSession(out, {
    t: T0 + 3.1,
    client: ws,
    server: "192.0.2.80",
    sport: 49700,
    dport: 443,
    segments: [["c", tlsClientHello({ sni: "www.acmebank.example" })]],
  });

  // HTTP download of an executable with a script-like user agent
  const exe = concat("MZ", new Uint8Array(58), new Uint8Array([0x80, 0, 0, 0]), "This program cannot be run in DOS mode.\r\r\n$", new Uint8Array(40));
  tcpSession(out, {
    t: T0 + 4,
    client: ws,
    server: "203.0.113.50",
    sport: 49710,
    dport: 80,
    request: "GET /invoice.exe HTTP/1.1\r\nHost: files.fabrikam-logistics.example\r\nUser-Agent: Mozilla/5.0 (Windows NT; Windows NT 10.0; en-GB) WindowsPowerShell/5.1.19041.4648\r\nAccept: */*\r\n\r\n",
    response: concat(`HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: ${exe.length}\r\n\r\n`, exe),
  });

  // FTP login in clear text
  tcpSession(out, {
    t: T0 + 20,
    client: ws,
    server: "198.51.100.21",
    sport: 49720,
    dport: 21,
    segments: [
      ["s", "220 ftp.northwind-trading.example FTP ready\r\n"],
      ["c", "USER jdoyle\r\n"],
      ["s", "331 Password required\r\n"],
      ["c", "PASS Winter2026!\r\n"],
      ["s", "230 Login successful\r\n"],
      ["c", "QUIT\r\n"],
    ],
  });

  // HTTP Basic auth to an internal device
  tcpSession(out, {
    t: T0 + 30,
    client: ws,
    server: "10.20.0.9",
    sport: 49730,
    dport: 8080,
    request: `GET /admin/ HTTP/1.1\r\nHost: 10.20.0.9:8080\r\nAuthorization: Basic ${btoa("admin:Printer#123")}\r\nUser-Agent: curl/8.5.0\r\n\r\n`,
    response: "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
  });

  // Beacon: every ~60 s to 198.51.100.77:443, SNI cdn-sync.example
  const jitter = [0.4, -0.7, 1.1, -0.2, 0.6, -1.3, 0.9, 0.1, -0.5, 1.4, -0.8, 0.3];
  for (let i = 0; i < 12; i++) {
    dnsPair(out, T0 + 60 + i * 60 + jitter[i] - 0.05, ws, resolver, "cdn-sync.example", [{ type: "A", value: "198.51.100.77" }], { id: id++ });
    tcpSession(out, {
      t: T0 + 60 + i * 60 + jitter[i],
      client: ws,
      server: "198.51.100.77",
      sport: 50100 + i,
      dport: 443,
      segments: [
        ["c", tlsClientHello({ sni: "cdn-sync.example", ciphers: [0xc02c, 0xc030, 0x009f, 0xc02b], alpn: [] })],
        ["s", concat(new Uint8Array([0x16, 0x03, 0x03, 0, 4]), new Uint8Array([2, 0, 0, 0]))],
      ],
    });
  }

  // TLS straight to an IP, no SNI, on a non-standard port
  tcpSession(out, { t: T0 + 200, client: ws, server: "203.0.113.200", sport: 49800, dport: 8443, segments: [["c", tlsClientHello({ grease: true })]] });
  tcpSession(out, { t: T0 + 210, client: ws, server: "203.0.113.201", sport: 49801, dport: 4444, segments: [["c", tlsClientHello({ sni: "update-check.example" })]] });

  // DNS lookups that look like tunnelling / DGA
  let seed = 7;
  const rnd = (n, abc) => Array.from({ length: n }, () => abc[((seed = (seed * 1103515245 + 12345) & 0x7fffffff) >>> 16) % abc.length]).join("");
  const HEX = "0123456789abcdef";
  const LETTERS = "abcdefghijklmnopqrstuvwxyz";
  for (let i = 0; i < 14; i++) dnsPair(out, T0 + 300 + i * 2, ws, resolver, `${rnd(48, HEX)}.${rnd(12, HEX)}.tunnel-relay.example`, [], { id: id++, qtype: 16 });
  for (let i = 0; i < 12; i++) dnsPair(out, T0 + 400 + i, ws, resolver, `${rnd(14, LETTERS)}.example`, [], { id: id++, rcode: 3 });

  // Port scan from another internal host
  const scanner = "10.20.30.66";
  const target = "10.20.0.15";
  const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 993, 995, 1433, 3306, 3389, 5900, 5985, 8080, 8443];
  ports.forEach((p, i) => {
    const t = T0 + 500 + i * 0.01;
    out.push({ ts: t, data: ethernet(ipv4({ src: scanner, dst: target, proto: 6, payload: tcp({ sport: 61000, dport: p, flags: TCP.SYN }) })) });
    const open = p === 445 || p === 3389;
    out.push({ ts: t + 0.001, data: ethernet(ipv4({ src: target, dst: scanner, proto: 6, payload: tcp({ sport: p, dport: 61000, flags: open ? TCP.SYN | TCP.ACK : TCP.RST | TCP.ACK }) })) });
  });

  // a bit of ICMP and IPv6 for the protocol breakdown
  out.push({ ts: T0 + 600, data: ethernet(ipv4({ src: ws, dst: "10.20.30.1", proto: 1, payload: new Uint8Array([8, 0, 0, 0, 0, 1, 0, 1]) })) });
  out.push({ ts: T0 + 600.01, data: ethernet(ipv6({ src: "fe80::1", dst: "ff02::1", proto: 58, payload: new Uint8Array([134, 0, 0, 0, 64, 0, 0, 0]) }), { ethertype: 0x86dd }) });

  out.sort((a, b) => a.ts - b.ts);
  return writePcap(out);
}
