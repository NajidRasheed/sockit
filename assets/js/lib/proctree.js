// Process tree builder: Windows process-creation events (Sysmon 1, Security 4688, EDR/ECS JSON, CSV)
// -> parent/child tree with suspicious lineage flagged. Pure logic, no DOM; runs in Node and the browser.

import { csvToRecords } from "./jsoncsv.js";

export const MAX_EVENTS = 50_000;
const RECON_WINDOW_MS = 10 * 60 * 1000;

// ---------- small helpers ----------

const XML_ENT = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
export function xmlDecode(s) {
  return String(s).replace(/&(#x[0-9a-f]+|#\d+|lt|gt|amp|quot|apos);/gi, (m, e) => {
    if (e[0] === "#") {
      const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : m;
    }
    return XML_ENT[e.toLowerCase()] ?? m;
  });
}

/** "0x1a2c" -> 6700, "4120" -> 4120, anything else -> null. */
export function parsePid(v) {
  if (v == null) return null;
  const s = String(v).trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  if (/^\d+$/.test(s)) return Number(s);
  return null;
}

function normGuid(v) {
  const s = String(v ?? "").trim().replace(/^\{|\}$/g, "").toLowerCase();
  return s && !/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(s) && s !== "-" ? s : "";
}

/** Parse the timestamps these sources use. Times with no zone are read as UTC (Sysmon UtcTime). NaN when unknown. */
export function parseTime(v) {
  if (v == null || v === "") return NaN;
  if (typeof v === "number") return v > 1e12 ? v : v * 1000;
  let s = String(v).trim();
  const iso = s.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$/i);
  if (iso) {
    const frac = iso[3] ? `.${iso[3].slice(0, 3).padEnd(3, "0")}` : "";
    let zone = iso[4] || "Z";
    if (/^[+-]\d{4}$/.test(zone)) zone = `${zone.slice(0, 3)}:${zone.slice(3)}`;
    return Date.parse(`${iso[1]}T${iso[2]}${frac}${zone.toUpperCase()}`);
  }
  s = s.replace(/^(\d{1,2}\/\d{1,2}\/\d{4}),/, "$1");
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : NaN;
}

export function basename(p) {
  const s = String(p ?? "").trim().replace(/^"|"$/g, "");
  const i = Math.max(s.lastIndexOf("\\"), s.lastIndexOf("/"));
  return i >= 0 ? s.slice(i + 1) : s;
}

/** Lower-case path with the drive / device prefix removed: "\windows\system32\svchost.exe". */
export function normPath(p) {
  let s = String(p ?? "").trim().replace(/^"|"$/g, "").replace(/\//g, "\\").toLowerCase();
  s = s.replace(/^\\\\\?\\/, "").replace(/^\\\?\?\\/, "");
  s = s.replace(/^\\device\\harddiskvolume\d+/, "");
  s = s.replace(/^%systemroot%|^%windir%|^\\systemroot/, "\\windows");
  s = s.replace(/^[a-z]:/, "");
  return s;
}

// ---------- input parsing ----------

function cleanUser(domain, name) {
  const n = String(name ?? "").trim();
  if (!n || n === "-") return "";
  const d = String(domain ?? "").trim();
  return d && d !== "-" && !n.includes("\\") ? `${d}\\${n}` : n;
}

function finish(e, source) {
  return {
    source,
    eventId: e.eventId ?? null,
    guid: normGuid(e.guid),
    parentGuid: normGuid(e.parentGuid),
    pid: parsePid(e.pid),
    ppid: parsePid(e.ppid),
    image: String(e.image ?? "").trim(),
    cmd: String(e.cmd ?? "").trim(),
    parentImage: String(e.parentImage ?? "").trim().replace(/^-$/, ""),
    parentCmd: String(e.parentCmd ?? "").trim(),
    user: String(e.user ?? "").trim(),
    host: String(e.host ?? "").trim(),
    time: String(e.time ?? "").trim(),
    ts: parseTime(e.time),
    integrity: String(e.integrity ?? "").trim(),
    currentDir: String(e.currentDir ?? "").trim(),
  };
}

/** One <Event> element (Sysmon 1 or Security 4688) -> event, or null if it is another event type. */
export function parseXmlEvent(xml) {
  const id = Number((xml.match(/<EventID[^>]*>\s*(\d+)\s*<\/EventID>/i) || [])[1]);
  const data = {};
  for (const m of xml.matchAll(/<Data\s+Name\s*=\s*["']([^"']+)["']\s*(?:\/>|>([\s\S]*?)<\/Data>)/gi)) {
    data[m[1].toLowerCase()] = xmlDecode(m[2] ?? "").trim();
  }
  const sysTime = (xml.match(/<TimeCreated\s+SystemTime\s*=\s*["']([^"']+)["']/i) || [])[1];
  const host = xmlDecode((xml.match(/<Computer>([^<]*)<\/Computer>/i) || [])[1] ?? "");
  if (id === 4688 || (!id && data.newprocessid)) {
    return finish(
      {
        eventId: 4688,
        pid: data.newprocessid,
        ppid: data.processid,
        image: data.newprocessname,
        cmd: data.commandline,
        parentImage: data.parentprocessname,
        user: cleanUser(data.targetdomainname, data.targetusername) || cleanUser(data.subjectdomainname, data.subjectusername),
        host,
        time: sysTime,
        integrity: data.mandatorylabel,
      },
      "4688-xml",
    );
  }
  if (id === 1 || (!id && data.processguid && data.image)) {
    return finish(
      {
        eventId: 1,
        guid: data.processguid,
        parentGuid: data.parentprocessguid,
        pid: data.processid,
        ppid: data.parentprocessid,
        image: data.image,
        cmd: data.commandline,
        parentImage: data.parentimage,
        parentCmd: data.parentcommandline,
        user: data.user,
        host,
        time: data.utctime || sysTime,
        integrity: data.integritylevel,
        currentDir: data.currentdirectory,
      },
      "sysmon-xml",
    );
  }
  return null;
}

const KV_RE = /^\s*([A-Za-z][A-Za-z ]{0,40}?)\s*:\s*(.*?)\s*$/;
const TEXT_HEADER_RE = /^\s*(Process Create:|A new process has been created\.)/;

/** Text blocks as copied from Event Viewer ("Key: Value" lines) -> events. */
export function parseTextBlocks(text) {
  const lines = String(text).split(/\r?\n/);
  const blocks = [];
  const hasHeaders = lines.some((l) => TEXT_HEADER_RE.test(l));
  let cur = [];
  for (const l of lines) {
    if (hasHeaders ? TEXT_HEADER_RE.test(l) : !l.trim()) {
      if (cur.length) blocks.push(cur);
      cur = [];
      if (!hasHeaders) continue;
    }
    cur.push(l);
  }
  if (cur.length) blocks.push(cur);
  const out = [];
  for (const b of blocks) {
    const kv = {};
    const accounts = [];
    const domains = [];
    for (const l of b) {
      const m = l.match(KV_RE);
      if (!m || !m[2]) continue;
      const k = m[1].replace(/\s+/g, "").toLowerCase();
      if (k === "accountname") accounts.push(m[2]);
      else if (k === "accountdomain") domains.push(m[2]);
      else if (!(k in kv)) kv[k] = m[2];
    }
    if (kv.newprocessid || kv.newprocessname) {
      // 4688: "Creator Subject" then "Target Subject"; the target is the new process's account when it is set.
      let user = "";
      for (let i = accounts.length - 1; i >= 0 && !user; i--) user = cleanUser(domains[i], accounts[i]);
      out.push(finish({ eventId: 4688, pid: kv.newprocessid, ppid: kv.creatorprocessid, image: kv.newprocessname, cmd: kv.processcommandline, parentImage: kv.creatorprocessname, user, host: kv.computer, time: kv.date, integrity: kv.mandatorylabel }, "4688-text"));
    } else if (kv.image && (kv.processid || kv.processguid)) {
      out.push(
        finish(
          { eventId: 1, guid: kv.processguid, parentGuid: kv.parentprocessguid, pid: kv.processid, ppid: kv.parentprocessid, image: kv.image, cmd: kv.commandline, parentImage: kv.parentimage, parentCmd: kv.parentcommandline, user: kv.user, host: kv.computer, time: kv.utctime || kv.date, integrity: kv.integritylevel, currentDir: kv.currentdirectory },
          "sysmon-text",
        ),
      );
    }
  }
  return out;
}

function flatten(obj, prefix, full, suffix) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) flatten(v, key, full, suffix);
    else {
      const lk = key.toLowerCase().replace(/\s*\[[^\]]*\]\s*$/, "");
      if (!(lk in full)) full[lk] = v;
      const last = k.toLowerCase().replace(/\s*\[[^\]]*\]\s*$/, "");
      if (!(last in suffix)) suffix[last] = v;
    }
  }
}

/** A JSON / CSV record (Defender, Sentinel, ECS, Winlogbeat, Splunk …) -> event, or null. */
export function parseRecord(rec) {
  if (!rec || typeof rec !== "object") return null;
  if (rec._source && typeof rec._source === "object") rec = rec._source;
  else if (rec.result && typeof rec.result === "object" && !Array.isArray(rec.result)) rec = rec.result;
  const full = {};
  const suffix = {};
  flatten(rec, "", full, suffix);
  const val = (v) => (v == null || v === "" ? undefined : Array.isArray(v) ? v.join(" ") : v);
  const get = (keys, sfx = []) => {
    for (const k of keys) if (val(full[k]) !== undefined) return val(full[k]);
    for (const k of sfx) if (val(suffix[k]) !== undefined) return val(suffix[k]);
    return undefined;
  };
  const eventId = get(["eventid", "event.code", "event_id", "eventcode", "winlog.event_id"], ["eventid"]);
  if (eventId !== undefined && /^\d+$/.test(String(eventId)) && !["1", "4688"].includes(String(eventId))) return null;
  const action = get(["actiontype"]);
  if (action !== undefined && !/processcreated/i.test(String(action))) return null;
  const etype = full["event.type"];
  if (etype != null && /\bend\b/i.test(String(etype)) && !/\bstart\b/i.test(String(etype))) return null;

  const is4688 = String(eventId) === "4688" || get(["newprocessid"], ["newprocessid"]) !== undefined;
  const pid = is4688 ? get(["newprocessid"], ["newprocessid"]) : get(["processid", "process.pid", "pid", "process_id"], ["processid"]);
  const ppid = is4688
    ? get(["processid", "creatorprocessid"], ["processid", "creatorprocessid"])
    : get(["parentprocessid", "initiatingprocessid", "process.parent.pid", "ppid", "parent_pid", "creatorprocessid"], ["parentprocessid", "initiatingprocessid"]);

  const joinPath = (folder, file) => {
    if (!folder) return file;
    if (!file) return folder;
    return String(folder).toLowerCase().endsWith(String(file).toLowerCase()) ? folder : `${String(folder).replace(/[\\/]+$/, "")}\\${file}`;
  };
  const image =
    get(["image", "newprocessname", "process.executable", "processpath", "exe"], ["image", "newprocessname"]) ??
    (full.folderpath !== undefined || full.filename !== undefined ? joinPath(val(full.folderpath), val(full.filename)) : undefined) ??
    get(["process.name", "processname", "process_name"]);
  const parentImage =
    get(["parentimage", "parentprocessname", "process.parent.executable", "parent_image", "parentprocesspath"], ["parentimage", "parentprocessname"]) ??
    (full.initiatingprocessfolderpath !== undefined || full.initiatingprocessfilename !== undefined
      ? joinPath(val(full.initiatingprocessfolderpath), val(full.initiatingprocessfilename))
      : undefined) ??
    get(["process.parent.name"]);
  const cmd = get(["commandline", "processcommandline", "process.command_line", "cmdline", "command_line"], ["commandline", "processcommandline"]) ?? (Array.isArray(full["process.args"]) ? full["process.args"].join(" ") : undefined);
  const parentCmd = get(["parentcommandline", "initiatingprocesscommandline", "process.parent.command_line"], ["parentcommandline"]);
  let user = "";
  if (full.accountname !== undefined) user = cleanUser(full.accountdomain, full.accountname);
  if (!user && full["user.name"] !== undefined) user = cleanUser(full["user.domain"], full["user.name"]);
  if (!user) user = cleanUser(undefined, get(["user"], ["user"]));
  if (!user) user = cleanUser(get(["targetdomainname"], ["targetdomainname"]), get(["targetusername"], ["targetusername"]));
  if (!user) user = cleanUser(get(["subjectdomainname"], ["subjectdomainname"]), get(["subjectusername"], ["subjectusername"]));
  if (!user) user = cleanUser(undefined, get(["username", "user_name"]));
  const time = get(["utctime", "timestamp", "@timestamp", "timegenerated", "timecreated", "processcreationtime", "event.created", "_time", "time", "date"], ["utctime"]);
  if (pid === undefined || !image) return null;
  return finish(
    {
      eventId: is4688 ? 4688 : eventId !== undefined ? Number(eventId) : null,
      guid: get(["processguid", "process.entity_id"], ["processguid"]),
      parentGuid: get(["parentprocessguid", "process.parent.entity_id"], ["parentprocessguid"]),
      pid,
      ppid,
      image,
      cmd,
      parentImage,
      parentCmd,
      user,
      host: get(["devicename", "computer", "host.name", "host.hostname", "computername", "hostname"], ["computer"]),
      time,
      integrity: get(["integritylevel", "process.integrity_level", "processintegritylevel"], ["integritylevel"]),
      currentDir: get(["currentdirectory", "process.working_directory"], ["currentdirectory"]),
    },
    "json",
  );
}

function recordsFromJson(v) {
  if (Array.isArray(v)) return v;
  if (v && typeof v === "object") {
    if (Array.isArray(v.hits?.hits)) return v.hits.hits;
    for (const k of ["Results", "results", "value", "events", "data", "rows", "records"]) if (Array.isArray(v[k])) return v[k];
    return [v];
  }
  return [];
}

const CSV_HEADER_RE = /(processid|process\.pid|newprocessid|commandline|command_line|newprocessname|\bimage\b|filename|process\.executable)/i;

/**
 * Parse any mix of supported formats. Returns { events, formats: {name: count}, skipped, truncated }.
 * XML <Event> elements are taken out first; the rest is read as JSON, NDJSON, CSV or Event Viewer text.
 */
export function parseEvents(text) {
  let s = String(text ?? "").replace(/^\uFEFF/, "");
  const events = [];
  let skipped = 0;
  const add = (e) => (e ? events.push(e) : skipped++);

  if (/<Event[\s>]/.test(s)) {
    s = s.replace(/<Event[\s>][\s\S]*?<\/Event>/g, (m) => {
      add(parseXmlEvent(m));
      return "\n";
    });
    s = s.replace(/<\?xml[^>]*\?>|<\/?Events>/g, "");
  }

  const rest = s.trim();
  if (rest) {
    let handled = false;
    if (/^[[{]/.test(rest)) {
      try {
        for (const r of recordsFromJson(JSON.parse(rest))) add(parseRecord(r));
        handled = true;
      } catch {
        /* not one JSON document: try NDJSON below */
      }
    }
    if (!handled) {
      const other = [];
      for (const line of rest.split(/\r?\n/)) {
        const t = line.trim();
        if (t.startsWith("{") && t.endsWith("}")) {
          try {
            add(parseRecord(JSON.parse(t)));
            continue;
          } catch {
            /* fall through */
          }
        }
        other.push(line);
      }
      const remaining = other.join("\n").trim();
      if (remaining) {
        const first = remaining.split(/\r?\n/, 1)[0];
        if (first.includes(",") && CSV_HEADER_RE.test(first) && !KV_RE.test(first)) {
          try {
            for (const r of csvToRecords(remaining)) add(parseRecord(r));
          } catch {
            /* unterminated quote: ignore */
          }
        } else {
          for (const e of parseTextBlocks(remaining)) add(e);
        }
      }
    }
  }
  const formats = {};
  for (const e of events) formats[e.source] = (formats[e.source] ?? 0) + 1;
  const truncated = events.length > MAX_EVENTS;
  return { events: truncated ? events.slice(0, MAX_EVENTS) : events, formats, skipped, truncated };
}

// ---------- tree ----------

/**
 * Link events into a forest. Parent found by ProcessGuid first, then by PID: the latest process with that PID
 * that started at or before the child (PIDs get reused), on the same host, whose image matches the
 * child's recorded parent image when both are known.
 */
export function buildTree(events) {
  const nodes = [];
  const seen = new Set();
  events.forEach((e, i) => {
    const key = e.guid ? `g:${e.host.toLowerCase()}|${e.guid}` : `p:${e.host.toLowerCase()}|${e.pid}|${e.ts}|${e.image.toLowerCase()}|${e.cmd}`;
    if (seen.has(key)) return;
    seen.add(key);
    nodes.push({ ...e, seq: i, id: 0, name: basename(e.image) || "(unknown)", parent: null, children: [], ghost: false, flags: [] });
  });
  const allTimed = nodes.length > 0 && nodes.every((n) => Number.isFinite(n.ts));
  nodes.sort((a, b) => (allTimed ? a.ts - b.ts || a.seq - b.seq : a.seq - b.seq));
  nodes.forEach((n, i) => (n.id = i + 1));

  const byGuid = new Map();
  const byPid = new Map();
  for (const n of nodes) {
    const host = n.host.toLowerCase();
    if (n.guid) byGuid.set(`${host}|${n.guid}`, n);
    if (n.pid != null) {
      const k = `${host}|${n.pid}`;
      if (!byPid.has(k)) byPid.set(k, []);
      byPid.get(k).push(n);
    }
  }
  const isAncestor = (a, b) => {
    for (let p = b; p; p = p.parent) if (p === a) return true;
    return false;
  };
  const link = (child, parent) => {
    if (!parent || parent === child || isAncestor(child, parent)) return false;
    child.parent = parent;
    parent.children.push(child);
    return true;
  };

  for (const n of nodes) {
    const host = n.host.toLowerCase();
    if (n.parentGuid && link(n, byGuid.get(`${host}|${n.parentGuid}`))) continue;
    if (n.ppid == null) continue;
    const wantName = basename(n.parentImage).toLowerCase();
    let best = null;
    for (const c of byPid.get(`${host}|${n.ppid}`) ?? []) {
      if (c === n) continue;
      if (n.parentGuid && c.guid && c.guid !== n.parentGuid) continue;
      if (wantName && c.name.toLowerCase() !== wantName) continue;
      const before = Number.isFinite(c.ts) && Number.isFinite(n.ts) ? c.ts <= n.ts : c.seq < n.seq;
      if (!before) continue;
      if (!best || (Number.isFinite(c.ts) && Number.isFinite(best.ts) ? c.ts > best.ts || (c.ts === best.ts && c.id > best.id) : c.id > best.id)) best = c;
    }
    link(n, best);
  }

  // Parents that are not in the data become "ghost" roots, shared by siblings with the same parent.
  const ghosts = new Map();
  let nextId = nodes.length + 1;
  const roots = [];
  for (const n of nodes) {
    if (n.parent) continue;
    if (n.ppid == null && !n.parentImage && !n.parentGuid) {
      roots.push(n);
      continue;
    }
    const key = `${n.host.toLowerCase()}|${n.parentGuid || `${n.ppid}|${basename(n.parentImage).toLowerCase()}`}`;
    let g = ghosts.get(key);
    if (!g) {
      g = {
        id: nextId++, ghost: true, source: "", eventId: null, guid: n.parentGuid, parentGuid: "", pid: n.ppid, ppid: null,
        image: n.parentImage, cmd: n.parentCmd, parentImage: "", parentCmd: "", user: "", host: n.host, time: "", ts: n.ts,
        integrity: "", currentDir: "", seq: n.seq, name: basename(n.parentImage) || "(parent not in data)", parent: null, children: [], flags: [],
      };
      ghosts.set(key, g);
      roots.push(g);
    }
    g.children.push(n);
    n.parent = g;
  }
  return { nodes, roots, ghosts: [...ghosts.values()] };
}

// ---------- detection ----------

const OFFICE = new Set(["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "onenote.exe", "mspub.exe"]);
const SHELLS = new Set(["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"]);
const PS = new Set(["powershell.exe", "pwsh.exe", "powershell_ise.exe"]);
const LOLBINS = new Set(["rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe", "cmstp.exe", "wmic.exe", "schtasks.exe", "hh.exe", "forfiles.exe", "curl.exe", "odbcconf.exe", "scriptrunner.exe"]);
const BROWSERS = new Set(["chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"]);
const WEB = /^(w3wp|httpd|nginx|tomcat\d*|php-cgi|umworkerprocess)\.exe$/;
const SCRIPT_HOSTS = new Set(["wscript.exe", "cscript.exe", "mshta.exe"]);

// Where the real Windows binaries live, and (when Windows always starts them the same way) their parent.
const SYS32 = ["\\windows\\system32\\", "\\windows\\syswow64\\"];
const EXPECTED = {
  "svchost.exe": { dirs: SYS32, parents: ["services.exe"] },
  "lsass.exe": { dirs: ["\\windows\\system32\\"], parents: ["wininit.exe"] },
  "services.exe": { dirs: ["\\windows\\system32\\"], parents: ["wininit.exe"] },
  "wininit.exe": { dirs: ["\\windows\\system32\\"], parents: ["smss.exe"] },
  "winlogon.exe": { dirs: ["\\windows\\system32\\"], parents: ["smss.exe"] },
  "csrss.exe": { dirs: ["\\windows\\system32\\"], parents: ["smss.exe"] },
  "smss.exe": { dirs: ["\\windows\\system32\\"], parents: ["smss.exe", "system"] },
  "spoolsv.exe": { dirs: ["\\windows\\system32\\"], parents: ["services.exe"] },
  "taskhostw.exe": { dirs: ["\\windows\\system32\\"] },
  "explorer.exe": { dirs: ["\\windows\\", "\\windows\\syswow64\\"] },
  "cmd.exe": { dirs: SYS32 },
  "rundll32.exe": { dirs: SYS32 },
  "regsvr32.exe": { dirs: SYS32 },
  "conhost.exe": { dirs: ["\\windows\\system32\\"] },
  "powershell.exe": { dirs: ["\\windows\\system32\\windowspowershell\\v1.0\\", "\\windows\\syswow64\\windowspowershell\\v1.0\\"] },
};
const prettyDir = (d) => `C:${d.replace(/\\$/, "")}`.replace(/\\(\w)/g, (m, c) => `\\${c.toUpperCase()}`).replace("Syswow64", "SysWOW64").replace("Windowspowershell", "WindowsPowerShell").replace("V1.0", "v1.0");
const LOOKALIKE_TARGETS = ["svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "wininit.exe", "winlogon.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe", "rundll32.exe", "conhost.exe", "dllhost.exe"];
const LEGIT_NEAR = new Set(["taskhost.exe", "taskhostex.exe", "lsaiso.exe", "service.exe"]);

/** Optimal string alignment distance (Levenshtein plus adjacent swaps), stopping early above `max`. */
export function editDistance(a, b, max = 2) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

/** Text of a -EncodedCommand argument (UTF-16LE Base64), or "" when there is none or it does not decode. */
export function decodeEncodedCommand(cmd) {
  const m = String(cmd).match(/(?:^|\s)[-/\u2013\u2014](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+["']?([A-Za-z0-9+/=]{8,})/i);
  if (!m) return "";
  try {
    const bin = globalThis.atob(m[1].replace(/=+$/, "").padEnd(Math.ceil(m[1].replace(/=+$/, "").length / 4) * 4, "="));
    let out = "";
    for (let i = 0; i + 1 < bin.length; i += 2) out += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
    return /[\x00-\x08\x0e-\x1f]/.test(out) ? "" : out;
  } catch {
    return "";
  }
}

function psHasArg(cmd, longName, values) {
  const toks = String(cmd).split(/\s+/);
  for (let i = 0; i < toks.length - 1; i++) {
    const m = toks[i].match(/^[-/\u2013\u2014]([a-z]+)$/i);
    if (!m || !longName.startsWith(m[1].toLowerCase())) continue;
    const v = toks[i + 1].replace(/^["']|["']$/g, "").toLowerCase();
    if (values.some((x) => (typeof x === "string" ? x.startsWith(v) && v.length > 0 : x.test(v)))) return true;
  }
  return false;
}

/** Discovery commands and what they look up. */
export function reconKind(node) {
  const n = node.name.toLowerCase();
  const c = node.cmd.toLowerCase();
  if (n === "whoami.exe") return { tool: "whoami", attack: "T1033" };
  if (n === "quser.exe" || (n === "query.exe" && /\buser\b/.test(c)) || n === "qwinsta.exe") return { tool: n.replace(".exe", ""), attack: "T1033" };
  if (n === "net.exe" || n === "net1.exe") {
    if (n === "net1.exe" && node.parent && node.parent.name.toLowerCase() === "net.exe") return null;
    const sub = (c.match(/\bnet1?(?:\.exe)?["']?\s+(\w+)/) || [])[1];
    if (sub === "user" || sub === "accounts") return { tool: `net ${sub}`, attack: "T1087" };
    if (sub === "group" || sub === "localgroup") return { tool: `net ${sub}`, attack: "T1069" };
    if (sub === "view") return { tool: "net view", attack: "T1018" };
    if (sub === "share") return { tool: "net share", attack: "T1135" };
    if (sub === "session") return { tool: "net session", attack: "T1049" };
    return null;
  }
  if (n === "nltest.exe") return { tool: "nltest", attack: /domain_trusts|trusted_domains/.test(c) ? "T1482" : "T1018" };
  if (n === "ipconfig.exe" || n === "arp.exe" || n === "route.exe" || n === "nslookup.exe") return { tool: n.replace(".exe", ""), attack: "T1016" };
  if (n === "systeminfo.exe" || n === "hostname.exe") return { tool: n.replace(".exe", ""), attack: "T1082" };
  if (n === "tasklist.exe") return { tool: "tasklist", attack: "T1057" };
  if (n === "netstat.exe") return { tool: "netstat", attack: "T1049" };
  if (n === "dsquery.exe" || n === "adfind.exe") return { tool: n.replace(".exe", ""), attack: "T1087.002" };
  return null;
}

// A rule returns null or { why } (and may override severity / attack).
const RULES = [
  {
    id: "office-child", title: "Office app started a shell or LOLBin", severity: "high", attack: "T1204.002",
    test: (n, x) => OFFICE.has(x.pname) && (SHELLS.has(x.name) || LOLBINS.has(x.name)) && { why: `${x.pname} started ${x.name}. Documents opening shells is the classic macro / malicious-attachment pattern.` },
  },
  {
    id: "browser-shell", title: "Browser started a shell", severity: "medium", attack: "T1059",
    test: (n, x) => BROWSERS.has(x.pname) && SHELLS.has(x.name) && { why: `${x.pname} started ${x.name}. Browsers rarely do this; check for an exploit or a user running a downloaded script.` },
  },
  {
    id: "script-host-shell", title: "Script host started cmd or PowerShell", severity: "high",
    test: (n, x) => SCRIPT_HOSTS.has(x.pname) && (x.name === "cmd.exe" || PS.has(x.name)) && { why: `${x.pname} started ${x.name}: a script (VBS / JS / HTA) is running commands, common in droppers.`, attack: x.pname === "mshta.exe" ? "T1218.005" : "T1059" },
  },
  {
    id: "ps-encoded", title: "PowerShell with an encoded command", severity: "high", attack: "T1059.001, T1027",
    test: (n, x) => PS.has(x.name) && /(?:^|\s)[-/\u2013\u2014](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s/i.test(n.cmd) && { why: "-EncodedCommand hides the script text from a quick look at the command line." },
  },
  {
    id: "ps-cradle", title: "PowerShell download or IEX", severity: "high", attack: "T1059.001, T1105",
    test: (n, x) => (PS.has(x.name) || x.name === "cmd.exe") && /\biex\b|invoke-expression|downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|start-bitstransfer|invoke-restmethod|\birm\b/i.test(`${n.cmd} ${x.decoded}`) && { why: "Downloads and/or runs code in memory (download cradle)." },
  },
  {
    id: "ps-hidden", title: "PowerShell hidden window or policy bypass", severity: "medium", attack: "T1059.001, T1564.003",
    test: (n, x) => PS.has(x.name) && (psHasArg(n.cmd, "windowstyle", ["hidden", /^1$/]) || psHasArg(n.cmd, "executionpolicy", ["bypass", "unrestricted"]) || psHasArg(n.cmd, "ep", ["bypass", "unrestricted"])) && { why: "Hidden window / execution-policy bypass are common in malicious one-liners (also in some admin scripts)." },
  },
  {
    id: "regsvr32-abuse", title: "regsvr32 loading a script or remote file", severity: "high", attack: "T1218.010",
    test: (n, x) => x.name === "regsvr32.exe" && /scrobj|\/i:\s*["']?https?:|https?:\/\//i.test(n.cmd) && { why: "regsvr32 with scrobj.dll or a URL runs a remote COM scriptlet (\"Squiblydoo\")." },
  },
  {
    id: "rundll32-abuse", title: "rundll32 with unusual arguments", severity: "high", attack: "T1218.011",
    test: (n, x) => {
      if (x.name !== "rundll32.exe") return null;
      if (/javascript:|vbscript:|mshtml[^,]*,\s*#?runhtmlapplication|https?:\/\/|\\\\[^\\]+\\(?:davwwwroot|[^\\]+\\)/i.test(n.cmd)) return { why: "rundll32 running script, a URL or a DLL from a network share." };
      const dll = (n.cmd.match(/rundll32(?:\.exe)?"?\s+"?([^,"]+)/i) || [])[1] ?? "";
      if (/\\users\\public\\|\\appdata\\|\\temp\\|\\programdata\\|\\downloads\\|\\perflogs\\/i.test(dll)) return { why: "rundll32 loading a DLL from a user-writable folder.", severity: "medium" };
      if (/^"?[^"\s]*rundll32(\.exe)?"?\s*$/i.test(n.cmd) && n.cmd) return { why: "rundll32 with no arguments: often a sacrificial process for injected code.", severity: "medium" };
      return null;
    },
  },
  {
    id: "lsass-dump", title: "LSASS memory dump", severity: "high", attack: "T1003.001",
    test: (n, x) => {
      const c = n.cmd.toLowerCase();
      if (/comsvcs(\.dll)?["']?\s*,?\s*#?(minidump|24)\b/.test(c)) return { why: "comsvcs.dll MiniDump writes a process memory dump, usually of LSASS, to steal credentials." };
      if (/lsass/.test(c) && (/^procdump(64)?a?\.exe$/.test(x.name) || /procdump|\.dmp\b|minidump|\s-ma\s/.test(c))) return { why: "Dumping LSASS memory exposes cached credentials and hashes." };
      return null;
    },
  },
  {
    id: "hive-dump", title: "Credential hive or NTDS copy", severity: "high",
    test: (n, x) => {
      const c = n.cmd.toLowerCase();
      if (x.name === "reg.exe" && /\b(save|export)\s+["']?(hklm|hkey_local_machine)\\(sam|security|system)\b/.test(c)) return { why: "Saving the SAM / SECURITY / SYSTEM hives lets an attacker extract local password hashes offline.", attack: "T1003.002" };
      if (/ntdsutil/.test(c) && /\bifm\b/.test(c)) return { why: "ntdsutil IFM copies the Active Directory database (NTDS.dit).", attack: "T1003.003" };
      return null;
    },
  },
  {
    id: "service-shell", title: "Shell started by services.exe (PsExec-style)", severity: "high", attack: "T1569.002",
    test: (n, x) => x.pname === "services.exe" && (x.name === "cmd.exe" || PS.has(x.name)) && { why: "A service whose binary is cmd / PowerShell: typical of PsExec-like remote execution and Impacket smbexec." },
  },
  {
    id: "psexesvc", title: "PsExec service", severity: "high", attack: "T1569.002, T1021.002",
    test: (n, x) => (x.name === "psexesvc.exe" || x.pname === "psexesvc.exe") && { why: "PSEXESVC runs commands sent from a remote PsExec client." },
  },
  {
    id: "wmi-shell", title: "Shell started by WMI (WmiPrvSE)", severity: "high", attack: "T1047",
    test: (n, x) => x.pname === "wmiprvse.exe" && (x.name === "cmd.exe" || PS.has(x.name) || SHELLS.has(x.name)) && { why: "WmiPrvSE starting a shell is how remote WMI execution (wmic /node, Impacket wmiexec) looks on the target." },
  },
  {
    id: "winrm-child", title: "Process started over WinRM", severity: "medium", attack: "T1021.006",
    test: (n, x) => x.pname === "wsmprovhost.exe" && { why: "wsmprovhost.exe hosts remote PowerShell sessions; its children were started remotely." },
  },
  {
    id: "svchost-shell", title: "svchost started cmd or PowerShell", severity: "medium",
    test: (n, x) => x.pname === "svchost.exe" && (x.name === "cmd.exe" || PS.has(x.name)) && (/\bschedule\b/i.test(x.pcmd) ? { why: "Started by the Task Scheduler service: check the scheduled task behind it.", attack: "T1053.005" } : { why: "A service host starting a shell is unusual; check which service (svchost -s <name>).", attack: "T1059" }),
  },
  {
    id: "remote-exec-cmd", title: "Remote execution command", severity: "high",
    test: (n, x) => {
      const c = n.cmd.toLowerCase();
      if (/wmic(\.exe)?["']?\s.*\/node:/.test(c) && /process\s+call\s+create/.test(c)) return { why: "wmic /node … process call create starts a process on another host.", attack: "T1047" };
      if (/^psexec(64)?\.exe$/.test(x.name) || /\bpsexec(64)?(\.exe)?["']?\s+\\\\/.test(c)) return { why: "PsExec run against a remote host.", attack: "T1569.002, T1021.002" };
      if (x.name === "winrs.exe") return { why: "winrs runs a command on a remote host over WinRM.", attack: "T1021.006" };
      if (/\binvoke-command\b.*-computername|\benter-pssession\b/.test(c)) return { why: "PowerShell remoting to another host.", attack: "T1021.006", severity: "medium" };
      if (/\bnet1?(\.exe)?["']?\s+use\s+\\\\[^\s\\]+\\(admin|c|ipc)\$/.test(c)) return { why: "Mapping an admin share on another host.", attack: "T1021.002", severity: "medium" };
      return null;
    },
  },
  {
    id: "webshell", title: "Web server started a shell (web shell)", severity: "high", attack: "T1505.003",
    test: (n, x) => WEB.test(x.pname) && (SHELLS.has(x.name) || !!reconKind(n) || LOLBINS.has(x.name)) && { why: `${x.pname} started ${x.name}. Web server worker processes should not run shells; this is the main web shell signal.` },
  },
  {
    id: "inhibit-recovery", title: "Backups or shadow copies deleted", severity: "high", attack: "T1490",
    test: (n) => {
      const c = n.cmd.toLowerCase();
      return (
        (/vssadmin(\.exe)?["']?\s+(delete\s+shadows|resize\s+shadowstorage)/.test(c) ||
          /wmic(\.exe)?["']?\s.*shadowcopy\s+delete/.test(c) ||
          /win32_shadowcopy/.test(c) && /delete|remove-/.test(c) ||
          /bcdedit/.test(c) && /recoveryenabled\s+(no|off|false)|bootstatuspolicy\s+ignoreallfailures/.test(c) ||
          /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup|backup)/.test(c)) && { why: "Deleting shadow copies, backups or recovery options is what ransomware does right before encrypting." }
      );
    },
  },
  {
    id: "log-clear", title: "Event log cleared", severity: "high", attack: "T1070.001",
    test: (n) => /wevtutil(\.exe)?["']?\s+(cl|clear-log)\b|clear-eventlog|remove-eventlog/i.test(n.cmd) && { why: "Clearing Windows event logs removes evidence." },
  },
  {
    id: "defender-tamper", title: "Defender settings weakened", severity: "high", attack: "T1562.001",
    test: (n) => /set-mppreference\s.*-(disable\w+\s+(\$true|1)|exclusion(path|process|extension))|add-mppreference\s.*-exclusion/i.test(n.cmd) && { why: "Turning off Defender features or adding exclusions so malware is not scanned." },
  },
  {
    id: "schtask-create", title: "Scheduled task created", severity: "medium", attack: "T1053.005",
    test: (n, x) => (x.name === "schtasks.exe" || /\bschtasks\b/i.test(n.cmd)) && /[/-]create\b/i.test(n.cmd) && { why: "Scheduled tasks are a common way to persist or to run code as SYSTEM." },
  },
  {
    id: "run-key", title: "Run key written", severity: "medium", attack: "T1547.001",
    test: (n, x) => /\\currentversion\\(run|runonce)\b/i.test(n.cmd) && /\breg(\.exe)?["']?\s+add\b|new-itemproperty|set-itemproperty/i.test(n.cmd) && { why: "Run / RunOnce keys start the program at every logon." },
  },
  {
    id: "service-create", title: "Service created or changed", severity: "medium", attack: "T1543.003",
    test: (n, x) => (/\bsc(\.exe)?["']?\s+(\\\\\S+\s+)?(create|config)\b.*binpath/i.test(n.cmd) || /\bnew-service\b/i.test(n.cmd)) && { why: "A new or re-pointed service runs a binary as SYSTEM, for persistence or privilege escalation." },
  },
  {
    id: "user-add", title: "Local account created", severity: "medium", attack: "T1136.001",
    test: (n, x) => (x.name === "net.exe" || x.name === "net1.exe") && /\buser\s+\S+\s+\S+.*\/add\b/i.test(n.cmd) && !(x.name === "net1.exe" && x.pname === "net.exe") && { why: "net user … /add creates an account, often for persistence." },
  },
  {
    id: "certutil", title: "certutil download or decode", severity: "high",
    test: (n, x) => {
      if (x.name !== "certutil.exe" && !/\bcertutil(\.exe)?["']?\s/i.test(n.cmd)) return null;
      if (/[-/](urlcache|verifyctl)\b/i.test(n.cmd) || (/https?:\/\//i.test(n.cmd) && /[-/]split\b/i.test(n.cmd))) return { why: "certutil used to download a file from the internet.", attack: "T1105" };
      if (/[-/]decode(hex)?\b/i.test(n.cmd)) return { why: "certutil used to decode a Base64 / hex payload to disk.", attack: "T1140", severity: "medium" };
      return null;
    },
  },
  {
    id: "mshta-remote", title: "mshta running remote or inline script", severity: "high", attack: "T1218.005",
    test: (n, x) => x.name === "mshta.exe" && /https?:\/\/|javascript:|vbscript:/i.test(n.cmd) && { why: "mshta runs HTA / script code from a URL or the command line." },
  },
  {
    id: "bitsadmin", title: "bitsadmin download", severity: "medium", attack: "T1197",
    test: (n, x) => x.name === "bitsadmin.exe" && /[/-](transfer|addfile)\b/i.test(n.cmd) && { why: "BITS jobs can download files and survive reboots." },
  },
  {
    id: "masquerade-path", title: "System binary name in the wrong folder", severity: "high", attack: "T1036.005",
    test: (n, x) => {
      const exp = EXPECTED[x.name];
      if (!exp || !/[\\/]/.test(n.image)) return null;
      const p = normPath(n.image);
      const dir = p.slice(0, p.length - x.name.length);
      return !exp.dirs.includes(dir) && { why: `${n.name} normally lives in ${prettyDir(exp.dirs[0])}; this one runs from ${n.image}.` };
    },
  },
  {
    id: "masquerade-parent", title: "System process with an unexpected parent", severity: "high", attack: "T1036.005",
    test: (n, x) => {
      const exp = EXPECTED[x.name];
      if (!exp?.parents || !x.pname) return null;
      return !exp.parents.includes(x.pname) && { why: `${n.name} is normally started by ${exp.parents[0]}, not ${x.pname}.` };
    },
  },
  {
    id: "masquerade-name", title: "Name looks like a system binary", severity: "high", attack: "T1036.005",
    test: (n, x) => {
      if (!x.name || EXPECTED[x.name] || LEGIT_NEAR.has(x.name) || LOOKALIKE_TARGETS.includes(x.name)) return null;
      const t = LOOKALIKE_TARGETS.find((s) => editDistance(x.name, s, 1) <= 1);
      return t && { why: `"${n.name}" is one character away from ${t}.` };
    },
  },
  {
    id: "user-path", title: "Runs from a user-writable folder", severity: "medium",
    test: (n) => {
      const p = normPath(n.image);
      if (!p.includes("\\")) return null;
      if (/\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\|\\perflogs\\|\\\$recycle\.bin\\|\\downloads\\/.test(p)) return { why: `Started from ${n.image}. Temp, Public, Downloads and PerfLogs are where droppers put payloads.` };
      if (p.startsWith("\\programdata\\") && !/^\\programdata\\(microsoft|package cache|chocolatey)\\/.test(p))
        return { why: `Started from ${n.image}. ProgramData is writable by every user; legitimate software lives there too.`, severity: "low" };
      if (/\\appdata\\(roaming|local)\\/.test(p) && !/\\appdata\\local\\microsoft\\(onedrive|teams|windowsapps)\\/.test(p)) return { why: `Started from ${n.image}. AppData is user-writable; many legitimate apps install there, so check the publisher.`, severity: "low" };
      return null;
    },
  },
];

export const RULE_IDS = [...RULES.map((r) => r.id), "recon", "recon-burst"];

const SEV = { high: 3, medium: 2, low: 1, info: 0 };

function addFlag(node, f) {
  if (!node.flags.some((x) => x.id === f.id)) node.flags.push(f);
}

/** Run every rule over the tree. Returns the aggregated findings; per-node flags are written to node.flags. */
export function detect(tree) {
  for (const n of tree.nodes) {
    const parentName = basename(n.parentImage) || (n.parent ? n.parent.name : "");
    const x = { name: n.name.toLowerCase(), pname: parentName.toLowerCase(), pcmd: n.parentCmd || n.parent?.cmd || "", decoded: decodeEncodedCommand(n.cmd) };
    n.decoded = x.decoded;
    for (const r of RULES) {
      const hit = r.test(n, x);
      if (hit) addFlag(n, { id: r.id, title: r.title, severity: hit.severity ?? r.severity, attack: hit.attack ?? r.attack ?? "", why: hit.why });
    }
    const rk = reconKind(n);
    if (rk) addFlag(n, { id: "recon", title: `Discovery: ${rk.tool}`, severity: "low", attack: rk.attack, why: "Discovery command. One on its own is normal admin work; many in a row is hands-on-keyboard recon." });
  }

  // "cmd /c vssadmin …" and its vssadmin child both match command-line rules: keep the flag on the child only.
  const WRAPPERS = new Set(["cmd.exe", "powershell.exe", "pwsh.exe"]);
  const CMDLINE_RULES = new Set(["ps-cradle", "lsass-dump", "hive-dump", "remote-exec-cmd", "inhibit-recovery", "log-clear", "defender-tamper", "schtask-create", "run-key", "service-create", "user-add", "certutil"]);
  for (const n of tree.nodes) {
    if (!WRAPPERS.has(n.name.toLowerCase()) || !n.flags.length) continue;
    n.flags = n.flags.filter((f) => !(CMDLINE_RULES.has(f.id) && n.children.some((k) => k.flags.some((g) => g.id === f.id))));
  }

  // Recon bursts: several different discovery tools under the same session within a short window.
  // A cmd / PowerShell parent is looked through, so "w3wp → cmd /c whoami" and "w3wp → cmd /c ipconfig" group under w3wp.
  const SHELLISH = new Set(["cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe"]);
  const groups = new Map();
  for (const n of tree.nodes) {
    const rk = reconKind(n);
    if (!rk) continue;
    let anchor = n.parent;
    while (anchor && SHELLISH.has(anchor.name.toLowerCase()) && anchor.parent && !(anchor.children.filter((k) => reconKind(k)).length > 1)) anchor = anchor.parent;
    const key = anchor ? `a${anchor.id}` : `h${n.host.toLowerCase()}|${n.user.toLowerCase()}`;
    if (!groups.has(key)) groups.set(key, { anchor, items: [] });
    groups.get(key).items.push({ n, rk });
  }
  const bursts = [];
  for (const { anchor, items } of groups.values()) {
    items.sort((a, b) => (Number.isFinite(a.n.ts) && Number.isFinite(b.n.ts) ? a.n.ts - b.n.ts : a.n.id - b.n.id));
    let start = 0;
    let best = { size: 0, start: 0, end: -1 };
    const counts = new Map();
    for (let end = 0; end < items.length; end++) {
      counts.set(items[end].rk.tool, (counts.get(items[end].rk.tool) ?? 0) + 1);
      while (Number.isFinite(items[end].n.ts) && Number.isFinite(items[start].n.ts) && items[end].n.ts - items[start].n.ts > RECON_WINDOW_MS) {
        const t = items[start].rk.tool;
        if (counts.get(t) === 1) counts.delete(t);
        else counts.set(t, counts.get(t) - 1);
        start++;
      }
      if (counts.size > best.size) best = { size: counts.size, start, end };
    }
    if (best.size >= 3) {
      const win = items.slice(best.start, best.end + 1);
      bursts.push({ anchor, win, tools: new Set(win.map((w) => w.rk.tool)) });
    }
  }
  for (const b of bursts) {
    const attacks = [...new Set(b.win.map((w) => w.rk.attack))].sort();
    const sev = b.tools.size >= 5 ? "high" : "medium";
    const target = b.anchor ?? b.win[0].n;
    const f = { id: "recon-burst", title: "Burst of discovery commands", severity: sev, attack: attacks.join(", "), why: `${b.tools.size} different discovery tools (${[...b.tools].join(", ")}) within 10 minutes.` };
    addFlag(target, f);
    for (const w of b.win) for (const fl of w.n.flags) if (fl.id === "recon") fl.severity = "medium";
  }

  // Aggregate per rule.
  const byRule = new Map();
  for (const n of [...tree.nodes, ...tree.ghosts]) {
    for (const f of n.flags) {
      const key = `${f.id}|${f.title}|${f.severity}`;
      if (!byRule.has(key)) byRule.set(key, { ...f, nodes: [] });
      byRule.get(key).nodes.push(n);
    }
  }
  const findings = [];
  for (const g of byRule.values()) {
    if (g.id === "recon") continue; // discovery commands are shown on the node; bursts get their own finding
    const ex = g.nodes[0];
    const attack = [...new Set(g.nodes.flatMap((n) => n.flags.filter((f) => f.id === g.id && f.title === g.title).flatMap((f) => f.attack.split(/,\s*/))).filter(Boolean))].join(", ");
    findings.push({
      id: g.id,
      severity: g.severity,
      title: g.nodes.length > 1 ? `${g.title} (${g.nodes.length})` : g.title,
      detail: `${g.why} e.g. ${ex.name} [${ex.pid ?? "?"}]${ex.cmd ? `: ${ex.cmd.length > 160 ? `${ex.cmd.slice(0, 160)}…` : ex.cmd}` : ""}`,
      attack,
      nodeIds: g.nodes.map((n) => n.id),
    });
  }
  findings.sort((a, b) => SEV[b.severity] - SEV[a.severity] || b.nodeIds.length - a.nodeIds.length);
  for (const n of [...tree.nodes, ...tree.ghosts]) n.severity = n.flags.reduce((s, f) => (SEV[f.severity] > SEV[s] ? f.severity : s), n.flags.length ? "low" : "");
  return findings;
}

// ---------- main entry + output ----------

/** Parse, link and check. Returns { events, formats, skipped, truncated, nodes, roots, ghosts, findings, flagged }. */
export function analyze(text) {
  const parsed = parseEvents(text);
  const tree = buildTree(parsed.events);
  const findings = detect(tree);
  const flagged = tree.nodes.filter((n) => n.flags.length);
  return { ...parsed, ...tree, findings, flagged };
}

/** Walk the forest depth-first without recursion: calls fn(node, depth, isLast[]) and stops when fn returns false. */
export function walk(roots, fn, keep = null) {
  const stack = [];
  const list = (arr) => (keep ? arr.filter((n) => keep.has(n.id)) : arr);
  const top = list(roots);
  for (let i = top.length - 1; i >= 0; i--) stack.push({ n: top[i], depth: 0, last: [i === top.length - 1] });
  while (stack.length) {
    const { n, depth, last } = stack.pop();
    if (fn(n, depth, last) === false) return;
    const kids = list(n.children);
    for (let i = kids.length - 1; i >= 0; i--) stack.push({ n: kids[i], depth: depth + 1, last: [...last, i === kids.length - 1] });
  }
}

/** Node ids to keep when showing only some nodes: the matches, their ancestors and their descendants. */
export function branchIds(result, match) {
  const keep = new Set();
  const all = [...result.nodes, ...result.ghosts];
  for (const n of all) {
    if (!match(n)) continue;
    for (let p = n; p && !keep.has(p.id); p = p.parent) keep.add(p.id);
    keep.add(n.id);
    const stack = [...n.children];
    while (stack.length) {
      const c = stack.pop();
      if (keep.has(c.id) && c !== n) continue;
      keep.add(c.id);
      stack.push(...c.children);
    }
  }
  return keep;
}

export function nodeLabel(n) {
  const bits = [`${n.name} [${n.pid ?? "?"}]`];
  if (n.ghost) bits.push("(parent not in data)");
  if (n.user) bits.push(n.user);
  if (n.time) bits.push(n.time);
  return bits.join("  ");
}

/** ASCII tree. opts: { keep: Set of ids to show, cmdWidth } */
export function treeText(result, opts = {}) {
  const width = opts.cmdWidth ?? 160;
  const keep = opts.keep ?? null;
  const out = [];
  walk(
    result.roots,
    (n, depth, last) => {
      let indent = "";
      for (let i = 1; i < depth; i++) indent += last[i] ? "    " : "│   ";
      const branch = depth ? (last[depth] ? "└── " : "├── ") : "";
      const flags = n.flags.length ? `  !! ${n.flags.map((f) => `${f.title}${f.attack ? ` (${f.attack})` : ""}`).join("; ")}` : "";
      out.push(`${indent}${branch}${nodeLabel(n)}${flags}`);
      if (n.cmd) {
        const below = depth ? indent + (last[depth] ? "    " : "│   ") : "";
        const kids = n.children.some((k) => !keep || keep.has(k.id));
        const c = n.cmd.length > width ? `${n.cmd.slice(0, width)}…` : n.cmd;
        out.push(`${below}${kids ? "│" : " "}     > ${c}`);
      }
    },
    keep,
  );
  return out.join("\n");
}

const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
export function toCsv(result) {
  const rows = ["id,parent_id,depth,time,host,user,pid,ppid,image,command_line,parent_image,process_guid,parent_guid,severity,flags,attack,source"];
  walk(result.roots, (n, depth) => {
    rows.push(
      [n.id, n.parent?.id ?? "", depth, n.time, n.host, n.user, n.pid ?? "", n.ghost ? "" : n.ppid ?? "", n.image || n.name, n.cmd, n.ghost ? "" : n.parentImage || n.parent?.image || "", n.guid, n.parentGuid, n.severity, n.flags.map((f) => f.title).join("; "), [...new Set(n.flags.flatMap((f) => f.attack.split(/,\s*/)).filter(Boolean))].join(" "), n.ghost ? "ghost" : n.source]
        .map(q)
        .join(","),
    );
  });
  return rows.join("\n");
}
