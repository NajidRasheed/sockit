// Windows security identifiers, userAccountControl flags and access masks. Pure logic, no DOM.

// ---------------------------------------------------------------- SIDs

const WELL_KNOWN = {
  "S-1-0-0": ["Nobody (Null SID)", ""],
  "S-1-1-0": ["Everyone", ""],
  "S-1-2-0": ["Local", "Users who log on to terminals attached to the system."],
  "S-1-3-0": ["Creator Owner", "Placeholder in inheritable ACEs, replaced by the creator's SID."],
  "S-1-5-2": ["Network", "Users logged on over the network."],
  "S-1-5-4": ["Interactive", "Users logged on interactively."],
  "S-1-5-6": ["Service", "Accounts logged on as a service."],
  "S-1-5-7": ["Anonymous Logon", "Null sessions. Unexpected anonymous access to shares or LDAP is worth a look."],
  "S-1-5-9": ["Enterprise Domain Controllers", "All domain controllers in the forest."],
  "S-1-5-10": ["Self (Principal Self)", ""],
  "S-1-5-11": ["Authenticated Users", ""],
  "S-1-5-18": ["SYSTEM (Local System)", "Full control of the machine. Processes spawned as SYSTEM from user context suggest privilege escalation."],
  "S-1-5-19": ["LOCAL SERVICE", ""],
  "S-1-5-20": ["NETWORK SERVICE", ""],
  "S-1-5-32-544": ["BUILTIN\\Administrators", "Full control of the machine (on a DC: of the domain)."],
  "S-1-5-32-545": ["BUILTIN\\Users", ""],
  "S-1-5-32-546": ["BUILTIN\\Guests", ""],
  "S-1-5-32-547": ["BUILTIN\\Power Users", ""],
  "S-1-5-32-548": ["BUILTIN\\Account Operators", "Can create and modify most accounts in the domain."],
  "S-1-5-32-549": ["BUILTIN\\Server Operators", "Can log on to DCs and manage services: a path to domain admin."],
  "S-1-5-32-550": ["BUILTIN\\Print Operators", ""],
  "S-1-5-32-551": ["BUILTIN\\Backup Operators", "Can read any file, including ntds.dit and registry hives."],
  "S-1-5-32-552": ["BUILTIN\\Replicator", ""],
  "S-1-5-32-555": ["BUILTIN\\Remote Desktop Users", ""],
  "S-1-5-32-562": ["BUILTIN\\Distributed COM Users", ""],
  "S-1-5-32-578": ["BUILTIN\\Hyper-V Administrators", ""],
  "S-1-5-32-580": ["BUILTIN\\Remote Management Users", "Can use WinRM."],
  "S-1-5-64-10": ["NTLM Authentication", "The logon used NTLM."],
  "S-1-5-113": ["Local account", "Used to block local accounts from network logon."],
  "S-1-5-114": ["Local account and member of Administrators group", ""],
  "S-1-16-4096": ["Low Mandatory Level", "Integrity level."],
  "S-1-16-8192": ["Medium Mandatory Level", "Integrity level of normal user processes."],
  "S-1-16-12288": ["High Mandatory Level", "Integrity level of elevated (admin) processes."],
  "S-1-16-16384": ["System Mandatory Level", "Integrity level of SYSTEM processes."],
};

const PRIV_WELL_KNOWN = new Set(["S-1-5-18", "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-551"]);

const DOMAIN_RIDS = {
  498: ["Enterprise Read-only Domain Controllers", ""],
  500: ["Administrator", "Built-in Administrator account (of the domain, or of the machine for a local SID)."],
  501: ["Guest", ""],
  502: ["krbtgt", "Its key signs every Kerberos TGT. If its hash leaks, attackers can forge Golden Tickets."],
  512: ["Domain Admins", "Full control of the domain."],
  513: ["Domain Users", ""],
  514: ["Domain Guests", ""],
  515: ["Domain Computers", ""],
  516: ["Domain Controllers", ""],
  517: ["Cert Publishers", ""],
  518: ["Schema Admins", "Can change the AD schema for the whole forest."],
  519: ["Enterprise Admins", "Full control of every domain in the forest."],
  520: ["Group Policy Creator Owners", ""],
  521: ["Read-only Domain Controllers", ""],
  525: ["Protected Users", "Members get hardened credential handling (no NTLM, no delegation, no RC4)."],
  526: ["Key Admins", ""],
  527: ["Enterprise Key Admins", ""],
  553: ["RAS and IAS Servers", ""],
  571: ["Allowed RODC Password Replication Group", ""],
  572: ["Denied RODC Password Replication Group", ""],
};

const PRIV_RIDS = new Set([500, 502, 512, 518, 519]);

const SID_RE = /^S-1-\d+(?:-\d+)*$/i;

/** Hex objectSid ("0105000000000005150000..." with optional 0x / spaces) -> "S-1-5-21-..." */
export function hexToSid(hex) {
  const clean = String(hex).trim().replace(/^0x/i, "").replace(/[\s:-]/g, "");
  if (!/^[0-9a-f]*$/i.test(clean) || clean.length % 2) throw new Error("Not a hex string.");
  const b = clean.match(/../g)?.map((x) => parseInt(x, 16)) ?? [];
  if (b.length < 8) throw new Error("Too short for a SID (needs at least 8 bytes).");
  const rev = b[0];
  const count = b[1];
  if (rev !== 1) throw new Error(`Unexpected revision byte ${rev} (SIDs use 1).`);
  if (b.length !== 8 + 4 * count) throw new Error(`Length mismatch: ${count} sub-authorities need ${8 + 4 * count} bytes, got ${b.length}.`);
  let auth = 0;
  for (let i = 2; i < 8; i++) auth = auth * 256 + b[i];
  const subs = [];
  for (let i = 0; i < count; i++) {
    const o = 8 + 4 * i;
    subs.push((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0);
  }
  return ["S", rev, auth, ...subs].join("-");
}

/** "S-1-5-..." -> lowercase hex objectSid */
export function sidToHex(sid) {
  if (!SID_RE.test(String(sid).trim())) throw new Error("Not a SID string.");
  const [, rev, auth, ...subs] = String(sid).trim().toUpperCase().split("-").map(Number);
  const bytes = [rev, subs.length];
  let a = auth;
  const ab = [];
  for (let i = 0; i < 6; i++) {
    ab.unshift(a % 256);
    a = Math.floor(a / 256);
  }
  bytes.push(...ab);
  for (const s of subs) bytes.push(s & 255, (s >>> 8) & 255, (s >>> 16) & 255, (s >>> 24) & 255);
  return bytes.map((x) => x.toString(16).padStart(2, "0")).join("");
}

/**
 * Describe one SID string or hex value.
 * -> { input, sid, hex, name, note, privileged, kind, error? }
 */
export function describeSid(input) {
  const raw = String(input).trim();
  let sid;
  try {
    sid = SID_RE.test(raw) ? raw.toUpperCase() : hexToSid(raw);
  } catch (e) {
    return { input: raw, error: e.message };
  }
  const parts = sid.split("-");
  const out = { input: raw, sid, hex: sidToHex(sid), name: "", note: "", privileged: false, kind: "" };
  if (WELL_KNOWN[sid]) {
    [out.name, out.note] = WELL_KNOWN[sid];
    out.kind = "Well-known";
    out.privileged = PRIV_WELL_KNOWN.has(sid);
    return out;
  }
  if (sid.startsWith("S-1-5-80-")) {
    out.name = "NT SERVICE\\<service>";
    out.note = "Per-service SID derived from the service name.";
    out.kind = "Service";
    return out;
  }
  if (parts[2] === "5" && parts[3] === "21") {
    if (parts.length === 7) {
      out.name = "Domain or machine SID";
      out.note = "Identifies a domain or a computer's local account database; accounts add a RID to it.";
      out.kind = "Domain";
      return out;
    }
    if (parts.length === 8) {
      const rid = Number(parts[7]);
      out.kind = "Domain / local account";
      out.domainSid = parts.slice(0, 7).join("-");
      out.rid = rid;
      if (DOMAIN_RIDS[rid]) {
        [out.name, out.note] = DOMAIN_RIDS[rid];
        out.privileged = PRIV_RIDS.has(rid);
      } else if (rid >= 1000) {
        out.name = `Account or group (RID ${rid})`;
        out.note = "RIDs of 1000 and above are ordinary users, computers or groups created by admins. Resolve it in AD.";
      } else {
        out.name = `Reserved RID ${rid}`;
      }
      return out;
    }
  }
  out.name = "Unknown";
  out.kind = "Unrecognised";
  return out;
}

/** Split text into SID / hex tokens (one per line or whitespace separated SIDs). */
export function describeSids(text) {
  return String(text)
    .split(/\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .flatMap((l) => (/^S-1-/i.test(l) ? l.split(/[\s,;]+/).filter(Boolean) : [l]))
    .map(describeSid);
}

// ---------------------------------------------------------------- userAccountControl

export const UAC_FLAGS = [
  [0x1, "SCRIPT", "", ""],
  [0x2, "ACCOUNTDISABLE", "", "Account is disabled."],
  [0x8, "HOMEDIR_REQUIRED", "", ""],
  [0x10, "LOCKOUT", "", "Account is locked out."],
  [0x20, "PASSWD_NOTREQD", "medium", "The account may have an empty password regardless of policy."],
  [0x40, "PASSWD_CANT_CHANGE", "", ""],
  [0x80, "ENCRYPTED_TEXT_PWD_ALLOWED", "medium", "Reversible encryption: the password can be recovered in clear text from AD."],
  [0x100, "TEMP_DUPLICATE_ACCOUNT", "", ""],
  [0x200, "NORMAL_ACCOUNT", "", "A typical user account."],
  [0x800, "INTERDOMAIN_TRUST_ACCOUNT", "", ""],
  [0x1000, "WORKSTATION_TRUST_ACCOUNT", "", "Computer account (workstation or member server)."],
  [0x2000, "SERVER_TRUST_ACCOUNT", "", "Domain controller computer account."],
  [0x10000, "DONT_EXPIRE_PASSWORD", "low", "Password never expires: old, possibly leaked passwords stay valid."],
  [0x20000, "MNS_LOGON_ACCOUNT", "", ""],
  [0x40000, "SMARTCARD_REQUIRED", "", ""],
  [0x80000, "TRUSTED_FOR_DELEGATION", "high", "Unconstrained delegation: TGTs of users who connect are cached on this host."],
  [0x100000, "NOT_DELEGATED", "", "Sensitive, cannot be delegated (good for admin accounts)."],
  [0x200000, "USE_DES_KEY_ONLY", "medium", "Only weak DES Kerberos keys."],
  [0x400000, "DONT_REQ_PREAUTH", "high", "No Kerberos pre-authentication: AS-REP roastable (T1558.004)."],
  [0x800000, "PASSWORD_EXPIRED", "", ""],
  [0x1000000, "TRUSTED_TO_AUTH_FOR_DELEGATION", "medium", "Constrained delegation with protocol transition (S4U2Self): can impersonate any user to its allowed services."],
  [0x4000000, "PARTIAL_SECRETS_ACCOUNT", "", "Read-only domain controller computer account."],
].map(([bit, name, risk, note]) => ({ bit, name, risk, note }));

const UAC_KNOWN = UAC_FLAGS.reduce((m, f) => m + f.bit, 0);

/** "66048", "0x10200" -> number, or NaN */
export function parseNumber(text) {
  const s = String(text).trim().replace(/[_\s]/g, "");
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s.slice(2), 16);
  if (/^\d+$/.test(s)) return Number(s);
  if (/^[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  return NaN;
}

export function decodeUac(value) {
  const v = typeof value === "number" ? value : parseNumber(value);
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) return { error: "Enter a decimal or 0x hex value between 0 and 0xFFFFFFFF." };
  const flags = UAC_FLAGS.filter((f) => (v & f.bit) >>> 0 === f.bit);
  const unknown = (v & ~UAC_KNOWN) >>> 0;
  const has = (n) => flags.some((f) => f.name === n);
  const findings = [];
  for (const f of flags) {
    if (!f.risk) continue;
    if (f.name === "TRUSTED_FOR_DELEGATION" && has("SERVER_TRUST_ACCOUNT")) {
      findings.push({ severity: "info", title: "TRUSTED_FOR_DELEGATION on a domain controller", detail: "Expected: DCs are always trusted for delegation." });
      continue;
    }
    findings.push({ severity: f.risk, title: f.name, detail: f.note });
  }
  if (unknown) findings.push({ severity: "medium", title: `Unknown bits 0x${unknown.toString(16).toUpperCase()}`, detail: "Not a documented userAccountControl flag. Check the value." });
  return { value: v, hex: "0x" + v.toString(16).toUpperCase(), flags, unknown, findings };
}

export function encodeUac(names) {
  return UAC_FLAGS.filter((f) => names.includes(f.name)).reduce((m, f) => (m | f.bit) >>> 0, 0);
}

// ---------------------------------------------------------------- Access masks

const STANDARD = [
  [0x10000, "DELETE"],
  [0x20000, "READ_CONTROL"],
  [0x40000, "WRITE_DAC"],
  [0x80000, "WRITE_OWNER"],
  [0x100000, "SYNCHRONIZE"],
  [0x1000000, "ACCESS_SYSTEM_SECURITY"],
  [0x2000000, "MAXIMUM_ALLOWED"],
  [0x10000000, "GENERIC_ALL"],
  [0x20000000, "GENERIC_EXECUTE"],
  [0x40000000, "GENERIC_WRITE"],
  [0x80000000, "GENERIC_READ"],
];

export const MASK_TYPES = {
  file: {
    label: "File / folder",
    specific: [
      [0x1, "ReadData / ListDirectory"],
      [0x2, "WriteData / AddFile"],
      [0x4, "AppendData / AddSubdirectory"],
      [0x8, "ReadEA"],
      [0x10, "WriteEA"],
      [0x20, "Execute / Traverse"],
      [0x40, "DeleteChild"],
      [0x80, "ReadAttributes"],
      [0x100, "WriteAttributes"],
    ],
    named: { 0x1f01ff: "FILE_ALL_ACCESS", 0x120089: "FILE_GENERIC_READ", 0x120116: "FILE_GENERIC_WRITE", 0x1200a0: "FILE_GENERIC_EXECUTE" },
  },
  process: {
    label: "Process",
    specific: [
      [0x1, "PROCESS_TERMINATE"],
      [0x2, "PROCESS_CREATE_THREAD"],
      [0x4, "PROCESS_SET_SESSIONID"],
      [0x8, "PROCESS_VM_OPERATION"],
      [0x10, "PROCESS_VM_READ"],
      [0x20, "PROCESS_VM_WRITE"],
      [0x40, "PROCESS_DUP_HANDLE"],
      [0x80, "PROCESS_CREATE_PROCESS"],
      [0x100, "PROCESS_SET_QUOTA"],
      [0x200, "PROCESS_SET_INFORMATION"],
      [0x400, "PROCESS_QUERY_INFORMATION"],
      [0x800, "PROCESS_SUSPEND_RESUME"],
      [0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"],
    ],
    named: { 0x1fffff: "PROCESS_ALL_ACCESS" },
  },
  registry: {
    label: "Registry key",
    specific: [
      [0x1, "KEY_QUERY_VALUE"],
      [0x2, "KEY_SET_VALUE"],
      [0x4, "KEY_CREATE_SUB_KEY"],
      [0x8, "KEY_ENUMERATE_SUB_KEYS"],
      [0x10, "KEY_NOTIFY"],
      [0x20, "KEY_CREATE_LINK"],
      [0x100, "KEY_WOW64_64KEY"],
      [0x200, "KEY_WOW64_32KEY"],
    ],
    named: { 0xf003f: "KEY_ALL_ACCESS", 0x20019: "KEY_READ", 0x20006: "KEY_WRITE" },
  },
};

const LSASS_MASKS = new Set([0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff]);

// Message-table codes used in 4656 / 4663 "Accesses" fields (file objects) and their mask bits.
export const ACCESS_CODES = {
  1537: ["DELETE", 0x10000],
  1538: ["READ_CONTROL", 0x20000],
  1539: ["WRITE_DAC", 0x40000],
  1540: ["WRITE_OWNER", 0x80000],
  1541: ["SYNCHRONIZE", 0x100000],
  1542: ["ACCESS_SYS_SEC", 0x1000000],
  4416: ["ReadData (or ListDirectory)", 0x1],
  4417: ["WriteData (or AddFile)", 0x2],
  4418: ["AppendData (or AddSubdirectory)", 0x4],
  4419: ["ReadEA", 0x8],
  4420: ["WriteEA", 0x10],
  4421: ["Execute/Traverse", 0x20],
  4422: ["DeleteChild", 0x40],
  4423: ["ReadAttributes", 0x80],
  4424: ["WriteAttributes", 0x100],
};

/** "%%4416 %%4417" -> { mask, codes: [{code, name}], unknown: [codes] } */
export function parseAccessCodes(text) {
  const codes = [...String(text).matchAll(/%%(\d+)/g)].map((m) => Number(m[1]));
  let mask = 0;
  const out = [];
  const unknown = [];
  for (const c of codes) {
    if (ACCESS_CODES[c]) {
      mask = (mask | ACCESS_CODES[c][1]) >>> 0;
      out.push({ code: c, name: ACCESS_CODES[c][0] });
    } else unknown.push(c);
  }
  return { mask, codes: out, unknown };
}

/** Decode a mask for a type ("file" | "process" | "registry"). */
export function decodeMask(value, type = "file") {
  const v = typeof value === "number" ? value : parseNumber(value);
  const def = MASK_TYPES[type];
  if (!def) return { error: `Unknown type ${type}.` };
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) return { error: "Enter a 0x hex or decimal mask between 0 and 0xFFFFFFFF." };
  const all = [...def.specific, ...STANDARD];
  const rights = all.filter(([bit]) => (v & bit) >>> 0 === bit).map(([bit, name]) => ({ bit, name }));
  const known = all.reduce((m, [bit]) => (m | bit) >>> 0, 0);
  const unknown = (v & ~known) >>> 0;
  const has = (bit) => (v & bit) >>> 0 === bit;
  const findings = [];
  const named = def.named[v] ?? null;

  if (type === "process") {
    if (LSASS_MASKS.has(v)) {
      findings.push({ severity: "high", title: `0x${v.toString(16).toUpperCase()} is a classic LSASS dumping mask`, detail: "Commonly seen in Sysmon 10 when mimikatz, procdump or comsvcs.dll MiniDump open lsass.exe (T1003.001). Check SourceImage and CallTrace." });
    } else if (has(0x10)) {
      findings.push({ severity: "medium", title: "PROCESS_VM_READ: can read the target's memory", detail: "If the target is lsass.exe this is a credential dumping signal (T1003.001). Allow-list known AV/EDR sources." });
    }
    if (has(0x20) && has(0x2)) {
      findings.push({ severity: "high", title: "VM_WRITE + CREATE_THREAD: process injection rights", detail: "Enough to write code into the target and start a thread in it (T1055). Correlate with Sysmon 8 CreateRemoteThread." });
    } else if (has(0x20) && has(0x8)) {
      findings.push({ severity: "medium", title: "VM_OPERATION + VM_WRITE: can modify the target's memory", detail: "Often part of injection (T1055)." });
    }
    if (has(0x1) && !has(0x10)) findings.push({ severity: "low", title: "PROCESS_TERMINATE", detail: "Killing security tools is a defense evasion step (T1562.001) if the target is an AV/EDR process." });
  }
  if (type === "file") {
    if (has(0x40000) || has(0x80000)) findings.push({ severity: "medium", title: "Permission or ownership change requested", detail: "WRITE_DAC / WRITE_OWNER on files is unusual for normal users; ransomware and attackers use it to unlock files." });
    if (has(0x10000)) findings.push({ severity: "low", title: "DELETE", detail: "Bursts of deletes or renames across many files can mean ransomware or wiping." });
  }
  if (type === "registry" && (has(0x2) || has(0x4))) {
    findings.push({ severity: "low", title: "Write access to a key", detail: "Check the key path: Run keys, Services and IFEO are persistence spots." });
  }
  if (has(0x1000000)) findings.push({ severity: "low", title: "ACCESS_SYSTEM_SECURITY", detail: "Access to the SACL (audit settings). Requires SeSecurityPrivilege." });
  if (unknown) findings.push({ severity: "low", title: `Bits 0x${unknown.toString(16).toUpperCase()} are not decoded for this type`, detail: "They may belong to another object type." });

  return { value: v, hex: "0x" + v.toString(16).toUpperCase(), type, named, rights, unknown, findings };
}
