// Linux / Unix suspicious command explainer: bash one-liners and auditd EXECVE / PROCTITLE records.
// Pure logic, no DOM. Findings use the same shape as lolbins.explainCommands.

import { extractIocs } from "./ioc.js";

const RULES = [
  // Reverse shells
  { bin: "bash", re: /\b(?:ba|z|k)?sh\s+-i\b[^\n]*?>&?\s*\/dev\/(?:tcp|udp)\/\S+/, severity: "high", title: "Interactive reverse shell over /dev/tcp", explain: "bash -i with its input and output redirected to /dev/tcp/<host>/<port> gives a remote attacker an interactive shell.", attack: "T1059.004" },
  { bin: "bash", re: /\/dev\/(?:tcp|udp)\/[\w.-]+\/\d+/, severity: "high", title: "Raw socket through /dev/tcp", explain: "Bash's /dev/tcp pseudo-device opens a network connection without any extra tool: used for reverse shells and simple exfiltration.", attack: "T1059.004", fallback: true },
  { bin: "nc", re: /\b(?:nc|ncat|netcat)\b[^\n]*?\s-[a-z]*[ec]\s+\S*(?:\/bin\/)?(?:ba|z)?sh\b/i, severity: "high", title: "netcat runs a shell for a remote host", explain: "nc -e /bin/sh (or -c) connects a shell to the network: a classic bind or reverse shell.", attack: "T1059.004" },
  { bin: "nc", re: /\bmkfifo\b[^\n]*\b(?:nc|ncat|netcat|openssl)\b/, severity: "high", title: "Named-pipe reverse shell", explain: "mkfifo plus nc or openssl wires a shell's input and output to a network connection, for netcat builds without -e.", attack: "T1059.004" },
  { bin: "python", re: /\bpython[23]?(?:\.\d+)?\s+-c\s+[^\n]*\bsocket\b[^\n]*(?:subprocess|pty\.spawn|dup2)/, severity: "high", title: "Python reverse shell", explain: "A one-line Python script that opens a socket and attaches a shell (subprocess, pty.spawn or os.dup2) to it.", attack: "T1059.006" },
  { bin: "perl", re: /\bperl\s+-e\s+[^\n]*\bsocket\b/i, severity: "high", title: "Perl reverse shell", explain: "A one-line Perl script that opens a network socket, almost always to attach a shell.", attack: "T1059" },
  { bin: "php", re: /\bphp\s+-r\s+[^\n]*\bfsockopen\b/i, severity: "high", title: "PHP reverse shell", explain: "php -r with fsockopen connects out and usually hands the socket to a shell.", attack: "T1059" },
  { bin: "socat", re: /\bsocat\b[^\n]*\bexec:/i, severity: "high", title: "socat executes a program over the network", explain: "socat ... exec:/bin/bash forwards a shell over a network connection, often with a full TTY.", attack: "T1059.004" },
  // Download and execute
  { bin: "curl/wget", re: /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/, severity: "high", title: "Download piped straight into a shell", explain: "curl … | sh runs whatever the server returns without saving it. Typical of droppers, botnets and cryptominers.", attack: "T1105" },
  { bin: "base64", re: /\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba|z|da)?sh\b|\becho\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+(?:-d|--decode)/, severity: "high", title: "Base64-decoded payload", explain: "Encoded text is decoded on the host and often piped to a shell, hiding the real command from simple logging.", attack: "T1140" },
  { bin: "curl/wget", re: /\b(?:curl|wget)\b[^\n]*(?:\s-[oO]\s*|>\s*)\/(?:tmp|dev\/shm|var\/tmp)\/\S+/, severity: "medium", title: "File downloaded into a temp folder", explain: "Writing a download to /tmp, /var/tmp or /dev/shm is how most Linux malware stages its binary.", attack: "T1105" },
  { bin: "chmod", re: /\bchmod\s+(?:[0-7]*[1357][0-7]*|[ugoa]*\+x)\s+\/(?:tmp|dev\/shm|var\/tmp)\/\S+/, severity: "medium", title: "Temp file made executable", explain: "Making a file in a world-writable temp folder executable usually comes right before running a dropped payload.", attack: "T1222.002" },
  // Persistence
  { bin: "ssh", re: /authorized_keys\b/, severity: "high", title: "SSH authorized_keys modified", explain: "Adding a key to authorized_keys gives password-less SSH access that survives password resets.", attack: "T1098.004" },
  { bin: "cron", re: /\bcrontab\b|\/etc\/cron(?:tab|\.d|\.(?:hourly|daily|weekly|monthly))|\/var\/spool\/cron/, severity: "medium", title: "Cron job created or edited", explain: "Cron runs commands on a schedule. A new entry that downloads or runs something from a temp folder is persistence.", attack: "T1053.003" },
  { bin: "systemd", re: /\bsystemctl\s+(?:--user\s+)?(?:enable|daemon-reload)\b|\/(?:etc\/systemd\/system|\.config\/systemd\/user)\/\S+\.(?:service|timer)/, severity: "medium", title: "systemd service or timer installed", explain: "A new enabled systemd unit restarts the attacker's program on every boot.", attack: "T1543.002" },
  { bin: "shell rc", re: />>?\s*~?\S*\/?\.(?:bashrc|bash_profile|profile|zshrc|bash_login)\b|\/etc\/profile(?:\.d\/)?/, severity: "medium", title: "Shell start-up file modified", explain: "Lines appended to .bashrc, .profile or /etc/profile run every time a user opens a shell.", attack: "T1546.004" },
  { bin: "loader", re: /\/etc\/ld\.so\.preload|\bLD_PRELOAD=/, severity: "high", title: "Library preloading (LD_PRELOAD)", explain: "A preloaded shared library is injected into every process: a common rootkit and credential-stealing trick.", attack: "T1574.006" },
  { bin: "init", re: /\/etc\/rc\.local\b|\/etc\/init\.d\/\S+/, severity: "medium", title: "Init script modified", explain: "rc.local and init.d scripts run at boot as root.", attack: "T1037.004" },
  // Privilege escalation and credentials
  { bin: "chmod", re: /\bchmod\s+(?:[ugoa]*\+s|[2467][0-7]{3})\b/, severity: "high", title: "setuid/setgid bit set", explain: "A setuid binary runs as its owner (often root) for any user: a classic way to keep root access.", attack: "T1548.001" },
  { bin: "sudo", re: /\/etc\/sudoers|\bNOPASSWD\b/, severity: "high", title: "sudo rules changed", explain: "Editing sudoers (especially adding NOPASSWD) gives an account root without a password.", attack: "T1548.003" },
  { bin: "credentials", re: /\/etc\/shadow\b|\bunshadow\b/, severity: "high", title: "Password hashes accessed", explain: "/etc/shadow holds the password hashes. Reading or copying it is credential theft.", attack: "T1003.008" },
  { bin: "accounts", re: /\b(?:useradd|adduser)\b|\busermod\s+[^\n]*-a?G\s*(?:sudo|wheel|root|adm)\b/, severity: "medium", title: "Account created or added to an admin group", explain: "A new local account or a new member of sudo/wheel is a common way to keep access.", attack: "T1136.001" },
  // Defence evasion
  { bin: "history", re: /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=\/dev\/null|\bHISTSIZE=0\b|\bset\s+\+o\s+history\b|\bln\s+-sf?\s+\/dev\/null\s+\S*\.bash_history/, severity: "high", title: "Shell history disabled or cleared", explain: "Stopping or wiping shell history hides what the attacker typed.", attack: "T1070.003" },
  { bin: "logs", re: /\b(?:rm|shred|truncate)\b[^\n]*\/var\/log\/|(?<![>&\d])[>]\s*\/var\/log\/\S+|\bcat\s+\/dev\/null\s*>\s*\/var\/log\/\S+|\bjournalctl\s+[^\n]*--vacuum/, severity: "high", title: "System logs deleted or truncated", explain: "Clearing files under /var/log removes evidence of the intrusion.", attack: "T1070.002" },
  { bin: "defences", re: /\bsetenforce\s+0\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:auditd|firewalld|apparmor|falcon-sensor|sysmon)\b|\bufw\s+disable\b|\biptables\s+-F\b|\bservice\s+auditd\s+stop\b/, severity: "high", title: "Security controls disabled", explain: "Turning off SELinux, auditd, the firewall or an EDR sensor blinds defenders before the main attack.", attack: "T1562.001" },
  { bin: "chattr", re: /\bchattr\s+[+-]i\b/, severity: "medium", title: "Immutable flag changed", explain: "chattr +i stops a file being deleted or edited, even by root, until the flag is removed. Malware uses it to protect its persistence.", attack: "T1222.002" },
  { bin: "touch", re: /\btouch\s+-[a-z]*[rtd]\b/, severity: "medium", title: "File timestamps forged", explain: "touch -r / -t / -d changes a file's modification time so it blends in with system files (timestomping).", attack: "T1070.006" },
  // Impact and other
  { bin: "miner", re: /\bxmrig\b|stratum\+(?:tcp|ssl):\/\/|\bminerd\b|--donate-level\b|\bcpuminer\b/i, severity: "high", title: "Cryptocurrency miner", explain: "Mining software or a mining-pool URL: the server's CPU is being used to mine for someone else.", attack: "T1496" },
  { bin: "destruction", re: /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:--no-preserve-root\s+)?\/(?:\s|\*|$)|\bdd\s+if=\/dev\/(?:zero|urandom)\s+of=\/dev\/(?:sd|nvme|xvd|vd)/, severity: "high", title: "Destructive wipe", explain: "Deleting the root filesystem or overwriting a whole disk destroys the system.", attack: "T1485" },
  { bin: "ssh", re: /\bssh\b[^\n]*\s-[a-zA-Z]*[RDL]\s*\d/, severity: "medium", title: "SSH port forwarding or tunnel", explain: "ssh -R/-L/-D tunnels traffic through an SSH connection, a common way to reach internal systems or hide C2.", attack: "T1572" },
  { bin: "shell", re: /\b(?:awk|gawk)\b[^\n]*\/inet\/tcp\//, severity: "high", title: "awk reverse shell", explain: "GNU awk's /inet/tcp special file opens a network connection; combined with a command loop it is a reverse shell.", attack: "T1059.004" },
  { bin: "openssl", re: /\bopenssl\s+s_client\b[^\n]*\|\s*(?:\/bin\/)?(?:ba|z)?sh\b/, severity: "high", title: "Encrypted reverse shell over openssl", explain: "openssl s_client piped into a shell gives a TLS-encrypted reverse shell that network sensors cannot read.", attack: "T1573.002" },
  { bin: "telnet", re: /\btelnet\b[^\n]*\|\s*(?:\/bin\/)?(?:ba|z)?sh\b/, severity: "high", title: "telnet reverse shell", explain: "Two telnet connections chained through a shell: an old reverse-shell trick for hosts without nc.", attack: "T1059.004" },
  { bin: "xxd", re: /\b(?:xxd\s+-r|printf\s+['"]?(?:\\x[0-9a-f]{2}){4,})[^\n]*\|\s*(?:ba|z|da)?sh\b/i, severity: "high", title: "Hex-decoded payload run by a shell", explain: "The command is hidden as hex and decoded straight into a shell.", attack: "T1140" },
  { bin: "nohup", re: /\bnohup\b[^\n]*&\s*$|\bsetsid\b[^\n]*&\s*$|\bdisown\b/, severity: "low", title: "Process detached from the session", explain: "nohup / setsid / disown keep a program running after the attacker logs out. Normal for admins, but common with dropped payloads.", attack: "T1059.004" },
  { bin: "at", re: /\bat\s+(?:now|midnight|noon|\d)|\|\s*at\s+\S/, severity: "medium", title: "Job scheduled with at", explain: "at runs a command once at a later time, a lesser-watched alternative to cron.", attack: "T1053.002" },
  { bin: "kernel", re: /\b(?:insmod|modprobe)\s+\S+/, severity: "medium", title: "Kernel module loaded", explain: "Loading a kernel module from an unusual path is how Linux rootkits hide processes and files.", attack: "T1547.006" },
  { bin: "container", re: /\bdocker\s+run\b[^\n]*(?:--privileged|-v\s+\/:\/|--pid[= ]host|--net[= ]host)|\bnsenter\b[^\n]*-t\s*1\b/, severity: "high", title: "Container escape to the host", explain: "A privileged container, the host's / mounted inside, or nsenter into PID 1 gives full control of the host.", attack: "T1611" },
  { bin: "exfil", re: /\bcurl\b[^\n]*(?:-T\s|--upload-file\b|-F\s*['"]?\w+=@|--data-binary\s+@|-d\s*@)|\b(?:scp|rsync)\b[^\n]*\s[\w.-]+@[\w.-]+:/, severity: "medium", title: "File sent to a remote host", explain: "Uploading a file with curl, scp or rsync. Check what was sent and where: this is how data is exfiltrated.", attack: "T1048" },
  { bin: "archive", re: /\b(?:tar\s+-?[a-z]*c[a-z]*|zip\s+-r)\b[^\n]*(?:\/etc\b|\/home\b|\/root\b|\.ssh|\/var\/www)/, severity: "medium", title: "Sensitive folders archived", explain: "Packing /etc, home folders, SSH keys or the web root into one archive often comes right before exfiltration.", attack: "T1560.001" },
  { bin: "discovery", re: /\bfind\s+\/\s[^\n]*-perm\s+[-/]?(?:u=s|4000|2000)/, severity: "medium", title: "Search for setuid binaries", explain: "Looking for setuid files is the first step of most Linux privilege-escalation checklists.", attack: "T1083" },
  { bin: "credentials", re: /\b(?:cat|less|more|cp|tar|grep)\b[^\n]*(?:\.ssh\/id_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws\/credentials|\.bash_history|\.kube\/config|\.docker\/config\.json)/, severity: "high", title: "Private keys or stored credentials read", explain: "SSH private keys, cloud credentials and shell history let an attacker move to other systems.", attack: "T1552.004" },
  { bin: "kill", re: /\b(?:pkill|killall)\s+(?:-9\s+)?(?:-f\s+)?\S*(?:xmrig|kinsing|kdevtmpfsi|minerd|watchdog)|\bkill\s+-9\s+\$\(/i, severity: "medium", title: "Competing processes killed", explain: "Cryptomining malware routinely kills rival miners and monitoring agents before starting its own.", attack: "T1489" },
  { bin: "discovery", re: /\b(?:uname\s+-a|cat\s+\/etc\/(?:passwd|issue|os-release)|whoami|\bid\b(?!\w)|ifconfig|ip\s+a(?:ddr)?\b|netstat\s+-|ss\s+-[a-z]*t|ps\s+aux|getent\s+passwd|lsb_release)/, severity: "low", title: "System discovery", explain: "Commands that list the system, users or network. Normal for admins, but early in an intrusion they show an attacker getting their bearings.", attack: "T1082" },
];

const TMP_EXEC = /(?:^|[\s;|&])(?:\.\/|sh\s+|bash\s+)?(\/(?:tmp|dev\/shm|var\/tmp)\/[^\s;|&'"]+)/g;

// One-line descriptions of common commands, used to explain each part of a pipeline.
export const COMMANDS = {
  bash: "Bash shell: runs a script or, with -c, the given command string.", sh: "POSIX shell: runs a script or, with -c, the given command string.", zsh: "Z shell.", dash: "Debian's minimal POSIX shell.",
  curl: "Transfers data to or from a URL (download, upload, API calls).", wget: "Downloads files from the web.", nc: "netcat: reads and writes raw TCP/UDP connections.", ncat: "Nmap's netcat: raw TCP/UDP connections, optionally with TLS.", netcat: "Reads and writes raw TCP/UDP connections.", socat: "Relays data between two endpoints (sockets, files, programs).",
  python: "Python interpreter.", python3: "Python 3 interpreter.", perl: "Perl interpreter.", php: "PHP interpreter.", ruby: "Ruby interpreter.", node: "Node.js JavaScript runtime.",
  base64: "Encodes or (with -d) decodes Base64 text.", xxd: "Hex dump; with -r turns hex back into bytes.", openssl: "TLS / crypto toolkit; s_client opens a TLS connection.", echo: "Prints its arguments.", printf: "Prints formatted text, including \\x escapes.", cat: "Prints or joins files.",
  chmod: "Changes file permissions (e.g. +x makes a file executable).", chown: "Changes file owner.", chattr: "Changes file attributes such as immutable (+i).", touch: "Creates a file or changes its timestamps.", rm: "Deletes files.", cp: "Copies files.", mv: "Moves or renames files.", mkdir: "Creates folders.", mkfifo: "Creates a named pipe.", ln: "Creates links between files.", dd: "Copies raw bytes between files or devices.", shred: "Overwrites a file to make recovery hard.", truncate: "Shrinks or empties a file.",
  crontab: "Lists or edits a user's scheduled cron jobs.", at: "Schedules a command to run once later.", systemctl: "Controls systemd services (start, enable, stop).", service: "Starts or stops a service (SysV wrapper).", nohup: "Runs a command that keeps going after logout.", setsid: "Runs a command in a new session, detached from the terminal.",
  useradd: "Creates a local user account.", adduser: "Creates a local user account.", usermod: "Changes an account, e.g. adds it to groups.", passwd: "Changes a password.", sudo: "Runs a command as another user (root by default).", su: "Switches user.", visudo: "Edits the sudoers file.",
  ssh: "Secure shell client; can also forward ports (-L/-R/-D).", scp: "Copies files over SSH.", rsync: "Synchronises files, locally or over SSH.", "ssh-keygen": "Creates SSH key pairs.",
  uname: "Prints kernel and OS details.", whoami: "Prints the current user name.", id: "Prints the current user and group IDs.", hostname: "Prints the host name.", ifconfig: "Shows network interfaces.", ip: "Shows or changes network settings.", netstat: "Lists network connections and listening ports.", ss: "Lists sockets (modern netstat).", ps: "Lists processes.", find: "Searches the filesystem.", grep: "Searches text for a pattern.", awk: "Text-processing language.", sed: "Stream editor for text.", tar: "Packs or unpacks archives.", zip: "Creates zip archives.", unzip: "Extracts zip archives.",
  history: "Shows or clears shell history.", unset: "Removes a shell variable.", export: "Sets an environment variable for child processes.", kill: "Sends a signal to a process.", pkill: "Kills processes by name.", killall: "Kills processes by name.", iptables: "Configures the Linux firewall.", ufw: "Uncomplicated Firewall front end.", setenforce: "Switches SELinux enforcing on or off.", journalctl: "Reads or trims the systemd journal.",
  insmod: "Loads a kernel module from a file.", modprobe: "Loads a kernel module by name.", docker: "Runs and manages containers.", nsenter: "Runs a program in another process's namespaces.", telnet: "Plain-text remote terminal / TCP client.", eval: "Runs its argument as shell code.", exec: "Replaces the shell with the given command.", source: "Runs a script in the current shell.", tee: "Copies input to a file and to output.", head: "Prints the first lines.", tail: "Prints the last lines.", sleep: "Waits.", env: "Runs a command with a changed environment.",
};

/** Split a command line into pipeline / list parts on | || && ; & outside quotes and $( ). */
export function splitSegments(line) {
  const out = [];
  let cur = "";
  let op = "";
  let q = null;
  let depth = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    const n = line[i + 1];
    if (q) {
      if (c === "\\" && q === '"') { cur += c + (n ?? ""); i++; continue; }
      if (c === q) q = null;
      cur += c;
      continue;
    }
    if (c === "\\") { cur += c + (n ?? ""); i++; continue; }
    if (c === "'" || c === '"' || c === "`") { q = c; cur += c; continue; }
    if (c === "$" && n === "(") { depth++; cur += "$("; i++; continue; }
    if (c === "(" && depth) { depth++; cur += c; continue; }
    if (c === ")" && depth) { depth--; cur += c; continue; }
    if (depth) { cur += c; continue; }
    let sep = null;
    if ((c === "|" || c === "&") && n === c) sep = c + c;
    else if (c === "|" && line[i - 1] !== ">") sep = "|";
    else if (c === ";") sep = ";";
    else if (c === "&" && line[i - 1] !== ">" && n !== ">" && !/\d/.test(n ?? "")) sep = "&";
    if (!sep) { cur += c; continue; }
    if (cur.trim()) out.push({ op, text: cur.trim() });
    op = sep;
    cur = "";
    i += sep.length - 1;
  }
  if (cur.trim()) out.push({ op, text: cur.trim() });
  return out;
}

const PREFIX = /^(?:(?:[A-Za-z_]\w*=(?:'[^']*'|"[^"]*"|\S*)|sudo(?:\s+-[a-zA-Z]+(?:\s+\w+)?)*|nohup|exec|env|time|nice|setsid|command)\s+)+/;

/** Explain one pipeline / list part: which program runs and what it is. */
export function explainSegment(seg) {
  const sudo = /^(?:\S+=\S*\s+)*sudo\b/.test(seg.text);
  const rest = seg.text.replace(/^[({]\s*/, "").replace(PREFIX, "");
  const word = (rest.match(/^[^\s;|&<>()]+/) || [""])[0].replace(/^['"]|['"]$/g, "");
  const name = word.split("/").pop().replace(/^(python|perl|php|ruby)[\d.]*$/, (m, p) => (p === "python" && m.startsWith("python3") ? "python3" : p));
  const explain = COMMANDS[name] ?? (word.startsWith("/tmp/") || word.startsWith("/dev/shm/") || word.startsWith("/var/tmp/") || word.startsWith("./") ? "Runs a file directly (check what it is and where it came from)." : "");
  const via = { "|": "output piped into", "&&": "then, if it worked,", "||": "then, if it failed,", ";": "then", "&": "in the background, then" }[seg.op] ?? "";
  return { ...seg, command: name || word, explain, sudo, via };
}

function hexToText(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

function quoteArg(a) {
  return /^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`;
}

/** Turn auditd EXECVE / PROCTITLE records into command lines: [{ command, id, time, source }]. Hex-encoded arguments are decoded. */
export function parseAuditd(text) {
  const records = new Map();
  for (const line of String(text).split(/\r?\n/)) {
    const t = line.match(/\btype=(EXECVE|PROCTITLE)\b/);
    if (!t) continue;
    // Raw logs carry msg=audit(epoch.ms:serial); ausearch -i prints a local date instead of the epoch.
    const idm = line.match(/msg=audit\(([^)]*?):(\d+)\)/);
    const id = idm ? idm[2] : `line${records.size}`;
    const ep = idm?.[1].match(/^(\d+)(?:\.(\d+))?$/);
    const time = ep ? new Date(Number(ep[1]) * 1000 + Number((ep[2] ?? "0").padEnd(3, "0").slice(0, 3))).toISOString() : (idm?.[1] ?? "");
    const r = records.get(id) ?? { id, time, execve: null, proctitle: null };
    if (t[1] === "EXECVE") {
      const args = [];
      for (const m of line.matchAll(/\ba(\d+)(?:\[(\d+)\])?=("(?:[^"\\]|\\.)*"|\S+)/g)) {
        let v = m[3];
        v = v.startsWith('"') ? v.slice(1, -1) : /^(?:[0-9A-F]{2})+$/.test(v) ? hexToText(v) : v;
        const k = Number(m[1]);
        args[k] = (args[k] ?? "") + v;
      }
      r.execve = args.filter((a) => a !== undefined).map(quoteArg).join(" ");
    } else {
      const m = line.match(/\bproctitle=("(?:[^"\\]|\\.)*"|\S+)/);
      if (m) r.proctitle = m[1].startsWith('"') ? m[1].slice(1, -1) : /^(?:[0-9A-Fa-f]{2})+$/.test(m[1]) ? hexToText(m[1]).split("\0").filter(Boolean).map(quoteArg).join(" ") : m[1];
    }
    records.set(id, r);
  }
  return [...records.values()].map((r) => ({ command: r.execve ?? r.proctitle ?? "", id: r.id, time: r.time, source: r.execve ? "auditd EXECVE" : "auditd PROCTITLE" })).filter((r) => r.command);
}

const B64_PIPE = /(?:echo|printf)\s+(?:-[a-z]+\s+)?['"]?([A-Za-z0-9+/]{16,}={0,2})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b|base64\s+(?:-d|--decode|-D)\s*<<<\s*['"]?([A-Za-z0-9+/]{16,}={0,2})/g;

/** Decode Base64 text to UTF-8 if it looks like readable text, else null. */
export function decodeBase64Text(b64) {
  try {
    const bin = atob(b64);
    const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const printable = [...text].filter((ch) => ch >= " " || ch === "\n" || ch === "\t" || ch === "\r").length;
    return printable / Math.max(1, text.length) > 0.9 ? text : null;
  } catch {
    return null;
  }
}

/** Explain one command line. Returns { line, parts, findings, decoded }. */
export function explainLinuxLine(raw, depth = 0) {
  const line = String(raw).trim();
  const findings = [];
  const seen = new Set();
  for (const rule of RULES) {
    if (rule.fallback && findings.some((f) => f.binary === rule.bin)) continue;
    const m = line.match(rule.re);
    if (!m) continue;
    if (seen.has(rule.title)) continue;
    seen.add(rule.title);
    findings.push({ severity: rule.severity, binary: rule.bin, match: m[0].trim(), title: rule.title, explanation: rule.explain, attack: rule.attack ?? null });
  }
  for (const m of line.matchAll(TMP_EXEC)) {
    if (findings.some((f) => f.match.includes(m[1]))) continue;
    findings.push({ severity: "low", binary: "path", match: m[1], title: "Temp folder path", explanation: "/tmp, /var/tmp and /dev/shm are writable by every user, so attackers stage and run files there.", attack: null });
  }
  const iocs = extractIocs(line);
  for (const url of iocs.url) findings.push({ severity: "medium", binary: "network", match: url, title: "URL in command line", explanation: "Check the host's reputation and whether the file it serves is still live.", attack: null });
  for (const ip of iocs.ipv4) if (!iocs.url.some((u) => u.includes(ip))) findings.push({ severity: "low", binary: "network", match: ip, title: "IP address in command line", explanation: "A raw IP address, often a C2 server or a reverse-shell listener. Check it against threat intel.", attack: null });

  const decoded = [];
  if (depth < 2) {
    for (const m of line.matchAll(B64_PIPE)) {
      const b64 = m[1] ?? m[2];
      const text = decodeBase64Text(b64);
      if (!text) continue;
      const inner = explainLinux(text, depth + 1);
      decoded.push({ encoded: b64, text, lines: inner.lines });
      for (const f of inner.findings) findings.push({ ...f, title: `${f.title} (inside Base64)` });
    }
  }
  return { line, parts: splitSegments(line).map(explainSegment), findings, decoded };
}

/** Explain every non-empty line (comments starting with # are skipped). auditd EXECVE / PROCTITLE records are rebuilt into commands first. */
export function explainLinux(text, depth = 0) {
  const src = String(text);
  const audit = /\btype=(?:EXECVE|PROCTITLE)\b/.test(src) ? parseAuditd(src) : [];
  const plain = src
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !/\btype=[A-Z_]+\s+msg=audit\(/.test(l));
  const lines = [
    ...audit.map((a) => ({ ...explainLinuxLine(a.command, depth), source: a.source, time: a.time, auditId: a.id })),
    ...plain.map((l) => ({ ...explainLinuxLine(l, depth), source: "command", time: "" })),
  ];
  const findings = lines.flatMap((l) => l.findings);
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return { lines, findings, counts };
}
