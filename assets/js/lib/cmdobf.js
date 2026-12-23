// cmd.exe de-obfuscator: carets, set-variable substitution, substring/replace expansion, call double-expansion,
// quote splitting and separator tricks. Pure logic, no DOM.

// Typical values on a modern Windows install, used when a script relies on them (e.g. %ComSpec:~-16,1%).
export const DEFAULT_ENV = {
  comspec: "C:\\WINDOWS\\system32\\cmd.exe",
  systemroot: "C:\\WINDOWS",
  windir: "C:\\WINDOWS",
  systemdrive: "C:",
  programdata: "C:\\ProgramData",
  programfiles: "C:\\Program Files",
  public: "C:\\Users\\Public",
  allusersprofile: "C:\\ProgramData",
  commonprogramfiles: "C:\\Program Files\\Common Files",
  pathext: ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
  os: "Windows_NT",
  processor_architecture: "AMD64",
};

/** cmd.exe escape handling: a caret outside double quotes escapes (and is removed before) the next character.
 *  With ignoreQuotes, carets inside quotes go too: what happens when the quoted string is handed to a nested cmd /c. */
export function stripCarets(line, { ignoreQuotes = false, protect = null } = {}) {
  let out = "";
  let inQuote = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '"' && !ignoreQuotes) inQuote = !inQuote;
    if (c === "^" && !inQuote) {
      if (i + 1 < line.length) {
        const next = line[++i];
        out += protect?.[next] ?? next;
      }
      continue;
    }
    out += c;
  }
  return out;
}

/** %name:~start,len% substring semantics (negative start counts from the end, negative len drops chars from the end). */
export function substring(value, start, len) {
  const n = value.length;
  const s = start < 0 ? Math.max(0, n + start) : Math.min(start, n);
  if (len === undefined) return value.slice(s);
  const end = len < 0 ? n + len : s + len;
  return end <= s ? "" : value.slice(s, end);
}

const VAR_RE = /([%!])([A-Za-z_][\w#$@.-]*)(?::(?:~\s*(-?\d+)\s*(?:,\s*(-?\d+))?|([^=%!]*)=([^%!]*)))?\1/g;

const VAR_AT = new RegExp(VAR_RE.source, "y");

/** One left-to-right percent-expansion pass, like cmd's parser. With collapse, %% first becomes % (what call's re-parse relies on). */
function expand(text, vars, used, stats, collapse = false) {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (collapse && c === "%" && text[i + 1] === "%") {
      out += "%";
      stats.collapsed++;
      i += 2;
      continue;
    }
    if (c === "%" || c === "!") {
      VAR_AT.lastIndex = i;
      const m = VAR_AT.exec(text);
      if (m) {
        out += expandOne(m, vars, used, stats);
        i += m[0].length;
        continue;
      }
    }
    out += c;
    i++;
  }
  return out;
}

function expandOne([whole, sigil, name, start, len, find, repl], vars, used, stats) {
  {
    const key = name.toLowerCase();
    if (!(key in vars)) return whole;
    used.add(key);
    if (sigil === "!") stats.delayed++;
    const v = vars[key];
    if (start !== undefined) {
      stats.substring++;
      return substring(v, Number(start), len === undefined ? undefined : Number(len));
    }
    if (find !== undefined) {
      stats.replace++;
      if (!find) return v;
      if (find.startsWith("*")) {
        const i = v.toLowerCase().indexOf(find.slice(1).toLowerCase());
        return i < 0 ? v : repl + v.slice(i + find.length - 1);
      }
      return v.split(new RegExp(find.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi")).join(repl);
    }
    return v;
  }
}

// Caret-escaped & | < > are literal text (e.g. inside a set value). They are swapped for private-use placeholders
// while parsing so they do not end a set statement, then restored.
const PROTECT = { "&": "\uE001", "|": "\uE002", "<": "\uE003", ">": "\uE004" };
const restore = (s) => s.replace(/[\uE001-\uE004]/g, (ch) => Object.keys(PROTECT).find((k) => PROTECT[k] === ch));

const SET_RE = /\bset\s+(?!\/[ap]\b)"?([A-Za-z_][\w#$@.-]*)=([^"\r\n&|]*)"?/gi;
const SET_STMT_RE = /\bset\s+(?!\/[ap]\b)"?[A-Za-z_][\w#$@.-]*=[^"\r\n&|]*"?\s*(?:&&|&)\s*/gi;

/** The final command with plain `set name=value &&` statements removed (they only build the payload). */
export function dropSetStatements(text) {
  return text
    .split("\n")
    .map((l) => l.replace(SET_STMT_RE, "").replace(/\bcall\s+(?=\S)/gi, (m, off, s) => (/^\s*$|[&("]\s*$/.test(s.slice(0, off)) ? "" : m)))
    .filter((l) => !/^\s*set\s+(?!\/[ap]\b)"?[A-Za-z_][\w#$@.-]*=[^&|]*$/i.test(l))
    .join("\n")
    .trim();
}

/** De-obfuscate a cmd/batch command or script. Returns { output, command, steps, variables, findings }. */
export function deobfuscateCmd(input) {
  const steps = [];
  const findings = [];
  const original = String(input);
  let text = original.replace(/\^\r?\n/g, ""); // caret at end of line continues the command on the next line
  if (text !== original) steps.push({ name: "Joined continued lines", detail: "^ at end of line" });

  const lines = text.split(/\r?\n/);
  // A quoted string passed to a nested cmd /c is parsed again, so its carets are escapes too.
  const nested = /\bcmd(?:\.exe)?\b[^\n]*\/[ck]\b/i.test(stripCarets(text));
  const stripped = lines.map((l) => stripCarets(l, { ignoreQuotes: nested, protect: PROTECT }));
  const carets = lines.join("").length - stripped.join("").length;
  text = stripped.join("\n");
  if (carets) steps.push({ name: "Removed caret escapes", detail: `${carets} ^ character${carets === 1 ? "" : "s"}` });

  const vars = { ...DEFAULT_ENV };
  const defined = new Map();
  const used = new Set();
  const stats = { substring: 0, replace: 0, delayed: 0, collapsed: 0 };
  let redefined = false;
  for (let pass = 0; pass < 8; pass++) {
    for (const m of text.matchAll(SET_RE)) {
      const key = m[1].toLowerCase();
      if (defined.has(key) && defined.get(key).value !== m[2] && pass === 0) redefined = true;
      vars[key] = m[2];
      defined.set(key, { name: m[1], value: m[2] });
    }
    const next = text
      .split("\n")
      .map((l) => expand(l, vars, used, stats, pass === 0 && /\bcall\b/i.test(l)))
      .join("\n");
    if (next === text) break;
    text = next;
  }
  if (stats.collapsed) steps.push({ name: "Applied call double expansion", detail: "%%var%% → %var%, then expanded again" });
  if (defined.size) steps.push({ name: "Resolved set variables", detail: [...defined.values()].map((v) => v.name).join(", ") });
  const envUsed = [...used].filter((k) => !defined.has(k));
  if (envUsed.length) steps.push({ name: "Expanded environment variables", detail: envUsed.join(", ") + " (typical default values)" });

  const before = text;
  for (let i = 0; i < 4; i++) text = text.replace(/(\w)""(\w)/g, "$1$2").replace(/(\w)"([\w.]{1,12})"(?=[\w.])/g, "$1$2");
  if (text !== before) steps.push({ name: "Removed quote splitting", detail: 'e.g. p""ower"sh"ell → powershell' });

  const collapsed = text.replace(/[ \t]{2,}/g, " ").replace(/(\bcmd(?:\.exe)?)\s*[,;=]+\s*/gi, "$1 ").replace(/(\bcmd(?:\.exe)?\s+\/[a-z])\s*[,;=]+\s*/gi, "$1 ");
  if (collapsed !== text) steps.push({ name: "Normalised separators", detail: "extra spaces and , ; = delimiters" });
  text = collapsed.trim();

  // Findings: which obfuscation techniques were present.
  const add = (severity, title, detail, attack = "T1027") => findings.push({ severity, title, detail, attack });
  if (carets >= 3) add("medium", `Caret obfuscation (${carets} ^)`, "Carets break up keywords so simple string matching (e.g. for \"powershell\") misses them.", "T1027.010");
  if (stats.substring) add("high", `${stats.substring} variable substring expansion${stats.substring === 1 ? "" : "s"}`, "%var:~start,len% picks characters out of a variable to spell the real command. Rarely used by legitimate scripts.", "T1027.010");
  if (stats.replace) add("medium", `${stats.replace} variable find/replace expansion${stats.replace === 1 ? "" : "s"}`, "%var:old=new% rewrites a string at run time to hide keywords.", "T1027.010");
  if (envUsed.some((k) => k in DEFAULT_ENV) && stats.substring) add("high", "Characters taken from built-in environment variables", `Uses ${envUsed.join(", ")}: a classic trick to spell commands without writing them. The result assumes default Windows values.`, "T1027.010");
  if (stats.delayed || /\/v(?::on)?\b/i.test(original)) add("medium", "Delayed expansion (!var! or cmd /V)", "Lets variables set on the same line be used immediately: needed for one-line obfuscated payloads.", "T1059.003");
  if (/\bcall\b/i.test(original) && /%%/.test(original)) add("medium", "call double expansion", "call re-parses the line, so variables can be built from other variables.", "T1059.003");
  if (/\bfor\s+\/f\b/i.test(original)) add("medium", "FOR /F loop", "for /f can run a command and feed its output back as a new command, or index characters out of a string.", "T1059.003");
  if (before !== text && /(\w)"+(\w)/.test(before)) add("medium", "Quote splitting", "Empty or paired quotes inside words (p\"ow\"ershell) are ignored by cmd.exe but break detection rules.", "T1027.010");
  if (defined.size >= 3) add("medium", `${defined.size} variables used to assemble the command`, "Building the command from many small set statements hides it from command-line logging.", "T1027.010");
  if (redefined) add("info", "A variable is set more than once", "The de-obfuscator uses the last value for every reference, so check the order by hand.");
  if (/\bcmd(?:\.exe)?\s*[,;=]/i.test(original)) add("low", "Odd separators after cmd", "cmd accepts , ; and = as spaces; scripts use them to dodge rules that look for \"cmd /c\".", "T1027.010");
  if (/%[A-Za-z_][\w#$@.-]*%|![A-Za-z_][\w#$@.-]*!/.test(text)) add("info", "Some variables could not be resolved", "They are defined elsewhere (another script, the user's environment or set /p input) and were left as they are.");

  const variables = [...defined.values()].map((v) => ({ name: v.name, value: restore(v.value), source: "set" }));
  for (const k of envUsed) variables.push({ name: k, value: vars[k], source: "environment default" });
  const output = restore(text);
  return { output, command: restore(dropSetStatements(text)), steps, variables, findings, changed: output !== original.trim() };
}
