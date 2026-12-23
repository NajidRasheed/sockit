// Decode obfuscated PowerShell: -EncodedCommand, nested FromBase64String, gzip/deflate stages.

import { extractIocs } from "./ioc.js";

export function base64ToBytes(b64) {
  const clean = String(b64).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length < 4) throw new Error("not valid Base64");
  const padded = clean + "===".slice((clean.length + 3) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** Decode bytes as UTF-16LE when they look like it (PowerShell -enc), otherwise UTF-8. */
export function bytesToText(bytes) {
  let zeros = 0;
  for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) zeros++;
  const utf16 = bytes.length >= 2 && zeros >= (bytes.length / 2) * 0.6;
  return { text: new TextDecoder(utf16 ? "utf-16le" : "utf-8").decode(bytes), encoding: utf16 ? "UTF-16LE" : "UTF-8" };
}

// -e, -ec, -en, -enc ... -encodedcommand, with - or / and any casing.
const ENC_ARG = /(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+["']?([A-Za-z0-9+/=]{8,})/i;
const FROM_B64 = /FromBase64String\(\s*["']([A-Za-z0-9+/=\s]{8,})["']\s*\)/i;

async function inflate(bytes, format) {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/**
 * Peel encoding layers off a PowerShell command line or Base64 blob.
 * Returns { layers: [{ label, text }], final, flags, iocs }.
 */
export async function decodePowerShell(input, maxDepth = 5) {
  const layers = [];
  let current = String(input).trim();
  const encMatch = current.match(ENC_ARG);
  const fromMatch = encMatch ? null : current.match(FROM_B64);
  let blob = encMatch?.[1] ?? fromMatch?.[1] ?? (/^[A-Za-z0-9+/=\s_-]{16,}$/.test(current) ? current : null);

  if (!blob) {
    layers.push({ label: "Input (no Base64 payload found)", text: current });
  }
  for (let depth = 0; blob && depth < maxDepth; depth++) {
    let bytes;
    try {
      bytes = base64ToBytes(blob);
    } catch {
      layers.push({ label: "Input (not valid Base64)", text: current });
      break;
    }
    let format = bytes[0] === 0x1f && bytes[1] === 0x8b ? "gzip" : /DeflateStream/i.test(current) ? "deflate-raw" : null;
    let decoded;
    if (format) {
      try {
        decoded = bytesToText(await inflate(bytes, format));
      } catch {
        format = null;
      }
    }
    decoded ??= bytesToText(bytes);
    const steps = ["Base64", format === "gzip" ? "gzip" : format ? "deflate" : null, decoded.encoding].filter(Boolean);
    const label = (depth === 0 && encMatch ? "-EncodedCommand: " : "") + steps.join(" → ");
    layers.push({ label, text: decoded.text });
    current = decoded.text;
    const inner = current.match(FROM_B64) || current.match(ENC_ARG);
    blob = inner ? inner[1] : null;
  }  const final = layers[layers.length - 1].text;
  const everything = [input, ...layers.map((l) => l.text)].join("\n");
  const flags = findFlags(everything);
  if (encMatch) flags.unshift({ severity: "high", message: "Runs a Base64 -EncodedCommand (hides the real script)", attack: "T1059.001, T1027" });
  return { layers, final, flags, iocs: extractIocs(everything) };
}

const FLAGS = [
  [/\b(?:IEX|Invoke-Expression)\b|\|\s*iex\b/i, "high", "Executes a string as code (Invoke-Expression)", "T1059.001"],
  [/DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Net\.WebClient|Start-BitsTransfer|bitsadmin/i, "high", "Downloads content from the network", "T1105"],
  [/AmsiUtils|amsiInitFailed|AmsiScanBuffer/i, "high", "Tries to bypass AMSI (antimalware scanning)", "T1562.001"],
  [/Set-MpPreference\s+-Disable|Add-MpPreference\s+-ExclusionPath|DisableRealtimeMonitoring/i, "high", "Tampers with Microsoft Defender", "T1562.001"],
  [/VirtualAlloc|VirtualProtect|CreateThread|WriteProcessMemory|GetProcAddress|kernel32/i, "high", "Uses Win32 memory APIs (shellcode loader pattern)", "T1055"],
  [/Reflection\.Assembly\]::Load|\[System\.Reflection\.Assembly\]|Assembly\.Load\(/i, "high", "Loads a .NET assembly from memory", "T1620"],
  [/mimikatz|sekurlsa|Invoke-Mimikatz|lsass/i, "high", "Credential theft keywords", "T1003.001"],
  [/FromBase64String/i, "medium", "Decodes embedded Base64 at runtime", "T1140"],
  [/GzipStream|DeflateStream|IO\.Compression/i, "medium", "Decompresses an embedded payload", "T1140"],
  [/-w(?:indowstyle)?\s+h(?:idden)?\b|WindowStyle\s+Hidden/i, "medium", "Runs with a hidden window", "T1564.003"],
  [/-ep\s+bypass|-exec(?:utionpolicy)?\s+bypass|ExecutionPolicy\s+Bypass/i, "medium", "Bypasses the execution policy"],
  [/-nop\b|-noprofile\b/i, "low", "Skips the user profile (-NoProfile)"],
  [/-noni\b|-noninteractive\b/i, "low", "Non-interactive session"],
  [/New-Object\s+(?:System\.)?Net\.Sockets\.TCPClient|Net\.Sockets/i, "high", "Opens a raw TCP socket (possible reverse shell)", "T1095"],
  [/schtasks|Register-ScheduledTask|New-ScheduledTask/i, "medium", "Creates a scheduled task (persistence)", "T1053.005"],
  [/HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|CurrentVersion\\Run/i, "medium", "Writes a Run key (persistence)", "T1547.001"],
  [/\$env:(?:TEMP|APPDATA|PUBLIC)|\\AppData\\|\\Users\\Public\\/i, "low", "Uses a user-writable folder"],
  [/-join\s*\(|\[char\]\s*\d+|-replace|\.Replace\(|\[string\]::join/i, "low", "String building / character obfuscation", "T1027"],
];

export function findFlags(text) {
  return FLAGS.filter(([re]) => re.test(text)).map(([, severity, message, attack]) => (attack ? { severity, message, attack } : { severity, message }));
}
