// Parse a User-Agent string and point out scripted clients, scanners and very old browsers.

const TOOLS = [
  [/sqlmap/i, "sqlmap (SQL injection scanner)", "high"],
  [/nikto/i, "Nikto (web vulnerability scanner)", "high"],
  [/nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|acunetix|nessus|openvas|burp/i, "Security scanner", "high"],
  [/WindowsPowerShell\/[\d.]+|PowerShell\/[\d.]+/i, "PowerShell web request", "medium"],
  [/curl\/[\d.]+/i, "curl", "medium"],
  [/Wget\/[\d.]+/i, "Wget", "medium"],
  [/python-requests|python-urllib|aiohttp|httpx/i, "Python HTTP library", "medium"],
  [/Go-http-client/i, "Go HTTP client", "medium"],
  [/okhttp/i, "OkHttp (Java / Android)", "low"],
  [/Java\/[\d.]+|Apache-HttpClient/i, "Java HTTP client", "low"],
  [/libwww-perl|LWP::Simple/i, "Perl LWP", "medium"],
  [/node-fetch|axios|undici/i, "Node.js HTTP client", "low"],
  [/Microsoft Office|ms-office|Microsoft Outlook/i, "Microsoft Office component", "low"],
  [/BITS\/[\d.]+|Microsoft BITS/i, "Windows BITS transfer", "medium"],
  [/certutil|CryptoAPI/i, "Windows CryptoAPI (certutil)", "medium"],
];
const BOTS = /Googlebot|bingbot|Slurp|DuckDuckBot|Baiduspider|YandexBot|AhrefsBot|SemrushBot|facebookexternalhit|Twitterbot|LinkedInBot|Applebot|GPTBot|ClaudeBot|bot\b|crawler|spider/i;

function match(ua, re) {
  const m = ua.match(re);
  return m ? m[1] : null;
}

export function parseUserAgent(input) {
  const ua = String(input).trim();
  const flags = [];
  const add = (severity, message) => flags.push({ severity, message });

  let browser = "Unknown", version = "";
  const browsers = [
    ["Edge", /Edg(?:e|A|iOS)?\/([\d.]+)/],
    ["Opera", /(?:OPR|Opera)\/([\d.]+)/],
    ["Samsung Internet", /SamsungBrowser\/([\d.]+)/],
    ["Firefox", /(?:Firefox|FxiOS)\/([\d.]+)/],
    ["Chrome", /(?:Chrome|CriOS)\/([\d.]+)/],
    ["Safari", /Version\/([\d.]+).*Safari/],
    ["Internet Explorer", /(?:MSIE |Trident\/.*rv:)([\d.]+)/],
  ];
  for (const [name, re] of browsers) {
    const v = match(ua, re);
    if (v) { browser = name; version = v; break; }
  }

  let os = "Unknown", osVersion = "";
  const win = match(ua, /Windows NT ([\d.]+)/);
  const WIN = { "10.0": "10 / 11", "6.3": "8.1", "6.2": "8", "6.1": "7", "6.0": "Vista", "5.1": "XP" };
  if (win) { os = "Windows"; osVersion = WIN[win] ?? win; }
  else if (/iPhone|iPad|iPod/.test(ua)) { os = "iOS"; osVersion = (match(ua, /OS ([\d_]+)/) ?? "").replace(/_/g, "."); }
  else if (/Android/.test(ua)) { os = "Android"; osVersion = match(ua, /Android ([\d.]+)/) ?? ""; }
  else if (/Mac OS X/.test(ua)) { os = "macOS"; osVersion = (match(ua, /Mac OS X ([\d_.]+)/) ?? "").replace(/_/g, "."); }
  else if (/CrOS/.test(ua)) os = "ChromeOS";
  else if (/Linux/.test(ua)) os = "Linux";

  const device = /iPad|Tablet/.test(ua) ? "Tablet" : /Mobi|iPhone|Android.*Mobile/.test(ua) ? "Mobile" : os === "Unknown" ? "Unknown" : "Desktop";
  const engine = /Gecko\/\d/.test(ua) && /Firefox/.test(ua) ? "Gecko" : /AppleWebKit/.test(ua) ? (/Chrome|Edg|OPR/.test(ua) ? "Blink" : "WebKit") : /Trident/.test(ua) ? "Trident" : "";

  let client = null;
  for (const [re, name, sev] of TOOLS) {
    if (re.test(ua)) { client = name; add(sev, `Scripted client or tool: ${name}`); break; }
  }
  const bot = BOTS.test(ua);
  if (bot) add("low", "Declares itself as a bot or crawler (verify via reverse DNS: anyone can claim to be Googlebot)");
  if (!ua) add("medium", "Empty User-Agent: browsers always send one");
  else if (ua.length < 20 && !client) add("medium", "Very short User-Agent, typical of custom scripts");
  if (browser === "Internet Explorer") add("medium", "Internet Explorer is retired: legacy system or a spoofed string");
  const major = parseInt(version, 10);
  if (browser === "Chrome" && major && major < 100) add("low", `Chrome ${major} is years out of date, so it may be spoofed or unpatched`);
  if (browser === "Firefox" && major && major < 90) add("low", `Firefox ${major} is years out of date`);
  if (["XP", "Vista", "7"].includes(osVersion) && os === "Windows") add("medium", `Windows ${osVersion} is end-of-life`);
  if (!flags.length) add("info", "Looks like an ordinary browser");

  return { browser, version, os, osVersion, device, engine, client, bot, flags };
}
