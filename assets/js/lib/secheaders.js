// Grade an HTTP response's security headers.

export function parseResponseHeaders(raw) {
  const headers = [];
  let status = "";
  for (const line of String(raw).replace(/\r\n?/g, "\n").split("\n")) {
    if (/^HTTP\/[\d.]+\s+\d{3}/i.test(line)) { status = line.trim(); continue; }
    const m = line.match(/^([\w-]+):\s*(.*)$/);
    if (m) headers.push({ name: m[1].toLowerCase(), value: m[2].trim() });
  }
  return { status, headers };
}

/**
 * Returns { grade, score, checks: [{ header, severity, message }], cookies }.
 * Missing protections cost points; information leaks are reported separately.
 */
export function gradeHeaders(raw) {
  const { status, headers } = parseResponseHeaders(raw);
  const get = (n) => headers.find((h) => h.name === n)?.value;
  const checks = [];
  let score = 100;
  const fail = (header, severity, message, cost) => { checks.push({ header, severity, message }); score -= cost; };
  const pass = (header, message) => checks.push({ header, severity: "info", message });

  const hsts = get("strict-transport-security");
  if (!hsts) fail("Strict-Transport-Security", "high", "Missing: browsers may connect over plain HTTP and be downgraded", 20);
  else {
    const age = Number(hsts.match(/max-age=(\d+)/i)?.[1] ?? 0);
    if (age < 15552000) fail("Strict-Transport-Security", "medium", `max-age is ${age}s; use at least 6 months (15552000)`, 8);
    else pass("Strict-Transport-Security", `max-age ${age}s${/includesubdomains/i.test(hsts) ? ", includes subdomains" : ""}`);
  }

  const csp = get("content-security-policy");
  if (!csp) fail("Content-Security-Policy", "high", "Missing: no defence-in-depth against XSS and injected scripts", 25);
  else {
    const weak = [];
    if (/'unsafe-inline'/.test(csp) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(csp)) weak.push("'unsafe-inline'");
    if (/'unsafe-eval'/.test(csp)) weak.push("'unsafe-eval'");
    if (/(script-src|default-src)[^;]*\s\*(\s|;|$)/.test(csp)) weak.push("wildcard * source");
    if (!/default-src|script-src/.test(csp)) weak.push("no script-src or default-src");
    if (weak.length) fail("Content-Security-Policy", "medium", `Present but weakened by ${weak.join(", ")}`, 10);
    else pass("Content-Security-Policy", "Present with no obvious weaknesses");
  }

  const xfo = get("x-frame-options");
  if (xfo || /frame-ancestors/.test(csp ?? "")) pass("Clickjacking protection", xfo ? `X-Frame-Options: ${xfo}` : "CSP frame-ancestors");
  else fail("X-Frame-Options / frame-ancestors", "medium", "Missing: the page can be framed for clickjacking", 15);

  if ((get("x-content-type-options") ?? "").toLowerCase() === "nosniff") pass("X-Content-Type-Options", "nosniff");
  else fail("X-Content-Type-Options", "medium", "Missing nosniff: browsers may MIME-sniff uploads into scripts", 10);

  const ref = get("referrer-policy");
  if (!ref || /unsafe-url|no-referrer-when-downgrade/i.test(ref)) fail("Referrer-Policy", "low", ref ? `"${ref}" leaks full URLs to other sites` : "Missing: full URLs may leak to other sites", 5);
  else pass("Referrer-Policy", ref);

  if (get("permissions-policy")) pass("Permissions-Policy", "Present");
  else fail("Permissions-Policy", "low", "Missing: camera, microphone and location are not explicitly restricted", 5);

  const leaks = [];
  const server = get("server");
  if (server && /\d/.test(server)) leaks.push(`Server: ${server}`);
  for (const n of ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) if (get(n)) leaks.push(`${n}: ${get(n)}`);
  if (leaks.length) fail("Version disclosure", "low", `Reveals software versions (${leaks.join("; ")}), which helps attackers pick exploits`, 5);

  const cookies = headers.filter((h) => h.name === "set-cookie").map((h) => {
    const name = h.value.split("=")[0];
    const missing = ["Secure", "HttpOnly", "SameSite"].filter((a) => !new RegExp(`;\\s*${a}`, "i").test(h.value));
    return { name, missing };
  });
  const badCookies = cookies.filter((c) => c.missing.length);
  if (badCookies.length) fail("Set-Cookie", "medium", `${badCookies.length} cookie(s) missing ${[...new Set(badCookies.flatMap((c) => c.missing))].join(" / ")}`, Math.min(15, badCookies.length * 5));

  score = Math.max(0, score);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { status, grade, score, checks, cookies, headerCount: headers.length };
}
