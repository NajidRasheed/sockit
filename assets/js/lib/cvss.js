// CVSS v3.1 base score, exactly as specified by FIRST (including its Roundup function).

export const METRICS = {
  AV: { name: "Attack Vector", values: { N: ["Network", 0.85], A: ["Adjacent", 0.62], L: ["Local", 0.55], P: ["Physical", 0.2] } },
  AC: { name: "Attack Complexity", values: { L: ["Low", 0.77], H: ["High", 0.44] } },
  PR: { name: "Privileges Required", values: { N: ["None", 0.85], L: ["Low", 0.62], H: ["High", 0.27] } },
  UI: { name: "User Interaction", values: { N: ["None", 0.85], R: ["Required", 0.62] } },
  S: { name: "Scope", values: { U: ["Unchanged", 0], C: ["Changed", 0] } },
  C: { name: "Confidentiality", values: { H: ["High", 0.56], L: ["Low", 0.22], N: ["None", 0] } },
  I: { name: "Integrity", values: { H: ["High", 0.56], L: ["Low", 0.22], N: ["None", 0] } },
  A: { name: "Availability", values: { H: ["High", 0.56], L: ["Low", 0.22], N: ["None", 0] } },
};

/** FIRST's Roundup: smallest number with one decimal >= input, robust to floating point error. */
export function roundUp(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function severity(score) {
  if (score === 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}

/** "CVSS:3.1/AV:N/..." or "AV:N/..." -> { AV: "N", ... }; throws on missing or bad metrics. */
export function parseVector(text) {
  const parts = String(text).trim().replace(/^CVSS:3\.[01]\//i, "").split("/").filter(Boolean);
  const out = {};
  for (const p of parts) {
    const [k, v] = p.split(":");
    if (METRICS[k]) {
      if (!METRICS[k].values[v]) throw new Error(`Invalid value ${v} for ${k}`);
      out[k] = v;
    }
  }
  const missing = Object.keys(METRICS).filter((k) => !out[k]);
  if (missing.length) throw new Error(`Missing base metric(s): ${missing.join(", ")}`);
  return out;
}

export function toVector(m) {
  return "CVSS:3.1/" + Object.keys(METRICS).map((k) => `${k}:${m[k]}`).join("/");
}

export function baseScore(m) {
  const changed = m.S === "C";
  const w = (k) => METRICS[k].values[m[k]][1];
  const pr = m.PR === "L" ? (changed ? 0.68 : 0.62) : m.PR === "H" ? (changed ? 0.5 : 0.27) : 0.85;
  const iss = 1 - (1 - w("C")) * (1 - w("I")) * (1 - w("A"));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * w("AV") * w("AC") * pr * w("UI");
  const score = impact <= 0 ? 0 : roundUp(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10));
  return { score, severity: severity(score), impact: Math.max(0, Math.round(impact * 10) / 10), exploitability: Math.round(exploitability * 10) / 10 }; // subscores are display-rounded
}
