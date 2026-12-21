// Run a regular expression over text and report every match with its groups.

export function runRegex(pattern, flags, text, limit = 1000) {
  let re;
  try {
    re = new RegExp(pattern, flags.includes("g") ? flags : flags + "g");
  } catch (err) {
    return { error: err.message, matches: [] };
  }
  const matches = [];
  if (!pattern) return { matches };
  for (const m of String(text).matchAll(re)) {
    matches.push({ index: m.index, text: m[0], groups: m.slice(1), named: m.groups ?? null });
    if (matches.length >= limit) break;
    if (m[0] === "" && !flags.includes("g")) break;
  }
  return { matches, truncated: matches.length >= limit };
}

/** Split text into [{ text, match }] segments for highlighting. */
export function segments(text, matches) {
  const out = [];
  let last = 0;
  for (const m of matches) {
    if (m.text === "") continue;
    if (m.index > last) out.push({ text: text.slice(last, m.index), match: false });
    out.push({ text: m.text, match: true });
    last = m.index + m.text.length;
  }
  out.push({ text: text.slice(last), match: false });
  return out;
}
