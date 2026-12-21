// Compare two indicator lists: only in A, only in B, in both.

import { refang } from "./ioc.js";

/**
 * Split a pasted list into items.
 * options: { separators: "line" | "any" (commas, semicolons and whitespace too), refang, trim (also de-duplicates), skipComments }
 */
export function parseList(text, options = {}) {
  const { separators = "line", refang: doRefang = true, trim = true, skipComments = true } = options;
  const lines = String(text ?? "").split(/\r?\n/);
  const items = [];
  for (const raw of lines) {
    if (skipComments && /^\s*#/.test(raw)) continue;
    const pieces = separators === "any" ? raw.split(/[\s,;]+/) : [raw];
    for (let p of pieces) {
      if (trim) p = p.trim();
      if (skipComments && !p.trim()) continue;
      if (!p.length) continue;
      items.push(doRefang ? refang(p) : p);
    }
  }
  return items;
}

/**
 * Compare lists A and B (strings). options as parseList plus caseInsensitive.
 * Returns { onlyA, onlyB, both, a, b } where a/b are the parsed item counts.
 * Items keep the spelling first seen in A (for "both") or in their own list.
 */
export function compareLists(a, b, options = {}) {
  const { caseInsensitive = true, trim = true } = options;
  const key = (v) => (caseInsensitive ? v.toLowerCase() : v);
  const listA = parseList(a, options);
  const listB = parseList(b, options);
  const keysA = new Set(listA.map(key));
  const keysB = new Set(listB.map(key));
  const dedupe = (list) => {
    if (!trim) return list;
    const seen = new Set();
    return list.filter((v) => !seen.has(key(v)) && seen.add(key(v)));
  };
  return {
    onlyA: dedupe(listA.filter((v) => !keysB.has(key(v)))),
    onlyB: dedupe(listB.filter((v) => !keysA.has(key(v)))),
    both: dedupe(listA.filter((v) => keysB.has(key(v)))),
    a: listA.length,
    b: listB.length,
  };
}

const csvCell = (v) => `"${String(v).replace(/"/g, '""')}"`;

/** CSV with a "set" column: only_a, only_b or both. */
export function compareCsv(result) {
  const rows = [["set", "value"]];
  for (const [set, list] of [["only_a", result.onlyA], ["only_b", result.onlyB], ["both", result.both]]) {
    for (const v of list) rows.push([set, v]);
  }
  return rows.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}
