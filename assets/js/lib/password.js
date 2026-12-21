// Cryptographically secure password generation with an honest entropy estimate.

export const SETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.<>?/~",
};
const AMBIGUOUS = /[Il1O0o]/g;

/** Uniform random integer in [0, max) using rejection sampling (no modulo bias). */
export function randomInt(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf);
  while (buf[0] >= limit);
  return buf[0] % max;
}

export function buildPool({ lower = true, upper = true, digits = true, symbols = true, avoidAmbiguous = false } = {}) {
  const chosen = Object.entries({ lower, upper, digits, symbols })
    .filter(([, on]) => on)
    .map(([name]) => (avoidAmbiguous ? SETS[name].replace(AMBIGUOUS, "") : SETS[name]));
  return chosen;
}

/** A password containing at least one character from every chosen set. */
export function generatePassword(length = 20, options = {}) {
  const sets = buildPool(options);
  if (!sets.length) throw new Error("Choose at least one character set");
  if (length < sets.length) throw new Error(`Length must be at least ${sets.length}`);
  const pool = sets.join("");
  const chars = sets.map((s) => s[randomInt(s.length)]);
  while (chars.length < length) chars.push(pool[randomInt(pool.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function entropyBits(length, poolSize) {
  return Math.round(length * Math.log2(poolSize));
}

export function strengthLabel(bits) {
  if (bits < 50) return { label: "Weak", severity: "high" };
  if (bits < 80) return { label: "Fair", severity: "medium" };
  if (bits < 110) return { label: "Strong", severity: "low" };
  return { label: "Very strong", severity: "info" };
}
