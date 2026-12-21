// Decode a JSON Web Token without verifying it, and point out risky claims.

function b64urlJson(part, what) {
  const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
  let text;
  try {
    const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
    text = new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch {
    throw new Error(`The ${what} is not valid Base64URL`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`The ${what} is not valid JSON`);
  }
}

const TIME_CLAIMS = ["exp", "nbf", "iat", "auth_time"];

export function decodeJwt(token, now = Date.now()) {
  const parts = String(token).trim().replace(/^Bearer\s+/i, "").split(".");
  if (parts.length !== 3 && parts.length !== 5) throw new Error("A JWT has three dot-separated parts");
  if (parts.length === 5) throw new Error("This is an encrypted JWE token; its payload cannot be read without the key");
  const header = b64urlJson(parts[0], "header");
  const payload = b64urlJson(parts[1], "payload");

  const times = TIME_CLAIMS.filter((c) => typeof payload[c] === "number").map((claim) => ({
    claim,
    date: new Date(payload[claim] * 1000),
  }));
  const warnings = [];
  const alg = String(header.alg ?? "");
  if (!alg || alg.toLowerCase() === "none") warnings.push({ severity: "high", message: 'alg is "none": the token is unsigned and must never be trusted' });
  if (!parts[2] && alg.toLowerCase() !== "none") warnings.push({ severity: "high", message: "The signature part is empty" });
  if (typeof payload.exp === "number" && payload.exp * 1000 < now) warnings.push({ severity: "medium", message: "The token has expired" });
  if (typeof payload.nbf === "number" && payload.nbf * 1000 > now) warnings.push({ severity: "medium", message: "The token is not valid yet (nbf is in the future)" });
  if (typeof payload.exp !== "number") warnings.push({ severity: "low", message: "No expiry (exp): the token is valid forever unless revoked" });
  if (typeof payload.exp === "number" && typeof payload.iat === "number" && payload.exp - payload.iat > 86400 * 30) {
    warnings.push({ severity: "low", message: "Lifetime is longer than 30 days" });
  }
  if (header.jku || header.x5u) warnings.push({ severity: "medium", message: "Header points to an external key URL (jku/x5u): verify it is trusted" });
  return { header, payload, signature: parts[2], times, warnings };
}
