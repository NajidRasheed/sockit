import { buildPool, entropyBits, generatePassword, strengthLabel } from "../lib/password.js";
import { $, errorBox, live } from "../ui.js";

const opts = ["lower", "upper", "digits", "symbols", "avoidAmbiguous"];

function render() {
  const length = Number($("#length").value);
  $("#length-value").textContent = String(length);
  const options = Object.fromEntries(opts.map((o) => [o, $(`#${o}`).checked]));
  try {
    const password = generatePassword(length, options);
    const bits = entropyBits(length, buildPool(options).join("").length);
    const s = strengthLabel(bits);
    $("#password").textContent = password;
    $("#strength").textContent = `${s.label} · about ${bits} bits of entropy`;
    $("#meter").style.width = `${Math.min(100, (bits / 128) * 100)}%`;
    $("#error").replaceChildren();
  } catch (err) {
    $("#password").textContent = "";
    $("#error").replaceChildren(errorBox(err.message));
  }
}

$("#again").addEventListener("click", render);
live([$("#length"), ...opts.map((o) => $(`#${o}`))], render, 0);
