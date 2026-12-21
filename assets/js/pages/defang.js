import { defangText, refang } from "../lib/ioc.js";
import { $, live } from "../ui.js";

const radios = [...document.querySelectorAll('input[name="mode"]')];

function render() {
  const mode = radios.find((r) => r.checked).value;
  $("#output").value = mode === "defang" ? defangText($("#input").value) : refang($("#input").value);
}

live([$("#input"), ...radios], render, 60);
