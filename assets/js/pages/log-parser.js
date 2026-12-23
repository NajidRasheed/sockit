import { parseLog } from "../lib/logparse.js";
import { extractIocs } from "../lib/ioc.js";
import { $, copyText, empty, h, iocActions, live, sendToMenu, ticketButton } from "../ui.js";

const SAMPLES = {
  xml: `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" /><EventID>4625</EventID><Level>0</Level><Task>12544</Task><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime="2026-11-03T09:00:12.0000000Z" /><EventRecordID>884213</EventRecordID><Channel>Security</Channel><Computer>SRV-FILE-01.corp.example</Computer></System><EventData><Data Name="TargetUserName">administrator</Data><Data Name="TargetDomainName">CORP</Data><Data Name="Status">0xc000006d</Data><Data Name="SubStatus">0xc000006a</Data><Data Name="LogonType">3</Data><Data Name="WorkstationName">KALI</Data><Data Name="IpAddress">203.0.113.45</Data><Data Name="IpPort">51544</Data></EventData></Event>`,
  cef: `Nov 03 09:00:00 fw01 CEF:0|Palo Alto Networks|PAN-OS|10.2|spyware|Cobalt Strike Beacon C2 Traffic|9|rt=Nov 03 2026 09:00:00 src=10.20.3.15 dst=198.51.100.77 spt=50122 dpt=443 proto=TCP act=reset-both suser=corp\\j.doe request=https://cdn-update.example/jquery-3.3.1.min.js cs1Label=Rule cs1=Block-C2`,
  json: `{"@timestamp":"2026-11-03T09:00:00Z","event":{"code":"1","provider":"Microsoft-Windows-Sysmon"},"host":{"name":"WKS-FIN-07"},"process":{"executable":"C:\\\\Windows\\\\System32\\\\rundll32.exe","command_line":"rundll32.exe C:\\\\Users\\\\Public\\\\upd.dll,Start","hash":{"sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},"parent":{"executable":"C:\\\\Windows\\\\System32\\\\cmd.exe"}},"user":{"name":"j.doe"}}`,
  kv: `<134>Nov  3 09:00:00 fw01 filterlog: action=block dir=in src=203.0.113.66 dst=10.20.3.15 proto=tcp sport=44123 dport=3389 rule="Deny RDP from Internet" country=NL`,
};
const INTERESTING = /(^|\.)(ip|ipaddress|src|dst|source|destination|user|username|targetusername|subjectusername|suser|duser|computer|host|hash|sha256|md5|eventid|event\.code|commandline|command_line|image|executable|request|url|logontype|status|substatus)$/i;

let fields = [];
let r0 = { format: "" };

const IOC_TYPES = ["url", "ipv4", "ipv6", "domain", "email", "sha256", "sha1", "md5", "cve"];
const COMMAND = /(^|\.)(commandline|command_line|cmdline|scriptblocktext|parentcommandline)$/i;

// The indicator type when a field value is exactly one indicator, else "".
function iocType(v) {
  const found = extractIocs(v);
  return IOC_TYPES.find((t) => found[t]?.length === 1 && found[t][0].toLowerCase() === v.trim().toLowerCase()) ?? "";
}

function valueActions(k, v) {
  if (COMMAND.test(k) && v.trim()) return [" ", sendToMenu(v, "command")];
  const type = v.length < 300 ? iocType(v) : "";
  return type ? [" ", iocActions(v.trim(), type)] : null;
}

function ticket() {
  const all = extractIocs(fields.map(([, v]) => v).join("\n"));
  const get = (re) => fields.find(([k]) => re.test(k))?.[1];
  const id = get(/(^|\.)(eventid|event\.code|signatureid)$/i);
  const host = get(/(^|\.)(computer|host\.name|hostname|dvchost)$/i);
  return {
    summary: [r0.format, id ? `event ${id}` : "", host ? `on ${host}` : ""].filter(Boolean).join(" "),
    iocs: IOC_TYPES.flatMap((type) => (all[type] ?? []).map((value) => ({ type, value }))),
    notes: fields.filter(([k]) => INTERESTING.test(k)).map(([k, v]) => `${k}: ${v}`).join("\n"),
  };
}

function renderRows() {
  const q = $("#filter").value.trim().toLowerCase();
  const list = fields.filter(([k, v]) => !q || k.toLowerCase().includes(q) || v.toLowerCase().includes(q));
  $("#rows").replaceChildren(
    ...(fields.length
      ? list.map(([k, v]) => h("tr", {}, h("td.mono", {}, INTERESTING.test(k) ? h("strong", {}, k) : k), h("td.mono", {}, v, valueActions(k, v))))
      : [h("tr", {}, h("td", { colspan: "2" }, empty("Paste an event above, or load a sample.")))]),
  );
}

function render() {
  const r = parseLog($("#input").value);
  fields = r.fields;
  r0 = r;
  $("#format").textContent = r.format === "empty" ? "No event yet" : r.format === "unrecognised" ? "Format not recognised" : `${r.format} · ${fields.length} fields`;
  renderRows();
}

document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", () => { $("#input").value = SAMPLES[b.dataset.sample]; render(); }));
$("#copy-json").before(ticketButton(ticket));
$("#copy-json").addEventListener("click", () => copyText(JSON.stringify(Object.fromEntries(fields), null, 2)));
$("#filter").addEventListener("input", renderRows);
live([$("#input")], render);
