import { buildNote } from "../lib/incident.js";
import { $, copyText, download, live } from "../ui.js";

const FIELDS = {
  title: "#title", severity: "#severity", status: "#status", source: "#source", firstSeen: "#first-seen", lastSeen: "#last-seen",
  hosts: "#hosts", users: "#users", summary: "#summary", evidence: "#evidence", actions: "#actions", recommendations: "#recommendations", analyst: "#analyst",
};
const els = Object.fromEntries(Object.entries(FIELDS).map(([k, sel]) => [k, $(sel)]));

const SAMPLE = {
  title: "Credential phishing click on WKS-FIN-07",
  severity: "High",
  status: "Contained",
  source: "Email gateway alert + user report",
  firstSeen: "2026-11-03T09:04:12",
  lastSeen: "2026-11-03T09:31:40",
  hosts: "WKS-FIN-07",
  users: "j.doe",
  summary: "j.doe opened a fake invoice email and entered credentials on a look-alike sign-in page. No MFA prompt was approved.",
  evidence: "Sender: billing@invoices-portal.example\nLanding page: https://login.invoices-portal.example/auth?id=88f1\nPOST of credentials to 203.0.113.45\nAttachment SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  actions: "Reset j.doe's password and revoked sessions.\nBlocked the domain and IP at the proxy.\nPurged the email from 14 mailboxes.",
  recommendations: "Review sign-in logs for j.doe for the next 7 days.\nAdd the sender domain to the email block list.",
  analyst: "a.analyst",
};

const fields = () => Object.fromEntries(Object.entries(els).map(([k, el]) => [k, el.value]));
const note = () => buildNote(fields(), $("#format").value);

function render() {
  const any = Object.values(fields()).some((v) => v.trim());
  $("#output").textContent = any ? note() : "Fill in the form: the note appears here as you type.";
}

$("#copy").addEventListener("click", () => copyText(note()));
$("#download").addEventListener("click", () => {
  const md = $("#format").value === "markdown";
  download(md ? "incident-note.md" : "incident-note.txt", note(), md ? "text/markdown" : "text/plain");
});
$("#sample").addEventListener("click", () => {
  for (const [k, v] of Object.entries(SAMPLE)) els[k].value = v;
  render();
});
$("#clear").addEventListener("click", () => {
  for (const el of Object.values(els)) el.value = "";
  render();
  els.title.focus();
});
// Evidence handed over from another tool (or the case notebook) is a SOCkit ticket note: when the summary or
// severity are still empty, take them from it. Runs on "change" (hand-off, paste-and-leave), not on every keystroke.
els.evidence.addEventListener("change", () => {
  const text = els.evidence.value;
  const summary = text.match(/^Summary: (.+)$/m)?.[1];
  if (summary && !els.summary.value.trim()) els.summary.value = summary.trim();
  if (!els.severity.value) {
    const sev = ["HIGH", "MEDIUM", "LOW"].find((s) => text.includes(`- [${s}]`));
    if (sev) els.severity.value = sev[0] + sev.slice(1).toLowerCase();
  }
  render();
});
live([...Object.values(els), $("#format")], render);
