import { analyzeSignins, CODES, normaliseCode } from "../lib/entra.js";
import { $, copyButton, empty, errorBox, findingsList, h, iocActions, live, pill, ticketButton } from "../ui.js";

const SAMPLES = {
  spray: `Date (UTC),Request ID,User,Username,Application,Status,Sign-in error code,Failure reason,IP address,Location
2026-11-03T02:14:07Z,0f1e2d3c-0001,Jane Doe,j.doe@contoso.example,Office 365 Exchange Online,Failure,50126,Error validating credentials due to invalid username or password.,203.0.113.77,"Unknown"
2026-11-03T02:14:09Z,0f1e2d3c-0002,Ali Khan,a.khan@contoso.example,Office 365 Exchange Online,Failure,50126,Error validating credentials due to invalid username or password.,203.0.113.77,"Unknown"
2026-11-03T02:14:11Z,0f1e2d3c-0003,Mia Chen,m.chen@contoso.example,Office 365 Exchange Online,Failure,50126,Error validating credentials due to invalid username or password.,203.0.113.77,"Unknown"
2026-11-03T02:14:13Z,0f1e2d3c-0004,Sam Ortiz,s.ortiz@contoso.example,Office 365 Exchange Online,Failure,50053,"Account is locked because user tried to sign in too many times with an incorrect user ID or password.",203.0.113.77,"Unknown"
2026-11-03T02:14:15Z,0f1e2d3c-0005,Lee Park,l.park@contoso.example,Office 365 Exchange Online,Failure,50126,Error validating credentials due to invalid username or password.,203.0.113.77,"Unknown"
2026-11-03T02:14:17Z,0f1e2d3c-0006,,admin2@contoso.example,Office 365 Exchange Online,Failure,50034,The user account does not exist in the directory.,203.0.113.77,"Unknown"
2026-11-03T02:14:19Z,0f1e2d3c-0007,Rita Moss,r.moss@contoso.example,Office 365 Exchange Online,Failure,50126,Error validating credentials due to invalid username or password.,203.0.113.77,"Unknown"
2026-11-03T02:14:21Z,0f1e2d3c-0008,Tom Webb,t.webb@contoso.example,Office 365 Exchange Online,Interrupted,50076,"Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication.",203.0.113.77,"Unknown"
2026-11-03T02:14:24Z,0f1e2d3c-0009,Tom Webb,t.webb@contoso.example,Office 365 Exchange Online,Failure,53003,Access has been blocked by Conditional Access policies.,203.0.113.77,"Unknown"
2026-11-03T08:02:51Z,0f1e2d3c-0010,Jane Doe,j.doe@contoso.example,Microsoft Teams,Success,0,,198.51.100.20,"Office"`,
  mfa: `2026-11-04 22:41:02 m.chen@contoso.example 192.0.2.150 Interrupted AADSTS50074: Strong Authentication is required.
2026-11-04 22:41:40 m.chen@contoso.example 192.0.2.150 Failure AADSTS500121: Authentication failed during strong authentication request.
2026-11-04 22:42:15 m.chen@contoso.example 192.0.2.150 Failure AADSTS500121: Authentication failed during strong authentication request.
2026-11-04 22:42:58 m.chen@contoso.example 192.0.2.150 Failure AADSTS500121: Authentication failed during strong authentication request.
2026-11-04 22:43:31 m.chen@contoso.example 192.0.2.150 Failure AADSTS500121: Authentication failed during strong authentication request.
2026-11-04 22:44:05 m.chen@contoso.example 192.0.2.150 Interrupted AADSTS50140: This error occurred due to 'Keep me signed in' interrupt when the user was signing in.`,
  single: "AADSTS50079",
};

const MS_DOCS = "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes";
const SEV = { high: 0, medium: 1, low: 2, info: 3 };

function pwCell(info) {
  if (!info) return pill("neutral", "unknown");
  if (info.code === "0") return pill("ok", "success");
  return info.pwOk ? pill("high", "password was correct") : pill("neutral", "no");
}

function codeCard(c) {
  const i = c.info;
  if (!i) {
    return h(
      "div.panel",
      {},
      h("h2", {}, `AADSTS${c.code}`, c.count > 1 ? ` × ${c.count}` : ""),
      h("p", {}, "Not in this tool's table. ", h("a", { href: MS_DOCS, target: "_blank", rel: "noopener noreferrer" }, "Look it up on Microsoft's error code page"), "."),
    );
  }
  return h(
    "div.panel",
    {},
    h("h2", {}, h("span.mono", {}, i.code === "0" ? "0" : `AADSTS${i.code}`), " ", i.name, c.count > 1 ? ` × ${c.count}` : ""),
    h("div.toolbar", {}, pill(i.sev, i.sev === "info" ? "info" : `${i.sev} concern`), pwCell(i)),
    h("p", {}, h("strong", {}, "Meaning: "), i.meaning),
    h("p", {}, h("strong", {}, "What to conclude / do: "), i.action),
    i.pwOk && i.code !== "0" ? h("p", {}, pill("high", "key point"), " ", h("strong", {}, "Entra only returns this after the password was accepted."), " From an IP the user does not recognise, the attacker knows the password.") : null,
  );
}

function codeTable(codes) {
  return h(
    "div.table-wrap",
    {},
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "Count"), h("th", {}, "Code"), h("th", {}, "Name"), h("th", {}, "Password correct?"), h("th", {}, "What it means / next step"))),
      h(
        "tbody",
        {},
        codes.map((c) =>
          h(
            "tr",
            {},
            h("td.mono", {}, String(c.count)),
            h("td.mono", {}, c.code),
            h("td", {}, c.info ? c.info.name : "Unknown code"),
            h("td", {}, pwCell(c.info)),
            h("td", {}, c.info ? [c.info.meaning, h("br"), h("span.hint", {}, c.info.action)] : h("a", { href: MS_DOCS, target: "_blank", rel: "noopener noreferrer" }, "Check Microsoft's list")),
          ),
        ),
      ),
    ),
  );
}

function ipTable(ips) {
  return h(
    "div.table-wrap",
    {},
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "Source IP"), h("th", {}, "Events"), h("th", {}, "Failed passwords"), h("th", {}, "Accounts"), h("th", {}, "Password correct / success"))),
      h(
        "tbody",
        {},
        ips.slice(0, 50).map((i) =>
          h(
            "tr",
            {},
            h("td", {}, h("span.mono", {}, i.ip), " ", iocActions(i.ip, i.ip.includes(":") ? "ipv6" : "ipv4")),
            h("td.mono", {}, String(i.total)),
            h("td.mono", {}, String(i.fails)),
            h("td.mono", {}, String(i.users)),
            h("td", {}, i.pwOk || i.success ? pill(i.fails ? "high" : "medium", `${i.pwOk} correct-password · ${i.success} success`) : "–"),
          ),
        ),
      ),
    ),
  );
}

function userTable(users) {
  return h(
    "div.table-wrap",
    {},
    h(
      "table.data",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "Account"), h("th", {}, "Events"), h("th", {}, "Failed passwords"), h("th", {}, "Failed MFA"), h("th", {}, "Source IPs"), h("th", {}, "Password correct / success"))),
      h(
        "tbody",
        {},
        users.slice(0, 50).map((u) =>
          h(
            "tr",
            {},
            h("td", {}, h("span.mono", {}, u.user), /@/.test(u.user) ? [" ", iocActions(u.user, "email")] : null),
            h("td.mono", {}, String(u.total)),
            h("td.mono", {}, String(u.fails)),
            h("td.mono", {}, String(u.mfaFail)),
            h("td.mono", {}, String(u.ips)),
            h("td", {}, u.pwOk || u.success ? pill(u.fails || u.mfaFail ? "high" : "medium", `${u.pwOk} correct-password · ${u.success} success`) : "–"),
          ),
        ),
      ),
    ),
  );
}

function asText(r) {
  const out = [];
  if (r.verdicts.length) out.push("Verdicts:", ...r.verdicts.map((v) => `  [${v.severity}] ${v.title}: ${v.detail}`), "");
  out.push("Codes:");
  for (const c of r.codes) out.push(`  ${String(c.count).padStart(4)}  ${c.code}  ${c.info ? `${c.info.name}${c.info.pwOk && c.code !== "0" ? "  [PASSWORD WAS CORRECT]" : ""}` : "unknown"}`);
  if (r.ips.length) out.push("", "Source IPs:", ...r.ips.map((i) => `  ${i.ip}  events=${i.total} failedPw=${i.fails} accounts=${i.users} pwCorrect=${i.pwOk} success=${i.success}`));
  return out.join("\n");
}

function ticket(r, verdicts, summary) {
  const top = [...verdicts].sort((a, b) => SEV[a.severity] - SEV[b.severity])[0];
  const hot = r.ips.filter((i) => i.fails || i.pwOk || i.success);
  return {
    summary: `${top && top.severity !== "info" ? top.title : "No attack pattern recognised"} (${summary})`,
    findings: verdicts.filter((v) => v.severity !== "info"),
    iocs: hot.map((i) => ({ type: i.ip.includes(":") ? "ipv6" : "ipv4", value: i.ip })),
    notes: r.codes.map((c) => `${c.code} ×${c.count}: ${c.info ? c.info.name : "unknown code"}${c.info?.pwOk && c.code !== "0" ? " [password was correct]" : ""}`).join("\n"),
  };
}

function reference() {
  const sorted = [...CODES].sort((a, b) => Number(a.code) - Number(b.code));
  return h(
    "details.panel",
    {},
    h("summary", {}, `Browse all ${CODES.length} codes`),
    codeTable(sorted.map((info) => ({ code: info.code, count: "–", info }))),
  );
}

function render() {
  const raw = $("#input").value;
  if (!raw.trim()) {
    $("#results").replaceChildren(empty("Paste an AADSTS code or sign-in log rows above, or load a sample."), reference());
    return;
  }
  const r = analyzeSignins(raw);
  if (!r.events.length) {
    const code = normaliseCode(raw);
    $("#results").replaceChildren(
      code != null
        ? errorBox(`Code ${code} is not in this tool's table. Check Microsoft's error code page.`)
        : empty("No AADSTS error codes found. Paste codes (50126 or AADSTS50126), a sign-in log CSV export with a 'Sign-in error code' or 'ResultType' column, or Graph / Log Analytics JSON."),
      reference(),
    );
    return;
  }
  const verdicts = r.events.length < 3 ? r.verdicts.filter((v) => v.severity !== "info") : r.verdicts;
  const single = r.codes.length <= 3 && r.ips.length === 0 && r.users.length === 0;
  const pwOk = r.events.filter((e) => e.code !== "0" && r.codes.find((c) => c.code === e.code)?.info?.pwOk).length;
  const summary = [`${r.events.length} event${r.events.length === 1 ? "" : "s"}`, `${r.codes.length} distinct code${r.codes.length === 1 ? "" : "s"}`, `${pwOk} past the password`]
    .concat(r.ips.length ? [`${r.ips.length} source IP${r.ips.length === 1 ? "" : "s"}`] : [])
    .concat(r.users.length ? [`${r.users.length} account${r.users.length === 1 ? "" : "s"}`] : [])
    .join(" · ");
  $("#results").replaceChildren(...[
    h("div.toolbar.top", {}, h("p.hint", {}, summary), h("span.spacer"), ticketButton(() => ticket(r, verdicts, summary)), copyButton(() => asText(r), "Copy summary")),
    verdicts.length ? h("div.panel", {}, h("h2", {}, "Verdict"), findingsList([...verdicts].sort((a, b) => SEV[a.severity] - SEV[b.severity]))) : null,
    ...(single ? r.codes.map(codeCard) : [h("div.panel", {}, h("h2", {}, "Error codes"), codeTable(r.codes))]),
    r.ips.length ? h("div.panel", {}, h("h2", {}, "By source IP"), ipTable(r.ips)) : null,
    r.users.length ? h("div.panel", {}, h("h2", {}, "By account"), userTable(r.users)) : null,
    reference(),
  ].filter(Boolean));
}

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => {
    $("#input").value = SAMPLES[b.dataset.sample];
    render();
  }),
);
live([$("#input")], render);
