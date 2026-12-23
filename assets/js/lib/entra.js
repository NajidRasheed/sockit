// Microsoft Entra ID (Azure AD) sign-in error code (AADSTS) lookup and bulk sign-in log triage. Pure logic, no DOM.
//
// Names and meanings follow Microsoft's "Microsoft Entra authentication and authorization error codes" page
// (learn.microsoft.com/entra/identity-platform/reference-error-codes). `pwOk: true` marks codes that Entra only
// returns after the first factor (the password) was accepted. That list follows Microsoft's own Sentinel analytic
// rule "Password spray attack against Microsoft Entra ID application" (its successCodes), plus 500121 (MFA failed,
// which needs a correct password to be reached), 50140/50125 (interrupts shown after credentials are accepted) and
// 50144 (on-premises AD only reports an expired password when the password itself is right).

import { extractIocs } from "./ioc.js";

// kind: success | credential | lockout | mfa | ca | account | session | app | tenant | interrupt | risk | device
// sev: how much this code alone should worry an analyst (high | medium | low | info)
const CODES = [
  { code: "0", name: "Success", kind: "success", sev: "info", pwOk: true,
    meaning: "The sign-in succeeded and a token was issued.",
    action: "Normal on its own. If it follows failures from the same IP or for the same user, or comes from an unfamiliar IP or country, treat it as a possible account takeover." },

  // --- Credentials and lockout
  { code: "50126", name: "InvalidUserNameOrPassword", kind: "credential", sev: "low", pwOk: false,
    meaning: "Error validating credentials due to an invalid username or password. The user (or an attacker) did not enter the right credentials.",
    action: "A few are normal typos. Many across different users from one IP is password spraying; many against one user is brute force. Check whether any later sign-in from the same IP succeeded or hit an MFA / Conditional Access code." },
  { code: "50053", name: "IdsLocked / malicious IP", kind: "lockout", sev: "medium", pwOk: false,
    meaning: "Either the account is locked (Smart Lockout) after too many attempts with a wrong user ID or password, or the sign-in was blocked because it came from an IP address with malicious activity.",
    action: "Open the event's Failure reason to see which of the two it is. Either way it is a strong brute-force / spray signal: pivot on the source IP and look for other targeted users." },
  { code: "50034", name: "UserAccountNotFound", kind: "credential", sev: "low", pwOk: false,
    meaning: "The account does not exist in the directory: a mistyped username, or a user who is not in this tenant.",
    action: "Many of these from one IP means the attacker is guessing usernames (enumeration or spraying a bought list). Note which guessed names are close to real ones." },
  { code: "50056", name: "Invalid or null password", kind: "credential", sev: "low", pwOk: false,
    meaning: "No password exists in the directory for this user, so the password could not be checked. The user should enter the password again.",
    action: "Usually a configuration or sync issue. In bulk alongside 50126 it is part of the same guessing activity." },
  { code: "50064", name: "CredentialAuthenticationError", kind: "credential", sev: "low", pwOk: false,
    meaning: "Credential validation on the username or password failed.",
    action: "Treat like 50126 when counting failed password attempts." },
  { code: "50055", name: "InvalidPasswordExpiredPassword", kind: "credential", sev: "medium", pwOk: true,
    meaning: "The password is expired. The user is offered a password reset or can ask an admin to reset it.",
    action: "Entra only reports an expired password once the password itself was right. From an unexpected IP this means the attacker knows the (old) password: reset it and check for other sign-ins with it." },
  { code: "50144", name: "InvalidPasswordExpiredOnPremPassword", kind: "credential", sev: "medium", pwOk: true,
    meaning: "The user's on-premises Active Directory password has expired.",
    action: "As with 50055, AD only says 'expired' when the supplied password is correct. Unexpected source IP = attacker has the password." },
  { code: "50057", name: "UserDisabled", kind: "account", sev: "medium", pwOk: false,
    meaning: "The user account is disabled.",
    action: "Attempts against a disabled account are worth a look: leavers' accounts are a favourite target. Check the source IP and whether the account was disabled recently as part of a response." },
  { code: "80012", name: "OnPremisePasswordValidationAccountLogonInvalidHours", kind: "account", sev: "low", pwOk: false,
    meaning: "The user tried to sign in outside the logon hours allowed in Active Directory.",
    action: "Usually benign. Off-hours sign-in from an unusual IP deserves a quick check of who was behind it." },

  // --- MFA
  { code: "50074", name: "UserStrongAuthClientAuthNRequiredInterrupt", kind: "mfa", sev: "medium", pwOk: true,
    meaning: "Strong authentication (MFA) is required and the user did not pass the MFA challenge.",
    action: "The password was accepted. From an unfamiliar IP this means the password is compromised and only MFA stopped the attacker: reset the password, revoke sessions and ask the user about unexpected prompts." },
  { code: "50076", name: "UserStrongAuthClientAuthNRequired", kind: "mfa", sev: "medium", pwOk: true,
    meaning: "Because of a Conditional Access policy, per-user MFA or a new location, the user must use MFA to access the resource.",
    action: "The password was accepted and MFA was demanded. Expected for real users on a new device; from an attacker IP it means they know the password." },
  { code: "50079", name: "UserStrongAuthEnrollmentRequired", kind: "mfa", sev: "high", pwOk: true,
    meaning: "The user is required to use MFA but has not registered security info yet (or a federated user must bring the MFA claim from their IdP).",
    action: "Dangerous combination: the password is correct and whoever is signing in can now register THEIR OWN MFA method. If the IP is not the user's, block the account and check Security info registration audit events." },
  { code: "50072", name: "UserStrongAuthEnrollmentRequiredInterrupt", kind: "mfa", sev: "high", pwOk: true,
    meaning: "The user needs to enroll for second-factor authentication (interactive).",
    action: "Same risk as 50079: correct password plus an open MFA registration. Confirm the user is really enrolling; otherwise lock the account and remove any newly added methods." },
  { code: "500121", name: "Strong authentication request failed", kind: "mfa", sev: "medium", pwOk: true,
    meaning: "Authentication failed during the strong authentication (MFA) request: the MFA prompt was denied, not answered or not completed.",
    action: "Reaching MFA means the password was accepted. Several in a short time for one user is MFA fatigue / push bombing: reset the password, revoke sessions and talk to the user before they approve one." },
  { code: "50088", name: "Telecom MFA call limit reached", kind: "mfa", sev: "medium", pwOk: false,
    meaning: "The limit on telecom (phone call / SMS) MFA requests was reached. Try again in a few minutes.",
    action: "Someone is triggering MFA calls or texts over and over. Check for repeated 500121 / 50074 for the same user: possible MFA bombing." },
  { code: "50158", name: "External security challenge not satisfied", kind: "mfa", sev: "low", pwOk: true,
    meaning: "The user was redirected to satisfy an additional requirement (for example terms of use or a third-party MFA provider). On its own it does not mean the sign-in failed.",
    action: "The first factor succeeded. Look at the next event for the same correlation ID to see whether the challenge was passed." },
  { code: "90072", name: "PassThroughUserMfaError", kind: "tenant", sev: "low", pwOk: false,
    meaning: "The external account the user signed in with does not exist in this tenant, so it cannot satisfy this tenant's MFA. Can also be an ImmutableID mismatch for synced users.",
    action: "Usually a guest / B2B setup problem. Check the user is meant to be a guest here." },

  // --- Conditional Access and policy blocks
  { code: "53003", name: "BlockedByConditionalAccess", kind: "ca", sev: "medium", pwOk: true,
    meaning: "Access was blocked by a Conditional Access policy; the policy does not allow token issuance.",
    action: "Conditional Access did its job, but the credentials were valid. From an attacker IP (often a blocked country or legacy protocol) the password is compromised: reset it. Check which policy applied." },
  { code: "53000", name: "DeviceNotCompliant", kind: "ca", sev: "medium", pwOk: true,
    meaning: "Conditional Access requires a compliant device and this device is not compliant.",
    action: "Valid credentials from a non-compliant (often unmanaged, attacker) device. Check the device name / OS and the IP." },
  { code: "53001", name: "DeviceNotDomainJoined", kind: "ca", sev: "medium", pwOk: true,
    meaning: "Conditional Access requires a domain-joined device and this device is not domain joined.",
    action: "Valid credentials used from a device outside the domain. Confirm the user and device." },
  { code: "53002", name: "ApplicationUsedIsNotAnApprovedApp", kind: "ca", sev: "low", pwOk: false,
    meaning: "The app used is not an approved client app for Conditional Access.",
    action: "Often a user on an unapproved mail app. Check the client app and IP." },
  { code: "53004", name: "ProofUpBlockedDueToRisk", kind: "risk", sev: "high", pwOk: false,
    meaning: "The user must complete MFA registration first, but registration was blocked because the sign-in was judged risky.",
    action: "Identity Protection stopped an MFA registration attempt. Treat as possible takeover in progress: investigate the IP and the user's risk detections." },
  { code: "53011", name: "User blocked due to risk on home tenant", kind: "risk", sev: "high", pwOk: false,
    meaning: "The user was blocked because of risk detected in their home tenant.",
    action: "Identity Protection already rates this user risky. Review the risk detections and the user's recent sign-ins." },
  { code: "530032", name: "BlockedByConditionalAccessOnSecurityPolicy", kind: "ca", sev: "medium", pwOk: false,
    meaning: "A tenant-level security policy blocked the request.",
    action: "Check which tenant security policy applied and whether the source is expected." },
  { code: "530034", name: "DelegatedAdminBlockedDueToSuspiciousActivity", kind: "risk", sev: "high", pwOk: false,
    meaning: "A delegated administrator (partner / GDAP) was blocked because of account risk in their home tenant.",
    action: "A partner admin account may be compromised. Contact the partner and review recent delegated admin activity in your tenant." },
  { code: "530035", name: "BlockedBySecurityDefaults", kind: "ca", sev: "medium", pwOk: false,
    meaning: "Blocked by security defaults: the request used legacy authentication or was judged unsafe.",
    action: "Legacy-protocol (IMAP, POP, SMTP AUTH, old Office) attempts are the usual password-spray channel. Pivot on the IP." },
  { code: "50005", name: "DevicePolicyError", kind: "ca", sev: "low", pwOk: true,
    meaning: "The user tried to sign in from a device platform that Conditional Access does not currently allow.",
    action: "Credentials were accepted. An unexpected platform (e.g. Linux or an unknown OS) from an unfamiliar IP points to an attacker tool." },
  { code: "50131", name: "ConditionalAccessFailed", kind: "ca", sev: "medium", pwOk: false,
    meaning: "A Conditional Access error, for example bad Windows device state, request blocked for suspicious activity, access policy or security policy decisions.",
    action: "Read the event's additional details to see which condition failed, then judge the source." },
  { code: "50097", name: "DeviceAuthenticationRequired", kind: "device", sev: "info", pwOk: false,
    meaning: "Device authentication is required.",
    action: "Usually part of a normal flow on managed devices. Look at what follows for the same correlation ID." },
  { code: "50129", name: "DeviceIsNotWorkplaceJoined", kind: "device", sev: "low", pwOk: true,
    meaning: "Workplace join is required to register the device.",
    action: "Credentials were accepted. Check whether an unexpected device is trying to register." },
  { code: "50155", name: "DeviceAuthenticationFailed", kind: "device", sev: "low", pwOk: true,
    meaning: "Device authentication failed for this user.",
    action: "Credentials were accepted but the device could not prove itself. Check the device ID and IP." },
  { code: "135011", name: "Device used during authentication is disabled", kind: "device", sev: "low", pwOk: false,
    meaning: "The device used during authentication is disabled.",
    action: "Was the device disabled on purpose (lost, stolen, leaver)? A disabled device still trying to sign in is worth tracing." },

  // --- Interrupts and session
  { code: "50140", name: "KmsiInterrupt", kind: "interrupt", sev: "info", pwOk: true,
    meaning: "The 'Keep me signed in?' prompt interrupted the sign-in. An expected part of the sign-in flow.",
    action: "The prompt only appears after credentials (and MFA, if required) succeeded. Benign for the real user; from an attacker IP it is close to a successful sign-in (common with adversary-in-the-middle phishing kits)." },
  { code: "50125", name: "PasswordResetRegistrationRequiredInterrupt", kind: "interrupt", sev: "low", pwOk: true,
    meaning: "Sign-in was interrupted by a password reset or password reset registration entry.",
    action: "The user got past the password and was asked to register for self-service password reset. From an unexpected IP, an attacker could register their own recovery details." },
  { code: "50199", name: "CmsiInterrupt", kind: "interrupt", sev: "info", pwOk: false,
    meaning: "For security reasons the user had to confirm the app they are signing in to (shown for scheme redirects in mobile browsers / system webviews).",
    action: "No action normally needed: an anti-spoofing confirmation prompt." },
  { code: "50058", name: "UserInformationNotProvided", kind: "session", sev: "info", pwOk: false,
    meaning: "Session information is not sufficient for single sign-on: the user is not signed in yet (common with prompt=none).",
    action: "Expected noise; usually followed by an interactive sign-in. Not an attack signal by itself." },
  { code: "50089", name: "Flow token expired", kind: "session", sev: "info", pwOk: false,
    meaning: "Authentication failed because the flow token expired: auth codes, refresh tokens and sessions expire over time or are revoked.",
    action: "Normal: the user waited too long on a sign-in page. Ignore unless it is part of a larger pattern." },
  { code: "50132", name: "SsoArtifactInvalidOrExpired", kind: "session", sev: "info", pwOk: false,
    meaning: "The session is not valid because of password expiration or a recent password change.",
    action: "Expected after a password reset. During an incident it can confirm that old sessions were cut off." },
  { code: "50133", name: "SsoArtifactRevoked", kind: "session", sev: "info", pwOk: false,
    meaning: "The session is not valid because of password expiration or a recent password change.",
    action: "Expected after a password reset or session revocation. Repeated from an attacker IP shows they still hold an old session token." },
  { code: "50173", name: "Grant expired / revoked", kind: "session", sev: "info", pwOk: false,
    meaning: "The grant expired because it was revoked; a fresh auth token is needed. The user may have changed or reset their password.",
    action: "Expected after a reset. If it keeps arriving from an unfamiliar IP after containment, an attacker is replaying a stolen refresh token." },
  { code: "70008", name: "ExpiredOrRevokedGrant", kind: "session", sev: "info", pwOk: false,
    meaning: "The refresh token expired due to inactivity.",
    action: "Normal token lifecycle." },
  { code: "700082", name: "ExpiredOrRevokedGrantInactiveToken", kind: "session", sev: "info", pwOk: false,
    meaning: "The refresh token expired due to inactivity; the user went a long time without using the app.",
    action: "Normal token lifecycle." },
  { code: "70043", name: "BadTokenDueToSignInFrequency", kind: "session", sev: "info", pwOk: false,
    meaning: "The refresh token expired or is invalid because of Conditional Access sign-in frequency checks.",
    action: "Normal: Conditional Access is forcing re-authentication." },
  { code: "81010", name: "DesktopSsoAuthTokenInvalid", kind: "session", sev: "info", pwOk: false,
    meaning: "Seamless SSO failed because the user's Kerberos ticket has expired or is invalid.",
    action: "Normal noise on domain-joined machines; the user falls back to a password prompt." },
  { code: "16000", name: "InteractionRequired", kind: "tenant", sev: "info", pwOk: false,
    meaning: "The account from this identity provider does not exist in the tenant and cannot access the application; it must be added as an external user first.",
    action: "Usually a user picking the wrong account. Not an attack signal by itself." },
  { code: "16003", name: "SsoUserAccountNotFoundInResourceTenant", kind: "tenant", sev: "info", pwOk: false,
    meaning: "The user has not been explicitly added to the tenant.",
    action: "Guest / tenant mismatch. Normally benign." },
  { code: "50020", name: "UserUnauthorized", kind: "tenant", sev: "low", pwOk: false,
    meaning: "The account from this identity provider does not exist in the tenant and cannot access the application; it must be invited as a guest (B2B) first.",
    action: "Usually a guest or a personal account signing in to the wrong tenant. Many different external accounts from one IP can be reconnaissance." },
  { code: "50059", name: "MissingTenantRealmAndNoUserInformationProvided", kind: "tenant", sev: "info", pwOk: false,
    meaning: "No tenant-identifying information was found in the request or implied by the credentials.",
    action: "Client or configuration issue. Not an attack signal by itself." },
  { code: "50128", name: "Invalid domain name", kind: "tenant", sev: "info", pwOk: false,
    meaning: "No tenant-identifying information was found in the request or implied by the credentials.",
    action: "Client or configuration issue (wrong domain typed). Not an attack signal by itself." },
  { code: "51004", name: "UserAccountNotInDirectory", kind: "tenant", sev: "low", pwOk: false,
    meaning: "The user account does not exist in the directory; the app likely chose the wrong tenant.",
    action: "Treat like 50034 when counting guessed usernames." },
  { code: "50105", name: "EntitlementGrantsNotFound", kind: "app", sev: "low", pwOk: true,
    meaning: "The signed-in user is not assigned to a role for the app they signed in to.",
    action: "The user authenticated but is not allowed into this app. From an attacker IP, the password works: they are trying apps one by one." },

  // --- Applications, consent and service principals
  { code: "50011", name: "InvalidReplyTo", kind: "app", sev: "low", pwOk: false,
    meaning: "The reply (redirect) address is missing, misconfigured or does not match the reply addresses configured for the app.",
    action: "Normally an app misconfiguration. A burst against a well-known app can be a phishing kit with the wrong redirect URI." },
  { code: "65001", name: "DelegationDoesNotExist", kind: "app", sev: "low", pwOk: false,
    meaning: "The user or administrator has not consented to the application.",
    action: "Check the app ID: an unknown multi-tenant app asking a user for consent can be illicit consent grant phishing." },
  { code: "65004", name: "UserDeclinedConsent", kind: "app", sev: "low", pwOk: false,
    meaning: "The user declined to consent to access the app.",
    action: "Ask the user why they were shown the consent prompt; check the app ID for consent phishing." },
  { code: "90094", name: "AdminConsentRequired", kind: "app", sev: "low", pwOk: false,
    meaning: "Administrator consent is required.",
    action: "A user tried an app that needs admin approval. Check the app ID if the user did not expect it." },
  { code: "700016", name: "UnauthorizedClient_DoesNotMatchRequest", kind: "app", sev: "low", pwOk: false,
    meaning: "The application was not found in the directory / tenant: not installed or consented, a wrong identifier, or the request went to the wrong tenant.",
    action: "Usually app misconfiguration. Many different app IDs from one IP can be tenant or app enumeration." },
  { code: "70016", name: "AuthorizationPending", kind: "app", sev: "low", pwOk: false,
    meaning: "OAuth 2.0 device code flow: authorization is pending and the device keeps polling.",
    action: "Device code sign-ins are abused in device code phishing. If the user did not start one, check for a later success with the device code protocol." },
  { code: "7000215", name: "Invalid client secret", kind: "app", sev: "medium", pwOk: false,
    meaning: "An invalid client secret was provided for the app (service principal).",
    action: "Developer error, or someone guessing / reusing an old secret. Many from an unknown IP against one app ID is a service principal credential attack." },
  { code: "7000218", name: "Missing client_assertion or client_secret", kind: "app", sev: "low", pwOk: false,
    meaning: "The request body must contain a 'client_assertion' or 'client_secret' parameter.",
    action: "Usually an app configured as a confidential client being used as a public one. Developer issue." },
  { code: "7000222", name: "InvalidClientSecretExpiredKeysProvided", kind: "app", sev: "low", pwOk: false,
    meaning: "The provided client secret keys are expired.",
    action: "Rotate the secret. If the app is unknown or decommissioned, find out who is still using it." },
  { code: "7000112", name: "UnauthorizedClientApplicationDisabled", kind: "app", sev: "low", pwOk: false,
    meaning: "The application is disabled.",
    action: "If the app was disabled during an incident, sign-ins against it show who still tries to use it." },
  { code: "50196", name: "LoopDetected", kind: "app", sev: "info", pwOk: false,
    meaning: "A client loop was detected: the app made too many identical requests in a short time.",
    action: "Broken app or token caching. Not an attack signal by itself." },
];

const BY_CODE = new Map(CODES.map((c) => [c.code, c]));
const FAILED_PASSWORD = new Set(["50126", "50053", "50056", "50064"]);
const BAD_USER = new Set(["50034", "51004"]);

/** Normalise "AADSTS50126", " 50126 ", "aadsts 50126" to "50126"; null if not a code. */
export function normaliseCode(input) {
  const m = String(input ?? "").trim().match(/^(?:AADSTS\s*:?\s*)?(\d{1,8})$/i);
  return m ? String(Number(m[1])) : null;
}

/** Look up one code. Returns the table entry (with `code`) or null if unknown / not a code. */
export function lookupCode(input) {
  const code = normaliseCode(input);
  return code == null ? null : BY_CODE.get(code) ?? null;
}

// ------------------------------------------------------------------ bulk parsing

const HEADER_NAMES = {
  code: ["sign-in error code", "signin error code", "error code", "errorcode", "resulttype", "result type", "status.errorcode", "status errorcode"],
  user: ["user principal name", "userprincipalname", "username", "user name", "upn", "user", "identity"],
  ip: ["ip address", "ipaddress", "ip", "client ip", "clientip", "source ip"],
};

function splitRow(line, delim) {
  const out = [];
  let cur = "";
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') q = false;
      else cur += ch;
    } else if (ch === '"' && cur === "") q = true;
    else if (ch === delim) { out.push(cur); cur = ""; }
    else cur += ch;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

/** Join physical lines into records, keeping newlines inside quoted CSV fields. */
function csvRecords(lines) {
  const recs = [];
  let buf = null;
  for (const line of lines) {
    buf = buf == null ? line : `${buf}\n${line}`;
    if ((buf.match(/"/g) || []).length % 2 === 0) { recs.push(buf); buf = null; }
  }
  if (buf != null) recs.push(buf);
  return recs;
}

function findHeader(lines) {
  for (let i = 0; i < Math.min(lines.length, 5); i++) {
    const line = lines[i];
    const delim = line.includes("\t") ? "\t" : line.includes(",") ? "," : line.includes(";") ? ";" : null;
    if (!delim) continue;
    const cols = splitRow(line, delim).map((c) => c.toLowerCase().replace(/^\ufeff/, ""));
    const idx = (names) => {
      for (const n of names) { const j = cols.indexOf(n); if (j >= 0) return j; }
      return -1;
    };
    const code = idx(HEADER_NAMES.code);
    if (code >= 0) return { row: i, delim, code, user: idx(HEADER_NAMES.user), ip: idx(HEADER_NAMES.ip) };
  }
  return null;
}

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

function firstIp(text) {
  const iocs = extractIocs(text);
  return iocs.ipv4[0] ?? iocs.ipv6[0] ?? null;
}
function firstUser(text) {
  return extractIocs(text).email[0]?.toLowerCase() ?? null;
}

/** Codes mentioned in free text: AADSTS-prefixed codes, plus bare numbers that are known codes (never "0"). */
function codesInText(text) {
  const found = [];
  for (const m of text.matchAll(/AADSTS\s*:?\s*(\d{4,8})/gi)) found.push(String(Number(m[1])));
  if (found.length) return found;
  // Bare known codes, not part of an IP, date, time, GUID or longer number.
  for (const m of text.matchAll(/(?<![\d.:/\-\w])(\d{5,7})(?![\d.:/\-\w])/g)) if (BY_CODE.has(m[1])) found.push(m[1]);
  // A labelled success: "ResultType: 0", "errorCode": 0, "error code 0"
  for (const _ of text.matchAll(/(?:error\s*code|errorcode|result\s*type)["'\s]*[:=]?\s*["']?0(?![\d.])/gi)) found.push("0");
  return found;
}

function eventsFromJson(text) {
  let data;
  try { data = JSON.parse(text); } catch { return null; }
  const list = Array.isArray(data) ? data : Array.isArray(data?.value) ? data.value : [data];
  const events = [];
  for (const o of list) {
    if (!o || typeof o !== "object") continue;
    const raw = o.status?.errorCode ?? o.errorCode ?? o.ResultType ?? o.resultType ?? o.Status?.errorCode;
    const code = normaliseCode(raw);
    if (code == null) continue;
    const ip = o.ipAddress ?? o.IPAddress ?? o.ip ?? null;
    const user = (o.userPrincipalName ?? o.UserPrincipalName ?? o.userName ?? null)?.toLowerCase() ?? null;
    events.push({ code, ip, user });
  }
  return events;
}

/** Turn pasted sign-in log text (CSV / TSV export, KQL output, JSON, or free text) into events [{ code, ip, user }]. */
export function parseSignins(text) {
  const src = String(text ?? "").trim();
  if (!src) return [];
  if (/^[[{]/.test(src)) {
    const j = eventsFromJson(src);
    if (j) return j;
  }
  const lines = src.split(/\r?\n/);
  const header = findHeader(lines);
  const events = [];
  if (header) {
    for (const rec of csvRecords(lines.slice(header.row + 1))) {
      if (!rec.trim()) continue;
      const cols = splitRow(rec, header.delim);
      const code = normaliseCode(cols[header.code]) ?? codesInText(cols[header.code] ?? "")[0] ?? null;
      if (code == null) continue;
      const ipCell = header.ip >= 0 ? cols[header.ip] : "";
      const ip = ipCell && (IPV4.test(ipCell) || ipCell.includes(":")) ? ipCell : firstIp(rec);
      const user = (header.user >= 0 && cols[header.user] ? cols[header.user].toLowerCase() : null) ?? firstUser(rec);
      events.push({ code, ip, user });
    }
    return events;
  }
  for (const line of lines) {
    if (!line.trim()) continue;
    const codes = [...new Set(codesInText(line))];
    if (!codes.length) continue;
    const ip = firstIp(line);
    const user = firstUser(line);
    for (const code of codes) events.push({ code, ip, user });
  }
  return events;
}

// ------------------------------------------------------------------ analysis

function bump(map, key, by = 1) {
  map.set(key, (map.get(key) ?? 0) + by);
}

function summarise(events) {
  const s = { total: events.length, fails: 0, badUser: 0, pwOk: 0, success: 0, mfaFail: 0, users: new Set(), failUsers: new Set(), codes: new Map() };
  for (const e of events) {
    bump(s.codes, e.code);
    if (e.user) s.users.add(e.user);
    if (FAILED_PASSWORD.has(e.code)) { s.fails++; if (e.user) s.failUsers.add(e.user); }
    if (BAD_USER.has(e.code)) s.badUser++;
    if (e.code === "500121") s.mfaFail++;
    if (e.code === "0") s.success++;
    else if (BY_CODE.get(e.code)?.pwOk) s.pwOk++;
  }
  return s;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

/**
 * Analyse pasted sign-in data. Returns
 * { events, codes: [{ code, count, info }], unknown: [code], ips: [{ ip, total, fails, pwOk, success, users }],
 *   users: [...], verdicts: [{ severity, title, detail }] }
 */
export function analyzeSignins(text) {
  const events = parseSignins(text);
  const all = summarise(events);
  const codes = [...all.codes.entries()]
    .map(([code, count]) => ({ code, count, info: BY_CODE.get(code) ?? null }))
    .sort((a, b) => (b.info?.pwOk === true && b.code !== "0") - (a.info?.pwOk === true && a.code !== "0") || b.count - a.count);
  const unknown = codes.filter((c) => !c.info).map((c) => c.code);

  // Per-IP and per-user roll-ups
  const byIp = new Map();
  const byUser = new Map();
  for (const e of events) {
    if (e.ip) (byIp.get(e.ip) ?? byIp.set(e.ip, []).get(e.ip)).push(e);
    if (e.user) (byUser.get(e.user) ?? byUser.set(e.user, []).get(e.user)).push(e);
  }
  const ips = [...byIp.entries()]
    .map(([ip, evs]) => {
      const s = summarise(evs);
      return { ip, total: s.total, fails: s.fails, badUser: s.badUser, pwOk: s.pwOk, success: s.success, users: s.users.size, failUsers: s.failUsers.size };
    })
    .sort((a, b) => b.pwOk + b.success - (a.pwOk + a.success) || b.fails - a.fails || b.total - a.total);
  const users = [...byUser.entries()]
    .map(([user, evs]) => {
      const s = summarise(evs);
      const passed = evs.filter((e) => e.code === "0" || e.code === "50140").length;
      return { user, total: s.total, fails: s.fails, mfaFail: s.mfaFail, pwOk: s.pwOk, success: s.success, passed, ips: new Set(evs.map((e) => e.ip).filter(Boolean)).size };
    })
    .sort((a, b) => b.pwOk + b.success - (a.pwOk + a.success) || b.fails - a.fails || b.total - a.total);

  const verdicts = [];
  const pwOkCodes = codes.filter((c) => c.info?.pwOk && c.code !== "0").map((c) => c.code);

  // Spray / brute force
  const sprayIps = ips.filter((i) => i.failUsers >= 5);
  if (sprayIps.length) {
    verdicts.push({ severity: "high", title: "Password spray pattern", detail: `${sprayIps.map((i) => `${i.ip} (${plural(i.failUsers, "user")})`).join(", ")} failed passwords for 5 or more different accounts. Block or investigate the IP${sprayIps.length === 1 ? "" : "s"}, and check every targeted account for a later success or MFA / Conditional Access code.` });
  } else if (all.failUsers.size >= 5 && all.fails >= 10) {
    verdicts.push({ severity: "high", title: "Password spray pattern", detail: `${plural(all.fails, "failed password")} across ${plural(all.failUsers.size, "account")}. Group by source IP to find the spraying hosts.` });
  }
  const bruteUsers = users.filter((u) => u.fails >= 10);
  if (bruteUsers.length) {
    verdicts.push({ severity: "high", title: "Brute force against specific accounts", detail: `${bruteUsers.slice(0, 5).map((u) => `${u.user} (${plural(u.fails, "failure")})`).join(", ")}${bruteUsers.length > 5 ? ` and ${bruteUsers.length - 5} more` : ""}. Confirm whether the user is just locked out, or an outside IP is guessing.` });
  } else if (!sprayIps.length && all.fails >= 10 && all.failUsers.size < 5) {
    verdicts.push({ severity: "medium", title: "Many failed passwords", detail: `${plural(all.fails, "failed password attempt")} (50126 / 50053 / 50056 / 50064). Paste data that includes users and IPs to tell spraying from one user's lockout.` });
  }
  if (all.codes.get("50053")) {
    verdicts.push({ severity: "medium", title: "Smart Lockout or malicious-IP block (50053)", detail: `${plural(all.codes.get("50053"), "event")}. Entra is already throttling this source. Check each event's Failure reason: 'locked' vs 'malicious IP'.` });
  }
  if (all.badUser >= 5) {
    verdicts.push({ severity: "medium", title: "Username guessing", detail: `${plural(all.badUser, "sign-in")} for accounts that do not exist (50034 / 51004). The attacker is working from a guessed or bought username list; nearby real accounts may be next.` });
  }

  // MFA fatigue
  const fatigued = users.filter((u) => u.mfaFail >= 3);
  if (fatigued.length) {
    verdicts.push({ severity: "high", title: "Possible MFA fatigue / push bombing", detail: `Repeated failed MFA (500121) for ${fatigued.map((u) => `${u.user} (${u.mfaFail}×)`).join(", ")}. The password is known. Reset it, revoke sessions and warn the user not to approve prompts.` });
  } else if (all.mfaFail >= 3) {
    verdicts.push({ severity: "high", title: "Possible MFA fatigue / push bombing", detail: `${plural(all.mfaFail, "failed MFA request")} (500121). If they belong to one user, the password is known and the attacker is spamming prompts.` });
  }

  const approved = users.filter((u) => u.mfaFail >= 2 && u.passed > 0);
  if (approved.length) {
    verdicts.push({ severity: "high", title: "MFA prompt may have been approved", detail: `${approved.map((u) => u.user).join(", ")}: repeated failed MFA and also a success (0) or 'Keep me signed in?' prompt (50140), which only appears once sign-in completed. Check the order of events: if the success came last, the attacker is in. Revoke sessions now.` });
  }

  // Password-was-correct signals
  const enrol = ["50079", "50072"].filter((c) => all.codes.get(c));
  if (enrol.length && (all.fails || ips.some((i) => i.fails && i.pwOk))) {
    verdicts.push({ severity: "high", title: "Correct password + open MFA registration", detail: `${enrol.join(", ")} alongside failed passwords: whoever guessed the password may be able to register their own MFA method. Check Security info audit events now.` });
  }
  const hotIps = ips.filter((i) => i.fails > 0 && (i.pwOk > 0 || i.success > 0));
  if (hotIps.length) {
    verdicts.push({ severity: "high", title: "Escalate: password guessed from an attacking IP", detail: `${hotIps.map((i) => `${i.ip} (${plural(i.fails, "failure")} and ${i.success ? plural(i.success, "success") : ""}${i.success && i.pwOk ? " and " : ""}${i.pwOk ? `${i.pwOk} correct-password code${i.pwOk === 1 ? "" : "s"}` : ""})`).join("; ")}. The same source both failed and got past the password. Treat the affected accounts as compromised.` });
  } else if (pwOkCodes.length && all.fails) {
    verdicts.push({ severity: "high", title: "Escalate: failures mixed with correct-password codes", detail: `Failed passwords appear together with ${pwOkCodes.join(", ")}, which Entra only returns after the password was accepted. Find which accounts and IPs got past the password.` });
  } else if (pwOkCodes.length) {
    verdicts.push({ severity: "medium", title: "First factor succeeded", detail: `${pwOkCodes.join(", ")} ${pwOkCodes.length === 1 ? "is" : "are"} only reached after the correct password. If the source IP or device is not the user's, the password is compromised even though the sign-in was stopped.` });
  }
  if (!verdicts.length && events.length) {
    verdicts.push({ severity: "info", title: "No attack pattern recognised", detail: "No spraying, brute force, MFA fatigue or correct-password-after-failure pattern in this data. Still check unfamiliar IPs and countries." });
  }

  for (const v of verdicts) if (VERDICT_ATTACK[v.title]) v.attack = VERDICT_ATTACK[v.title];
  return { events, codes, unknown, ips, users, verdicts };
}

// ATT&CK techniques for the verdicts above, by title.
const VERDICT_ATTACK = {
  "Password spray pattern": "T1110.003",
  "Brute force against specific accounts": "T1110.001",
  "Many failed passwords": "T1110",
  "Possible MFA fatigue / push bombing": "T1621",
  "MFA prompt may have been approved": "T1621",
  "Correct password + open MFA registration": "T1098.005",
  "Escalate: password guessed from an attacking IP": "T1078.004",
  "Escalate: failures mixed with correct-password codes": "T1078.004",
};

export { CODES };
