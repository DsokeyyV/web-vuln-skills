# Finding Report Template

> Copy this template for each confirmed finding. Keep it concise, evidence-first, and safe: **redact secrets, tokens, cookies, PII, and real-user data**. Use only own accounts/test tenants; note what you did **not** touch.

---

## Metadata

| Field | Value |
|---|---|
| **Finding title** | _Short, specific, impact-oriented (e.g., "IDOR in `/api/invoices/{id}` exposes any customer's invoice PDF")_ |
| **Severity** | _Critical / High / Medium / Low / Info — with CVSS 4.0 vector (or 3.1 if required by program)_ |
| **CVSS** | _e.g., CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N — adjust; or program's scale_ |
| **Category** | _e.g., Broken Access Control → IDOR/BOLA; CWE-639_ |
| **OWASP mapping** | _e.g., OWASP Top 10 2021 A01; API1:2023 BOLA; WSTG-ATHZ-02_ |
| **Affected asset(s)** | _Host/URL/API/mobile app version_ |
| **Status** | _Confirmed / Validated chain / Potential (explain)_ |
| **Report date / researcher** | _Date; handle/name (per program rules)_ |
| **Program / engagement** | _Program name/ID; scope reference_ |

---

## 1. Summary

_2–4 sentences a non-technical triager can understand: what is broken, who can exploit it, what they can access/change, and why it matters. Avoid jargon without explanation._

> **Example (placeholder, remove):** The invoice download API authorizes requests by checking only that a user is logged in, not that the invoice belongs to them. Any authenticated user can change the numeric invoice ID to download other customers' invoices, including billing addresses and payment metadata.

---

## 2. Affected components & preconditions

- **Endpoint(s)/feature(s):** _method + path + parameters_
- **Authentication required:** _Yes/No; role/tenant_
- **User interaction:** _None / link click / admin bot view / etc._
- **Preconditions:** _e.g., user must have at least one invoice; attacker needs a valid account_
- **Scope evidence:** _link to program scope/policy entry if applicable_

---

## 3. Root cause

_Describe the technical root cause precisely. Include the relevant code/config/behavior if known (from source review, error messages, black-box behavior, documentation)._

- **Broken trust/assumption:** _e.g., server uses `user_id` from request body for ownership; authorization middleware checks only authentication; JWT `role` claim trusted without server-side lookup; sanitizer allowlist includes `id`/`name` enabling DOM clobbering_
- **Where:** _handler/controller/library/config_
- **Why existing controls don't help:** _e.g., CSRF token present but XSS runs same-origin; WAF does not inspect JSON body; HttpOnly cookie doesn't prevent same-origin fetch_

---

## 4. Steps to reproduce

_Numbered, deterministic, starting from a clean account/setup. Use placeholders (`$TARGET`, `A_ID`, `B_ID`) or clearly marked test values. State required accounts and setup._

1. _Create two accounts A (`attacker@example.test`) and B (`victim-test@example.test`); note B's object ID `$B_ID`. (Both accounts owned by researcher.)_
2. _Log in as A and send the following request:_
   ```http
   GET /api/... HTTP/1.1
   Host: $TARGET
   Authorization: Bearer <A_TOKEN>
   ```
3. _Observe response: `200 OK` with B's data (`victim-test@example.test`, marker `B-marker-7f3a`)._
4. _Negative control: same request with A's own ID returns A's data; unauthenticated request returns 401; request with B's token returns B's data (expected)._
5. _Cleanup: revert any state change; delete test objects/tokens._

---

## 5. Proof of concept & evidence

### 5.1 Requests / responses (redacted)

```http
### Request (as A)
GET /api/... HTTP/1.1
Host: $TARGET
Authorization: Bearer [REDACTED_A_TOKEN]

### Response
HTTP/1.1 200 OK
Content-Type: application/json

{"id":"$B_ID","email":"victim-test@example.test","marker":"B-marker-7f3a"}
```

### 5.2 Impact demonstration (own accounts/lab only)

_Show the minimal validated consequence, e.g., downloaded B's invoice PDF (first page redacted), created API key usable from attacker machine, token accepted by admin endpoint on test tenant, callback in collaborator log for blind issue. Do not include real-user data or live secrets._

- **Evidence files/screenshots:** _names + short captions; redact_
- **Timeline/timestamps:** _if relevant (race, token expiry, cache TTL)_

---

## 6. Impact

_Explain realistic exploitation and business impact; separate **validated** from **potential** impact._

| Dimension | Assessment |
|---|---|
| **Confidentiality** | _e.g., Any authenticated user can read any customer's invoices (names, addresses, amounts, last4 card) — no special access needed; ID sequential → enumerable_ |
| **Integrity** | _e.g., Can change another user's email → account takeover via password reset_ |
| **Availability** | _e.g., None / mass action possible? (describe limits)_ |
| **Affected users** | _All users / admins / tenant X / single test user demonstrated_ |
| **Exploitability** | _Auth required, no interaction, ID predictability, rate limits/WAF constraints_ |
| **Chain** | _If part of chain, map primitives: finding 1 → finding 2 → final impact; mark validated vs potential ([chains/00-chain-engineering.md](../chains/00-chain-engineering.md))_ |

**Validated:** _what you actually showed on own accounts/lab._  
**Potential:** _reasonable escalation not exercised (state why, e.g., requires admin XSS; no real admin targeted)._

---

## 7. Security controls encountered

- _Authentication/session type, MFA, CSRF, CORS, CSP, WAF, rate limits, sanitizer, cache, framework, TLS/headers._
- **Bypasses used:** _e.g., XSS same-origin bypasses CSRF; Host header accepted despite allowlist on main domain; JWT role claim trusted by admin API._
- **False-positive checks:** _negative controls, why this is not intended behavior (docs/UI expectations, cross-account boundary)._

---

## 8. Severity rationale

- _Why this severity (tie to validated impact + exploitability + scope + data sensitivity + user interaction)._
- _If lower/higher than CVSS suggests, explain._
- _Compare with program's severity taxonomy/examples if available._
- _What would increase/decrease severity: e.g., if all users affected, if admin role required, if only self-XSS, if rate limited._

---

## 9. Remediation

_Prioritized, specific, and layered. Include root-cause fix first, then defense-in-depth and verification tests._

1. **Primary fix:** _e.g., enforce ownership check in query (`WHERE id = ? AND customer_id = ?`), return 404; reject client-supplied `user_id`; parameterize; allowlist output fields._
2. **Additional hardening:** _e.g., random opaque IDs (defense-in-depth), rate limits, audit logs, WAF rules as temporary mitigation only._
3. **Tests:** _specific regression tests (two-account authorization test for this endpoint, negative tests), CI checks._
4. **References:** _OWASP/CWE/relevant docs ([references.md](../references.md))._

---

## 10. Cleanup & safety statement

- [ ] Used own test accounts/tenant/lab only; no real-user data accessed/downloaded
- [ ] No persistent backdoors/webshells/admin accounts created; state changes reverted
- [ ] Tokens/keys/artifacts created during testing revoked/deleted
- [ ] Cache entries/uploaded files/log artifacts cleaned or reported for cleanup
- [ ] Secrets/PII redacted from this report; no live credentials stored
- [ ] Out-of-scope systems untouched; any accidental exposure reported immediately

_Notes:_ _e.g., "Test API key created for A was revoked at 12:34 UTC; B's display name was changed and restored; test account B remains for reproduction and can be removed by the team."_

---

## 11. Remediation verification (optional, for retest)

- _How the owner can verify the fix: expected status/response for cross-account request, logs/alerts, tests run._
- _Retest result/date/evidence when available._

---

## 12. References & appendices

- _Raw requests (redacted), payloads (benign markers), tool versions, relevant docs/source snippets (redacted), timestamps, related findings._
- _Internal links: [templates/chain-worksheet.md](chain-worksheet.md) if part of a chain; [templates/research-notes.md](research-notes.md) for working notes (do not attach sensitive notes)._
