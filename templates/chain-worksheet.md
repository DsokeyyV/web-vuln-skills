# Chain Planning Worksheet

> Use this to plan and track **multi-step exploit chains** before testing. Goal: prove the shortest safe path from a low/medium primitive to real impact, using own accounts/labs, with explicit stop points. See [chains/00-chain-engineering.md](../chains/00-chain-engineering.md) for philosophy and the chain library [01](../chains/01-ssrf-to-cloud.md)–[08](../chains/08-auth-bypass-to-admin.md).

---

## 1. Target & scope

| Field | Notes |
|---|---|
| Target / program | _Name, URL, scope rules link/notes_ |
| Engagement dates / rules | _Window, allowed testing, rate limits, forbidden actions, reporting channel_ |
| Accounts available | _Own test accounts, tenant isolation, admin test account (if provided), mailboxes, collaborator domain `$COLLAB`, lab instance_ |
| Out-of-scope / stop conditions | _e.g., no real-user data, no financial transactions, no cache poisoning on live URLs, stop before modifying IAM/DB config, no persistence_ |
| Environment versions | _Stack hints (headers, frameworks, JS bundles, error pages), known versions in labs for gadget reproduction_ |

---

## 2. Primitive inventory

List every finding/observation (even low severity) as a **link node**:

| # | Primitive | Where (endpoint/field) | Evidence status | Preconditions | Potential next links |
|---|---|---|---|---|---|
| P1 | _e.g., reflected XSS in support ticket_ | _/support/new `subject`_ | _Confirmed (callback)_ | _Victim views ticket (admin or support agent)_ | _CSRF token read → API token creation (P4); blind admin view (P2)_ |
| P2 | _SSRF (image fetch)_ | _/api/avatar `url`_ | _Blind confirmed via `$COLLAB`_ | _Auth user_ | _Cloud metadata (if reachable); internal admin panel_ |
| P3 | _IDOR invoice read_ | _GET /api/invoices/{id}_ | _Confirmed A→B own accounts_ | _Any user_ | _Invoice PII; numeric IDs; export endpoint (to test)_ |
| P4 | _API token creation endpoint_ | _POST /api/tokens_ | _Exists; no step-up authentication (to verify)_ | _Session_ | _Persistent access as victim_ |

**Primitive status key:** `Hypothesis` (not tested) · `Evidenced` (weak/ambiguous signal) · `Confirmed` (minimal proof on own/lab) · `Dead end` (tested, blocked; note why).

---

## 3. Chain graph (draft)

Draw the chain(s) from primitives to impact; prefer **shortest validated path** and mark uncertain links:

```text
[P1 reflected XSS]
      │ (victim = support admin; confirmed who views tickets)
      ▼
[same-origin fetch with admin session] ──► [admin-only endpoint read-only proof] ──► impact: admin data/PII
      │
      ├─ alternative: create API token as admin (step-up authentication required; test on own account) → persistent admin access
      └─ alternative: add attacker email to admin (current-password check enforced; test on own account)

[P2 blind SSRF] ──► [metadata] ──► [role creds] ──► [read-only identity check] ──► cloud impact
      │
      └─ fallback: internal-only service read (in-scope) → unknown data

[P3 IDOR invoice read] ──► [PII disclosure] (standalone impact)
      └─ combining with P1 (XSS exfiltrates CSRF token and reads invoices) adds nothing if IDOR is already any-user.
```

**Chain selection criteria:** highest impact per step, fewest unproven assumptions, least intrusive proof, avoid steps that touch real users or state. If a chain requires unverified assumptions (e.g., "admin views tickets"), mark as **potential** separately from validated chain.

---

## 4. Link validation table

For each link in the chosen chain, record: hypothesis → test → result → evidence → confidence.

| Link | Hypothesis | Test performed (lab/own accounts) | Result & evidence | Confidence (High/Med/Low) | Notes / next test |
|---|---|---|---|---|---|
| L1 | _Admin views support ticket rendered unsanitized_ | _Created ticket as A with marker; watch admin views/automation via callbacks_ | _Callback received from admin UA/IP; location redacted_ | _High if callback + admin session context evidence_ | _Confirm victim privileges; don't trigger destructive actions_ |
| L2 | _XSS can read CSRF token and call token-creation API_ | _In own session/browser console, fetch /api/tokens with token_ | _200 + token created (own account)_ | _High_ | _Revoke token_ |
| L3 | _Admin-created token has admin privileges_ | _Lab/test tenant only; call admin endpoint with created token_ | _200 admin marker; no PII exfil_ | _High/Lab_ | _Stop; report_ |
| L4 | _Unknown: step-up password needed for email change_ | _Tried endpoint on own account; 403 with password required_ | _Blocked; dead end unless bypass_ | _Dead end_ | _Prefer P3 path_ |

**Invalid assumptions log:** _write down failed hypotheses and what evidence killed them; avoids repeating and helps report "validated vs potential"._

---

## 5. Stop points & safety gates

Define **before testing** where each chain must stop to avoid harm:

| Chain | Safe proof target | Hard stop (do not cross) | Cleanup/coordination plan |
|---|---|---|---|
| XSS → ATO | Own account/test tenant; admin endpoint read-only proof with minimal redacted data if program allows | No real user/admin data exfiltration; no mass worm; no persistent admin creation on production | Revoke tokens, revert profile/email, remove XSS content where possible, note tickets for owner cleanup |
| SSRF → cloud | Role name + `sts get-caller-identity` (read-only identity) per program rules | No listing/downloading customer data, no IAM changes, no persistence, no touching out-of-scope accounts | Store no creds; report immediately; note stop point |
| IDOR → takeover | Own accounts A/B; email change to own mailbox then revert | No real users' objects; no bulk scraping; if real data appears, stop and report | Revert changes, delete test objects |
| Smuggling → cache | Lab/staging; test cache key with harmless marker; program-approved production scope only | Never poison real URLs with harmful content; never affect other users' requests; stop on 5xx/instability | Purge/expire test key; notify owner of accidental impact |
| Race → double spend | Test accounts/sandbox balances; smallest concurrency; stop at first duplicate | No real money/real financial resources without explicit coordination; no high concurrency/DoS | Revert test state; report with timestamps |

**Coordination triggers:** _financial flows, real admin XSS proof, cloud credentials with broad policies, SAML/IdP changes, anything whose test could affect real users or caches → ask program/owner before proceeding._ Record contact/response.

---

## 6. Evidence log

| Time (UTC) | Action | Request/response ID or file | Observed result | Redaction done? |
|---|---|---|---|---|
| _12:00_ | _Created test accounts A/B_ | _n/a_ | _A: attacker@example.test, B: victim-test@example.test_ | _yes (test accounts only)_ |
| _12:05_ | _Baseline: A fetches own invoice_ | _req-001.txt_ | _200, A invoice_ | _yes_ |
| _12:06_ | _A fetches B invoice (`$B_ID`)_ | _req-002.txt_ | _200, B marker shown_ | _yes (test data)_ |

- Store artifacts in an **encrypted/private** location outside this repo; redact before sharing/reporting.
- For browser-based proof: screenshots + HAR (redacted) + console logs; for OOB: collaborator/Interactsh export; for races: timestamps/parallel headers/state snapshots.

---

## 7. Chain impact summary (for report)

| Step | Finding ID | Validated? | Impact if validated | Evidence ref |
|---|---|---|---|---|
| L1 | F-01 | _Yes (lab/own account)_ | _XSS in admin view_ | _screenshot/callback log_ |
| L2 | F-01 | _Yes_ | _API token creation as victim_ | _req/response_ |
| L3 | F-02 | _Yes in test tenant_ | _Admin endpoint access_ | _response + note on real-data stop_ |

**Final narrative:** _Start from attacker capability → each link's validated result → final impact → simulated real-world scenario → stop point / what wasn't touched → severity rationale → layered fixes (fix root causes and defense-in-depth on links: CSP/step-up/authorization/IMDSv2, etc.)._

---

## 8. Remediation planning across the chain

_List fixes per link and cross-cutting; prioritize fixes that break the chain early and add defense-in-depth at later links._

| Link | Root cause | Primary fix | Defense-in-depth | Verification test |
|---|---|---|---|---|
| L1 | _missing output encoding in ticket subject_ | _contextual encoding_ | _CSP, sanitize rich text_ | _payload renders text_ |
| L2 | _token creation lacks step-up_ | _require password/WebAuthn_ | _rate limit, notify user, short scopes/expiry_ | _session-only request rejected_ |
| L3 | _admin endpoints trust token role/scope_ | _server-side authorization at token scope/role_ | _audit logs, alert new admin actions_ | _non-admin token 403_ |

---

## 9. Cleanup & post-test checklist

- [ ] All test tokens/API keys revoked/deleted; sessions logged out
- [ ] Test data/state reverted (emails, roles, names, objects); test accounts documented for owner removal
- [ ] Uploaded files/shells/log/session artifacts removed or cleanup coordinated
- [ ] Cache entries expired/purged; rate-limit counters noted; no lingering payloads
- [ ] No credentials/secrets stored in notes/repo; redaction verified
- [ ] Out-of-scope/real-user exposure check: none (or reported immediately with details/timeline)
- [ ] Evidence packaged and labeled; chain worksheet attached/filed privately
- [ ] Report drafted using [templates/finding.md](finding.md) per finding and combined chain narrative (mark validated vs potential)

---

## 10. Scratch notes

- _Open questions, hypotheses to test next, tooling commands, versions, program clarifications._
