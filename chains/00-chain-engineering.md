# Chain 00 — Chain Engineering: From Low/Medium Bugs to Critical Impact

> **You are here:** the mental model behind every chain in this folder · **Audience:** authorized pentesters, bug bounty hunters, AI agents · **Goal:** turn separate primitives into a validated, reproducible impact story — safely.

---

## TL;DR

Attackers rarely get a single "critical". They get a **primitive** (a small capability that crosses one trust boundary), then look for a **second primitive** that converts it into real impact. Chain engineering is the discipline of:

1. naming every primitive precisely,
2. listing what each one **unlocks** and what it **needs**,
3. validating each link with evidence,
4. respecting scope and safety at every hop,
5. reporting validated links separately from hypotheses.

A chain is only as strong as its weakest **validated** link. Unvalidated steps are hypotheses — label them.

---

## 1. Why chains matter

- **Bug triage is impact-driven.** A "medium" open redirect that leaks OAuth codes is an account-takeover chain. A "low" user enumeration combined with a weak reset flow is an admin takeover. A "critical" is often two mediums in a trench coat.
- **Defenders fix endpoints, not root causes.** A chain shows the shared root cause across multiple endpoints and makes the remediation argument concrete.
- **Bug bounty payouts follow demonstrated impact.** Programs pay for validated ATO, data access, or RCE — not for a payload list.
- **AI agents need an explicit graph.** Without a primitive model, an agent fires payloads at random and either stops at low findings or over-claims.

### Important scoring note

- Score the **chain** for business impact, and list the individual findings for remediation.
- Never inflate: if the last hop was not executed, say "validated to X; Y is a potential escalation based on Z". Most triagers reject speculative chains, but they respect clearly separated validated vs. hypothetical paths.

---

## 2. Primitive vocabulary

Use the same names across notes, worksheets, and reports.

| Primitive | Description | Typical sources | Unlocks |
|---|---|---|---|
| **P1. Reflect** | Attacker input appears in a response | Search, error pages, headers, APIs | XSS (if executable context), injection probes, cache poisoning |
| **P2. Read-other** | Read data belonging to another user/tenant | IDOR/BOLA, SQLi, GraphQL, export endpoints | PII, tokens, reset codes, API keys |
| **P3. Write-other** | Modify another user/tenant object | IDOR write, mass assignment, CSRF, XSS | Account takeover, privilege escalation, business logic abuse |
| **P4. Respond-as** | Control content on the origin | Stored XSS, cache poisoning, upload HTML/SVG | Session/action abuse, phishing, worming |
| **P5. Server-request** | Make the server send a request | SSRF, XXE, PDF/render jobs, webhooks | Internal services, cloud metadata, port scanning |
| **P6. Read-file** | Read server files | LFI, traversal, SQLi `LOAD_FILE`, XXE | Source, config, keys, credentials |
| **P7. Write-file** | Write server files | Upload, SQLi `INTO OUTFILE`, Zip Slip, log poisoning | Web shell, config override, cron/authorized_keys |
| **P8. Execute** | Run code/commands on a host | Command injection, SSTI, deserialization, upload+exec | Pivot, credentials, full compromise |
| **P9. Impersonate** | Act as another principal | Session theft, JWT forgery, OAuth/SAML flaws, CSRF | Privileged actions |
| **P10. Bypass-check** | Avoid an authorization or validation check | Method override, path normalization, header trust, race | Access, state change, limit bypass |
| **P11. Leak-token** | Obtain a secret/token | Info disclosure, XSS, IDOR, cache, referer, logs | Impersonation, reset, API access |
| **P12. Race** | Exploit timing between check and use | Concurrency windows | Limit overrun, double spend, duplicate state |
| **P13. Desync** | Cause proxy/backend disagreement | Request smuggling, header normalization | Cache poison, ACL bypass, credential capture |

### The two questions

For every primitive ask:

1. **What does this unlock?** (next primitive or objective)
2. **What does it need?** (preconditions: auth, role, feature flag, network path, victim interaction, timing)

If an answer needs another primitive you do not have, write it down as a **gap** and hunt for it.

---

## 3. The chain graph

```
        [Attacker input]
               │
        ┌──────▼──────┐        preconditions
        │  Primitive  │◄────── (auth, token, path, timing, victim)
        └──────┬──────┘
               │ unlocks
        ┌──────▼──────┐
        │  Primitive  │  ← look for glue: same origin, same token,
        └──────┬──────┘    same ID, same browser, same network
               │
        ┌──────▼──────┐
        │  Objective  │  ATO · tenant data · admin · RCE · cloud
        └─────────────┘
```

### Glue: what connects primitives

- **Identity glue** — same user ID, email, session cookie, auth token, API key.
- **Origin glue** — same browser origin lets XSS read CSRF tokens, call APIs, register service workers.
- **Trust glue** — a component trusts another's output (proxy→backend, validator→parser, partner→platform).
- **Network glue** — the server can reach an internal host; a file read reveals its hostname/port.
- **File-path glue** — an upload path is readable/includable by another feature.
- **Timing glue** — a check and an action are separated in time (races).
- **Data-flow glue** — stored input is later interpreted by a different component (second-order).

---

## 4. Six composition patterns

### Pattern 1 — Reflection + trust = script execution

- **Input:** attacker string reflected in an executable context (HTML/JS/attribute/cache).
- **Need:** page visited by a victim with useful privileges; filter/CSP bypass if present.
- **Examples:** reflected XSS → CSRF token read → change email → ATO; stored XSS → admin session → create API token.
- **Pages:** [vulns/03-xss.md](../vulns/03-xss.md), [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md), [chains/02-xss-to-account-takeover.md](02-xss-to-account-takeover.md).

### Pattern 2 — Data access + missing object check = confidentiality breach

- **Input:** an object identifier you can choose.
- **Need:** authenticated low-priv session; predictable/leaked ID (numeric, UUID, email, slug).
- **Examples:** IDOR on invoice API → other tenant's invoice → PII; GraphQL `node(id:)` → admin object; export endpoint ignoring tenant filter.
- **Pages:** [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md), [vulns/15-api-graphql.md](../vulns/15-api-graphql.md), [chains/07-idor-to-takeover.md](07-idor-to-takeover.md).

### Pattern 3 — Server-side request + reachable trust = cloud/internal takeover

- **Input:** a URL, host, or file path the server fetches.
- **Need:** egress/route to target (metadata IP, internal service, cloud API); response returned or OOB channel.
- **Examples:** SSRF → `169.254.169.254` → IAM role credentials → S3; SSRF → `gopher://` Redis → write cron; XXE → internal metadata.
- **Pages:** [vulns/06-ssrf.md](../vulns/06-ssrf.md), [vulns/07-xxe.md](../vulns/07-xxe.md), [chains/01-ssrf-to-cloud.md](01-ssrf-to-cloud.md).

### Pattern 4 — Leak + identity = account takeover

- **Input:** a leaked token/code/secret, or the ability to control where it is sent.
- **Need:** the token is live, single-use, or reusable; attacker can present it; the victim/tenant is in scope.
- **Examples:** password reset token in API response (IDOR) → reset admin; OAuth code via open redirect → exchange; Host header poisoning → reset link to `$COLLAB`; JWT secret in JS/source → forge admin.
- **Pages:** [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md), [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md), [chains/08-auth-bypass-to-admin.md](08-auth-bypass-to-admin.md).

### Pattern 5 — Write + execution = RCE

- **Input:** content or filename the server will store and later execute/include/interpret.
- **Need:** path known/guessable, handler enabled, permissions, or another primitive (LFI include, config override).
- **Examples:** upload PHP/JSP webshell → RCE; SQLi `INTO OUTFILE` → webroot → webshell; LFI + log poisoning → include → RCE; deserialization → gadget → `system()`; SSTI → RCE.
- **Pages:** [vulns/11-file-upload.md](../vulns/11-file-upload.md), [vulns/12-deserialization.md](../vulns/12-deserialization.md), [chains/03-sqli-to-rce.md](03-sqli-to-rce.md), [chains/04-lfi-to-rce.md](04-lfi-to-rce.md), [chains/05-upload-to-rce.md](05-upload-to-rce.md).

### Pattern 6 — Desync + shared infrastructure = mass impact

- **Input:** ambiguous HTTP framing or cache-key mismatch.
- **Need:** shared connection/cache reached by other users; a diverging front-end/back-end parser; cache stores the poisoned response.
- **Examples:** request smuggling → poison cached `/` → stored XSS for every visitor; cache deception → cache stores `/account` for `/account.css` → PII leak; Host header → cache poisoning.
- **Pages:** [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md), [vulns/17-cache-poisoning-deception.md](../vulns/17-cache-poisoning-deception.md), [chains/06-request-smuggling-to-cache-poison.md](06-request-smuggling-to-cache-poison.md).

---

## 5. Chain discovery method

### Step 1 — Inventory primitives, not findings

After mapping the app, write every capability that crosses a trust boundary, even if "low":

```
P1 reflect  /search?q=           (HTML-escaped)
P3 write    PUT /api/profile     (can set displayName, avatar URL)
P5 request  POST /api/preview    (fetches URL server-side)
P6 read     GET /files?name=     (looks up local path)
P11 leak    GET /api/me          (returns session JWT in JSON)
```

### Step 2 — Build "what this unlocks / what it needs"

| Primitive | Unlocks | Needs |
|---|---|---|
| Reflect in HTML | P4 respond-as | No escaping, victim view, or bot |
| Avatar URL fetch | P5 server-request | Allowlist bypass / redirect / DNS |
| JWT in `/api/me` | P9 impersonate | XSS / CORS / cache / leak |
| `PUT /api/profile` | P3 write-other | BOLA on user ID, or mass assignment `role` |

### Step 3 — Look for glue between existing primitives

- Does the reflected input also appear inside an attribute/JS block somewhere else?
- Does the API return more fields than the UI needs (token, role, internal IDs)?
- Does any endpoint accept a URL/file path and also have an IDOR?
- Does an uploaded filename appear in a response header, admin panel, or error page?
- Does a stored field get consumed by a different service (report generator, PDF renderer, email template)?
- Does the front-end read `postMessage` / `location.hash` / `document.referrer` into a sink?

### Step 4 — Hypothesize the shortest chain

For each objective (ATO, tenant data, admin, RCE, cloud), write the minimal link list. Prefer **fewer hops with higher confidence** over a long speculative chain. Mark each link:

- **Validated** — executed and evidence captured.
- **Observed** — behavior indicates the primitive but escalation not attempted.
- **Hypothesis** — plausible, needs a missing precondition.

### Step 5 — Validate one link at a time

Use the chain worksheet ([templates/chain-worksheet.md](../templates/chain-worksheet.md)). For each link capture the raw request/response, timestamps, test accounts, and a one-line reproduction. After each link, re-check safety and scope before the next.

---

## 6. Worked example — from "low" to ATO in a lab

Target: `app.lab.example` (your own lab). Accounts: `victim@lab.example` (role: user), `admin@lab.example` (role: admin, registered with the same app).

| # | Link | Request / action | Result | Status |
|---|---|---|---|---|
| 1 | Findings: `GET /api/users/me` returns `reset_token` for the current user only. | `GET /api/users/me` with victim session | JSON includes `password_reset_token` | Validated |
| 2 | `GET /api/users/{id}` is meant for admins, but lacks a role check (BOLA). | `GET /api/users/123` with victim session (ID of admin, harvested from `/api/team`) | Returns admin object incl. `password_reset_token` | Validated |
| 3 | Reset endpoint accepts token + new password. | `POST /account/reset` with admin token and new password | 200; admin password set | Validated (on own lab admin) |
| 4 | Log in as admin. | `POST /login` with new credentials | Session with `role: admin` | Validated |
| 5 | Admin-only export confirms impact read-only. | `GET /admin/export` | 200, admin content | Validated |

Chain: **BOLA read (`P2`) → leaked reset token (`P11`) → password reset → impersonate admin (`P9`) → admin access**. Individual finding severity may be "medium IDOR", but the demonstrated impact is full admin takeover. Evidence: paired raw requests, token redacted, two accounts, timestamps. Cleanup: restore admin password (or lab reset), delete test sessions.

**What not to do:** don't run step 3 against a real customer/admin account in production without explicit permission for that impact class; don't dump the full user table; don't keep the session.

---

## 7. Safety and scope in chains

Chains multiply both impact and risk. Apply stricter rules than for a single bug.

1. **Every hop must be in scope.** If a primitive lets you reach an out-of-scope host (another tenant, a third-party SaaS, a corporate system), stop at the observation and report it. Do not interact with it.
2. **No real-user victims.** Prefer your own second account as "victim". If the program allows testing against real accounts (rare), use one designated by the program or ask first.
3. **Minimum data.** Prove access with the smallest number of records and redact PII. One invoice, one reset token, one object — not a dump.
4. **No persistence in production.** No webshells, cron jobs, new admins, or keys left behind. If a write is unavoidable for proof, use an obviously test artifact and remove it immediately; record what you did.
5. **Cloud chains are extra-sensitive.** Viewing metadata/role policies may be allowed; reading bucket contents, creating keys, or changing IAM almost never is. Stop at proving read access unless authorized for that impact.
6. **Mass-impact primitives** (cache poisoning, request smuggling, stored XSS, worms) can affect real users. Test only in labs or with the program's explicit blessing and a harmless, unique marker; never poison a shared production cache for other users.
7. **Denial of service is not a chain.** Resource exhaustion, races that corrupt production state, or "bricking" flows are out of bounds unless a program explicitly authorizes it (it usually doesn't).
8. **Stop conditions:** service instability, real user data beyond minimum, unexpected access, or any sign of live impact → stop, document, report.

---

## 8. Evidence for chains

Per link, capture:

- Exact raw request/response (or command + output), with `$TIMESTAMP`.
- Account marker (`userA`/`userB`/`admin-test`) and session identifiers redacted.
- What changed or was read, with proof limited to the minimal record.
- The precondition that made it work (role, feature flag, token, browser).

Chain report format:

```text
Chain title:
Final impact:            e.g., Admin account takeover → export customer PII (read-only proof)
Validated links:         1 → 2 → 3
Hypothetical links:      none / link 4 (cloud metadata; blocked by IMDSv2 in this environment)
Scope confirmations:     all targets in scope; user accounts owned by tester
Evidence paths:          evidence/chain-01/step1.png, step2.txt, ...
Cleanup:                 admin password reset to original; sessions revoked; test records removed
```

Then in the finding, separate:

- **Confirmed impact:** what you actually demonstrated.
- **Potential impact:** what the chain would enable if an unvalidated precondition holds; state the precondition explicitly.

---

## 9. Anti-patterns

| Anti-pattern | Why it hurts |
|---|---|
| "Low open redirect, but maybe OAuth → ATO" with no validation | Triagers reject speculative chains; you lose credibility |
| Chaining through another real user's account | Scope/ethics violation; potential legal issue |
| Using production admins for write steps | Real impact on the business; unacceptable even if in scope |
| Ignoring preconditions | The chain only works when a token is in localStorage **and** XSS exists **and** the victim has the role |
| Chain that requires DoS/race flooding | Out of bounds or unreliable evidence |
| Not cleaning up | Leaves shells, changed passwords, test data |
| Reporting the same bug 5 times per chain | Noise; report once, list the chain |
| Presenting automated tool output as validated | Tools lie; validate manually with paired controls |

---

## 10. Remediation philosophy

Fix **each link**, then fix the **root cause** shared by the chain.

| Link | Root cause | Primary fix |
|---|---|---|
| BOLA object read | Missing object-level authz | Server-side policy per object/action, session-derived identity |
| Token returned by API | Sensitive data in response | DTO/output filtering, never return reset tokens |
| Weak reset flow | Token reusable/leak-prone | Single-use, short-lived, hashed, bound to purpose/user |
| Admin takeover | No re-auth/step-up, no anomaly detection | Re-auth, MFA, session rotation, alerts on role changes |
| Cloud metadata reachable | Egress + IMDSv1 | IMDSv2, least-priv IAM, egress allowlist |

A chain report with per-link fixes is often more valuable to defenders than the payout itself.

---

## 11. Chain index

| Chain | Starting primitive → Final impact | When to use it |
|---|---|---|
| [01 — SSRF to cloud](01-ssrf-to-cloud.md) | Server-side request → cloud credentials → account/role access | URL fetch, webhooks, PDF/image processing |
| [02 — XSS to ATO](02-xss-to-account-takeover.md) | Script execution → session/token → account actions | Reflected/stored/DOM XSS, admin panels |
| [03 — SQLi to RCE](03-sqli-to-rce.md) | SQL injection → files/commands → host compromise | DB privileges and DBMS features allow |
| [04 — LFI to RCE](04-lfi-to-rce.md) | File include/read → secrets/logs → code execution | `page=`, `file=`, template/skin includes |
| [05 — Upload to RCE](05-upload-to-rce.md) | File write → handler/config → execution | Avatar/import/attachment features |
| [06 — Smuggling to cache poison](06-request-smuggling-to-cache-poison.md) | HTTP desync → shared cache → mass impact | Proxy/backend disagreement, cache |
| [07 — IDOR to takeover](07-idor-to-takeover.md) | Object read/write → tokens/email/role → ATO | APIs, multi-tenant SaaS, exports |
| [08 — Auth bypass to admin](08-auth-bypass-to-admin.md) | Reset/JWT/OAuth/SAML/MFA flaws → admin | Auth flows, SSO, MFA |

---

## 12. Chain checklist

- [ ] Every primitive listed: source → context → sink → precondition
- [ ] Chain drawn as a graph; glue identified (identity, origin, trust, network, path, timing)
- [ ] Each link tagged validated / observed / hypothesis
- [ ] Minimum-proof plan defined **before** executing escalation
- [ ] Victim accounts are own test accounts; no real-user data
- [ ] Each hop checked against scope; out-of-scope reached → stopped and reported
- [ ] Cloud/mass-impact steps have explicit permission or are left hypothetical
- [ ] Raw evidence and timestamps stored per link; secrets redacted
- [ ] Cleanup executed and logged
- [ ] Report separates confirmed vs potential impact and remediation per link

---

## 13. References

- [templates/chain-worksheet.md](../templates/chain-worksheet.md) — fill-in worksheet
- [AGENTS.md](../AGENTS.md) — safety tiers and stop conditions
- [docs/00-reading-guide.md](../docs/00-reading-guide.md) — evidence discipline
- [SKILL.md](../SKILL.md) — agent workflow and output contract
- OWASP: Threat Modeling, Authorization Cheat Sheet, Attack Surface Analysis
- PortSwigger Research: exploit chains, request smuggling, cache poisoning, OAuth/SAML research

**Next:** [01 — SSRF to cloud](01-ssrf-to-cloud.md) · [Vulnerability index](../README.md#vulnerability-classes--zero-to-advanced) · [Chain worksheet](../templates/chain-worksheet.md)
