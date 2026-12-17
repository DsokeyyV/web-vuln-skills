# Per-Target Research Notes Template

> Run this sheet for each target/engagement. Fill as you go; keep **secrets/PII/tokens out** of these notes (redact or reference an encrypted vault). Pair with [templates/agent-engagement-brief.md](agent-engagement-brief.md), [templates/attack-surface.tsv](attack-surface.tsv), [templates/chain-worksheet.md](chain-worksheet.md), and [templates/finding.md](finding.md).

---

## 0. Engagement snapshot

| Field | Value |
|---|---|
| Target / program | _Name + link to scope/rules_ |
| Dates / timezone | _Start–end; log times in UTC_ |
| Rules of engagement | _Rate limits, forbidden tests (DoS, social engineering, physical, real-user impacts), allowed auth, reporting channel, bounty/NDA notes_ |
| Scope domains/IPs/apps | _Explicit list; include mobile/APIs/out-of-scope notes_ |
| Credentials/test accounts | _Usernames/emails/labels only (no passwords here); where credentials are stored_ |
| Contact / escalation | _Program contact, coordinator for critical/sensitive findings_ |
| Tooling environment | _Kali/Parrot VM, Burp project file, collaborator domain, VPN/proxy, wordlists_ |

---

## 1. Asset inventory

### 1.1 Domains / subdomains

| Host | Source (crt.sh, subfinder, scope list) | Resolved IP(s) | Tech (headers, title, favicon) | HTTP/HTTPS, ports | Auth model | Notes / status |
|---|---|---|---|---|---|---|
| _app.example.com_ | _manual_ | _203.0.113.10_ | _Nginx, React SPA, /api_ | _443_ | _Session cookie_ | _Primary target_ |
| _api.example.com_ | _JS bundle_ | _203.0.113.11_ | _Express/Node_ | _443_ | _JWT_ | _Swagger at /docs_ |

- **Out-of-scope hosts observed:** _list; do not touch; note for awareness._
- **Cloud/CDN/WAF:** _Cloudflare/AWS/CloudFront/Akamai; WAF behavior (blocks, rate limits)_.
- **Mobile apps:** _APK/IPA versions, endpoints, pinning, secrets ([vulns/21](../vulns/21-information-disclosure-secrets-misconfig.md))_.

### 1.2 Endpoint/route map

| Feature | Method & path | Auth/role | Inputs/params | Interesting behavior | Tested | Finding |
|---|---|---|---|---|---|---|
| _Login_ | _POST /api/auth/login_ | _none_ | _email, password_ | _JWT in response; rate limit not yet tested_ | _yes_ | _no_ |
| _Invoices_ | _GET /api/invoices/{id}_ | _user_ | _id_ | _Sequential IDs; owner check pending_ | _yes_ | _F-01 IDOR_ |

_Use Burp site map/JS crawler + manual browsing; export only sanitized lists here._

---

## 2. Technology fingerprint

| Layer | Observation | Evidence |
|---|---|---|
| Web server/CDN | _Server header, Via, CDN headers_ | _curl -I output (redacted)_ |
| Language/framework | _Errors, headers (X-Powered-By), cookie names, JS framework, source maps_ | _notes_ |
| Front-end | _React/Vue/Angular version, build hashes, source maps (present/absent), JS libs (jQuery etc.)_ | _bundle URLs_ |
| Auth/session | _Cookie names/flags, JWT alg/claims, OAuth/SAML providers, MFA_ | _decoded token headers (claims only, no tokens)_ |
| Database/backend hints | _Error strings, timing, ORM patterns, GraphQL introspection_ | _notes_ |
| API style | _REST/GraphQL/gRPC/WebSocket; versioning; API docs exposure (open/closed)_ | _notes_ |
| Cloud/infra | _S3 buckets, CDN, metadata hints, third-party SaaS_ | _notes_ |

---

## 3. Attack surface notes by class

Use the vulnerability pages/checklists for methodology; record what was tested and results (not full payload logs — keep raw evidence separate).

| Class | Surfaces tested / observations | Status (tested clean / candidate / finding / N/A) | Finding ID |
|---|---|---|---|
| Recon & content discovery | _Burp crawl, ffuf wordlists, robots/sitemap, .git, backups, Actuator, Swagger_ | _Candidate: /.git/HEAD returns 200 — confirm real Git metadata_ | _F-02 (candidate)_ |
| Auth/session/JWT/OAuth/SAML ([14](../vulns/14-auth-session-jwt-oauth-saml.md)) | _Reset flow, MFA, JWT claims, OAuth linking_ | _Candidate: reset Host-header probe points own email link to collaborator — validate token_ | |
| Access control/IDOR ([13](../vulns/13-access-control-idor.md)) | _Two accounts A/B, tenant test, admin routes with user token_ | _F-01 IDOR invoice_ | |
| Injection: SQL/NoSQL/LDAP/XPath ([01](../vulns/01-sql-injection.md), [02](../vulns/02-nosql-ldap-xpath.md)) | _Search/filter/sort/JSON body/GraphQL args_ | _tested clean (parameterized); candidate: sort param_ | |
| XSS ([03](../vulns/03-xss.md)) | _Reflected/stored/DOM, admin views, name/comment/support_ | _Candidate: stored in ticket subject — admin view testing pending_ | |
| CSRF/CORS ([04](../vulns/04-csrf.md), [05](../vulns/05-cors.md)) | _State-changing endpoints, CORS with credentials, Origin reflection_ | _Candidate: CORS allows https://evil.test with credentials_ | |
| SSRF ([06](../vulns/06-ssrf.md)) | _URL params: avatar fetch, webhook test, import URL, PDF generator_ | _Blind SSRF confirmed to collaborator via avatar URL_ | |
| XXE ([07](../vulns/07-xxe.md)) | _XML/SVG/DOCX/SOAP/SAML endpoints_ | | |
| LFI/traversal/RFI ([08](../vulns/08-lfi-rfi-traversal.md)) | _Download endpoints, templates, lang switcher_ | | |
| Command injection ([09](../vulns/09-command-injection.md)) | _Ping/network tools, converters, backup, git features_ | | |
| SSTI ([10](../vulns/10-ssti.md)) | _Email/PDF/invoice templates, name fields rendered in reports_ | | |
| File upload ([11](../vulns/11-file-upload.md)) | _Avatar, attachments, import ZIP/CSV, SVG; storage and serving location noted_ | | |
| Deserialization ([12](../vulns/12-deserialization.md)) | _Cookies, hidden fields, ViewState, Java/PHP/Python blobs, JSON type fields_ | | |
| API/GraphQL ([15](../vulns/15-api-graphql.md)) | _BOLA, GraphQL introspection, batching, field auth, rate limits_ | | |
| Request smuggling/cache ([16](../vulns/16-request-smuggling.md), [17](../vulns/17-cache-poisoning-deception.md)) | _Cache headers, unkeyed headers (Param Miner), CDN/proxy stack_ | _X-Cache present; cacheable HTML under test; staged probes only_ | |
| Host header/redirect/CRLF ([18](../vulns/18-host-header-open-redirect-crlf.md)) | _Reset/invite/email links, redirect params, header reflection_ | | |
| Client-side/prototype pollution ([19](../vulns/19-prototype-pollution-client-side.md)) | _JS sinks, postMessage, launcher/jQuery, DOM Invader scan_ | | |
| Race conditions ([20](../vulns/20-race-conditions.md)) | _Coupons, limits, OTP, verification, invites, balance (test accounts only)_ | | |
| Info disclosure/secrets/misconfig ([21](../vulns/21-information-disclosure-secrets-misconfig.md)) | _JS/source maps, .env, git, Actuator, errors, headers, buckets (target-owned only)_ | | |
| Business logic | _Workflow skip, negative amounts, plan limits, refunds (scope/safety first)_ | | |

---

## 4. Hypotheses & queue

| Priority | Hypothesis / test idea | Why promising | Test plan (safe) | Status | Result/learning |
|---|---|---|---|---|---|
| P1 | _Support ticket XSS fires for admin bot_ | _Markers in ticket; admin panel renders HTML; stale CSP suspected_ | _Create ticket on own account with benign callback; watch collaborator_ | _open_ | |
| P2 | _Password reset link uses X-Forwarded-Host_ | _App behind proxy; reset flow sends link_ | _Request reset for own account with XFH=$COLLAB; inspect email_ | _open_ | |
| P3 | _Sort param injectable in /api/orders?sort=_ | _Sort reflected in response order; error differs with quote_ | _Boolean/time probes on own account; check WAF_ | _open_ | |

_Keep the queue small and revisit after each finding; prioritize by impact × likelihood × safety._

---

## 5. Findings log (working)

| ID | Title | Type | Status | Severity (prelim) | Evidence (redacted refs) | Notes / chain links |
|---|---|---|---|---|---|---|
| F-01 | _IDOR invoice PDF_ | _BOLA_ | _Confirmed_ | _High_ | _req-002, resp-002_ | _Test export endpoint next_ |
| F-02 | _Git exposure /.git/HEAD_ | _Info disclosure_ | _Candidate_ | _TBD_ | _curl output_ | _If dump works → source → secrets_ |

_Link to report-ready details in separate finding docs ([templates/finding.md](finding.md))._

---

## 6. Dead ends / ruled out (with why)

- _Login SQLi: parameterized queries; a single quote returns 500 but there is no boolean or time difference; recheck the error body before marking clean._
- _SSRF to metadata: sink blocks 169.254.169.254 and rejects DNS lookups; redirect test returned 302 to an allowlisted external host only; metadata unreachable directly — note IMDSv2 requirement in report._
- _Source maps: 200 but only vendor source, no secrets._

---

## 7. Scope/safety checks during testing

- [ ] Only in-scope hosts tested; out-of-scope links not followed
- [ ] Own test accounts used for cross-account/auth tests; no real users' data accessed
- [ ] Rate limits respected; no DoS/brute-force/bulk enumeration; no heavy scanners without approval
- [ ] Reset/invite emails sent only to own mailboxes; no spam
- [ ] Cache/smuggling tests confined to labs/staging or approved test keys with harmless markers
- [ ] Race/financial tests coordinated and stopped at first proof
- [ ] Secrets/PII/tokens not pasted into this sheet or shared channels; redacted in evidence
- [ ] Any accidental exposure/impact reported immediately

---

## 8. References & local lab mapping

- _Stack/version → labs for reproducing issues: e.g., "Node/Express + EJS 3.x → local lab for prototype pollution gadgets"; "PHP 7.4 + PEAR → lfi-labs log/session poisoning"; "Spring Boot Actuator → lab container"._
- _Useful links: [labs.md](../labs.md), [references.md](../references.md), [SKILL.md](../SKILL.md), [checklists/](../checklists/web-app.md)._
- _Custom lab setup notes (Dockerfiles, compose, seed data) kept in private local repo, not here._

---

## 9. Timeline

| Time (UTC) | Event / action | Result |
|---|---|---|
| _10:00_ | _Started recon; Burp project created; subdomains enumerated_ | _12 live hosts in scope, 3 out-of-scope noted_ |
| _10:30_ | _Crawled app with test account A; mapped 24 endpoints_ | _API docs at /api/docs; GraphQL at /graphql_ |
| _11:00_ | _Created account B; baseline IDOR tests_ | _F-01 confirmed on invoices_ |

---

## 10. Report readiness checklist

- [ ] Each finding has minimal proof, redacted requests/responses, impact, same-origin/victim context if relevant, cleanup note
- [ ] Chains documented with validated vs potential steps ([templates/chain-worksheet.md](chain-worksheet.md)); stop points respected
- [ ] Negative controls recorded for each finding; false positives filtered
- [ ] Severity/taxonomy mapped (CVSS 4.0, OWASP/CWE, program scale); remediation actionable for developers
- [ ] Evidence files organized/labeled; secrets redacted; no sensitive data stored in this repo
- [ ] Test data/state cleaned up; tokens revoked; accounts/artifacts documented for owner
- [ ] Final scope/safety review completed before submission
