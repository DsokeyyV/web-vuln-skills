# Web Application Engagement Checklist

> Authorized testing only. Tick an item only when it is done, scoped, and backed by saved evidence. Use [templates/research-notes.md](../templates/research-notes.md) for notes and [templates/finding.md](../templates/finding.md) for every confirmed issue. Stop and ask when scope, approved impact class, or rate limits are unclear.

**Engagement:** `$ENGAGEMENT` · **Target:** `$TARGET` · **Tester:** ____________ · **Date:** ____________

---

## 0. Scope & Rules

Read first: [SKILL.md](../SKILL.md) · [AGENTS.md](../AGENTS.md) · [docs/00-reading-guide.md](../docs/00-reading-guide.md)

- [ ] Written authorization or bug-bounty policy saved with the engagement
- [ ] In-scope assets listed explicitly (hosts, paths, APIs, mobile backends, third parties)
- [ ] Out-of-scope assets listed (third-party SaaS, payment processors, CDNs, shared infrastructure)
- [ ] Forbidden classes confirmed (DoS, brute force, social engineering, spam, physical, malware)
- [ ] Approved impact tier per test class (read-only, state change, auth bypass, file write, data access)
- [ ] Rate limits, test windows, and required request headers (`X-Bug-Bounty`, User-Agent) recorded
- [ ] Test accounts, roles, tenants, and credentials provisioned; production user accounts avoided
- [ ] Stop conditions agreed (instability, real-user data, out-of-scope host, legal or ToS concern)
- [ ] Evidence rules set (redaction, storage location, retention, no real user data in reports)
- [ ] Cleanup owner and method agreed (test objects, uploads, accounts, callbacks, scheduled jobs)
- [ ] Emergency contact and disclosure channel recorded

---

## 1. Passive Recon

Reference: [docs/01-recon-and-attack-surface.md](../docs/01-recon-and-attack-surface.md) · [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md)

- [ ] Root domain and known hostnames collected; scope filtering applied before saving
- [ ] Subdomains enumerated passively (CT logs, passive DNS, search, certificates)
- [ ] Historical URLs and parameters collected (archives, Wayback, Common Crawl, URLScan)
- [ ] Public documents reviewed (PDF, Office, sitemaps, robots.txt, security.txt, API docs)
- [ ] Public JS bundles inspected for endpoints, keys, feature flags, internal hostnames
- [ ] Certificate transparency reviewed for forgotten or staging hostnames
- [ ] Public code and package registries checked for org-owned repos, secrets, CI configs
- [ ] Tech fingerprint guessed from headers, cookies, error pages, and static assets
- [ ] DNS records reviewed (MX, TXT/SPF/DMARC, CNAME to cloud providers, dangling records)
- [ ] Cloud and third-party services identified; confirmed in scope before any active test
- [ ] Search-engine exposure checked (`site:`, indexed admin panels, exposed files)
- [ ] Every discovered host tagged `in scope` / `out of scope` / `needs confirmation`

```bash
# Passive collection examples (examples only; keep within scope)
subfinder -d "$HOST" -all -silent | sort -u > recon/subdomains.txt
curl -s "https://crt.sh/?q=%25.$HOST&output=json" | jq -r '.[].name_value' | sort -u
cat recon/subdomains.txt | grep -E '^(staging|dev|test|admin|api)\.'
```

---

## 2. Map & Baseline

Reference: [docs/01-recon-and-attack-surface.md](../docs/01-recon-and-attack-surface.md) · [templates/research-notes.md](../templates/research-notes.md)

- [ ] Live hosts probed with `httpx` (status, title, tech, TLS, CDN, redirects)
- [ ] Non-standard ports checked on in-scope hosts
- [ ] Virtual hosts tested (Host header, SNI, default pages, dev/internal vhosts)
- [ ] API surface mapped (REST, GraphQL, SOAP, WebSocket, mobile/partner versions)
- [ ] Auth levels mapped (anonymous, user, manager, admin, support, service account)
- [ ] Tenant boundaries mapped (single tenant, multi-tenant, org/workspace headers)
- [ ] Burp/ZAP scope configured; proxy and CA verified
- [ ] Parameters extracted from HTML forms, JS, API specs, and traffic
- [ ] Hidden parameters guessed from naming patterns and JS references
- [ ] Baseline captured for every interesting endpoint (status, length, timing, headers, body hash)
- [ ] Negative control recorded for each identifier/parameter (invalid value of the same shape)
- [ ] Tools selected and rate-limited; automation never exceeds approved impact tier
- [ ] Test matrix ranked by sink likelihood, impact, proof safety, and novelty

```bash
cat recon/subdomains.txt | httpx -silent -sc -title -tech-detect -follow-redirects -o recon/live.txt
ffuf -u "$TARGET/FUZZ" -w "$WORDLIST" -rate 20 -mc 200,204,301,302,401,403,405 -o recon/dirs.json
curl -sk -D - -o /dev/null "$TARGET/" -H "Host: $HOST"
```

---

## 3. Client-Side

Reference: [vulns/03-xss.md](../vulns/03-xss.md) · [vulns/05-cors.md](../vulns/05-cors.md) · [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md) · [vulns/19-prototype-pollution-client-side.md](../vulns/19-prototype-pollution-client-side.md) · [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md)

- [ ] Reflected XSS tested across HTML, attribute, JS string, URL, CSS, and JSON contexts
- [ ] Stored XSS tested in profiles, comments, support tickets, filenames, imports, admin views
- [ ] DOM XSS sources and sinks traced in JS (`location`, `hash`, `postMessage`, `innerHTML`, `eval`)
- [ ] XSS tested in less obvious sinks (PDF/CSV export, email templates, markdown, SVG, rich text)
- [ ] Prototype pollution tested via query strings, JSON bodies, and `postMessage` (client and server)
- [ ] `postMessage` handlers checked for missing origin validation and dangerous sinks
- [ ] DOM clobbering reviewed (named elements shadowing global IDs/objects)
- [ ] CORS policies tested with arbitrary, null, and lookalike origins; credentials and preflight checked
- [ ] Open redirect tested on login, logout, OAuth, SSO, invite, and payment return parameters
- [ ] CSP reviewed for bypasses (missing `default-src`, JSONP, Angular, unsafe-inline, nonce reuse)
- [ ] Client storage reviewed (`localStorage`, `sessionStorage`, IndexedDB, cookies) for tokens/PII
- [ ] Source maps, debug builds, and leftover comments inspected for hidden endpoints and secrets
- [ ] Third-party scripts and tag managers reviewed for supply-chain exposure
- [ ] Clickjacking / framing protections checked (where in scope for the program)

---

## 4. Injection

Reference: [docs/02-injection-primer.md](../docs/02-injection-primer.md) · [vulns/01-sql-injection.md](../vulns/01-sql-injection.md) · [vulns/02-nosql-ldap-xpath.md](../vulns/02-nosql-ldap-xpath.md) · [vulns/07-xxe.md](../vulns/07-xxe.md) · [vulns/09-command-injection.md](../vulns/09-command-injection.md) · [vulns/10-ssti.md](../vulns/10-ssti.md)

- [ ] SQLi tested on numeric, string, `ORDER BY`, `LIMIT`, JSON, and header/cookie contexts
- [ ] SQLi confirmed with boolean and a second oracle (error, time, UNION, or OOB callback)
- [ ] NoSQL injection tested (`$ne`, `$gt`, `$where`, `$regex`, operator injection in JSON and query)
- [ ] LDAP filter injection tested in login, search, and directory lookups
- [ ] XPath injection tested in XML-backed login and search features
- [ ] OS command injection tested with benign time and OOB probes in every mapped command sink
- [ ] Argument injection tested (URLs, git, archive, image/PDF converters, CLIs with option flags)
- [ ] Template injection tested with arithmetic probes in text, subject, PDF, email, and name fields
- [ ] XXE tested in XML/SOAP/SVG/DOCX/XLSX inputs (file read, SSRF, error-based, blind OOB)
- [ ] CRLF / header injection tested in redirects, cookies, filenames, and email-related inputs
- [ ] Email header injection tested in contact, invite, and notification forms (no spam to third parties)
- [ ] Log injection tested (newline/control chars reflected in admin log viewers or downstream parsers)
- [ ] Second-order injection seeded (names, filenames, imports) and triggered in admin/export paths
- [ ] SQLMap/automation kept low-risk and scoped (`--level`, `--risk=1`, no destructive options)
- [ ] Filter/WAF behavior noted; bypasses attempted only with [bypass/00-waf-filter-bypass.md](../bypass/00-waf-filter-bypass.md)

```bash
# Safe time-based confirmation (adjust DB syntax to fingerprint)
curl -sk -w 'time_total=%{time_total}\n' -o /dev/null "$TARGET/search?q=abc' AND (SELECT 1)=1-- -"
# OOB check: start a listener you control
interactsh-client -v
```

---

## 5. Server-Side

Reference: [vulns/06-ssrf.md](../vulns/06-ssrf.md) · [vulns/08-lfi-rfi-traversal.md](../vulns/08-lfi-rfi-traversal.md) · [vulns/11-file-upload.md](../vulns/11-file-upload.md) · [vulns/12-deserialization.md](../vulns/12-deserialization.md) · [chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md)

- [ ] SSRF tested on URL fetchers, webhooks, imports, PDF/image renderers, previews, and integrations
- [ ] SSRF bypasses tested only to the degree needed (IP formats, redirects, DNS rebinding, allowlists)
- [ ] SSRF callback proof captured with `$COLLAB`; internal responses used only for benign proof
- [ ] Cloud metadata endpoints identified as potential targets; read-only stop rule respected (see cloud checklist)
- [ ] LFI tested on `page`, `file`, `path`, `template`, `lang`, download, and preview parameters
- [ ] Path traversal tested with encoded, double-encoded, and absolute path variants
- [ ] RFI tested only where egress and scope allow; callback domain owned by tester
- [ ] File upload tested (extension, MIME, magic bytes, polyglots, filename tricks, archive extraction)
- [ ] Uploaded files stored outside webroot? Checked direct URL access and content-type handling
- [ ] Deserialization tested in cookies, tokens, session state, ViewState, RPC, and message queues
- [ ] Deserialization probes are DNS/HTTP-only first; no gadget chains that write files or run commands
- [ ] RCE surfaces ranked (upload + handler, template, command argument, deserialization, DB features)
- [ ] Server-side prototype pollution checked via JSON merge endpoints and error/timing oracles
- [ ] Source/config disclosure reviewed for credentials and cloud identities (see [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md))

---

## 6. Auth & Session

Reference: [checklists/auth.md](auth.md) · [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [vulns/04-csrf.md](../vulns/04-csrf.md) · [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md) · [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md)

- [ ] Registration flow reviewed (duplicate identity, email/phone verification, invite codes, role fields)
- [ ] Login logic tested (response manipulation, type juggling, empty passwords, SQL/NoSQL bypass)
- [ ] Account enumeration tested on login, registration, reset, and invite flows (timing and messages)
- [ ] Password policy and brute-force safeguards checked manually at low volume only
- [ ] Password reset tested (token entropy, expiry, single use, binding, IDOR, race, response manipulation)
- [ ] Reset/email links tested for Host header poisoning and open redirect
- [ ] MFA tested (enrollment, verification, bypass, reset, backup codes, remember-me, race)
- [ ] OAuth/OIDC flows tested (redirect_uri, state, PKCE, scope, account linking, token leakage)
- [ ] SAML tested (signature validation, XSW, replay, RelayState, XXE)
- [ ] JWT tested (`none`, algorithm confusion, weak keys, `kid`/`jku`/`x5u`, claims, expiry)
- [ ] Session cookie flags reviewed (`Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, prefixes)
- [ ] Session rotation and fixation tested at login, privilege change, and logout
- [ ] Logout and session invalidation tested server-side (token/cookie replay after logout)
- [ ] CSRF tested on state-changing requests and login/logout endpoints

---

## 7. Access Control

Reference: [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md) · [vulns/15-api-graphql.md](../vulns/15-api-graphql.md) · [chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md) · [checklists/api.md](api.md)

- [ ] IDOR / BOLA tested on every object identifier (read, update, delete, export, download)
- [ ] Identifier types tested (sequential, UUID, encoded, hashed, indirect references)
- [ ] Cross-user tests run with two accounts; cross-tenant tests run with two tenants (`$TENANT`)
- [ ] BFLA tested (user calling admin endpoints, admin calling super-admin, service-level functions)
- [ ] Tenant isolation tested via headers, subdomains, JWT claims, and body fields
- [ ] Mass assignment tested (role, `isAdmin`, `tenantId`, `verified`, balance, owner fields)
- [ ] Forced browsing tested on admin panels, internal routes, backup files, and API versions
- [ ] HTTP method and header bypass tested (`X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`)
- [ ] GraphQL tested for field-level authorization, `node(id:)`, mutations, and batching
- [ ] Insecure direct object references in exports, reports, notifications, and file URLs reviewed
- [ ] Access control matrix built and compared against actual responses

---

## 8. Business Logic

Reference: [vulns/20-race-conditions.md](../vulns/20-race-conditions.md) · [vulns/04-csrf.md](../vulns/04-csrf.md)

- [ ] Core workflows mapped end to end (state machine + side effects)
- [ ] Multi-step flows tested for skipping steps, replaying steps, and out-of-order requests
- [ ] Payments tested for amount/currency tampering, negative values, refunds, and idempotency
- [ ] Coupons, credits, and points tested for reuse, stacking, and rounding abuse
- [ ] Limits tested (quotas, free-tier limits, trial expiry, seats) with minimal safe overrun
- [ ] Race conditions tested with single-packet/last-byte sync only where permitted
- [ ] Negative values, zero, decimals, huge numbers, and type confusion tested in money/quantity fields
- [ ] Invitation and referral flows tested for reward abuse and self-referral
- [ ] Approval workflows tested for self-approval and bypass via direct request
- [ ] Cancellation, downgrade, and deletion flows tested for residual access
- [ ] Findings expressed in business impact (financial, data, reputation), not only technical diff

---

## 9. Infrastructure & Config

Reference: [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) · [vulns/17-cache-poisoning-deception.md](../vulns/17-cache-poisoning-deception.md) · [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md) · [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md) · [vulns/05-cors.md](../vulns/05-cors.md)

- [ ] HTTP methods enumerated per endpoint (PUT, DELETE, PATCH, OPTIONS, TRACE; TRACE disabled)
- [ ] Security headers reviewed (HSTS, CSP, `X-Content-Type-Options`, `Referrer-Policy`, COOP/COEP)
- [ ] Cookie configuration reviewed across all subdomains and paths
- [ ] TLS configuration checked (protocols, ciphers, certificate names, expired/mismatched certs)
- [ ] CORS reviewed on API and static endpoints
- [ ] Cache behavior reviewed (`X-Cache`, `Age`, `Vary`, cache keys) for poisoning and deception
- [ ] Host header handling tested (password reset, redirects, cache, routing, absolute URLs)
- [ ] Information disclosure reviewed (stack traces, debug pages, `.git`, `.env`, backups, source maps)
- [ ] Debug, admin, and monitoring endpoints checked for missing auth (with scope confirmation)
- [ ] Default credentials tested on admin panels in scope (single attempt, no spraying)
- [ ] Object storage references checked for public listing, ACLs, and predictable names (no deletion)
- [ ] Deprecated API versions, beta features, and internal hostnames checked for weaker controls

---

## 10. Advanced

Reference: [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) · [vulns/17-cache-poisoning-deception.md](../vulns/17-cache-poisoning-deception.md) · [vulns/20-race-conditions.md](../vulns/20-race-conditions.md) · [chains/00-chain-engineering.md](../chains/00-chain-engineering.md) · [bypass/00-waf-filter-bypass.md](../bypass/00-waf-filter-bypass.md) · [bypass/01-encoding-and-parsers.md](../bypass/01-encoding-and-parsers.md)

- [ ] HTTP desync / request smuggling probed with timing-safe detection only (no poisoning real users)
- [ ] Front-end/back-end differences mapped (HTTP/2 downgrade, header normalization, CL/TE handling)
- [ ] Cache poisoning tested with unkeyed headers and cache deception with path confusion
- [ ] Race conditions tested on coupons, withdrawals, MFA, resets, and invite acceptance
- [ ] Second-order flows triggered end to end and evidence captured at each hop
- [ ] Chains built from confirmed primitives; each link labeled validated or hypothetical
- [ ] WAF/filter fingerprinting completed before heavy bypass work; root cause understood
- [ ] Encoding and parser differentials used only after the plain payload was confirmed blocked
- [ ] Chain worksheet completed ([templates/chain-worksheet.md](../templates/chain-worksheet.md)) for each multi-step finding
- [ ] Exploit reliability reproduced at least twice; timing or nondeterminism documented

---

## 11. Evidence & Reporting

Reference: [templates/finding.md](../templates/finding.md) · [templates/chain-worksheet.md](../templates/chain-worksheet.md)

- [ ] Every finding reproduced from a clean session using raw requests (curl/Burp), not screenshots alone
- [ ] Minimal proof saved (one record, one callback, one state change)
- [ ] Raw request and response snippets stored with timestamps
- [ ] Redaction applied (`[REDACTED]` for victim data, tokens, passwords, cookies)
- [ ] Root cause stated at code/config/sink level, not just "parameter is vulnerable"
- [ ] Impact separated into demonstrated (tested) and potential (not tested)
- [ ] CVSS 3.1 vector and score justified; program rubric applied where required
- [ ] Chain potential documented with validated vs hypothetical labels
- [ ] Remediation gives a primary root-cause fix plus defense in depth
- [ ] Retest steps written so a defender can verify the fix independently
- [ ] Cleanup actions listed (what was created, changed, or removed)
- [ ] Report reviewed for scope accuracy, placeholder hygiene, and no unsupported claims

---

## 12. Post-Engagement

- [ ] All test objects, uploads, accounts, webhooks, and callbacks removed or disabled
- [ ] Any state changes verified reverted (profiles, settings, orders, roles)
- [ ] Test credentials revoked; tokens and API keys rotated with the owner where exposed
- [ ] Evidence storage reviewed for PII minimization and retention policy
- [ ] Cleanup log and final scope statement delivered to the client
- [ ] Retest scheduled and performed against the fixed version
- [ ] Retest findings recorded (fixed, partially fixed, not fixed, regression)
- [ ] Lessons learned captured (what worked, dead ends, tooling gaps)
- [ ] Final report archived in the agreed location; no secrets committed to shared repos

```bash
# Final verification snapshots (redacted before sharing)
curl -sk -D headers.txt -o body.txt "$TARGET/"
grep -iE 'strict-transport|content-security|x-frame|referrer-policy|set-cookie' headers.txt
```

---

**Related:** [checklists/api.md](api.md) · [checklists/auth.md](auth.md) · [checklists/cloud.md](cloud.md) · [templates/research-notes.md](../templates/research-notes.md) · [templates/finding.md](../templates/finding.md) · [templates/chain-worksheet.md](../templates/chain-worksheet.md)
