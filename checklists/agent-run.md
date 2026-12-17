# Agent Run Checklist — Phase Gates from Scope to Cleanup

Use this checklist for every agent-led or agent-assisted authorized web assessment. Copy it into the engagement workspace (`notes/agent-run.md`) and tick a box only when there is an artifact or observation to support it. Pair with [docs/03-agent-workflow.md](../docs/03-agent-workflow.md), [templates/agent-engagement-brief.md](../templates/agent-engagement-brief.md), and [templates/attack-surface.tsv](../templates/attack-surface.tsv).

> **Authorized use only.** If authorization, scope, or the allowed impact tier is unclear, stop and ask before sending active traffic.

---

## 0. Pre-flight — authorization and scope

- [ ] Target owner/program and exact authorization basis recorded (owned, lab/CTF, or explicit program policy)
- [ ] Written authorization or program scope URL saved/referenced in `notes/agent-brief.md`
- [ ] In-scope assets listed (domains, URLs, APIs, mobile app IDs, accounts)
- [ ] Out-of-scope assets and third-party services listed
- [ ] Test accounts, roles, and tenants identified; credentials stored outside notes (labels only)
- [ ] Allowed impact classes and safety tiers stated; Tier 2 approvals recorded per class
- [ ] Forbidden tests recorded (DoS, brute force, data download, social engineering, etc.)
- [ ] Rate limits, test window, callback infrastructure, and reporting format recorded
- [ ] "End-to-end active testing approved" is explicitly **yes** or **no**; default is **no** (stop after Phase 2)

## 1. Phase 1 — Frame

- [ ] Engagement restated in one paragraph (target, authorization, goal)
- [ ] Brief completed at `notes/agent-brief.md`
- [ ] Unknown authorization/scope fields resolved with the user or engagement stopped
- [ ] Scope summary copied accurately for reuse in the final report
- [ ] Phase 2 review gate confirmed (or explicit end-to-end approval recorded)

## 2. Phase 2 — Recon and attack-surface map

### Layer 0 — Passive

- [ ] Certificate transparency / passive subdomain sources collected within scope
- [ ] DNS records reviewed; wildcard DNS checked before trusting results
- [ ] Archives and passive URL sources collected (`waybackurls`, `gau`, etc.)
- [ ] Public repos, docs, job posts, and mobile app references checked for host/API hints
- [ ] No interaction with out-of-scope hosts discovered during passive recon

### Layer 1 — Inventory and fingerprint

- [ ] Live hosts probed with status, redirects, title, TLS, and tech detection
- [ ] Headers, cookies, auth provider, CDN/WAF, API hints, and error behavior recorded
- [ ] Stack mapped to likely attack surface (e.g., SPA, Spring, Laravel, Django, ASP.NET, Node, GraphQL)
- [ ] Wildcard vhost behavior calibrated

### Layer 2 — Surface discovery

- [ ] Random nonexistent path baseline captured (status, size, words, headers, timing)
- [ ] Soft-404 behavior understood; content discovery filtered before use
- [ ] Content/path discovery run with explicit rate/thread caps and read-only methods where appropriate
- [ ] Vhosts discovered and recorded; in-scope names resolved/added only as permitted
- [ ] High-value files checked (`robots.txt`, `sitemap.xml`, `.git`, `.env`, backups, swagger/OpenAPI, `actuator`, GraphQL paths, source maps)
- [ ] Parameters harvested from archives, forms, JSON, headers, cookies, path segments, and GraphQL args
- [ ] JavaScript bundles downloaded; source maps checked; routes, hidden params, API bases, feature flags, DOM sinks, and secrets clues mined
- [ ] API docs/schemas reviewed; documented vs. observed endpoints and version drift compared
- [ ] 401/403 surfaces and alternative methods/versions recorded where in scope
- [ ] `scripts/web-recon.sh` output reviewed (if used); deeper manual JS/API/auth mapping completed

### Layer 3 — Auth, session, and workflow map

- [ ] Test accounts created/verified for each available role and tenant
- [ ] Auth endpoints mapped: login, registration, reset, MFA, refresh, logout, SSO/OAuth/SAML
- [ ] Cookie flags and session behavior recorded (`HttpOnly`, `Secure`, `SameSite`, rotation, logout invalidation)
- [ ] JWT/OAuth/SAML token structure inspected (claims/metadata only; no live tokens in notes)
- [ ] Authorization matrix drafted: anon / User A / User B / manager / admin
- [ ] Stateful workflows and transitions mapped (checkout, invite, reset, role change, KYC)
- [ ] Third-party integrations, webhooks, OAuth apps, and callback URLs noted within scope

### Layer 4 — Triage and attack-surface artifacts

- [ ] `recon/endpoints.tsv` created from [templates/attack-surface.tsv](../templates/attack-surface.tsv) and kept current
- [ ] Each candidate input has source, transform, sink guess, context, auth boundary
- [ ] Factors scored 1–5 where possible (impact, exposure, sink likelihood, attacker control, novelty)
- [ ] Top hypotheses routed via the [SKILL.md](../SKILL.md) routing table
- [ ] `notes/research-notes.md` updated with assets, tech, tested classes, and dead ends
- [ ] Out-of-scope observations and untested surfaces recorded explicitly
- [ ] Phase 2 handoff delivered: snapshot, inventory, endpoint table path, auth map, top 10 hypotheses, blockers
- [ ] **Gate:** no exploit payloads sent before map review (unless end-to-end active testing was explicitly approved)

## 3. Phase 3 — Hypotheses and prioritization

- [ ] Queue contains a small set of hypotheses (typically 3–5) prioritized by score
- [ ] Each hypothesis has a source → transform → sink chain and an auth boundary
- [ ] Each hypothesis names the likely vulnerability class and matching document/payload card
- [ ] Each hypothesis has a safe proof plan and a stop condition
- [ ] Novelty/likelihood evidence recorded (new endpoint, version drift, JS clue, workflow gap)
- [ ] Low-value or out-of-tier ideas parked rather than tested

## 4. Phase 4 — Minimal proof

- [ ] Baseline response captured for each tested input
- [ ] Negative control sent and compared against the baseline
- [ ] Smallest context-correct probe sent (no multi-stage payloads until the primitive is understood)
- [ ] Independent confirmation obtained where possible (boolean + time, callback + difference, two files, two accounts)
- [ ] Filter/WAF/auth behavior characterized from responses before any bypass attempt
- [ ] WAF bypass only attempted if allowed and after a specific control hypothesis
- [ ] Raw request/response saved under `http/` or `evidence/` with timestamp and note
- [ ] No destructive mode, mass exploit, unattended scanner, or high-volume brute force used
- [ ] Status updated in `recon/endpoints.tsv` / `notes/hypotheses.md`: confirmed, candidate, ruled out, or blocked
- [ ] Testing stopped at the first proof sufficient for the finding

## 5. Phase 5 — Bounded escalation and chains

- [ ] For each next step: real impact increase confirmed
- [ ] Next step is necessary for the report (not curiosity)
- [ ] Next step remains non-destructive and within the approved tier and scope
- [ ] Tier 2 approval sought before state change/data access/auth bypass/file upload if not pre-approved
- [ ] Only one bounded step executed per validated primitive
- [ ] Chain worksheet recorded validated vs. hypothetical steps separately
- [ ] SSRF/metadata/file/DB checks stopped at safe proof; no unnecessary credential use or data extraction

## 6. Phase 6 — Evidence and report

- [ ] Finding severity justified with CVSS 3.1/4.0 or program rubric
- [ ] Exact asset, method, path, preconditions, and scope recorded
- [ ] Minimal reproduction included as raw request/response or command sequence with placeholders
- [ ] Root cause explained at the parser/trust-boundary level (code/config where observable)
- [ ] Impact demonstrated with safe proof; unverified escalation labeled as hypothesis/needs validation
- [ ] Remediation addresses root cause plus defense in depth
- [ ] References included (standards, CVEs, primary research, internal doc links)
- [ ] Report follows the 7-part output contract in [SKILL.md](../SKILL.md) §7 and [AGENTS.md](../AGENTS.md)
- [ ] Coverage summary states what was tested, ruled out, blocked, and not tested
- [ ] Secrets/PII/tokens redacted from report and notes

## 7. Phase 7 — Cleanup and handoff

- [ ] Test uploads/files removed or documented as authorized
- [ ] Test accounts/records/invites/callbacks cleaned up where authorized
- [ ] `notes/cleanup-log.md` records every change made or left behind
- [ ] No persistence, backdoors, scheduled jobs, or extra accounts left
- [ ] Evidence paths, blockers, and next tests handed off to the reviewer/owner
- [ ] Workspace kept out of git and outside this repository

---

## Hard stop conditions

Stop immediately and report if you observe any of the following:

- Authorization or scope is unclear, expired, or contradicted by program rules.
- Active testing causes instability, errors, or signs of real-user impact.
- You reach an out-of-scope host through a redirect, SSRF, pivot, or external link.
- Unexpected access to real sensitive data or personal data beyond minimal proof.
- A requested technique is destructive, Tier 3, or forbidden by the program.
- A WAF/rate-limit response spikes unexpectedly; reduce rate or stop.
- Cleanup cannot be completed safely.

## Phase sign-off

| Phase | Key artifact/evidence | Status (done / blocked / n/a) | Reviewer/date |
|---|---|---|---|
| 1 Frame | `notes/agent-brief.md` | | |
| 2 Recon & map | `recon/endpoints.tsv`, notes | | |
| 3 Hypotheses | `notes/hypotheses.md` | | |
| 4 Proof | raw requests/responses | | |
| 5 Escalation | chain worksheet / one-step evidence | | |
| 6 Report | finding docs + summary | | |
| 7 Cleanup | `notes/cleanup-log.md` | | |
