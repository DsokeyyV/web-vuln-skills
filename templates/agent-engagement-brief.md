# Agent Engagement Brief — Authorization, Scope, and Phase Gates

> Fill this before the first active request. Save the completed copy in the private engagement workspace at `notes/agent-brief.md`. Do **not** put passwords, API keys, session tokens, or live secrets in this file — use labels and a vault reference. If any required authorization/scope field is unknown, stop and ask.
>
> Pair with [docs/03-agent-workflow.md](../docs/03-agent-workflow.md), [AGENTS.md](../AGENTS.md), and [checklists/agent-run.md](../checklists/agent-run.md).

---

## 1. Authorization and contacts

| Field | Value |
|---|---|
| Target owner / organization | _..._ |
| Engagement / program name | _..._ |
| Authorization basis | _Owned asset / Lab or CTF / Bug bounty program / Written pentest contract_ |
| Policy / scope URL or written authorization reference | _..._ |
| Engagement dates / timezone | _..._ |
| Emergency / security contact | _..._ |
| Report recipient and format | _..._ |
| Severity rubric | _CVSS 3.1 / CVSS 4.0 / Program rubric (attach)_ |

- [ ] I have confirmed this target is authorized for the testing described below.
- [ ] I know how to report accidental out-of-scope impact or sensitive-data exposure immediately.

---

## 2. Scope

### In scope

| Asset / target | Type | Notes (environment, auth, restrictions) |
|---|---|---|
| _https://app.example.test_ | _Web app_ | _..._ |
| _https://api.example.test_ | _REST/GraphQL API_ | _..._ |
| _..._ | _Mobile backend / domain / IP / app ID_ | _..._ |

### Out of scope / exclusions

| Asset / category | Reason / rule |
|---|---|
| _Third-party SaaS, shared CDN, partner hosts_ | _Out of scope; report observations only_ |
| _..._ | _..._ |

- [ ] Subdomains, API versions, mobile APIs, and staging hosts that are **not** listed above are treated as out of scope unless confirmed.
- [ ] Redirects, SSRF responses, or pivots reaching new hosts are treated as observations only until scope is confirmed.

---

## 3. Accounts, roles, and credentials

| Label | Role / tenant | Purpose | Where credentials are stored (vault / password manager ref) |
|---|---|---|---|
| _user-a_ | _Standard user, tenant A_ | _Cross-user/IDOR tests_ | _vault item ..._ |
| _user-b_ | _Standard user, tenant B_ | _Cross-tenant tests_ | _vault item ..._ |
| _admin-lab_ | _Admin (lab only)_ | _Privilege checks_ | _vault item ..._ |

- [ ] No passwords/tokens are stored in this brief or in markdown notes.
- [ ] Test accounts are owned by the tester or explicitly provided for testing.
- [ ] Account creation rates and email/mailbox domains followed program rules.

---

## 4. Rules of engagement

| Rule | Value |
|---|---|
| Allowed testing classes / techniques | _Passive OSINT; read-only active probes; benign payloads; OOB callbacks; (list approved classes)_ |
| Forbidden techniques | _DoS, resource exhaustion, brute force, password spraying, spam, social engineering, physical, mass exploitation, data destruction, persistence_ |
| Rate limit / concurrency | _e.g., max 5 req/s per host; 1 active scanner; no crawling off host_ |
| Testing window | _..._ |
| Callback / OOB infrastructure | _Burp Collaborator / interactsh host you control; allowed domains_ |
| Data handling | _Minimum proof only; no bulk extraction; redact PII/tokens; do not store real user data_ |
| Cleanup expectations | _Remove uploads/test records; log actions; no persistence_ |
| Tool restrictions | _Only tools in policy; ask before installing or running scanners_ |

---

## 5. Safety tiers and phase approvals

| Tier / phase | Approved? | Notes / approver |
|---|---|---|
| **Tier 0** — passive OSINT, public files, analysis | _yes / no_ | _Allowed in scope_ |
| **Tier 1** — non-destructive active probes, benign payloads, callbacks | _yes / no_ | _Rate-limited; specific classes above_ |
| **Tier 2** — auth bypass, state change, file upload/write, limited data access, privilege escalation | _yes / no per class_ | _Needs explicit approval per impact class; smallest proof; clean up_ |
| **Tier 3** — destructive, DoS, mass targeting | **Never** | _Not permitted under this engagement_ |
| Stop after Phase 2 for map review? | _yes / no_ | _Default: yes_ |
| End-to-end active testing pre-approved? | _yes / no_ | _If yes, list approved tiers/classes and limits above_ |
| Scope-change approver / contact | _..._ | _..._ |

---

## 6. Copy-ready scope summary for the agent prompt

Replace placeholders; paste together with the Phase 1–2 prompt in [docs/03-agent-workflow.md](../docs/03-agent-workflow.md) §12.

```text
Authorization basis: <owned / lab / program policy + reference>
In scope: <assets>
Out of scope / third parties: <list>
Accounts / roles / tenants: <labels>
Allowed impact tiers/classes: <e.g., Tier 0-1 only; named Tier 2 classes if approved>
Forbidden: <DoS, brute force, data download, ...>
Rate limit / window: <...>
Callback infrastructure: <...>
Reporting format: <...>
End-to-end active testing approved: <yes/no>
Stop after Phase 2 for review: <yes/no>
```

---

## 7. Example (lab / training engagement)

```text
Authorization basis: Owned lab VM; app.example.test resolves to 10.10.10.20 in my local lab
In scope: https://app.example.test, https://api.example.test
Out of scope: All internet hosts, third-party SaaS, email addresses other than tester-owned mailboxes
Accounts / roles / tenants: user-a (tenant A), user-b (tenant B), admin-lab — credentials in vault
Allowed impact tiers/classes: Tier 0-1 (passive, read-only probes, benign XSS/SQLi/SSRF/callback proofs)
Forbidden: Tier 2-3, DoS, brute force, bulk data export, persistence, spam
Rate limit / window: Max 5 req/s per host; lab is available 24/7
Callback infrastructure: Burp Collaborator / interactsh host controlled by tester
Reporting format: Markdown findings using templates/finding.md; CVSS 3.1; evidence in local workspace
End-to-end active testing approved: no — stop after Phase 2 with attack-surface map and top hypotheses
Stop after Phase 2 for review: yes
```
