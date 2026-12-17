# 03 — Agent Workflow: Scope → Recon → Proof → Report

> **Audience:** AI agents and human operators using this repository for authorized web security testing.
> **Purpose:** Turn [SKILL.md](../SKILL.md) and [AGENTS.md](../AGENTS.md) into an auditable, phase-gated engagement: map first, prove minimally, escalate only when justified, and leave evidence a defender can reproduce.
>
> **Authorized use only.** No active request, scan, or payload without confirmed authorization, explicit scope, and agreed rules of engagement.

---

## 1. Load order and source of truth

| File | Role in an engagement |
|---|---|
| [AGENTS.md](../AGENTS.md) | Always-on operating contract: non-negotiable rules, safety tiers, phases, response format |
| [SKILL.md](../SKILL.md) | Skill entry point: scope gate, operator loop, routing table, evidence standard, output contract |
| `docs/03-agent-workflow.md` (this page) | Phase runbook: inputs, gates, artifacts, prompts, and definition of done |
| [docs/00-reading-guide.md](00-reading-guide.md) | Conventions, workspace layout, baseline/negative-control/evidence discipline |
| [docs/01-recon-and-attack-surface.md](01-recon-and-attack-surface.md) | Detailed recon layers, JS/API/auth mapping, scoring, checklists |
| [docs/02-injection-primer.md](02-injection-primer.md) | Source → transform → sink mental model and context taxonomy |
| [templates/agent-engagement-brief.md](../templates/agent-engagement-brief.md) | Fill before any active request: authorization, scope, tiers, phase approvals |
| [templates/attack-surface.tsv](../templates/attack-surface.tsv) | Endpoint/input inventory with scoring columns |
| [templates/research-notes.md](../templates/research-notes.md) | Per-target notes: assets, auth model, tested classes, dead ends |
| [templates/finding.md](../templates/finding.md) / [templates/chain-worksheet.md](../templates/chain-worksheet.md) | Report-ready finding and chain validation |
| [checklists/agent-run.md](../checklists/agent-run.md) | Phase-exit quality gate for agent-led runs |
| [scripts/web-recon.sh](../scripts/web-recon.sh) | Optional safe first-pass HTTP recon (no brute force, port scan, or exploitation) |

### Loading the skill

- **Agents that read `AGENTS.md` from the project root** (for example, coding agents opened inside a clone of this repository): `AGENTS.md` supplies the baseline contract automatically; still read `SKILL.md` and this runbook before active work.
- **Agents with a skills loader:** install or link [SKILL.md](../SKILL.md) as the `web-vuln-skills` skill. The frontmatter description routes web security tasks to it.
- **Any other agent or chat session:** start every engagement by telling it to read `SKILL.md`, `AGENTS.md`, `docs/00-reading-guide.md`, this file, and `docs/01-recon-and-attack-surface.md`, in that order.
- **Always attach the scope brief:** copy [templates/agent-engagement-brief.md](../templates/agent-engagement-brief.md) into the engagement workspace, fill it, and include its summary in the first prompt.

---

## 2. Non-negotiable gates

1. **Authorization before traffic.** A URL, domain, or bug bounty program name is not by itself permission. Require an explicit authorization basis: owned asset, lab/CTF, or a program/policy that covers the target and the planned test.
2. **Explicit scope and exclusions.** List assets, hosts, APIs, mobile app IDs, accounts, and out-of-scope third parties. If a pivot reaches a new host, stop interacting and report it as an observation.
3. **Default phase gate.** Unless the engagement brief explicitly approves end-to-end active testing for named impact tiers, **stop after Phase 2** with the attack-surface map, ranked hypotheses, and proposed proof plan for human review. Never send exploit payloads before the map is reviewed.
4. **Minimum proof.** Prove the bug with the least invasive payload: a read, a boolean, a timing difference, a benign callback, or the smallest state change needed. Stop before collecting data you do not need.
5. **No destructive or high-volume testing.** No DoS, resource exhaustion, ransomware-like encryption, worming, spam, mass exploitation, high-volume brute force, or data destruction.
6. **Tier 2 requires explicit approval.** Auth bypass, state changes, file upload/write, privilege escalation, and limited data access are allowed only when the brief names that impact class as approved for the target. Use least-privilege test accounts; clean up after.
7. **Respect people and data.** Never retain or publish real user data, secrets, or tokens beyond what is required to prove impact. Redact evidence and keep secrets out of notes and git.
8. **Stop conditions override the plan.** Stop and report on service instability, real-user impact, unexpected sensitive data, a target outside scope, or rules that forbid a technique.
9. **Accuracy over volume.** Label every item as **confirmed**, **candidate**, **ruled out**, or **blocked**. Never present a speculative chain step as validated.

---

## 3. Operator loop and phase map

```text
SCOPE → RECON → MAP INPUTS / SINKS / AUTH → RANK HYPOTHESES
      → PROVE MINIMALLY → CHARACTERIZE CONTROLS → BYPASS (only if needed)
      → ESCALATE ONE STEP → CHAIN → EVIDENCE → FINDING / REPORT → CLEANUP
```

| Phase | Goal | Required outputs | Gate |
|---|---|---|---|
| **1 — Frame** | Confirm authorization, scope, rules, impact tiers, and phase approvals | Completed brief in `notes/agent-brief.md`; scope summary | Missing authorization, scope, or rules → stop and ask |
| **2 — Recon & map** | Build an application model before choosing payloads | Asset/tech inventory, endpoint inventory, auth matrix, workflows, raw artifacts, candidate hypotheses | Default gate: map reviewed before exploit payloads |
| **3 — Hypothesize & prioritize** | Select a small, high-value test queue | Scored hypotheses with source → sink, context, auth boundary, and safe proof plan; routed to relevant docs | Queue justified by evidence, not guesswork |
| **4 — Prove** | Validate or reject hypotheses with minimal evidence | Baseline + negative control + minimal probe + independent confirmation; raw requests/responses; status | Status is confirmed / candidate / ruled out / blocked |
| **5 — Escalate & chain** | Test at most one bounded next step where justified | One-step result or a clearly labeled speculative chain note; chain worksheet if appropriate | Must increase reportable impact, be necessary, and stay non-destructive |
| **6 — Evidence & report** | Produce a reproducible finding and assessment handoff | Report-ready finding(s), coverage summary, confirmed vs. hypothesis separation | A reviewer can replay from the raw request/response |
| **7 — Cleanup** | Remove changes and artifacts where authorized; document handoff | Cleanup log, redacted evidence retained, no persistence left | Cleanup accounted for before closure |

---

## 4. Phase 1 — Frame

Before sending any request:

1. Restate the engagement in one paragraph: target, owner/program, authorization basis, and goal.
2. Fill [templates/agent-engagement-brief.md](../templates/agent-engagement-brief.md) in the engagement workspace (`notes/agent-brief.md`).
3. Verify these fields are present and unambiguous:
   - authorization basis and link/reference to policy or written permission;
   - in-scope assets (domains, URLs, APIs, app IDs) and out-of-scope assets/third parties;
   - test accounts, roles, tenants, and where credentials are stored (never passwords in the brief);
   - allowed impact classes and safety tiers, forbidden techniques, rate limits, and test window;
   - OOB callback infrastructure you control and are permitted to use;
   - reporting format, severity rubric, contact/escalation path, and cleanup expectations;
   - whether end-to-end active testing is approved, or whether the agent must stop after Phase 2.
4. If authorization, scope, or prohibitions are unknown, **stop and ask**. Do not infer permission.
5. Restate the scope back to the user in the exact wording you will use in the report.

**Exit deliverable:** scope summary copied from the brief, plus confirmation of whether the Phase 2 gate is active.

---

## 5. Phase 2 — Recon and attack-surface map

Detailed commands and patterns are in [docs/01-recon-and-attack-surface.md](01-recon-and-attack-surface.md). The agent's job is to build the **model**, not to dump scanner output.

### 5.1 Recon layers

| Layer | Goal | Key actions | Output artifacts |
|---|---|---|---|
| **0 — Passive** | Discover likely assets without touching the target | Certificate transparency, passive subdomain sources, DNS records, archives (`waybackurls`/`gau`), public repos and docs, job posts, mobile app references | `recon/subdomains.txt`, `recon/urls-passive.txt`, source list |
| **1 — Inventory & fingerprint** | Know what is live and what it runs | HTTP probing, redirects, titles, status, TLS, headers, cookies, tech fingerprinting; map stack → likely attack surface | `recon/live-urls.txt`, `recon/httpx.json`, tech summary |
| **2 — Surface discovery** | Find endpoints, parameters, files, and hidden app surface | Baseline + soft-404 calibration; content discovery; vhosts; high-value files; parameter harvesting from URLs, forms, JS, headers; JS bundles + source maps; API/OpenAPI/GraphQL docs; version drift; 401/403 surface | `recon/endpoints.tsv`, `recon/urls.txt`, `recon/js/`, `recon/params.txt`, API docs |
| **3 — Auth map** | Understand identities, sessions, roles, tenants, workflows | Test accounts per role/tenant; cookie/JWT/OAuth/SAML inspection; authorization matrix; password reset/MFA/invite flows; third-party integrations and webhooks | Auth matrix in `notes/research-notes.md`, workflow notes |
| **4 — Triage** | Turn surface into ranked hypotheses | Fill endpoint/input table; score candidates; map feature → likely sink → vulnerability class; pick top hypotheses | Scored `recon/endpoints.tsv`, top-10 hypothesis queue |

### 5.2 Baseline and calibration first

- Fetch a random nonexistent path and record status, size, words, headers, and timing. If the app returns a soft 200 for everything, filter content discovery by size/words/code before trusting results.
- Check wildcard DNS before trusting subdomain lists; check wildcard vhosts before trusting vhost brute results.
- Record `Content-Type`, redirects, cache headers, CSP, and authentication behavior per host; do not assume the same stack applies to every subdomain.

### 5.3 Safe first pass (optional)

From the repository root, after confirming scope and rate limits:

```bash
# Omit --yes to confirm authorization interactively.
./scripts/web-recon.sh --yes -o "recon/$HOST-firstpass" "https://$HOST"
```

What it does: baseline fetch, well-known files, OPTIONS/TLS summary, technology fingerprint hints, JS URL extraction, optional rate-limited directory discovery with `ffuf` or `gobuster`, and a summary file pointing at all raw artifacts.

What it deliberately does **not** do: subdomain brute force, port scans, exploitation, payload fuzzing, recursive aggressive crawling, or state-changing requests. Deeper manual mapping is still required.

### 5.4 Deeper mapping requirements

Before leaving Phase 2, make sure the map covers the following (or records why a surface is not applicable/blocked):

- **JavaScript and source maps:** download first-party bundles, check `.map` files, extract routes, hidden parameters, API bases, feature flags, client-side permission checks, DOM sinks, and hardcoded config. Compare what JS/docs reveal with what the UI calls.
- **APIs and GraphQL:** check OpenAPI/Swagger/docs endpoints, GraphQL introspection where allowed, API versions and version drift, mobile/partner endpoints, and differences between documented and observed traffic.
- **Authentication and sessions:** login, registration, reset, MFA, refresh, logout, SSO/OAuth/SAML, cookie flags, JWT claims, and authorization boundaries between roles/tenants.
- **Workflows:** multi-step flows and state transitions (checkout, invite, KYC, role change, password reset). Note where one step may be skipped, replayed, or performed by another user.
- **Exposure edges:** vhosts and Host-header behavior, 401/403 paths, `.git`/`.env`/backup/config exposure, source maps, debug and management endpoints, and cache behavior. Interact only with assets that are in scope.
- **Coverage notes:** record what was not tested and why (out of scope, rate limit, no account, time, blocked by program rule).

### 5.5 Attack-surface artifacts

Copy [templates/attack-surface.tsv](../templates/attack-surface.tsv) to the engagement workspace as `recon/endpoints.tsv` and keep it current. Use [templates/research-notes.md](../templates/research-notes.md) for the narrative notes, auth matrix, and dead ends.

**Default Phase 2 handoff:** stop and give the reviewer:

1. Engagement snapshot and confirmation of the authorization/scope basis.
2. Asset/tech inventory (what exists, stack, auth provider, CDN/WAF, versions).
3. Link/path to `recon/endpoints.tsv` plus a short description of what was discovered and what could not be mapped.
4. Auth/workflow map and open questions.
5. Top 10 scored hypotheses with likely vulnerability class, candidate document route, and safe proof plan.
6. Raw artifact paths and any blockers/rate-limit observations.

Do not send exploit payloads before the Phase 2 gate is cleared (or the brief explicitly approved end-to-end active testing).

---

## 6. Phase 3 — Hypotheses and prioritization

Record every candidate hypothesis in a small queue (`notes/hypotheses.md` or a hypothesis section in the research notes) with:

```text
H-01 | feature/endpoint | source → transform → sink | context
     | auth boundary | likely class | impact / exposure / sink likelihood / attacker control / novelty
     | score | safe proof plan | status
```

### Scoring

In [templates/attack-surface.tsv](../templates/attack-surface.tsv), each factor is scored 1–5:

- **Impact potential:** auth bypass, RCE, cloud credentials, cross-tenant data = 5.
- **Exposure:** unauthenticated or low-privileged reachability = 5.
- **Sink likelihood:** clear dangerous feature (query, fetch, eval, template, file, parser) = 5.
- **Attacker control:** can you choose the value? (1 = observation only, 5 = full control).
- **Novelty:** old API, mobile-only path, partner endpoint, newly shipped feature = +1 tiebreak.

Initial score: `impact × exposure × sink_likelihood`; use novelty and ease of safe proof as tiebreakers. A single admin-only URL fetcher can outrank a hundred reflected parameters.

### Routing

- Use the routing table in [SKILL.md](../SKILL.md) to map each signal to its vulnerability page, payload card, bypass page, and chain page.
- Read the relevant page's **detection ladder** and **contexts** before sending anything.
- Keep the active queue small — typically 3–5 hypotheses for the first proof batch.
- Prefer hypotheses that can be proven with a baseline, a benign probe, and a clear stop condition.

---

## 7. Phase 4 — Minimal proof

For each queued hypothesis, follow this proof contract:

1. **Baseline:** send a normal, valid value. Record status, length, timing, headers, and key response differences.
2. **Negative control:** send an invalid value of the same shape/type and confirm the expected difference. This rules out soft-404 behavior, coincidence, and normal app variance.
3. **Positive probe:** send the smallest payload in the exact context from the vulnerability page. Avoid multi-stage payload chains until the single-step primitive is understood.
4. **Independent confirmation:** confirm with a second, independent signal where possible (boolean + time, reflection + browser execution, callback + response difference, two files, two accounts/tenants).
5. **Characterize controls:** identify input validation, encoding/normalization, length limits, auth checks, and WAF/CDN behavior. If blocked, record exact evidence (status, headers, body, timing) before considering [bypass/](../bypass/00-waf-filter-bypass.md).
6. **Capture evidence:** save raw request/response pairs under `http/` or `evidence/`, with timestamps and a short note of what each file proves.
7. **Decide:** mark the hypothesis **confirmed**, **candidate**, **ruled out**, or **blocked** and update the queue.

Rules:

- Stop at the first proof sufficient for the finding; do not expand extraction for curiosity.
- Never trust a single timing spike or generic 200 without a control.
- Use test accounts and minimal test data; avoid touching real user accounts.
- Automation is allowed for scale only when rate-limited and understood. Never run destructive modes (`sqlmap --risk=3` without explicit approval, mass exploit modules, exploit-chain automation) or leave a scanner unattended.
- If the scope, rate limit, or program rule is unclear, stop and ask.

---

## 8. Phase 5 — Bounded escalation and chains

Escalate only when the next step increases reportable impact and is necessary for the report. Before each step ask:

1. Does this demonstrate a real increase in impact?
2. Is it necessary to prove the finding, or is it exploration?
3. Is it non-destructive and within the approved safety tier and scope?

If any answer is no, **stop** and document the next step as a **potential chain**, not a tested result.

Typical one-step escalation paths (only where approved):

- reflection → stored/persistent → cross-user → admin/session takeover;
- SQL error → boolean/UNION proof → file read/write/RCE;
- SSRF → internal metadata/service response → credential metadata exposure (report exposure; do not use real credentials beyond an approved read-only identity check);
- LFI → source/config disclosure → log poisoning/RCE;
- IDOR/BOLA → adjacent object → cross-tenant → admin.

Record chain reasoning with [templates/chain-worksheet.md](../templates/chain-worksheet.md). Separate **validated steps** from **hypothetical next steps**; never present a chain you did not test as confirmed.

---

## 9. Phase 6 — Evidence and report

### Evidence standard

Each confirmed finding needs:

1. Title and severity (CVSS 3.1/4.0 or program rubric).
2. Asset + exact scope (host/path/method).
3. Preconditions (auth level, role, tenant, feature flags, configuration).
4. Minimal reproduction — raw HTTP request/response or command sequence using placeholders.
5. Root cause — the actual parser/trust-boundary failure and, where observable, the code/config weakness.
6. Impact — what an attacker gains, demonstrated with the smallest safe proof.
7. Chain/escalation — what the primitive enables next (confirmed vs. speculative).
8. Remediation — root-cause fix plus defense in depth.
9. References — standards, CVEs, primary research, and linked docs/payloads.

Use [templates/finding.md](../templates/finding.md). Label unverified items as **hypothesis** or **needs validation**.

### Assessment response contract

Report back in this order (see [SKILL.md](../SKILL.md) §7 and [AGENTS.md](../AGENTS.md)):

1. Scope and constraints verified.
2. Attack-surface map (assets, endpoints, auth levels, interesting inputs).
3. Hypotheses and coverage (tested, ruled out, blocked).
4. Confirmed findings (severity, impact, evidence path).
5. Chains (validated vs. hypothetical, clearly labeled).
6. Recommended next tests.
7. Remediation summary.

Be explicit about what was **not tested**. A clean, well-documented "ruled out" result is more valuable than an inflated finding.

---

## 10. Phase 7 — Cleanup and handoff

- Remove test uploads, test accounts/records, callbacks, temporary files, and any artifacts created during testing where authorized.
- Keep a `notes/cleanup-log.md` of changes made, removed, or left behind (with timestamps).
- Redact secrets, tokens, cookies, and personal data from notes and reports; keep raw evidence in the private engagement workspace.
- Never leave persistence, backdoors, scheduled jobs, or extra accounts.
- Confirm the final report includes coverage, evidence paths, cleanup status, and remediation recommendations.

---

## 11. Engagement workspace layout

Keep engagement artifacts outside this repository and outside git:

```text
~/engagements/$ENGAGEMENT/
├── notes/
│   ├── agent-brief.md           # from templates/agent-engagement-brief.md
│   ├── research-notes.md        # from templates/research-notes.md
│   ├── hypotheses.md            # scored queue and decisions
│   └── cleanup-log.md
├── recon/
│   ├── subdomains.txt
│   ├── live-urls.txt
│   ├── endpoints.tsv            # from templates/attack-surface.tsv
│   ├── params.txt
│   ├── js/
│   └── raw-tool-output/
├── http/
│   ├── baseline.txt
│   └── requests/                # raw Burp/curl request-response transcripts
├── findings/
│   ├── finding-001.md           # from templates/finding.md
│   └── chain-worksheet.md       # from templates/chain-worksheet.md
└── evidence/
    ├── screenshots/
    ├── callbacks/
    └── hashes/
```

Never commit engagement artifacts, credentials, tokens, or unredacted evidence into this repository.

---

## 12. Copy-ready agent prompts

### A. Start an engagement (Phase 1–2 only)

```text
You are operating under web-vuln-skills for an authorized engagement.

Read, in order: SKILL.md, AGENTS.md, docs/00-reading-guide.md, docs/03-agent-workflow.md, docs/01-recon-and-attack-surface.md. Use checklists/agent-run.md as the phase-exit gate.

Scope brief (also saved at notes/agent-brief.md):
- Authorization basis: ...
- In scope: ...
- Out of scope / third parties: ...
- Accounts, roles, tenants: ...
- Allowed impact tiers/classes: ...
- Forbidden: DoS, brute force, data download, ...
- Rate limit / window: ...
- Callback infrastructure: ...
- Reporting format: ...
- End-to-end active testing approved: no

Execute Phase 1 and Phase 2 only. Do not send exploit payloads or state-changing requests.

Deliver:
1. Engagement snapshot and scope confirmation
2. Layer 0–2 recon summary (assets, tech, exposed surface)
3. Auth and workflow map (including authorization matrix gaps)
4. Path to recon/endpoints.tsv and raw artifact paths
5. Top 10 scored hypotheses with likely vulnerability page routes and safe proof plans
6. Open questions, blockers, and what was not tested

Stop after Phase 2 for review.
```

### B. Continue after map review (Phase 3–4 on a short queue)

```text
The Phase 2 attack-surface map is reviewed. Continue Phase 3 and Phase 4 for these hypotheses only: <H-01, H-02, H-03>.

For each hypothesis:
1. Read the routed vulnerability page and confirm the sink/context from evidence.
2. Establish a baseline, then a negative control, then the smallest context-correct probe.
3. Confirm with a second independent signal where possible.
4. Save raw request/response evidence under http/ or evidence/.
5. Mark confirmed, candidate, ruled out, or blocked; stop at the first sufficient proof.

Do not escalate, dump data, or try bypasses unless the probe is blocked and allowed by the brief. Follow checklists/agent-run.md.
```

### C. One-step escalation or chain validation

```text
For confirmed finding <F-xx>, evaluate only one next step toward <proposed impact>. Use docs/03-agent-workflow.md §8 and templates/chain-worksheet.md.

Before sending anything, state:
- the exact hypothesis and affected in-scope asset;
- why the step increases reportable impact and is necessary;
- the required safety tier and any state change/data access;
- the smallest safe proof and the stop condition.

If the step is Tier 2 and not already approved for this impact class, ask for approval first. Otherwise perform the single step, capture evidence, and stop.
```

### D. Evidence and report

```text
Produce the assessment report using SKILL.md §6–7, AGENTS.md's response format, docs/03-agent-workflow.md §9, and templates/finding.md (plus templates/chain-worksheet.md if applicable).

Separate confirmed findings, candidates, ruled-out hypotheses, and untested/blocked areas. Include exact scope, root cause, minimal reproduction, impact, severity reasoning, remediation, raw evidence paths, cleanup status, and next tests. Do not present speculative escalation as confirmed.
```

### E. Blocked probe / bypass decision

```text
Probe <H-xx> was blocked at <endpoint> with <status/body/headers/timing>. Do not brute force or attempt to evade platform controls.

1. Characterize the control (WAF/CDN, validation, auth, rate limit) from the observed response.
2. Confirm the technique is allowed by the brief and scope.
3. Reduce rate and re-test one controlled variation.
4. If relevant, consult bypass/00-waf-filter-bypass.md or the routed bypass page for one minimal in-scope validation.
5. Record the blocked state and stop if the program forbids the technique, if instability appears, or if the request would cross scope/tier limits.
```

---

## 13. Quality gates and common failure modes

| Failure mode | Why it hurts | Correct behavior |
|---|---|---|
| Payload-first testing | Misses the real sink/context; creates noise and false positives | Complete Layers 0–4 and the Phase 2 gate before exploit payloads |
| Scanner output as a map | Tool output is not an application model | Normalize into `recon/endpoints.tsv`, auth matrix, and ranked hypotheses |
| No baseline / control | Soft-404s, timing jitter, and generic errors become fake findings | Baseline + negative control before every positive claim |
| Tool defaults without limits | Rate limits, bans, or production impact | Explicit rate/threads caps; read-only methods for discovery; stop on 403/429 spikes |
| Speculative chains reported as bugs | Destroys report credibility | Separate validated steps from hypothetical next steps |
| Collecting extra data | Privacy/legal risk and unnecessary impact | Prove the minimum; redact; stop at the first sufficient evidence |
| Secret leakage in notes | Tokens/passwords end up in reports or git | Keep secrets in an approved vault; redact everything else |
| Missing cleanup | Leaves test artifacts/accounts behind | Log and remove changes in Phase 7 |
| Weak report | Defender cannot reproduce or fix | Raw request/response, root cause, impact, remediation, references |

Use [checklists/agent-run.md](../checklists/agent-run.md) as the full phase-exit checklist.

---

## 14. Related references

- [SKILL.md](../SKILL.md) — routing table and output contract
- [AGENTS.md](../AGENTS.md) — mandatory rules and seven-phase workflow
- [docs/01-recon-and-attack-surface.md](01-recon-and-attack-surface.md) — recon layers, tools, and examples
- [docs/02-injection-primer.md](02-injection-primer.md) — parser/context model before probing
- [checklists/web-app.md](../checklists/web-app.md), [checklists/api.md](../checklists/api.md), [checklists/auth.md](../checklists/auth.md), [checklists/cloud.md](../checklists/cloud.md)
- [labs.md](../labs.md) — practice targets
- [references.md](../references.md) — primary research and tool documentation

**Next:** [checklists/agent-run.md](../checklists/agent-run.md) · [docs/01-recon-and-attack-surface.md](01-recon-and-attack-surface.md) · [Vulnerability index](../README.md#vulnerability-classes--zero-to-advanced)
