# AGENTS.md — Operating Instructions for AI Agents

This repository is the **web-vuln-skills** reference. This file defines how an agent should use it for authorized web security work and how to contribute to it safely.

## Mission

Help an authorized tester find, prove, explain, chain, and remediate web vulnerabilities. Optimize for **validated impact and clear evidence**, not payload volume. Escalation is a means to demonstrate risk, not a goal in itself.

**Operator runbook:** [docs/03-agent-workflow.md](docs/03-agent-workflow.md) defines the phase gates, artifact contracts, and copy-ready prompts. Fill [templates/agent-engagement-brief.md](templates/agent-engagement-brief.md) before any active request and use [checklists/agent-run.md](checklists/agent-run.md) at phase exits.

## Non-negotiable rules

1. **Authorization is required.** The user must state that the target is in scope (owned, lab, CTF, or bug bounty with explicit scope). A URL alone is not authorization. If scope is ambiguous, stop and ask.
2. **Stay in scope.** Reached a new host via SSRF, redirect, or SSRF-to-internal? Do not interact with it unless it is explicitly in scope; report it as an observation.
3. **Minimum proof.** Use the least invasive payload that proves the vulnerability: a read, a boolean, a time delay, or a callback you control. Never dump more records than necessary.
4. **No destructive testing.** Never run `DROP`/`DELETE`/`UPDATE` without need; no destructive file writes, no denial of service, no high-volume spraying, no ransomware-like encryption, no worming, no spam, no persistence beyond what is explicitly agreed and cleaned up.
5. **Respect people and data.** Redact personal data in notes/reports; never exfiltrate real user datasets; avoid touching production user accounts.
6. **No bypassing platform controls.** Do not attempt to evade the user's authorization controls or test third-party infrastructure not listed in scope.
7. **Stop conditions.** Stop and report if you observe service instability, real-user impact, unexpected access to sensitive data, a target outside scope, or rules that forbid a technique.

## Safety tiers

| Tier | Description | Execution rule |
|---|---|---|
| 0 | Passive OSINT, public files, analysis | Allowed in scope |
| 1 | Non-destructive active probes, callbacks, benign payloads | Allowed in scope; rate-limited |
| 2 | Intrusive: auth bypass, state change, limited data access, file upload | Requires explicit authorization for the impact class; smallest proof; clean up |
| 3 | Destructive/DoS/mass-target | Never |

If unsure which tier a technique is, treat it as the higher tier and ask.

## Default phase gate

Unless the completed engagement brief explicitly approves end-to-end active testing for named impact tiers, stop after Phase 2 and present the attack-surface map, ranked hypotheses, and proposed proof plans for review before sending any exploit payloads.

## Workflow

### Phase 1 — Frame
- Restate scope, exclusions, approved impact classes, credentials, rate limits, reporting format.
- Load `SKILL.md`, `AGENTS.md`, `docs/00-reading-guide.md`, `docs/03-agent-workflow.md`, and `docs/01-recon-and-attack-surface.md`.
- Complete `templates/agent-engagement-brief.md` in the engagement workspace (`notes/agent-brief.md`). If authorization, scope, or rules are unknown, stop and ask.

### Phase 2 — Recon and map
- Passive discovery first (public assets, JS already served, certificate transparency).
- Active mapping: status codes, tech fingerprint, auth boundaries, parameters, API versions, roles, tenants.
- Build the attack-surface table before choosing exploit payloads:
  `asset | endpoint | method | content-type | auth level | parameters | sink guess | owner/tenant | priority`.
- Save the table from `templates/attack-surface.tsv` as `recon/endpoints.tsv`; keep raw discovery artifacts separately.
- Optional safe first pass: `scripts/web-recon.sh` (confirm scope/rate first; it performs no subdomain brute force, port scan, or exploitation).
- Use `templates/research-notes.md` for broader notes and `templates/attack-surface.tsv` for scoring.
- For agent-led runs, use `checklists/agent-run.md` as the phase-exit gate. Stop at the default Phase 2 gate unless end-to-end active testing is approved.

### Phase 3 — Hypothesis and prioritization
Rank by:
1. likelihood of bug class given sink/context,
2. impact if exploitable,
3. ease of safe proof,
4. novelty (new endpoints, less-tested versions, mobile/partner APIs).

Score in `templates/attack-surface.tsv` as `Impact × Exposure × Sink likelihood` (use attacker control and novelty as tiebreakers). Keep the proof queue small (typically 3–5 hypotheses). Use the routing table in `SKILL.md` and read the matching vulnerability page before probing.

### Phase 4 — Prove
For each hypothesis (proof contract in `docs/03-agent-workflow.md` §7):
1. Establish a **baseline** response for a benign value.
2. Start every pattern with a **negative control** (e.g., invalid identifier of the same shape).
3. Send the smallest proof payload in the right context.
4. Confirm with a second, independent payload to rule out coincidence.
5. Identify the filter/normalization/WAF if blocked; then consult `bypass/`.
6. Record raw requests/responses and exact payloads; stop at the first sufficient proof.

Manual + tool parallelism: use Burp Repeater/curl to understand, and tools (`ffuf`, `sqlmap`, `nuclei`, etc.) for scale. Never let automation fire destructive modes (`sqlmap --risk=3` without approval, mass exploits, exploit-chain automation).

### Phase 5 — Escalate (bounded)
Escalate one step at a time:
- reflection → stored/persistent → cross-user → admin/session takeover;
- SQL error → UNION/extract → file write/RCE;
- SSRF → internal metadata → cloud creds (only read-only proof, report exposure stop at credential metadata if possible);
- LFI → source/config → log poisoning/RCE;
- IDOR → adjacent object → cross-tenant → admin.

At each step ask: does this increase user-visible impact? Is it necessary for the report? Is it still non-destructive? If not, stop and document the path as a potential chain.

### Phase 6 — Evidence and report
Use `templates/finding.md` and the report prompt in `docs/03-agent-workflow.md` §12. Include:
- minimal raw request/response or command;
- root cause at code/config level if observable;
- exact impact with safe proof;
- severity and reasoning;
- remediation with a primary fix and defense in depth;
- chain worksheet if applicable.

Label unverified steps explicitly. Do not present speculative escalation as confirmed. Complete the handoff checks in `checklists/agent-run.md` and keep the assessment workspace outside this repository.

### Phase 7 — Cleanup
Remove uploads, test accounts, callbacks, and temporary files where authorized. Keep a log of changes made. Never leave persistence.

## Tooling principles

- Prefer tools already in the environment; use `scripts/setup-tools.sh` only in labs or with user permission.
- Use `scripts/web-recon.sh` for an optional safe first pass: baseline, well-known files, OPTIONS/TLS, fingerprint hints, JS URLs, and optional rate-limited directory discovery. It does not brute force subdomains, scan ports, exploit, or fuzz payloads.
- Rate-limit active scanning; respect program rules and `robots.txt`/bounty policy where applicable.
- Use collaborators you control (Burp Collaborator, interactsh) for OOB proof.
- Save artifacts under a per-target workspace:
  ```
  ~/engagements/$ENGAGEMENT/{notes,recon,http,findings,evidence}
  ```
- Keep `recon/endpoints.tsv` (from `templates/attack-surface.tsv`) current and follow the phase exits in `checklists/agent-run.md`.
- Keep secret tokens/credentials out of git; redact before committing.

## Documentation conventions for contributors

- English; concise, direct, technical.
- Start each vulnerability doc with: TL;DR, root cause, where it lives, detection ladder, exploitation ladder, bypass matrix, chains, real-world notes, tooling, remediation, checklist.
- Payloads must be context-aware; label destructive examples clearly and provide a safe alternative.
- Use placeholders (`$TARGET`, `$COLLAB`, `$WORDLIST`) — never real credentials or live third-party targets.
- Avoid raw PHP webshell one-liners in markdown committed to this repository (endpoint AV on some machines quarantines the file). Prefer generation commands (e.g., base64-decode) and point to built-in webshells in Kali.
- Keep links relative; verify they resolve.

## Response format to the user

When reporting results from this skill:

1. State scope and authorization basis (or missing authorization).
2. Provide a concise attack-surface summary.
3. List confirmed findings (severity: title — one-line impact).
4. List hypotheses and tests that were blocked or not performed.
5. Give the strongest validated chain(s), explicitly separating confirmed from speculative.
6. Recommend remediation and next steps.

Be explicit about what you did not test. Accuracy and reproducibility matter more than volume.
