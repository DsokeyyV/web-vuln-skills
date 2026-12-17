![WEB VULN SKILLS — The Complete Web Exploitation Reference](assets/social-preview.png)

# WEB VULN SKILLS
## The Complete Web Exploitation Reference — Zero to Advanced

A deep, practical reference for **authorized** web application security testing: every major vulnerability class explained from first principles, then pushed into real-world exploitation, filter/WAF bypass, attack chains, and copy-ready payloads.

> **Authorized use only.** Use this material against systems you own, lab environments, CTFs, or bug bounty programs whose scope explicitly allows the testing. Never test a third party without written permission. Prefer non-destructive proof and stop before causing service impact or accessing data you do not need.

---

## What makes this different

Most payload lists answer **"what do I paste?"** This repository answers:

- **Why does it work?** The parser, trust boundary, and root cause behind each class.
- **Where does it live?** Sources, sinks, contexts, frameworks, and hidden attack surface.
- **How do I find it?** Manual detection ladders, negative controls, tooling, and triage.
- **How far can it go?** From a minimal proof to account takeover, cloud compromise, or RCE.
- **How do I bypass the defense?** Filters, WAFs, CSP, sanitizers, validation, and parser differentials.
- **How do I chain it?** The real-world impact usually comes from combinations, not one bug.
- **How do I fix it?** Root-cause remediation mapped to each exploitation primitive.
- **How does an agent run it?** A phase-gated workflow from scope brief and recon map to minimal proof, evidence, report, and cleanup.

The content is written in layers so the same page is useful to a beginner learning the concept and to an experienced tester hunting a high-impact edge case.

---

## Repository map

### Foundations

| File | What is inside |
|---|---|
| [docs/00-reading-guide.md](docs/00-reading-guide.md) | Levels, conventions, lab setup, evidence workflow, how to study |
| [docs/01-recon-and-attack-surface.md](docs/01-recon-and-attack-surface.md) | Passive/active recon, JS mining, content and parameter discovery, API mapping, attack-surface model |
| [docs/02-injection-primer.md](docs/02-injection-primer.md) | Parsers, contexts, break-outs, encoding, blind/OOB testing, filter-bypass thinking |
| [docs/03-agent-workflow.md](docs/03-agent-workflow.md) | Phase-gated agent runbook: scope brief, recon layers, proof contract, prompts, evidence, cleanup |

### Vulnerability classes — zero to advanced

| # | File | Class | Typical impact |
|---|---|---|---|
| 01 | [vulns/01-sql-injection.md](vulns/01-sql-injection.md) | SQL injection | Auth bypass, data theft, file/RCE |
| 02 | [vulns/02-nosql-ldap-xpath.md](vulns/02-nosql-ldap-xpath.md) | NoSQL, LDAP, XPath injection | Auth bypass, data extraction |
| 03 | [vulns/03-xss.md](vulns/03-xss.md) | Cross-site scripting | Session/account takeover, worming |
| 04 | [vulns/04-csrf.md](vulns/04-csrf.md) | Cross-site request forgery | State change, privilege abuse |
| 05 | [vulns/05-cors.md](vulns/05-cors.md) | CORS misconfiguration | Cross-origin data theft |
| 06 | [vulns/06-ssrf.md](vulns/06-ssrf.md) | Server-side request forgery | Internal access, cloud takeover |
| 07 | [vulns/07-xxe.md](vulns/07-xxe.md) | XML external entity injection | File read, SSRF, NTLM relay |
| 08 | [vulns/08-lfi-rfi-traversal.md](vulns/08-lfi-rfi-traversal.md) | LFI / RFI / path traversal | File read, source disclosure, RCE |
| 09 | [vulns/09-command-injection.md](vulns/09-command-injection.md) | OS command / argument injection | RCE |
| 10 | [vulns/10-ssti.md](vulns/10-ssti.md) | Server-side template injection | RCE, data access |
| 11 | [vulns/11-file-upload.md](vulns/11-file-upload.md) | File upload abuse | Web shell, RCE, stored XSS |
| 12 | [vulns/12-deserialization.md](vulns/12-deserialization.md) | Insecure deserialization | RCE, auth bypass |
| 13 | [vulns/13-access-control-idor.md](vulns/13-access-control-idor.md) | IDOR / broken access control | Data theft, privilege escalation |
| 14 | [vulns/14-auth-session-jwt-oauth-saml.md](vulns/14-auth-session-jwt-oauth-saml.md) | Authentication, JWT, OAuth, SAML | Account/tenant takeover |
| 15 | [vulns/15-api-graphql.md](vulns/15-api-graphql.md) | REST/API and GraphQL | BOLA, data exposure, mutation abuse |
| 16 | [vulns/16-request-smuggling.md](vulns/16-request-smuggling.md) | HTTP request smuggling | Auth bypass, cache poisoning |
| 17 | [vulns/17-cache-poisoning-deception.md](vulns/17-cache-poisoning-deception.md) | Web cache poisoning/deception | Stored XSS, data theft |
| 18 | [vulns/18-host-header-open-redirect-crlf.md](vulns/18-host-header-open-redirect-crlf.md) | Host header, open redirect, CRLF | Reset poisoning, SSRF, cache poison |
| 19 | [vulns/19-prototype-pollution-client-side.md](vulns/19-prototype-pollution-client-side.md) | Prototype pollution & advanced client-side | XSS, RCE, DOM clobbering |
| 20 | [vulns/20-race-conditions.md](vulns/20-race-conditions.md) | Race conditions / TOCTOU | Limit overrun, double spend |
| 21 | [vulns/21-information-disclosure-secrets-misconfig.md](vulns/21-information-disclosure-secrets-misconfig.md) | Info disclosure, secrets, misconfig | Credentials, cloud access |

### Chains

| File | Chain |
|---|---|
| [chains/00-chain-engineering.md](chains/00-chain-engineering.md) | How to turn low/medium findings into critical impact |
| [chains/01-ssrf-to-cloud.md](chains/01-ssrf-to-cloud.md) | SSRF → metadata → credentials → cloud takeover |
| [chains/02-xss-to-account-takeover.md](chains/02-xss-to-account-takeover.md) | XSS → session/CSRF/ATO/worm |
| [chains/03-sqli-to-rce.md](chains/03-sqli-to-rce.md) | SQLi → creds/file write/DB features → RCE |
| [chains/04-lfi-to-rce.md](chains/04-lfi-to-rce.md) | LFI/traversal → source/secrets/log poisoning → RCE |
| [chains/05-upload-to-rce.md](chains/05-upload-to-rce.md) | Upload → parser/handler abuse → web shell |
| [chains/06-request-smuggling-to-cache-poison.md](chains/06-request-smuggling-to-cache-poison.md) | Smuggling → cache poisoning → mass XSS |
| [chains/07-idor-to-takeover.md](chains/07-idor-to-takeover.md) | IDOR/BOLA → PII → account/admin takeover |
| [chains/08-auth-bypass-to-admin.md](chains/08-auth-bypass-to-admin.md) | Auth logic → JWT/OAuth/SAML → admin |

### Bypass library

| File | Focus |
|---|---|
| [bypass/00-waf-filter-bypass.md](bypass/00-waf-filter-bypass.md) | WAF fingerprinting, payload mutation, context-aware evasion |
| [bypass/01-encoding-and-parsers.md](bypass/01-encoding-and-parsers.md) | URL/Unicode/HTML/JS/Base64 layers and parser differentials |
| [bypass/02-csp-bypass.md](bypass/02-csp-bypass.md) | CSP analysis and bypass patterns |
| [bypass/03-auth-logic-bypass.md](bypass/03-auth-logic-bypass.md) | Auth state machines, token handling, MFA and reset logic |

### Payload cards

Fast copy/paste companions — the full explanations live in the vulnerability pages.

[sqli](payloads/sqli.md) · [xss](payloads/xss.md) · [ssrf](payloads/ssrf.md) · [xxe](payloads/xxe.md) · [lfi](payloads/lfi.md) · [ssti](payloads/ssti.md) · [command injection](payloads/command-injection.md) · [deserialization](payloads/deserialization.md) · [JWT/OAuth](payloads/jwt-oauth.md) · [headers/cache/smuggling](payloads/header-cache-smuggling.md)

### Checklists, templates, labs

| File | Use |
|---|---|
| [checklists/web-app.md](checklists/web-app.md) | Full web app test checklist |
| [checklists/api.md](checklists/api.md) | API / GraphQL / mobile backend checklist |
| [checklists/auth.md](checklists/auth.md) | Authentication and session checklist |
| [checklists/cloud.md](checklists/cloud.md) | Cloud and internal-service attack surface |
| [checklists/agent-run.md](checklists/agent-run.md) | Phase-exit quality gate for agent-led engagements: scope, recon, proof, report, cleanup |
| [templates/finding.md](templates/finding.md) | Finding/report template |
| [templates/chain-worksheet.md](templates/chain-worksheet.md) | Chain planning worksheet |
| [templates/research-notes.md](templates/research-notes.md) | Per-target research notes |
| [templates/agent-engagement-brief.md](templates/agent-engagement-brief.md) | Authorization, scope, impact tiers, and phase approvals before active testing |
| [templates/attack-surface.tsv](templates/attack-surface.tsv) | Endpoint/input inventory with scoring columns (TSV) |
| [labs.md](labs.md) | Labs, CTFs, intentionally vulnerable apps |
| [references.md](references.md) | Canonical research, docs, and tools |

### Agent skill

| File | What it does |
|---|---|
| [SKILL.md](SKILL.md) | Ready-to-load skill definition and task routing for an AI agent |
| [AGENTS.md](AGENTS.md) | Operating rules, workflow, evidence standard, and safety gates |
| [docs/03-agent-workflow.md](docs/03-agent-workflow.md) | End-to-end operator runbook with phase gates and copy-ready prompts |

### Scripts

| File | Use |
|---|---|
| [scripts/setup-tools.sh](scripts/setup-tools.sh) | Idempotent Kali/Parrot install for the web toolkit |
| [scripts/web-recon.sh](scripts/web-recon.sh) | First-pass HTTP recon, fingerprinting, and directory discovery |
| [assets/social-preview.png](assets/social-preview.png) | Repository banner / social preview image (1280×640) |

---

## Learning paths

### Zero → first findings (2–4 weeks)

1. Read `docs/00-reading-guide.md`, `docs/03-agent-workflow.md`, and `docs/02-injection-primer.md`.
2. Work through **PortSwigger Web Security Academy** apprentice labs for SQLi, XSS, CSRF, SSRF, and access control.
3. Read the matching vignette pages here at the **Zero / Practitioner** levels.
4. Repeat every lab manually with Burp, then with curl; write a short finding for each.
5. Run `scripts/web-recon.sh` against your lab and map the attack surface.

### Practitioner → bug bounty (4–8 weeks)

1. Read recon, API/GraphQL, auth, request smuggling, cache poisoning, and race conditions.
2. Practice the **Practitioner** labs on PortSwigger plus HTB web challenges.
3. Build a per-target worksheet from `templates/agent-engagement-brief.md` and `templates/research-notes.md`, and keep `recon/endpoints.tsv` from `templates/attack-surface.tsv`.
4. For every finding, write the exact request, the trust boundary, the impact, and the fix.
5. Study the chain pages; practice combining two medium issues into one high-impact report.

### Advanced → research

1. Focus on parser differentials, HTTP/2/3 edge behavior, sanitizer/CSP bypass, deserialization gadgets, and race windows.
2. Reproduce public research in local labs; read the cited references, not just payload lists.
3. Develop one novel primitive (new context, new parser mismatch, new gadget) instead of collecting known payloads.
4. Document negative results; they are useful for your future self and for the community.

---

## How to use this repository with an AI agent

1. **Fill the brief:** copy [templates/agent-engagement-brief.md](templates/agent-engagement-brief.md) into your private engagement workspace as `notes/agent-brief.md` and complete authorization, scope, accounts, allowed impact tiers, rate limits, and phase gates.
2. **Load the entry points:** load [SKILL.md](SKILL.md) as the skill (or tell the agent to read it) and make sure [AGENTS.md](AGENTS.md) is read from the repo root.
3. **Run phase by phase:** follow [docs/03-agent-workflow.md](docs/03-agent-workflow.md) and [docs/01-recon-and-attack-surface.md](docs/01-recon-and-attack-surface.md). Default gate: stop after Phase 2 with the attack-surface map (`recon/endpoints.tsv`), auth map, and top hypotheses; continue to exploit probes only after review.
4. **Gate every phase:** use [checklists/agent-run.md](checklists/agent-run.md) at each phase exit, save raw evidence, and report in the order defined in `SKILL.md` §7.

First prompt (mapping only):

```text
Use web-vuln-skills for an authorized engagement. Read SKILL.md, AGENTS.md,
docs/00-reading-guide.md, docs/03-agent-workflow.md, and
docs/01-recon-and-attack-surface.md first. Use the completed scope brief at
notes/agent-brief.md. Execute Phase 1 and Phase 2 only; do not send exploit
payloads. Deliver the engagement snapshot, Layer 0-2 recon summary, auth and
workflow map, recon/endpoints.tsv, top 10 scored hypotheses, and open
questions. Stop after Phase 2 for review.
```

The full prompt pack (mapping, proof, escalation, reporting, blocked-probe decisions) is in [docs/03-agent-workflow.md](docs/03-agent-workflow.md) §12. On a lab or authorized target, the optional safe first pass is `./scripts/web-recon.sh https://target.example` (omit `--yes` to confirm authorization interactively); it does not brute force, scan ports, or exploit.

---

## Conventions

| Placeholder | Meaning |
|---|---|
| `$TARGET` | Authorized target base URL/host (e.g., `https://app.example.com`) |
| `$HOST` | Hostname without scheme |
| `$ATTACKER` | Your controlled listener/domain (e.g., `attacker.example`) |
| `$COLLAB` | Out-of-band interaction host you control |
| `$TOKEN` | A valid session/access token |
| `$USER_ID` | A known object identifier |
| `$WORDLIST` | Wordlist path |

- `http://` examples generally work with `https://`; adjust scheme, port, and Host.
- Destructive SQL keywords and state-changing payloads must be adapted carefully. The safe proof is usually a read, a boolean, or a callback.
- Commands use Kali-friendly tools; alternatives are named where relevant.
- "Advanced" means context-dependent techniques, not permission to be reckless.

---

## Ground rules

1. **Authorization first.** No exceptions for "just checking".
2. **Minimal proof.** One row, one callback, one state change is enough to demonstrate impact.
3. **No DoS.** Avoid brute force, resource exhaustion, billion-laughs, and runaway recursion on production.
4. **No data abuse.** Do not download, store, or share personal data beyond what is needed for the report.
5. **Respect rate limits and program rules.** When in doubt, ask the program owner.
6. **Report responsibly.** Give the defender a clear reproduction and a root-cause fix.

---

## License

MIT — see [LICENSE](LICENSE). Built for authorized security testing, education, and research.
