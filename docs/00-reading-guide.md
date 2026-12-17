# 00 — Reading Guide, Labs, and Evidence

This repository is a **field manual**, not a payload dump. Each vulnerability page is layered so you can read it at your current level, then return later for the advanced material when you meet a real obstacle.

---

## 1. How each vulnerability page is organized

Most pages follow this skeleton:

| Section | Question it answers |
|---|---|
| **TL;DR** | What is the bug, in five lines? |
| **First principles** | Why is it possible at all? What is the broken trust boundary? |
| **Where it lives** | Which inputs, features, frameworks, and hidden surfaces are relevant? |
| **Detection ladder** | How do I go from "maybe" to "confirmed", from beginner to advanced? |
| **Exploitation ladder** | What can I do with it, from minimal proof to highest safe impact? |
| **Contexts and payloads** | What changes when the sink is SQL vs HTML vs shell vs template? |
| **Bypass matrix** | What do filters/WAFs/sanitizers block, and how do real testers get around them? |
| **Blind / OOB** | What if nothing is reflected and timing is unreliable? |
| **Chains** | How does this primitive combine with other bugs into real impact? |
| **Real-world patterns** | What does this look like in modern applications and incidents? |
| **Tooling and automation** | Which tools help, and where must a human take over? |
| **Remediation** | What eliminates the root cause rather than the symptom? |
| **Checklist & labs** | How do I make sure I tested it and practice it? |

Not every page fills every section to the same length; minor classes are shorter, major classes (SQLi, XSS, SSRF, auth, access control, smuggling) are deep.

---

## 2. Levels used in the pages

You will see labels like **Zero → Practitioner → Advanced → Research**.

- **Zero** — you have heard the term but never exploited it. It explains the mechanism and the simplest proof.
- **Practitioner** — you can find and exploit the bug in a lab and typical app; you need reliable payloads and context handling.
- **Advanced** — filters, WAFs, non-standard sinks, blind/OOB, parser quirks, chained impact, framework internals.
- **Research** — edge cases, parser differentials, novel gadgets, or areas where behavior depends on specific versions/implementations. Verify locally; do not treat as universal.

**Important:** "Advanced" is about understanding and applicability, not permission. Read `AGENTS.md` before testing anything live.

---

## 3. How to study a page

### If you are new to the topic

1. Read **TL;DR**, **First principles**, and **Where it lives**.
2. Reproduce the minimal proof on a lab (PortSwigger Web Security Academy is ideal; see [labs.md](../labs.md)).
3. Do not move to bypasses until the basic proof makes sense.
4. Answer the page's checklist without looking.

### If you are working a real authorized target

1. Use the routing table in [SKILL.md](../SKILL.md) to pick the most likely class(es) for the mapped sink.
2. Skim **Detection ladder** and **Contexts** to choose one minimal probe.
3. Establish a baseline + negative control (section 7 below).
4. Confirm, then use **Bypass matrix** only if needed.
5. Escalate one step at a time and keep raw evidence.

### If you are an AI agent

Read **`SKILL.md`** and **`AGENTS.md`** first, then follow **[03-agent-workflow.md](03-agent-workflow.md)**. Complete [templates/agent-engagement-brief.md](../templates/agent-engagement-brief.md) before any active request, use [checklists/agent-run.md](../checklists/agent-run.md) as the phase-exit gate, and default to stopping after Phase 2 for map review. Do not skip the scope gate because the user seems to be in a hurry.

---

## 4. Lab environment

### Recommended setup

- **Kali Linux / Parrot OS** VM, or a Docker lab with an isolated network.
- **Burp Suite Community/Professional** — intercepting proxy. Install the Burp CA certificate in your browser.
- **Browser with a separate lab profile** + FoxyProxy pointing at Burp.
- **Testing targets** — PortSwigger Web Security Academy, OWASP Juice Shop, DVWA, bWAPP, WebGoat, VulnHub/HTB web challenges, or your own code.
- **Out-of-band listener** — Burp Collaborator or self-hosted `interactsh-client`.
- **curl** — every important finding should be reproducible as a raw request, not only a Burp screenshot.

### Browser setup checklist

- [ ] Burp proxy listener `127.0.0.1:8080`
- [ ] Burp CA imported as a trusted root in the lab browser profile
- [ ] Scope set in Burp (target host only) so you do not intercept noise
- [ ] Repeater/Intruder/Logger available
- [ ] An OOB client running (Collaborator tab or `interactsh-client`)

### Safe lab network

Run intentionally vulnerable applications on an isolated VM or Docker network. Do not expose labs to the public internet. Example commands (lab only):

```bash
# OWASP Juice Shop (localhost only)
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop

# DVWA (localhost only)
docker run --rm -p 127.0.0.1:8080:80 vulnerables/web-dvwa

# WebGoat (localhost only)
docker run --rm -p 127.0.0.1:8081:8080 webgoat/webgoat
```

See [labs.md](../labs.md) for the full list.

---

## 5. Placeholders and conventions

| Placeholder | Meaning |
|---|---|
| `$TARGET` | Full authorized target base URL, e.g. `https://app.example.com` |
| `$HOST` | Hostname only, e.g. `app.example.com` |
| `$ATTACKER` | A domain/listener you control, e.g. `oob.attacker.example` |
| `$COLLAB` | Out-of-band interaction hostname from Burp Collaborator/interactsh |
| `$TOKEN` | A valid session cookie, bearer token, or JWT in scope |
| `$USER_ID` | A known, in-scope object identifier |
| `$WORDLIST` | Path to a wordlist |
| `$PORT` | Target port |
| `$LHOST` / `$LPORT` | Your own listener address/port (lab or authorized testing only) |

Other conventions:

- `# →` marks the expected result of a probe.
- Commands are shown for Linux/Kali. On Windows, use WSL or Git Bash.
- Replace `$TARGET` and other placeholders before running anything.
- When an example could be destructive, the text says so and provides a non-destructive proof first.
- `http://` and `https://` are interchangeable unless noted.

---

## 6. Workspace layout

Keep per-engagement artifacts outside this repo:

```text
~/engagements/$ENGAGEMENT/
├── notes/
│   ├── agent-brief.md           # from templates/agent-engagement-brief.md
│   ├── research-notes.md        # from templates/research-notes.md
│   ├── hypotheses.md
│   └── timeline.md
├── recon/
│   ├── subdomains.txt
│   ├── live-hosts.txt
│   ├── urls.txt
│   ├── endpoints.tsv
│   ├── params.txt
│   └── js/
├── http/
│   ├── baseline.txt
│   └── requests/                # raw Burp requests / curl transcripts
├── findings/
│   ├── finding-001.md
│   └── chain-worksheet.md
└── evidence/
    ├── screenshots/
    └── callbacks/
```

Never commit engagement artifacts or secrets into this repository.

---

## 7. Evidence discipline (the part that makes you a tester)

### Baseline → negative control → positive probe

For every input you test:

1. **Baseline** — send a normal valid value and record the status code, length, timing, and key response differences.
2. **Negative control** — send an invalid value of the same type/length (e.g., `id=999999999` if testing an ID, or a random string if testing a search). Confirm the response differs from the baseline in the expected way.
3. **Positive probe** — send the minimal test payload.

This three-step discipline prevents the most common beginner mistakes:

- calling a generic 404 reflection "XSS" when the input is sanitized in the real context;
- claiming blind SQLi from a random timing spike;
- reporting a 200 response as "vulnerable" when the app returns 200 for every error.

### Confirm twice, independently

For important findings, confirm with a second method when possible:

- SQLi: boolean proof + time delay, or error + UNION.
- XSS: in a real browser, not only an HTML source grep.
- SSRF: callback + a benign internal response difference.
- LFI: two different files, or base64 filter read of an app file.
- Access control: two different users/tenants.

### Raw request or it did not happen

- Save the exact HTTP request (Burp Repeater → Copy as curl, or Save item).
- Record the exact response snippet, status code, length, and timing.
- For OOB, save the interaction log/timestamp.
- For timing, record several measurements (median) and compare against baseline.

### Redaction

- Replace real victim data with `[REDACTED]`.
- Use the minimum number of records to prove impact.
- Keep tokens/passwords out of public reports.

---

## 8. The mental model in one page

Most web vulnerabilities are **injection** or **broken trust**:

1. **Injection** — untrusted data reaches an interpreter (SQL, HTML/JS, shell, template, XML, LDAP, path, object deserializer) and is treated as code/instructions.
2. **Broken access control** — the server accepts a client-supplied claim (ID, role, tenant, token claim) without checking it against the authenticated principal.
3. **Broken state** — sequences, tokens, sessions, or limits are checked in one place and used in another (race conditions, CSRF, reset flows, request smuggling).
4. **Information leakage** — something that should be secret (creds, tokens, source, debug data, cloud identity) is exposed or inferable.

When you find a bug, ask:

- What is the **source**?
- What **transformations** happen (decoding, validation, normalization, concatenation)?
- What is the **sink** and its **context**?
- What **trust boundary** is crossed?
- What is the smallest **proof**?
- What **next primitive** does it unlock (the chain)?

---

## 9. Learning drills

1. **One-liner replay**: take any finding from a lab, remove Burp, and replay it using only `curl`. This proves you understand the request.
2. **Context swap**: take a working XSS payload and make it work in an attribute, a JS string, and a `<script>` block.
3. **Filter mapping**: install ModSecurity/Coraza with the OWASP CRS on a local lab and observe which payloads are blocked; find one bypass.
4. **Source-to-sink**: read a small vulnerable app (Juice Shop, DVWA source) and trace one input from route handler to sink.
5. **Chain exercise**: take two medium findings in a lab and write a chain worksheet explaining how one enables the other.

---

## 10. Glossary

| Term | Meaning |
|---|---|
| **Source** | Where attacker-controlled data enters the app |
| **Sink** | Where data is interpreted with privileges or semantics |
| **Context** | The grammar around the data at the sink (SQL string, HTML attribute, etc.) |
| **Trust boundary** | Where data moves from less trusted to more trusted zone |
| **Parser differential** | Two components interpret the same bytes differently |
| **Sanitizer** | Code that removes/encodes dangerous characters for a context |
| **WAF** | Web application firewall, a pattern/protocol filter in front of the app |
| **OOB** | Out-of-band: proof via a callback to a host you control |
| **Boolean oracle** | A response difference (true/false) you can observe |
| **Time oracle** | An observable timing difference induced by a payload |
| **TOCTOU** | Time-of-check to time-of-use bug class behind race conditions |
| **BOLA / IDOR** | Broken object-level authorization / insecure direct object reference |
| **ATO** | Account takeover |
| **CSP** | Content Security Policy, a browser-side script execution policy |

---

## 11. Ethics and law

This repository exists for education and authorized work. Depending on where you live, unauthorized access or even attempted access to systems may be a crime. Use labs, bug bounty programs with explicit scope, and written authorization. If you are unsure whether something is in scope, ask the program owner or your client before touching it.

---

**Next:** [01-recon-and-attack-surface.md](01-recon-and-attack-surface.md) · [02-injection-primer.md](02-injection-primer.md) · [03-agent-workflow.md](03-agent-workflow.md)
