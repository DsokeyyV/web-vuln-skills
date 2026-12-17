# Labs, CTFs, and Practice Ranges

> **Practice only where you are authorized.** Everything below is either an intentionally vulnerable app you run yourself, a hosted training platform with its own accounts, or a CTF. Never point these payloads at systems you do not own or have written permission to test. Pair every lab with a written finding using [templates/finding.md](templates/finding.md).

This page maps each vulnerability class in this repository to concrete practice targets. The goal is **deliberate repetition**: reproduce the basic primitive, then the bypass, then one chain, then write the report.

---

## 1. Recommended learning path

| Stage | Goal | Labs | Repo pages |
|---|---|---|---|
| 1. Foundations | HTTP, Burp, browser DevTools, Linux basics | PortSwigger Web Security Academy (Apprentice), DVWA | [docs/00-reading-guide.md](docs/00-reading-guide.md), [docs/01-recon-and-attack-surface.md](docs/01-recon-and-attack-surface.md) |
| 2. Core vulns | One lab per class, manual exploitation | PortSwigger Apprentice + Practitioner, Juice Shop | [vulns/01-sql-injection.md](vulns/01-sql-injection.md) through [vulns/14-auth-session-jwt-oauth-saml.md](vulns/14-auth-session-jwt-oauth-saml.md) |
| 3. Modern surface | APIs, smuggling, cache, auth logic, races | PortSwigger Practitioner/Expert, HTB, TryHackMe | [vulns/15-api-graphql.md](vulns/15-api-graphql.md) through [vulns/21-information-disclosure-secrets-misconfig.md](vulns/21-information-disclosure-secrets-misconfig.md) |
| 4. Chains | Combine two or more bugs into impact | PortSwigger labs, HackTheBox machines/challenges, Vulhub | [chains/00-chain-engineering.md](chains/00-chain-engineering.md) |
| 5. Research | Parser differentials, gadget chains, novel primitives | Vulhub, local source builds, public research reproduction | [references.md](references.md), [templates/research-notes.md](templates/research-notes.md) |

**Rule of thumb:** do not tick a lab as "done" after solving it once. Re-solve it without a walkthrough, then repeat it with a tool (curl, sqlmap, ffuf), then write the finding from scratch.

---

## 2. Hosted training platforms

### PortSwigger Web Security Academy (free)

The best structured lab source. Every topic has Apprentice → Practitioner → Expert labs and a matching written topic.

- URL: <https://portswigger.net/web-security/all-labs>
- Strengths: SQLi, XSS, CSRF, CORS, SSRF, XXE, path traversal, command injection, SSTI, file upload, deserialization, access control, authentication/JWT/OAuth/SAML, API/GraphQL, request smuggling, cache poisoning, business logic, race conditions, web LLM/other modern labs.
- Burp Suite Community + Academy labs work well together; many labs provide credentials and a per-user instance.

**Suggested order for this repo:**

1. SQL injection labs → [payloads/sqli.md](payloads/sqli.md) → [chains/03-sqli-to-rce.md](chains/03-sqli-to-rce.md)
2. XSS labs → [payloads/xss.md](payloads/xss.md) → [chains/02-xss-to-account-takeover.md](chains/02-xss-to-account-takeover.md)
3. Access control + IDOR labs → [chains/07-idor-to-takeover.md](chains/07-idor-to-takeover.md)
4. SSRF + XXE labs → [payloads/ssrf.md](payloads/ssrf.md), [payloads/xxe.md](payloads/xxe.md) → [chains/01-ssrf-to-cloud.md](chains/01-ssrf-to-cloud.md)
5. Auth/JWT/OAuth/SAML labs → [payloads/jwt-oauth.md](payloads/jwt-oauth.md), [bypass/03-auth-logic-bypass.md](bypass/03-auth-logic-bypass.md) → [chains/08-auth-bypass-to-admin.md](chains/08-auth-bypass-to-admin.md)
6. Cache poisoning, host header, CRLF, request smuggling labs → [bypass/00-waf-filter-bypass.md](bypass/00-waf-filter-bypass.md) → [chains/06-request-smuggling-to-cache-poison.md](chains/06-request-smuggling-to-cache-poison.md)

### Hack The Box (free tier + paid)

- URL: <https://www.hackthebox.com/>
- Use **Starting Point** machines for enumeration habits, then **Web** challenges and retire machines that include web entry points.
- Good for: chaining an initial web bug into credential discovery, privilege escalation, and lateral movement.
- Pair with: [docs/01-recon-and-attack-surface.md](docs/01-recon-and-attack-surface.md), [chains/00-chain-engineering.md](chains/00-chain-engineering.md), [templates/chain-worksheet.md](templates/chain-worksheet.md).

### TryHackMe (free rooms + subscription)

- URL: <https://tryhackme.com/>
- Good for guided fundamentals: web enumeration, Burp basics, OWASP Top 10 paths, authentication bypass, SSRF, command injection.
- Use guided rooms for orientation, then switch to unguided boxes/labs for retention.

### PentesterLab (free exercises + paid)

- URL: <https://pentesterlab.com/>
- Strong on: web logic, JWT, OAuth/OIDC, access control, serialization, API issues, and exploit construction.
- Good next step when PortSwigger feels too guided.

### Root Me and picoCTF

- Root Me: <https://www.root-me.org/> — many small web challenges across injection, upload, auth, and source disclosure.
- picoCTF: <https://picoctf.org/> — beginner-friendly mixed challenges; good for building confidence with source review.

### VulnHub and OffSec labs

- VulnHub: <https://www.vulnhub.com/> — downloadable vulnerable VMs; web entry into full host compromise.
- OffSec PG Practice / Proving Grounds: paid labs closer to real penetration-test workflow.
- Run downloaded VMs on an isolated host-only/NAT network with no route to production or untrusted networks.

### Cloud security labs

- AWS Skill Builder / AWS Security Labs: IAM and metadata basics (some free, some paid).
- CloudGoat (<https://github.com/RhinoSecurityLabs/cloudgoat>): deliberately vulnerable AWS scenarios, including SSRF → role credentials style chains. **Your own AWS account only.**
- flaws.cloud / CloudFoxable: hosted/self-hosted cloud privilege-escalation exercises.
- Kubernetes: Killercoda scenarios (<https://killercoda.com/>), Kubernetes Goat (<https://github.com/madhuakula/kubernetes-goat>), `kubernetes-goat` on your own cluster.
- Practice **stop points** from [chains/01-ssrf-to-cloud.md](chains/01-ssrf-to-cloud.md): prove role identity, do not touch customer data or IAM.

---

## 3. Intentionally vulnerable apps to run locally

Run these in Docker or a disposable VM, bound to localhost or an isolated lab network.

| App | How to run | Coverage | Notes |
|---|---|---|---|
| **DVWA** | `docker run --rm -p 8080:80 vulnerables/web-dvwa` (community image; verify version) | SQLi, XSS, CSRF, file inclusion, upload, command injection, brute force, weak session IDs | Classic PHP target; turn difficulty from Low → Medium → High → Impossible |
| **OWASP Juice Shop** | `docker run --rm -p 3000:3000 bkimminich/juice-shop` | XSS, SQLi, broken auth, access control, SSRF, deserialization, XXE, prototype pollution, business logic, template injection, races | Modern SPA/Node target; has built-in challenge tracker and hints |
| **OWASP WebGoat** | Run the released JAR or Docker image from <https://github.com/WebGoat/WebGoat> | Lessons across OWASP Top 10 and more | Guided lessons; complementary to WebWolf |
| **OWASP Mutillidae II** | Docker image / XAMPP package from <https://github.com/webpwnized/mutillidae> | Very broad PHP app coverage incl. NoSQL, LDAP, XML, LFI, RFI, uploads | Great breadth; menus can be noisy |
| **bWAPP** | Docker image / VM from <https://www.itssec.com/bwapp> or community images | 100+ web bugs incl. HTML5, SMTP, CSRF, XXE | Legacy PHP; useful for breadth |
| **OWASP Vulnerable Web Application (VWA)** | See <https://github.com/OWASP-VWAD> / OWASP project | Auth and logic flaws | Smaller, focused |
| **Damn Small Vulnerable Web (DSVW)** | Single-file Python app; see <https://github.com/stamparm/DSVW> | Compact SQLi/XSS/LFI/SSRF/etc. | Fast smoke-test target |
| **NodeGoat** | <https://github.com/OWASP/NodeGoat> | Node.js / MongoDB: NoSQLi, SSRF, authz, session, injection | Good for [vulns/02-nosql-ldap-xpath.md](vulns/02-nosql-ldap-xpath.md) and Node-specific bugs |
| **Vulhub** | <https://github.com/vulhub/vulhub> — `docker compose up` per CVE/scenario | Real CVEs: Log4Shell, Spring, Struts, Shiro, Fastjson, Jenkins, Confluence, GitLab, etc. | **Best source for reproducing real-world chains**; isolate the host and mind resource usage |
| **lfi-labs** | <https://github.com/paranoidninja/lfi-labs> or similar PHP LFI lab images | Wrappers, log poisoning, `/proc`, `pearcmd`, filter chains | Match PHP version in the container to what you are studying |
| **DVGA** | <https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application> | GraphQL introspection, injection, batching, authz, CSRF | Pair with [vulns/15-api-graphql.md](vulns/15-api-graphql.md) |
| **vulnerable-nginx / httpbin style ranges** | Build tiny Nginx + Node/Python apps yourself | Request smuggling, cache poisoning, host header, CRLF | See §5; the best smuggling/cache labs are the ones you wire yourself |
| **crAPI** | <https://github.com/OWASP/crAPI> | API security: BOLA, broken auth, mass assignment, SSRF, JWT | Modern API practice; maps to [checklists/api.md](checklists/api.md) |
| **VAmPI** | <https://github.com/erev0s/VAmPI> | API vulnerabilities: BOLA, mass assignment, JWT, SQLi/NoSQLi | Lightweight API target |

### Docker safety baseline

```bash
# Bind to localhost only; do not expose lab apps to the public internet.
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run --rm -p 127.0.0.1:8080:80 vulnerables/web-dvwa

# Vulhub example (inside a dedicated VM, not on a shared workstation/server)
git clone https://github.com/vulhub/vulhub.git
cd vulhub/<scenario>
docker compose up -d
# ... test ...
docker compose down -v
```

- Prefer a **dedicated VM** for Vulhub and anything with RCE/deserialization payloads.
- No bridged networking on untrusted networks; snapshot before experiments.
- Check image provenance and pin tags/commit SHAs for reproducibility.
- Clean up containers, volumes, and any test files/web shells after each session.

---

## 4. Class-by-class lab map

| Repo page | Primary labs | Local apps | Specific exercises to try |
|---|---|---|---|
| [01 SQLi](vulns/01-sql-injection.md) | PortSwigger SQLi (Apprentice → Practitioner → Expert) | DVWA SQLi, Juice Shop login/search, WebGoat SQLi | UNION, blind boolean, time-based, second-order, WAF bypass |
| [02 NoSQL/LDAP/XPath](vulns/02-nosql-ldap-xpath.md) | PortSwigger NoSQLi labs (where available), HackTheBox/THM rooms | NodeGoat, WebGoat, Mutillidae LDAP/NoSQL | JSON `$ne`/`$regex`, `$where`, LDAP filter injection, XPath auth bypass |
| [03 XSS](vulns/03-xss.md) | PortSwigger XSS (reflected/stored/DOM, CSP, sanitizer) | DVWA XSS, Juice Shop, Mutillidae | Context breakouts, DOM sources/sinks, CSP bypass with dangling markup/JSONP/CDN |
| [04 CSRF](vulns/04-csrf.md) | PortSwigger CSRF labs | DVWA CSRF, Juice Shop | Token bypass, SameSite behavior, method override, JSON CSRF, login CSRF |
| [05 CORS](vulns/05-cors.md) | PortSwigger CORS labs, PentesterLab CORS | Custom lab API (see §5) | Origin reflection, null origin, subdomain trust, wildcard + credentials, pre-flight configs |
| [06 SSRF](vulns/06-ssrf.md) | PortSwigger SSRF (all), cloud SSRF labs | Juice Shop SSRF, NodeGoat, custom lab | Blacklist bypass, allowlist bypass, blind OOB, redirect/DNS tricks, metadata (lab cloud only) |
| [07 XXE](vulns/07-xxe.md) | PortSwigger XXE (all) | WebGoat, Mutillidae, custom XML service | In-band, error-based, blind OOB external DTD, XInclude, SVG/SOAP |
| [08 LFI/RFI/Traversal](vulns/08-lfi-rfi-traversal.md) | PortSwigger path traversal, LFI rooms | DVWA File Inclusion, lfi-labs, Mutillidae | Traversal encodings, `php://filter`, log/session poisoning, filter chains, `pearcmd` |
| [09 Command injection](vulns/09-command-injection.md) | PortSwigger OS command injection (all) | DVWA Command Injection, WebGoat, Juice Shop | Reflected/blind/time/OOB, quote contexts, argument injection (`tar`, `git`, `curl`) |
| [10 SSTI](vulns/10-ssti.md) | PortSwigger SSTI (ERB, Freemarker, etc.) | Juice Shop, custom templates | Engine fingerprinting, Jinja2/Twig/Freemarker/SpEL, sandbox escape research in matching versions |
| [11 File upload](vulns/11-file-upload.md) | PortSwigger file upload labs | DVWA Upload, Mutillidae, Juice Shop | Extension/MIME/magic bypass, `.htaccess`, polyglots, SVG XSS, ImageMagick/ghostscript |
| [12 Deserialization](vulns/12-deserialization.md) | PortSwigger deserialization labs | Vulhub (Shiro, Fastjson, Jackson, XStream, etc.) | Format detection, PHP POP chains, Java URLDNS → gadget RCE, ViewState, pickle/YAML |
| [13 Access control/IDOR](vulns/13-access-control-idor.md) | PortSwigger access control + IDOR labs | Juice Shop, crAPI, VAmPI, NodeGoat | Horizontal/vertical, forced browsing, parameter trust, JWT role confusion, GraphQL BOLA |
| [14 Auth/JWT/OAuth/SAML](vulns/14-auth-session-jwt-oauth-saml.md) | PortSwigger authentication, JWT, OAuth, SAML labs | Keycloak + local test SP, crAPI | Reset poisoning, MFA skip, JWT alg none/confusion/kid/jku, OAuth redirect_uri/linking, SAML XSW |
| [15 API/GraphQL](vulns/15-api-graphql.md) | PortSwigger API testing/GraphQL labs, PentesterLab API | DVGA, crAPI, VAmPI | BOLA, mass assignment, introspection, batching/aliases, field-level authz, rate-limit abuse |
| [16 Request smuggling](vulns/16-request-smuggling.md) | PortSwigger request smuggling labs | Custom Nginx + Gunicorn/Node lab (§5), local Traefik/HAProxy | CL.TE, TE.CL, TE.TE, H2.CL/TE, timing probes, differential responses (labs only) |
| [17 Cache poisoning/deception](vulns/17-cache-poisoning-deception.md) | PortSwigger cache poisoning/deception labs | Custom Varnish/Nginx cache lab | Unkeyed headers/params, cache key normalization, deception extensions, cache-buster hygiene |
| [18 Host header/open redirect/CRLF](vulns/18-host-header-open-redirect-crlf.md) | PortSwigger host header, open redirect, CRLF labs | Custom password-reset app | Host poisoning of reset links, routing, cache; open redirect chains; CRLF in headers |
| [19 Prototype pollution & client-side](vulns/19-prototype-pollution-client-side.md) | PortSwigger prototype pollution labs, DOM Invader labs | Juice Shop, custom Node merge app | Client-side PP → DOM XSS gadgets, server-side PP → RCE gadgets, DOM clobbering, postMessage |
| [20 Race conditions](vulns/20-race-conditions.md) | PortSwigger race condition labs | Juice Shop, custom coupon/balance lab | Single-packet attack, last-byte sync, limit overrun, TOCTOU, webhook races |
| [21 Info disclosure/secrets/misconfig](vulns/21-information-disclosure-secrets-misconfig.md) | PortSwigger information disclosure labs | Vulhub, local misconfigured apps | `.git`, source maps, Actuator, debug pages, bucket exposure (your own), default creds |
| Business logic | PortSwigger business logic labs | Juice Shop, custom shop lab | Workflow skip, negative quantities, discount stacking, plan downgrade/upgrade abuse |
| Chains | HTB, PortSwigger multi-step labs, Vulhub | Custom multi-service lab | Write a [chain worksheet](templates/chain-worksheet.md) for every multi-step solve |

---

## 5. Build your own minimal labs

Nothing beats building a small broken app because you control every layer. Keep them in a private local repo with Dockerfiles and seed data.

### 5.1 Two-account lab for access control, XSS, CSRF, CORS

- Accounts: `alice@lab.test`, `bob@lab.test` (both yours).
- Objects: invoices, notes, API keys owned by each user.
- Endpoints: login, profile, invoices CRUD, admin panel, API token creation.
- Deliberately vary authorization checks to test IDOR/BOLA, CSRF tokens, SameSite, CORS `Origin` handling, password reset link generation from `Host`/`X-Forwarded-Host`.
- Add a small admin bot (Playwright) that logs in as `admin@lab.test` and visits submitted tickets — teaches stored XSS → ATO safely on localhost.

### 5.2 Cache + proxy lab

- Put Nginx or Varnish in front of a tiny Node/Python app that reflects `X-Forwarded-Host` in HTML or redirects based on `X-Forwarded-Proto`.
- Enable caching only for `/` or static routes; test MISS/HIT, unkeyed headers, and cache-buster parameters. Burp **Param Miner** works against localhost.
- For deception: authenticated `/account` page that returns HTML, then request `/account.css` through the cache; observe whether the cache stores private content.

### 5.3 Request smuggling lab

- Use Nginx (front) + Gunicorn (back) or HAProxy + Node; configure conflicting body handling to reproduce known CL.TE/TE.CL behavior in a lab only.
- Use Burp **HTTP Request Smuggler** with conservative settings; confirm with timing and differential responses.
- Never expose these labs publicly, and never test smuggling on shared production infrastructure without explicit written scope.

### 5.4 OAuth/OIDC + SAML lab

- Keycloak in Docker as IdP, a tiny local SP/client app with intentionally loose `redirect_uri` matching, missing PKCE/state, unverified-email linking.
- For SAML: SimpleSAMLphp or Keycloak + a local SP; capture SAMLResponse, inspect signatures and test replay/XXE/XSW variants in the lab.
- Local-only test users; never involve real email/Google accounts for linking attacks.

### 5.5 Cloud metadata lab

- Use CloudGoat or a single throwaway EC2/ECS/Lambda with a low-privilege role to practice read-only metadata access.
- Prove reachability and identity only (`sts get-caller-identity`-style read-only check) if the scenario allows; never touch billing, IAM, or other services.
- Practice IMDSv2 header requirements and why certain SSRF sinks cannot satisfy them.

### 5.6 Template and deserialization labs

- For SSTI: run small Flask/Jinja2, Symfony/Twig, Spring/Freemarker, and Express/EJS apps with user input interpolated into templates; reproduce version-specific sandbox escapes only in matching containers.
- For deserialization: build minimal Java (Commons Collections), PHP (Laravel/Monolog), Python (pickle), and .NET (ViewState) services from Vulhub or framework templates; use URLDNS/DNS-only probes first, then benign marker commands in-lab.

---

## 6. How to practice: a session template

For each lab, spend 30–60 minutes:

1. **Recon (5 min):** map routes, parameters, cookies, headers, JS bundles; write in [templates/research-notes.md](templates/research-notes.md).
2. **Hypothesis (5 min):** pick one class and write what input reaches what sink/trust boundary.
3. **Baseline (5 min):** capture normal request/response in Burp.
4. **Minimal probe (10–20 min):** one detection payload; compare negative control.
5. **Exploit (10–20 min):** prove impact with the smallest safe evidence; stop at first proof.
6. **Write-up (10 min):** document root cause, reproduction, impact, fix using [templates/finding.md](templates/finding.md).
7. **Repeat without walkthrough** next day; then try one bypass from the matching `bypass/` or `payloads/` card.

**What "solved" means:** you can explain the parser/trust boundary, reproduce the proof from a clean state, show the exact evidence, and describe the fix without notes.

---

## 7. CTF and lab etiquette

- Read and follow platform rules; some CTFs forbid brute force, automated scanning, or attacking infrastructure.
- Don't leave persistent shells/webshells or garbage files in shared lab instances or downloaded VMs.
- Don't run exploits against other players' instances or flags.
- In bug bounty environments, stop at minimal proof and follow the program's safe-harbor and disclosure rules.
- Report accidental access to real data immediately to the program owner.

---

## 8. Tracking your progress

Use this simple tracker (copy to a private notes file):

| Class | Basic lab | Bypass lab | Chain | Write-up done | Re-solved unaided |
|---|---|---|---|---|---|
| SQLi | [ ] | [ ] | [ ] | [ ] | [ ] |
| XSS | [ ] | [ ] | [ ] | [ ] | [ ] |
| SSRF | [ ] | [ ] | [ ] | [ ] | [ ] |
| XXE | [ ] | [ ] | [ ] | [ ] | [ ] |
| LFI/traversal | [ ] | [ ] | [ ] | [ ] | [ ] |
| Command injection | [ ] | [ ] | [ ] | [ ] | [ ] |
| SSTI | [ ] | [ ] | [ ] | [ ] | [ ] |
| File upload | [ ] | [ ] | [ ] | [ ] | [ ] |
| Deserialization | [ ] | [ ] | [ ] | [ ] | [ ] |
| Access control/IDOR | [ ] | [ ] | [ ] | [ ] | [ ] |
| Auth/JWT/OAuth/SAML | [ ] | [ ] | [ ] | [ ] | [ ] |
| API/GraphQL | [ ] | [ ] | [ ] | [ ] | [ ] |
| Request smuggling | [ ] | [ ] | [ ] | [ ] | [ ] |
| Cache poisoning | [ ] | [ ] | [ ] | [ ] | [ ] |
| Host header/redirect/CRLF | [ ] | [ ] | [ ] | [ ] | [ ] |
| Prototype pollution | [ ] | [ ] | [ ] | [ ] | [ ] |
| Race conditions | [ ] | [ ] | [ ] | [ ] | [ ] |
| Info disclosure | [ ] | [ ] | [ ] | [ ] | [ ] |

---

## 9. References

- PortSwigger Web Security Academy: <https://portswigger.net/web-security>
- OWASP Web Security Testing Guide: <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Juice Shop: <https://owasp.org/www-project-juice-shop/>
- DVWA: <https://github.com/digininja/DVWA>
- Vulhub: <https://github.com/vulhub/vulhub>
- CloudGoat: <https://github.com/RhinoSecurityLabs/cloudgoat>
- crAPI: <https://github.com/OWASP/crAPI>
- Full curated research/tool list: [references.md](references.md)
