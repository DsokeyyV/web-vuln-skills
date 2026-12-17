# References — Canonical Research, Docs, and Tools

> Curated primary sources for the material in this repository. Prefer the original research paper, RFC, vendor advisory, or project documentation over secondary summaries. Links change over time; if a URL moves, search the exact title/author.

---

## 1. Standards, frameworks, and checklists

| Source | What to use it for |
|---|---|
| [OWASP Web Security Testing Guide (WSTG)](https://owasp.org/www-project-web-security-testing-guide/) | Test objectives and methodology per vulnerability class; maps to `WSTG-*` IDs used in checklists |
| [OWASP Top 10 (2021)](https://owasp.org/Top10/) | Risk categories, root causes, prevention guidance |
| [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/) | API1 BOLA, API2 broken auth, API3 BOPLA, API4 resource consumption, API5 BFLA, API6 business-flow abuse, API7 SSRF, API8 misconfig, API9 inventory, API10 unsafe consumption |
| [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/) | Concrete security requirements (auth, session, access control, validation, crypto, config) |
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | Implementation-focused prevention sheets per topic (SQLi, XSS, CSRF, SSRF, XXE, Deserialization, JWT, OAuth, SAML, Session Management, File Upload, Input Validation, CSP, CORS, Browser Security Headers) |
| [OWASP Mobile Application Security](https://mas.owasp.org/) | MASVS/MASTG when API/mobile clients are in scope |
| [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) | Authentication, authenticator assurance, rate limiting, password guidance |
| [MITRE CWE](https://cwe.mitre.org/) | Weakness taxonomy and mappings (e.g., CWE-79, 89, 94, 22, 98, 502, 611, 918, 287, 639, 444, 601, 352, 1336) |
| [CVSS 4.0 Specification](https://www.first.org/cvss/v4-0/specification/) | Severity scoring and vector construction |
| [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110) / [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112) / [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113) | HTTP parsing, framing, headers, connection semantics for smuggling/desync study |
| [RFC 7519 — JWT](https://www.rfc-editor.org/rfc/rfc7519), [RFC 8725 — JWT BCP](https://www.rfc-editor.org/rfc/rfc8725), [RFC 9700 — OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700) | Token and authorization-server security requirements |
| [OAuth 2.0 / OIDC specs](https://openid.net/specs/openid-connect-core-1_0.html) | Authorize/token/implicit/hybrid flows, ID token validation, state/nonce/PKCE |
| [SAML 2.0 Core / Bindings / Profiles](https://docs.oasis-open.org/security/saml/v2.0/) | Assertions, signatures, ACS, bindings, profiles |
| [HTML Standard — Parsing / URL](https://html.spec.whatwg.org/) | Parser behavior, URL canonicalization, encoding, origins |
| [MDN Web Docs — Web Security](https://developer.mozilla.org/en-US/docs/Web/Security) | CSP, CORS, SameSite, cookies, security headers, browser behavior |

---

## 2. Foundational web security learning

- **PortSwigger Web Security Academy** — <https://portswigger.net/web-security> — topic explanations + labs, from Apprentice to Expert.
- **PortSwigger Research** — <https://portswigger.net/research> — top-tier original web research (cache poisoning, request smuggling/desync, XSS/CSP, OAuth, race conditions, browser-powered attacks).
- **The Web Application Hacker's Handbook (2nd ed.)** — Stuttard & Pinto — classic methodology; supplement with modern research.
- **Web Application Security (Burp Suite ecosystem)** — PortSwigger docs and learning paths.
- **Bug Bounty Bootcamp** — Vickie Li — practical workflow and report writing.
- **The Tangled Web** — Michal Zalewski — browser security model, origins, parsing.
- **HackTricks** — <https://book.hacktricks.wiki/> — fast practical reference; always verify claims in a lab.
- **PayloadsAllTheThings** — <https://github.com/swisskyrepo/PayloadsAllTheThings> — payload and bypass collections per class.
- **SecLists** — <https://github.com/danielmiessler/SecLists> — fuzzing wordlists, payload lists, discovery lists.
- **OWASP Juice Shop** — <https://owasp.org/www-project-juice-shop/> — modern intentionally vulnerable app with challenges.
- **Vulhub** — <https://github.com/vulhub/vulhub> — reproducible CVE environments for real-world chains.

---

## 3. Recon and attack surface

### Methodology and tooling

- **ProjectDiscovery docs** — <https://docs.projectdiscovery.io/> — `subfinder`, `httpx`, `nuclei`, `katana`, `naabu`.
- **OWASP Amass** — <https://github.com/owasp-amass/amass> — attack-surface mapping.
- **ffuf** — <https://github.com/ffuf/ffuf> — fast content/parameter discovery.
- **feroxbuster** — <https://github.com/epi052/feroxbuster> — recursive content discovery.
- **gobuster** — <https://github.com/OJ/gobuster> — directories/DNS/vhosts.
- **WhatWeb** — <https://github.com/urbanadventurer/WhatWeb> — technology fingerprinting.
- **Wappalyzer** — <https://www.wappalyzer.com/> — tech fingerprinting in browser/CLI.
- **LinkFinder / JS Miner / SourceMapper** — JS endpoint and source-map mining (Burp extensions / CLI).
- **trufflehog** — <https://github.com/trufflesecurity/trufflehog> — secret scanning in git repos/filesystems (use on authorized source/repos only).
- **gitleaks** — <https://github.com/gitleaks/gitleaks> — secret scanning for git history.
- **Google dorking / advanced search** — use within scope and program rules; never automate queries that violate terms.
- **crt.sh** — <https://crt.sh/> — certificate transparency search for subdomain discovery.
- **Shodan / Censys / FOFA** — <https://www.shodan.io/>, <https://search.censys.io/> — external asset discovery; verify scope before touching anything.

### Recon cautions

- Respect program scope, `robots.txt`/policy, rate limits, and terms of service.
- Prefer passive discovery first; active scanning can be noisy and may violate rules.
- Never use leaked credentials or access data outside scope; report exposure instead.

---

## 4. Vulnerability-class references

### 4.1 SQL injection and database abuse

- [PortSwigger — SQL injection](https://portswigger.net/web-security/sql-injection) and [SQLi cheat sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet).
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).
- [OWASP WSTG — Testing for SQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection).
- **sqlmap** — <https://github.com/sqlmapproject/sqlmap> — docs: <https://github.com/sqlmapproject/sqlmap/wiki>.
- **PayloadsAllTheThings — SQL Injection** — <https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection>.
- Database docs for exact syntax/privileges: PostgreSQL, MySQL/MariaDB, SQL Server, Oracle, SQLite.
- Related repo pages: [vulns/01-sql-injection.md](vulns/01-sql-injection.md), [payloads/sqli.md](payloads/sqli.md), [chains/03-sqli-to-rce.md](chains/03-sqli-to-rce.md).

### 4.2 NoSQL, LDAP, XPath injection

- [PortSwigger — NoSQL injection](https://portswigger.net/web-security/nosql-injection).
- [OWASP Testing for NoSQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection).
- MongoDB query operator docs (`$ne`, `$gt`, `$regex`, `$where`) — <https://www.mongodb.com/docs/manual/reference/operator/query/>.
- LDAP filter syntax (RFC 4515) — <https://www.rfc-editor.org/rfc/rfc4515>.
- XPath 1.0 spec (W3C) — <https://www.w3.org/TR/1999/REC-xpath-19991116/>.
- Related: [vulns/02-nosql-ldap-xpath.md](vulns/02-nosql-ldap-xpath.md).

### 4.3 XSS, DOM, CSP, client-side

- [PortSwigger — Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) and [XSS cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet).
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).
- [OWASP DOM-based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html).
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html).
- [Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) and [MDN CSP](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP).
- **DOM Invader** (Burp built-in) docs — <https://portswigger.net/burp/documentation/desktop/tools/dom-invader>.
- **DOMPurify** — <https://github.com/cure53/DOMPurify> — sanitizer docs and bypass history; always test current version.
- Gareth Heyes / PortSwigger research on DOM XSS, dangling markup, CSP bypasses, and client-side desync.
- Related: [vulns/03-xss.md](vulns/03-xss.md), [payloads/xss.md](payloads/xss.md), [bypass/02-csp-bypass.md](bypass/02-csp-bypass.md), [chains/02-xss-to-account-takeover.md](chains/02-xss-to-account-takeover.md).

### 4.4 CSRF and CORS

- [PortSwigger — CSRF](https://portswigger.net/web-security/csrf) and [CORS](https://portswigger.net/web-security/cors).
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).
- [OWASP HTML5 Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html).
- [Fetch Standard](https://fetch.spec.whatwg.org/) — CORS protocol, preflight, credentials, `Origin`.
- [SameSite cookies explainer](https://web.dev/articles/samesite-cookies-explained) — browser behavior.
- Related: [vulns/04-csrf.md](vulns/04-csrf.md), [vulns/05-cors.md](vulns/05-cors.md).

### 4.5 SSRF and cloud metadata

- [PortSwigger — SSRF](https://portswigger.net/web-security/ssrf).
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- **AWS IMDS documentation** — <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html> (IMDSv1 vs IMDSv2; token PUT + header).
- **GCP metadata server** — <https://cloud.google.com/compute/docs/metadata/overview> (`Metadata-Flavor: Google`).
- **Azure Instance Metadata Service** — <https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service> (`Metadata: true`).
- **Capital One / SSRF case study** — public post-mortem and indictment coverage (e.g., <https://www.justice.gov/usao-wdwa/press-release/file/1188626/download>) — WAF misconfiguration + SSRF → S3 data exposure; study the root-cause lessons.
- **CloudGoat** — <https://github.com/RhinoSecurityLabs/cloudgoat> — SSRF/cloud privilege scenarios for your own AWS account.
- **HackTricks — SSRF** — <https://book.hacktricks.wiki/en/pentesting-web/ssrf-server-side-request-forgery/index.html>.
- Related: [vulns/06-ssrf.md](vulns/06-ssrf.md), [payloads/ssrf.md](payloads/ssrf.md), [chains/01-ssrf-to-cloud.md](chains/01-ssrf-to-cloud.md), [checklists/cloud.md](checklists/cloud.md).

### 4.6 XXE and XML

- [PortSwigger — XXE](https://portswigger.net/web-security/xxe).
- [OWASP XXE Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html).
- [OWASP XML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_Security_Cheat_Sheet.html).
- **PHP libxml / `LIBXML_NOENT` docs** — <https://www.php.net/manual/en/libxml.constants.php>.
- **Java JAXP security** — `DocumentBuilderFactory` features (`disallow-doctype-decl`, `external-general-entities`, `external-parameter-entities`, `XIncludeAware`, `FEATURE_SECURE_PROCESSING`).
- Related: [vulns/07-xxe.md](vulns/07-xxe.md), [payloads/xxe.md](payloads/xxe.md).

### 4.7 LFI, RFI, path traversal

- [PortSwigger — Path traversal](https://portswigger.net/web-security/file-path-traversal).
- [OWASP File Inclusion](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11-Testing_for_File_Inclusion).
- [OWASP WSTG — Path Traversal](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include).
- **PHP wrappers and filters** — <https://www.php.net/manual/en/wrappers.php>, <https://www.php.net/manual/en/filters.php>, <https://www.php.net/manual/en/ini.core.php> (`allow_url_include`, `open_basedir`).
- **synacktiv/php_filter_chain_generator** — <https://github.com/synacktiv/php_filter_chain_generator> — filter-chain RCE research tool (labs/authorized only; version-dependent).
- **PEAR `pearcmd.php` LFI technique** — original write-ups/research indexed under "pearcmd LFI" (lab; replaces raw webshell patterns with benign markers).
- **PayloadsAllTheThings — File Inclusion / Directory Traversal** — <https://github.com/swisskyrepo/PayloadsAllTheThings>.
- Related: [vulns/08-lfi-rfi-traversal.md](vulns/08-lfi-rfi-traversal.md), [payloads/lfi.md](payloads/lfi.md), [chains/04-lfi-to-rce.md](chains/04-lfi-to-rce.md).

### 4.8 OS command and argument injection

- [PortSwigger — OS command injection](https://portswigger.net/web-security/os-command-injection).
- [OWASP Command Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Command_Injection_Prevention_Cheat_Sheet.html).
- **GTFOBins** — <https://gtfobins.github.io/> — legitimate binary features abused for file read/write/exec (shell escapes).
- **LOLBAS** — <https://lolbas-project.github.io/> — Windows living-off-the-land binaries.
- **commix** — <https://github.com/commixproject/commix> — command injection tool (authorized/lab only; manual minimal probes preferred).
- Research on argument injection in `git`, `tar`, `curl`, `rsync`, ImageMagick delegates, etc.; verify versions.
- Related: [vulns/09-command-injection.md](vulns/09-command-injection.md), [payloads/command-injection.md](payloads/command-injection.md).

### 4.9 SSTI

- [PortSwigger — Server-side template injection](https://portswigger.net/web-security/server-side-template-injection).
- [PortSwigger — SSTI in sandboxed environments / Jinja2 research](https://portswigger.net/research/server-side-template-injection).
- **PayloadsAllTheThings — SSTI** — <https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection>.
- Engine security docs: [Jinja2](https://jinja.palletsprojects.com/en/stable/sandbox/), [Twig](https://twig.symfony.com/doc/3.x/api.html), [FreeMarker](https://freemarker.apache.org/docs/api/index.html), [Thymeleaf](https://www.thymeleaf.org/documentation.html), [EJS](https://ejs.co/), [Handlebars](https://handlebarsjs.com/).
- **tplmap** — <https://github.com/epinna/tplmap> — SSTI detection/exploitation (check maintenance; labs).
- Related: [vulns/10-ssti.md](vulns/10-ssti.md), [payloads/ssti.md](payloads/ssti.md).

### 4.10 File upload

- [PortSwigger — File upload vulnerabilities](https://portswigger.net/web-security/file-upload).
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).
- [OWASP Unrestricted File Upload](https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload).
- Research on ImageMagick/ImageTragick, Ghostscript, polyglots, SVG/HTML uploads, `phar://` after upload.
- Related: [vulns/11-file-upload.md](vulns/11-file-upload.md), [chains/05-upload-to-rce.md](chains/05-upload-to-rce.md).

### 4.11 Insecure deserialization

- [PortSwigger — Insecure deserialization](https://portswigger.net/web-security/deserialization).
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html).
- **ysoserial** (Java) — <https://github.com/frohoff/ysoserial>.
- **marshalsec** — <https://github.com/mbechler/marshalsec>.
- **phpggc** — <https://github.com/ambionics/phpggc>.
- **ysoserial.net** — <https://github.com/pwntester/ysoserial.net> and <https://github.com/irsdl/ysoserial.net> forks/docs (prefer official/pwntester upstream).
- **GadgetProbe** — <https://github.com/BishopFox/GadgetProbe>.
- **Java Deserialization Scanner** (Burp extension) — <https://github.com/federicodotta/Java-Deserialization-Scanner>.
- Alvaro Muñoz & Oleksandr Mirosh — *Friday the 13th: JSON Attacks* (Black Hat 2017) and .NET deserialization research.
- Moritz Bechler — *Java Unmarshaller Security* (marshalsec research paper).
- Related: [vulns/12-deserialization.md](vulns/12-deserialization.md), [payloads/deserialization.md](payloads/deserialization.md).

### 4.12 Access control, IDOR, BOLA

- [PortSwigger — Access control vulnerabilities](https://portswigger.net/web-security/access-control).
- [PortSwigger — IDOR](https://portswigger.net/web-security/access-control/idor).
- [OWASP WSTG — Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/).
- [OWASP API Security — BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).
- **Autorize** (Burp extension) — <https://github.com/Quitten/Autorize>.
- Related: [vulns/13-access-control-idor.md](vulns/13-access-control-idor.md), [chains/07-idor-to-takeover.md](chains/07-idor-to-takeover.md).

### 4.13 Authentication, sessions, JWT, OAuth, SAML

- [PortSwigger — Authentication](https://portswigger.net/web-security/authentication), [JWT](https://portswigger.net/web-security/jwt), [OAuth](https://portswigger.net/web-security/oauth), [SAML](https://portswigger.net/web-security/saml).
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html), [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), [JSON Web Token for Java](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html), [OAuth 2.0](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html), [SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html).
- **jwt_tool** — <https://github.com/ticarpi/jwt_tool>; **jwt-secrets** — <https://github.com/wallarm/jwt-secrets>; **hashcat** mode `16500` — <https://hashcat.net/wiki/doku.php?id=example_hashes>.
- **JWT Editor** (Burp extension) — <https://github.com/PortSwigger/jwt-editor>.
- **SAML Raider** — <https://github.com/CompassSecurity/SAMLRaider>.
- Somorovsky et al. — *On Breaking SAML: Be Whoever You Want to Be* (USENIX Security 2012) — XML Signature Wrapping.
- CVE-2017-11427 and related SAML comment/truncation parser differentials.
- Juraj Somorovsky / RUB-NDS research on SAML and XML signatures; OAuth 2.0 Security BCP (RFC 9700).
- **flask-unsign** — <https://github.com/Paradoxis/Flask-Unsign> — weak Flask session secret cracking (authorized/lab).
- Related: [vulns/14-auth-session-jwt-oauth-saml.md](vulns/14-auth-session-jwt-oauth-saml.md), [payloads/jwt-oauth.md](payloads/jwt-oauth.md), [bypass/03-auth-logic-bypass.md](bypass/03-auth-logic-bypass.md), [chains/08-auth-bypass-to-admin.md](chains/08-auth-bypass-to-admin.md), [checklists/auth.md](checklists/auth.md).

### 4.14 API and GraphQL

- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/).
- [OWASP API Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/API_Security_Cheat_Sheet.html).
- [PortSwigger — API testing](https://portswigger.net/web-security/api-testing) and [GraphQL](https://portswigger.net/web-security/graphql).
- [GraphQL specification](https://spec.graphql.org/) and [GraphQL security](https://graphql.org/learn/security/).
- **GraphQL Voyager / GraphQLmap / clairvoyance** — schema introspection/wordlist-based schema recovery (authorized/lab).
- **InQL** (Burp extension) — <https://github.com/doyensec/inql>.
- **crAPI** — <https://github.com/OWASP/crAPI>; **DVGA** — <https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application>.
- Related: [vulns/15-api-graphql.md](vulns/15-api-graphql.md), [checklists/api.md](checklists/api.md).

### 4.15 HTTP request smuggling and desync

- James Kettle / PortSwigger Research:
  - *HTTP Desync Attacks: Request Smuggling Reborn* (2019) — <https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn>
  - *HTTP/2: The Sequel is Always Worse* (2021) — <https://portswigger.net/research/http2>
  - *Browser-Powered Desync Attacks: A New Frontier in HTTP Request Smuggling* (2022) — <https://portswigger.net/research/browser-powered-desync-attacks>
  - *The Tick* (2023) — <https://portswigger.net/research/the-tick> (HTTP/2 request tunnelling / timing).
- **HTTP Request Smuggler** (Burp extension) — <https://github.com/PortSwigger/http-request-smuggler>.
- [PortSwigger — Request smuggling](https://portswigger.net/web-security/request-smuggling) labs.
- RFC 9112 (HTTP/1.1) and RFC 9113 (HTTP/2) for framing rules.
- Related: [vulns/16-request-smuggling.md](vulns/16-request-smuggling.md), [chains/06-request-smuggling-to-cache-poison.md](chains/06-request-smuggling-to-cache-poison.md), [payloads/header-cache-smuggling.md](payloads/header-cache-smuggling.md).

### 4.16 Web cache poisoning and deception

- James Kettle / PortSwigger Research:
  - *Practical Web Cache Poisoning* (2018) — <https://portswigger.net/research/practical-web-cache-poisoning>
  - *Web Cache Entanglement: Novel Pathways to Poisoning* (2020) — <https://portswigger.net/research/web-cache-entanglement>
  - *Web Cache Deception* — Omer Gil (original research) and PortSwigger Academy labs.
  - *Gotta Cache 'em all: Bending the Rules of Web Cache Exploitation* (2024) — <https://portswigger.net/research/gotta-cache-em-all>
- **Param Miner** (Burp extension) — <https://github.com/PortSwigger/param-miner>.
- [PortSwigger — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning) and [cache deception](https://portswigger.net/web-security/web-cache-deception) labs.
- Related: [vulns/17-cache-poisoning-deception.md](vulns/17-cache-poisoning-deception.md), [payloads/header-cache-smuggling.md](payloads/header-cache-smuggling.md).

### 4.17 Host header, open redirect, CRLF

- [PortSwigger — Host header attacks](https://portswigger.net/web-security/host-header), [Open redirect](https://portswigger.net/web-security/dom-based/open-redirect), [CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced#crlf-injection) / Academy labs.
- [OWASP Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html).
- [OWASP HTTP Response Splitting](https://owasp.org/www-community/attacks/HTTP_Response_Splitting).
- RFC 9110 §7.2 (Host and :authority), RFC 6265 (cookies), WHATWG URL spec.
- Related: [vulns/18-host-header-open-redirect-crlf.md](vulns/18-host-header-open-redirect-crlf.md), [payloads/header-cache-smuggling.md](payloads/header-cache-smuggling.md).

### 4.18 Prototype pollution and advanced client-side

- [PortSwigger — Prototype pollution](https://portswigger.net/web-security/prototype-pollution) and client-side prototype pollution labs.
- **Olivier Arteau / PortSwigger research** — *Prototype pollution attack in NodeJS* and client-side PP gadgets (2018–2020); *Widespread prototype pollution gadgets* (2020).
- **Client-Side Prototype Pollution** research and **DOM Invader** (Burp) canary/gadget scanning — <https://portswigger.net/burp/documentation/desktop/tools/dom-invader>.
- **PortSwigger — DOM-based vulnerabilities** — <https://portswigger.net/web-security/dom-based>.
- **DOMPurify** — <https://github.com/cure53/DOMPurify>; Gareth Heyes's research on DOM clobbering, mutation XSS, and client-side bypasses.
- **HackTricks — Prototype Pollution** — <https://book.hacktricks.wiki/en/pentesting-web/deserialization/nodejs-proto-prototype-pollution/index.html>.
- Related: [vulns/19-prototype-pollution-client-side.md](vulns/19-prototype-pollution-client-side.md).

### 4.19 Race conditions

- James Kettle / PortSwigger Research — *Smashing the State Machine: The True Potential of Web Race Conditions* (2023) — <https://portswigger.net/research/smashing-the-state-machine>.
- [PortSwigger — Race conditions](https://portswigger.net/web-security/race-conditions) labs and single-packet attack guidance.
- **Turbo Intruder** (Burp extension) — <https://github.com/PortSwigger/turbo-intruder> — high-concurrency/single-packet tooling (authorized labs only).
- Research on TOCTOU, limit overrun, multi-account coupons, OTP races, payment double-spend.
- Related: [vulns/20-race-conditions.md](vulns/20-race-conditions.md).

### 4.20 Information disclosure, secrets, misconfiguration

- [PortSwigger — Information disclosure](https://portswigger.net/web-security/information-disclosure).
- [OWASP WSTG — Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/).
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).
- **trufflehog** — <https://github.com/trufflesecurity/trufflehog>; **gitleaks** — <https://github.com/gitleaks/gitleaks>.
- **git-dumper** — <https://github.com/arthaud/git-dumper> — exposed `.git` repository reconstruction (authorized scope only).
- Cloud provider docs on S3/GCS/Azure Blob public access, IAM, metadata, Actuator/Spring Boot endpoints (`/actuator/env`, `/heapdump`, `/jolokia` — only when exposed in scope).
- Related: [vulns/21-information-disclosure-secrets-misconfig.md](vulns/21-information-disclosure-secrets-misconfig.md).

---

## 5. Bypass and encoding references

- [PortSwigger — Bypassing WAFs / obfuscation](https://portswigger.net/web-security/essential-skills) and Academy "bypass" labs (SQLi/XSS/SSRF/XXE/file upload/CSP).
- [OWASP WAF Evaluation Criteria](https://owasp.org/www-project-web-application-firewall/) and WAF bypass research by Soroush Dalili, Sam Thomas, etc.
- [Unicode Standard — Normalization / confusables](https://unicode.org/reports/tr15/, https://unicode.org/reports/tr39/) and WHATWG URL/HTML parsing for parser differentials.
- **PayloadsAllTheThings** and **HackTricks** encoding/bypass sections; always confirm in the target's exact stack/version.
- Real-world WAF bypass research blogs (Cloudflare/AWS WAF/Azure WAF/F5/Imperva/Akamai) — verify with current versions/labs.
- Related: [bypass/00-waf-filter-bypass.md](bypass/00-waf-filter-bypass.md), [bypass/01-encoding-and-parsers.md](bypass/01-encoding-and-parsers.md), [bypass/02-csp-bypass.md](bypass/02-csp-bypass.md), [docs/02-injection-primer.md](docs/02-injection-primer.md).

---

## 6. Tooling index

### Intercepting proxies and browsers

| Tool | Use |
|---|---|
| **Burp Suite** (Community/Professional) — <https://portswigger.net/burp> | Intercept/Repeater/Intruder/Scanner (Pro), extensions (BApp Store) |
| **OWASP ZAP** — <https://www.zaproxy.org/> | Open-source proxy/scanner, automation, fuzzing |
| **mitmproxy** — <https://mitmproxy.org/> | Scriptable HTTP/HTTPS interception, SSRF/traffic analysis |
| **Caido** — <https://caido.io/> | Modern lightweight interception proxy |
| **Chrome DevTools / Firefox DevTools** | DOM/network/console/source analysis, CSP/security inspection |
| **Playwright / Puppeteer** | Browser automation, admin-bot labs, DOM XSS verification (authorized) |

### Discovery, fuzzing, fingerprinting

| Tool | Use |
|---|---|
| **curl** / **httpie** | Manual HTTP precision; raw request crafting |
| **ffuf** / **feroxbuster** / **gobuster** | Content, vhost, parameter discovery (rate-limited) |
| **httpx** | Fast HTTP probing, tech detection, screenshots |
| **nuclei** | Template-based checks; use targeted templates, beware noise/rate limits |
| **katana** / **hakrawler** / **LinkFinder** | Crawling/JS endpoint discovery |
| **subfinder** / **amass** | Passive subdomain enumeration |
| **whatweb** / **wappalyzer** | Tech fingerprinting |
| **waybackurls / gau** | Historical URL discovery (check scope/data sensitivity) |

### Exploitation and analysis

| Tool | Use |
|---|---|
| **sqlmap** | SQLi detection/exploitation (authorized/labs; `--risk`/`--level` conservative) |
| **jwt_tool** | JWT decode/tamper/crack/attack tests |
| **hashcat / john** | Offline password/JWT secret cracking (authorized) |
| **ysoserial / ysoserial.net / phpggc / marshalsec** | Deserialization gadget payloads (labs/authorized only) |
| **SAML Raider / JWT Editor / Autorize / Param Miner / HTTP Request Smuggler / Turbo Intuder / DOM Invader / InQL** | Burp extensions for auth, access control, cache, smuggling, races, client-side, GraphQL |
| **Interactsh / Burp Collaborator** | Out-of-band DNS/HTTP interaction proof |
| **commix** | Command injection exploitation (labs; manual probes preferred) |
| **tplmap** | SSTI detection/exploitation (check maintenance; labs) |
| **php_filter_chain_generator** | LFI filter-chain generation (labs; PHP/iconv version-dependent) |
| **git-dumper** | Reconstruct exposed `.git` repos (scope!) |
| **shiro-550 / JNDIExploit/JYSO** | Specific lab/CVE tooling; high risk and easily misused; only in authorized labs with matching versions |
| **GadgetProbe** | Java deserialization classpath probing via DNS |

### Passive/intel

| Tool | Use |
|---|---|
| **crt.sh / Cert Spotter** | Certificate transparency |
| **Shodan / Censys** | External exposure intel (verify scope) |
| **Wayback Machine** | Historical content, JS, endpoints |
| **Wappalyzer / BuiltWith** | Fingerprinting |
| **GitHub code/repo search** | Finding leaked secrets/configs; do not use leaked credentials |
| **Google/Bing dorking** | Scoped indexing review; respect terms/rules |

### Custom lab harnesses

- Nginx + Gunicorn/Node for smuggling; Varnish/Nginx cache for cache labs; Keycloak + local SP for OAuth/SAML; CloudGoat for cloud; Playwright admin bot for XSS/CSRF; tiny Flask/Jinja2, Symfony/Twig, Spring/Freemarker, Express/EJS apps for SSTI; matching-version Docker images for gadget chains.
- See [labs.md](labs.md) for setup ideas.

---

## 7. Reporting and severity

- [CVSS 4.0](https://www.first.org/cvss/v4-0/specification/) — vector construction and severity bands.
- [OWASP WSTG reporting guidance](https://owasp.org/www-project-web-security-testing-guide/latest/5-Reporting/) — report structure, evidence, remediation.
- [Bugcrowd VRT](https://bugcrowd.com/vulnerability-rating-taxonomy) and [HackerOne severity guidance](https://docs.hackerone.com/en/articles/8475166-severity-guidance) — program-relative prioritization (use program taxonomy when provided).
- [Google Bug Hunters — report quality](https://bughunters.google.com/) and [PortSwigger Web Security Academy — reporting](https://portswigger.net/web-security/reporting) style guidance.
- Internal templates: [templates/finding.md](templates/finding.md), [templates/chain-worksheet.md](templates/chain-worksheet.md), [templates/research-notes.md](templates/research-notes.md).

---

## 8. Books and long-form references

- *The Web Application Hacker's Handbook*, 2nd Edition — Stuttard, Pinto.
- *Web Application Security: Exploitation and Countermeasures for Modern Web Applications* — Andrew Hoffman.
- *Real-World Bug Hunting* — Peter Yaworski.
- *Bug Bounty Bootcamp* — Vickie Li.
- *The Tangled Web* — Michal Zalewski.
- *The Browser Hacker's Handbook* — Alcorn, Frichot, Orrù (older but conceptually useful).
- *Hacking Kubernetes* / *Kubernetes Security* — cloud-native attack surface when clusters are in scope.
- *The Web Application Hacker's Handbook* is dated on modern browser/HTTP/2 features; pair with PortSwigger research and current RFCs.

---

## 9. Staying current

- Follow **PortSwigger Research**, **Project Zero**, **Trail of Bits**, **Assetnote**, **Orange Tsai**, **James Kettle**, **Gareth Heyes**, **Sam Curry**, **SonarSource / Snyk / Semgrep security labs**, **RUB-NDS**, **Ambionics**, and **ProjectDiscovery** research.
- Watch **CVE/NVD** and vendor advisories for frameworks/proxies you use, then reproduce in isolated Vulhub/Docker labs.
- Read **release notes/changelogs** for security fixes in parsers, proxies, auth libraries, sanitizer libraries, and template engines.
- Re-verify every payload and bypass against current versions; this repository favors durable principles over brittle version-specific tricks, which belong in dated lab notes.

---

## 10. Internal navigation

- Entry point: [SKILL.md](SKILL.md) and [AGENTS.md](AGENTS.md)
- Reading guide: [docs/00-reading-guide.md](docs/00-reading-guide.md)
- Recon: [docs/01-recon-and-attack-surface.md](docs/01-recon-and-attack-surface.md)
- Injection primer: [docs/02-injection-primer.md](docs/02-injection-primer.md)
- Labs: [labs.md](labs.md)
- Checklists: [checklists/web-app.md](checklists/web-app.md), [checklists/api.md](checklists/api.md), [checklists/auth.md](checklists/auth.md), [checklists/cloud.md](checklists/cloud.md)
- Chains: [chains/00-chain-engineering.md](chains/00-chain-engineering.md)
- Payload cards: [payloads/sqli.md](payloads/sqli.md), [payloads/xss.md](payloads/xss.md), [payloads/ssrf.md](payloads/ssrf.md), [payloads/xxe.md](payloads/xxe.md), [payloads/lfi.md](payloads/lfi.md), [payloads/ssti.md](payloads/ssti.md), [payloads/command-injection.md](payloads/command-injection.md), [payloads/deserialization.md](payloads/deserialization.md), [payloads/jwt-oauth.md](payloads/jwt-oauth.md), [payloads/header-cache-smuggling.md](payloads/header-cache-smuggling.md)
