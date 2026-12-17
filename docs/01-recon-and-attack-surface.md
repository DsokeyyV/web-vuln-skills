# 01 — Recon & Attack-Surface Mapping

> **Goal:** know every in-scope thing the application exposes, how it authenticates, what inputs it accepts, and which inputs are likely to reach dangerous sinks — **before** sending exploit payloads.
>
> **Agent operators:** start with [templates/agent-engagement-brief.md](../templates/agent-engagement-brief.md), follow the phase gates in [03-agent-workflow.md](03-agent-workflow.md), track endpoints in [templates/attack-surface.tsv](../templates/attack-surface.tsv), and use [scripts/web-recon.sh](../scripts/web-recon.sh) for the optional safe first pass. Ask before active testing if authorization or scope is unclear.

Recon is not "run subfinder and ffuf". It is building a model of the application: assets → endpoints → inputs → auth boundaries → data objects → workflows. The better this model, the fewer payloads you need.

---

## 1. Scope and rules of engagement (first, always)

Write these down before any active request:

```text
Engagement:
Authorization / program:
In scope:            *.example.com, api.example.com, mobile app IDs ...
Out of scope:        third-party SaaS, staff email, customer subdomains, ...
Allowed:             passive, authenticated testing, listed vulnerability classes (fill in)
Forbidden:           DoS, brute force, social engineering, data download, ...
Accounts/roles:      user@example, admin@example, tenant A/B
Rate limits:         max req/s, off-peak windows
Reporting:           format, deadline, contact
```

Rules of thumb:

- Subdomains resolving to third-party infrastructure (CDN, Zendesk, Salesforce) are often **out of scope** — check before testing.
- A bug bounty "asset" is not permission to attack shared infrastructure.
- If you cannot tell whether a host is in scope, ask before sending active traffic.

---

## 2. Recon layers

```
Layer 0  Passive     Certificates, DNS, archives, search engines, public repos
Layer 1  Inventory   Subdomains, hosts, ports, live web services, TLS, tech
Layer 2  Surface     Paths, vhosts, parameters, JS files, APIs, hidden endpoints
Layer 3  Auth map    Accounts, roles, tenants, tokens, workflows, boundaries
Layer 4  Triage      Candidate inputs × likely vulnerability classes × impact
```

Each layer feeds the next. Skipping Layer 3 is the most common reason testers miss the highest-impact bugs (IDOR/BOLA, auth logic, tenant escapes).

---

## 3. Passive reconnaissance

### 3.1 Root/apex discovery

Given a primary domain `example.com`:

```bash
# Subdomain enumeration (passive sources first)
subfinder -d example.com -all -silent > recon/subs-subfinder.txt
assetfinder --subs-only example.com > recon/subs-assetfinder.txt
amass enum -passive -d example.com -o recon/subs-amass.txt

# Merge/dedupe
cat recon/subs-*.txt | sed 's#https\?://##; s#/.*##; s#:.*##' | sort -u > recon/subdomains.txt
```

### 3.2 Certificate Transparency

```bash
# crt.sh query (no API key)
curl -s "https://crt.sh/?q=%25.example.com&output=json" \
  | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > recon/subs-crt.txt

# Or via the web UI
# https://crt.sh/?q=%25.example.com
```

Certificates often reveal staging, internal-sounding names, wildcard patterns, and corporate domains.

### 3.3 DNS analysis

```bash
# Resolve live records
dnsx -l recon/subdomains.txt -a -resp -silent > recon/resolved.txt

# Wildcard detection (important!)
dig +short random-not-real-123.example.com
# If it resolves to an IP/alias, every subdomain may "resolve" — don't assume hosts exist.

# Mail infrastructure (can reveal SaaS / internal patterns)
dig +short MX example.com
dig +short TXT example.com
dig +short TXT _dmarc.example.com
```

### 3.4 URL archives and passive URL sources

```bash
# Wayback / Common Crawl URLs (if waybackurls or gau installed)
waybackurls example.com > recon/urls-wayback.txt
gau example.com > recon/urls-gau.txt
cat recon/urls-*.txt | sort -u > recon/urls-passive.txt
```

Interesting archive patterns:

- `/api/v1/...` paths no longer linked in the UI
- old JS bundles and source maps
- debug/actuator/.env/backup files
- parameters observed in old forms
- deprecated mobile API versions

### 3.5 Public code, cloud, and search

- **GitHub / GitLab search** (web UI or API): org repositories, leaked internal domains, API hosts, mobile API endpoints, committed `.env` files.
- **Google/Bing dorks** (use sparingly; respect robots and program rules):
  ```text
  site:example.com -www
  site:example.com ext:json | ext:xml | ext:yaml | ext:log
  site:example.com inurl:api | inurl:swagger | inurl:graphql
  "example.com" "api_key" | "apikey" | "password" | "secret"
  ```
- **Shodan/Censys/FOFA** (if permitted): TLS cert names, favicon hashes, exposed services.
- **Job postings / docs / blog posts**: reveal tech stack (e.g., "GraphQL, Next.js, AWS, Okta") and sometimes internal hostnames.
- **Mobile apps** (if in scope): extract API endpoints, keys, and staging hosts (see §9.5).

> Do not interact with repositories or cloud buckets you find unless they are explicitly in scope.

---

## 4. Live host probing and fingerprinting

### 4.1 HTTP probing

```bash
# Probe HTTP/HTTPS, follow redirects, capture status/title/tech
httpx -l recon/subdomains.txt -ports 80,443,8080,8443,8000,8888 \
  -status-code -title -tech-detect -follow-redirects -web-server \
  -threads 30 -silent -json -o recon/httpx.json

# Extract live URLs
jq -r '.url' recon/httpx.json 2>/dev/null | sort -u > recon/live-urls.txt || cat recon/httpx.json >/dev/null
```

### 4.2 Fingerprint

```bash
whatweb -a 3 -i recon/live-urls.txt --log-json=recon/whatweb.json

# Manual: headers, cookies, error pages, static assets, JS framework markers
curl -sI "https://$HOST" | sed -n '1,40p'
curl -sk "https://$HOST/robots.txt"
curl -sk "https://$HOST/sitemap.xml"

# Nmap service/HTTP scripts (single host, authorized)
nmap -Pn -p80,443,8080,8443 -sV --script http-title,http-headers,http-methods,http-enum,http-git,ssl-cert "$HOST"
```

What to capture:

| Signal | Examples | Why it matters |
|---|---|---|
| Server/framework | `x-powered-by`, `server`, `x-aspnet-version`, `via` | Known CVEs, framework-specific sinks |
| Front-end | Next.js `_next/static`, React devtools, Angular `ng-version` | Source maps, client-side routing, API patterns |
| Auth provider | `okta`, `auth0`, `keycloak`, `/oauth2/`, `/saml/` | Auth/JWT/OAuth/SAML classes |
| Cookie flags | `Set-Cookie` attributes, names (`PHPSESSID`, `.AspNetCore.Session`, `JSESSIONID`) | Session security, CSRF, deserialization |
| CDN/proxy | `cf-ray`, `x-cache`, `x-served-by`, `akamai` | Cache poisoning, smuggling, host-header differences |
| API hints | `/api/`, `/graphql`, `swagger`, `openapi.json`, `grpc-web` | GraphQL/API docs, version drift |
| Error behavior | stack traces, debug pages | Info disclosure, framework version |

### 4.3 Tech → likely attack surface

| Stack signal | Research first |
|---|---|
| Next.js / React / Vue / SPA | JS bundles, source maps, API endpoints, client-side access control, DOM XSS |
| Spring Boot | `/actuator/*`, `/env`, `/heapdump`, `/gateway/routes`, Spring4Shell conditions |
| Laravel / PHP | `/.env`, debug mode (Ignition), route/param patterns, unserialize cookies, PHPSESSID |
| Django / Flask / FastAPI | `/admin`, debug traceback, `/docs`, `/openapi.json`, Jinja2/SSTI, pickle sessions |
| ASP.NET / IIS | `web.config`, `Telerik`, `ViewState`, `trace.axd`, `elmah`, `.git`, NTLM |
| Node/Express | prototype pollution in query parsers, `jsonwebtoken`, SSRF in URL previews |
| Java/Tomcat | `/manager`, AJP, deserialization endpoints, JNDI lookups |
| GraphQL | introspection, field suggestions, batching, aliases, mutations, IDOR |
| Okta/Auth0/Keycloak | OAuth redirect_uri, state, PKCE, SAML, admin APIs |
| Cloud-fronted (CloudFront/Cloudflare/API Gateway) | cache poisoning, host header, smuggling, origin bypass |
| WordPress/Drupal/Joomla | plugin CVEs, REST routes, user enumeration, `xmlrpc.php` |

---

## 5. Content, path, and vhost discovery

### 5.1 Baseline first

Pick a random non-existent path and record the response:

```bash
curl -sk -o /dev/null -w 'code=%{http_code} size=%{size_download} words=%{size_word} lines=%{size_header}\n' \
  "https://$HOST/this-does-not-exist-$RANDOM"
```

If the app returns a custom 200/404 page for everything, filter with `-fs` (size), `-fc` (code), `-fw` (words), or `-fr` (regex).

### 5.2 ffuf — directories and files

```bash
ffuf -u "https://$HOST/FUZZ" \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -mc 200,204,301,302,307,401,403 -fs <BASELINE_SIZE> -ac -c -t 40 \
  -o recon/ffuf-dirs.json -of json

ffuf -u "https://$HOST/FUZZ" \
  -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt \
  -e .php,.html,.js,.json,.txt,.xml,.bak,.old,.zip,.tar.gz,.sql,.env,.config \
  -mc 200,204,301,302,307,401,403 -ac -c -t 40 \
  -o recon/ffuf-files.json -of json
```

### 5.3 Feroxbuster / Gobuster

```bash
feroxbuster -u "https://$HOST" \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -x php,html,js,json,txt,bak,zip -d 2 -t 40 --smart -o recon/ferox.txt

gobuster dir -u "https://$HOST" \
  -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt \
  -x php,html,js,json,txt -t 40 -o recon/gobuster.txt
```

### 5.4 High-value files to check manually

```bash
for p in robots.txt sitemap.xml humans.txt security.txt .well-known/security.txt \
  .git/HEAD .git/config .env .env.bak .env.local config.php config.php.bak \
  web.config package.json composer.json composer.lock yarn.lock \
  swagger.json openapi.json api-docs swagger-ui.html swagger-ui/ graphql graphiql \
  phpinfo.php server-status server-info .DS_Store backup.zip site.zip www.zip \
  backup.tar.gz db.sql dump.sql .htaccess .svn/entries .hg/requires crossdomain.xml; do
  code=$(curl -sk -o /dev/null -w '%{http_code}' "https://$HOST/$p")
  printf '%s  /%s\n' "$code" "$p"
done
```

Look for: `.git` (dumper), source maps (`.map`), env/config backups, SQL dumps, old APIs, debug endpoints, admin/actuator paths.

### 5.5 Vhost discovery

Virtual hosts can expose dev/staging/admin apps on the same IP:

```bash
# Get baseline size for an invalid host
curl -sk -H "Host: nope.$DOMAIN" -o /dev/null -w '%{size_download}\n' "http://$HOST"

ffuf -u "http://$HOST/" -H "Host: FUZZ.$DOMAIN" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs <BASELINE_SIZE> -ac -c -t 30
```

Alternative vhost wordlists: `bitquark-subdomains-top100000.txt`, `raft-small-words.txt`, and names harvested from JS/HTML/error pages (`dev`, `staging`, `internal`, `admin`, `api`, `vpn`).

Add discovered names to `/etc/hosts` and interact with them as Host-based sites:

```bash
echo "10.10.10.10 dev.example.com" | sudo tee -a /etc/hosts
curl -sk http://dev.example.com/
```

### 5.6 401/403 bypass surface

If a path exists but is forbidden, record it as high priority. Check (in authorized scope):

- trailing slash, path normalization, case, `..;/`, `%2e`, encoded slashes
- alternative HTTP methods (`OPTIONS`, `POST`, `PUT`, `PATCH`, `TRACE`)
- headers: `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Custom-IP-Authorization`
- API/version alternates (`/api/v1/admin` vs `/api/v2/admin`, `/admin/`, `/admin.json`)
- direct static/asset paths or backup files

Details and safety notes: [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md).

### 5.7 Virtual host + Host-header confusion

When a front-end proxy routes by `Host`, any behavior that trusts `X-Forwarded-Host` / `Host` (password reset, redirects, cache) is testable. See [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md).

---

## 6. Parameter and endpoint discovery

### 6.1 Where parameters hide

- query strings, form bodies (`application/x-www-form-urlencoded`), JSON bodies, multipart file fields
- HTTP headers (`X-Forwarded-For`, `User-Agent`, `Referer`, custom `X-*` headers used by mobile clients)
- path segments (`/users/123`, `/files/report.pdf`), matrix params (`/users;id=123`)
- cookies and local storage/session storage tokens
- GraphQL arguments and variables
- WebSocket messages
- hidden form fields and disabled inputs
- client-side routes (`#/admin` is not sent to server; API calls behind it are)

### 6.2 Passive parameter harvesting

```bash
# Parameters from archived URLs
cat recon/urls-passive.txt | grep -oE '[?&][^=&?#]+' | sed 's/^[?&]//' | sort -u > recon/params-get.txt

# arjun (active, optional)
arjun -u "https://$HOST/api/endpoint" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -oT recon/arjun-endpoint.txt

# x8
x8 -u "https://$HOST/api/endpoint" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -o recon/x8-endpoint.txt
```

### 6.3 Hidden parameters

Look for common debug/mass-assignment flags in requests (test only in scope):

```text
debug=true  test=1  admin=true  role=admin  is_admin=1  internal=1
format=json  callback=  redirect=  next=  url=  file=  template=  view=
fields=  expand=  include=  filter=  sort=  orderBy=  q=  search=
X-Forwarded-For: 127.0.0.1   X-Original-URL: /admin   X-Debug: 1
```

Hidden parameters often matter most when mass assignment or access control is weak.

### 6.4 Endpoint wordlists and version drift

Try:
- API versions: `/api/v1`, `/api/v2`, `/api/internal`, `/rest/`, `/rpc/`
- common action names: `login`, `register`, `forgot`, `reset`, `refresh`, `token`, `me`, `profile`, `export`, `import`, `upload`, `download`, `search`, `preview`, `webhook`, `callback`, `proxy`, `fetch`, `render`, `invite`, `verify`, `debug`, `health`
- file extensions/appendices: `.json`, `.xml`, `.html`, `?format=json`

Watch for **version drift**: old API versions may lack fixes present in newer ones and often have different auth checks.

---

## 7. JavaScript and source-map analysis

Modern SPAs hide much of the application's API surface in JavaScript. Treat every JS file as a first-class recon target.

### 7.1 Collect JS bundles

```bash
# Crawl with katana (headless JS-aware) and extract script srcs
katana -u "https://$HOST" -js-crawl -d 3 -o recon/katana.txt
grep -oE 'src="[^"]+\.js[^"]*"' recon/katana.txt | sed 's/src="//; s/"$//' | sort -u > recon/js-urls.txt

# Alternative: from HTML
curl -sk "https://$HOST" | grep -oE '(src|href)="[^"]+\.js[^"]*"' | sed -E 's/.*="([^"]+)"/\1/' | sort -u
```

Download bundles preserving paths:

```bash
mkdir -p recon/js
while read -r u; do
  case "$u" in http*) url="$u";; //*) url="https:$u";; /*) url="https://$HOST$u";; *) url="https://$HOST/$u";; esac
  out="recon/js/$(echo "$url" | sha1sum | cut -c1-10).js"
  curl -sk "$url" -o "$out"
  echo "$url -> $out" >> recon/js/index.txt
done < recon/js-urls.txt
```

### 7.2 Mine JS for endpoints, params, secrets

```bash
# API paths and routes
grep -rhoP '(?<=["'\''`])/[A-Za-z0-9_./:{}-]{2,}(?=["'\''`])' recon/js/*.js | sort -u | head -n 200

# URLs and hosts
grep -rhoE 'https?://[A-Za-z0-9._/-]+' recon/js/*.js | sort -u

# Parameter-like keys
grep -rhoP '(?<=["'\''`])[a-zA-Z_][a-zA-Z0-9_]{2,30}(?=["'\''`])\s*:' recon/js/*.js | sort -u | head -n 200

# Secrets and keys (always verify if real; do not use out of scope)
grep -rniE '(api[_-]?key|secret|token|password|access[_-]?key|client[_-]?secret|Authorization|Bearer)[^,;]{0,80}' recon/js/*.js | head -n 100
```

Dedicated tools:

```bash
# linkfinder (endpoints in JS)
python3 ~/tools/LinkFinder/linkfinder.py -i "https://$HOST/app.js" -o cli

# jsluice
jsluice urls recon/js/*.js | head
jsluice secrets recon/js/*.js | head

# Source maps: if app.js.map is exposed
sourcemapper -url "https://$HOST/static/js/app.js.map" -output recon/js/source
```

Source maps can reveal original source, route names, comments, internal endpoints, and business logic.

### 7.3 JS client-side attack surface

Look for:

- hidden routes and admin API calls (even if the UI hides them)
- role/permission logic implemented client-side
- dangerous DOM sinks: `innerHTML`, `outerHTML`, `document.write`, `eval`, `Function`, `setTimeout(string)`, `location`, `postMessage` listeners
- third-party integrations, OAuth client IDs, analytics keys
- WebSocket endpoints (`wss://...`)
- feature flags and experimental API hosts
- API base URLs hardcoded for staging/dev

---

## 8. API surface discovery

### 8.1 Documentation and schemas

Check common locations (many are linked from JS or `/` headers):

```text
/swagger, /swagger-ui.html, /swagger-ui/, /swagger.json, /openapi.json, /api-docs,
/v2/api-docs, /v3/api-docs, /redoc, /docs, /api/docs, /graphql, /graphiql, /playground,
/.well-known/openid-configuration, /.well-known/oauth-authorization-server
```

```bash
curl -sk "https://$HOST/openapi.json" | jq '.paths | keys' 2>/dev/null
curl -sk "https://$HOST/swagger-resources"
```

OpenAPI docs reveal every endpoint, method, parameter, auth requirement, and sometimes hidden/internal endpoints. Compare docs to actual traffic (documented vs shadow endpoints).

### 8.2 GraphQL discovery

```bash
curl -sk "https://$HOST/graphql" -H 'Content-Type: application/json' \
  -d '{"query":"{__typename}"}'

# Introspection (can be disabled in production)
curl -sk "https://$HOST/graphql" -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{queryType{name} mutationType{name} types{name kind}}}"}' | jq .
```

Full GraphQL methodology: [vulns/15-api-graphql.md](../vulns/15-api-graphql.md).

### 8.3 Mobile / partner / internal APIs

- Mobile app binaries often contain base URLs, API keys, and undocumented endpoints; use `strings`, Frida, mitmproxy on **your own** test devices and in-scope apps only.
- Partner docs / developer portals can reveal scoped tokens with weaker validation.
- Internal APIs sometimes exposed through gateway path confusion (`/api/internal`, `/internal`, `/v1/...`), header trust, or alternate ports.

### 8.4 Response behavior mapping

For every discovered endpoint, record:

- authentication required, and which role/tenant is allowed
- object identifiers present in path/query/body
- whether the method changes state (`POST`/`PUT`/`PATCH`/`DELETE`)
- reflection of input in responses (JSON, HTML, headers, errors)
- outbound network fetch capability
- file read/write capability
- whether raw data belonging to other users/tenants is returned

---

## 9. Authentication, session, and role mapping

Create test accounts for every available role and tenant. If registration is closed, look for invite flows, SSO onboarding, or program-provided accounts.

### 9.1 Auth endpoints to find

```text
/login /signin /auth /sso /oauth/authorize /oauth/token /saml/sso /saml/acs
/register /signup /invite /accept-invite /join
/forgot-password /reset-password /password/reset /change-password
/verify-email /mfa /2fa /otp /webauthn /refresh /logout /session
/.well-known/openid-configuration /.well-known/jwks.json
```

For each, record: method, parameters, tokens/cookies issued, rate limits, error differences, redirects, `state`/`nonce`/PKCE usage, whether tokens are JWTs (decode header/payload), and revocation behavior.

### 9.2 Build an authorization matrix

For each object and action, test each role:

| Endpoint | Action | Anon | User A | User B (other tenant) | Manager | Admin |
|---|---|---|---|---|---|---|
| `GET /api/invoices/{id}` | read invoice | 401 | own only? | ??? | ??? | all? |
| `PUT /api/users/{id}` | update profile | 401 | own? | ??? | ??? | all? |
| `POST /api/admin/export` | export data | 401 | ??? | ??? | ??? | admin? |

The `???` cells are your IDOR/BOLA and privilege-escalation hypothesis backlog. See [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md).

### 9.3 Sessions and tokens

- Cookie flags: `HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`
- Session IDs: length/entropy, rotation at login, logout invalidation, fixation
- JWT: decode header/payload, note `alg`, `kid`, `jku`, `x5u`, claims (`sub`, `role`, `tenant`, `scope`, `exp`, `iat`, `aud`, `iss`)
- OAuth: `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `code_challenge` (PKCE)
- SAML: RelayState, `SAMLResponse` (base64 XML), ACS URL, signature placement

### 9.4 Stateful workflows

Map multi-step flows (password reset, checkout, KYC, invite acceptance, role change, payment). Bugs often live in the gaps:

- What if step 1 is skipped or repeated?
- What if an intermediate token is reused or swapped between users?
- What if a request is replayed or sent in parallel?
- Does the UI restriction exist on the server?

Use the chain worksheet ([templates/chain-worksheet.md](../templates/chain-worksheet.md)).

### 9.5 Third-party and integration surfaces

- OAuth apps and callback URLs (open redirect → token theft)
- webhooks (signature verification, SSRF, replay)
- JWT verification keys / JWKS endpoints
- email templates and password reset links (host header poisoning)
- file import/export converters (SSRF/XXE/command injection)
- support chat/widgets (third-party JS, postMessage)

---

## 10. Building the attack-surface model

### 10.1 Endpoint inventory (TSV/CSV)

Copy [templates/attack-surface.tsv](../templates/attack-surface.tsv) into your engagement workspace as `recon/endpoints.tsv` and keep it current. The template adds scoring, status, and evidence columns for the Phase 3 queue. Minimal columns:

```text
asset	endpoint	method	content-type	auth	params	object-id	sink-guess	priority
app.example.com	/api/v1/users/{id}	GET	json	user	cookie,path	id	SQL/IDOR	5
app.example.com	/upload	POST	multipart	user	file,filename,type	-	upload/RCE	5
app.example.com	/search	GET	html	anon	q	q	XSS/SQLi	4
app.example.com	/api/fetch	POST	json	user	url	-	SSRF	5
app.example.com	/admin/impersonate	POST	json	admin	user_id	raw	auth/IDOR	5
```

### 10.2 Prioritization score

For each candidate input, score 1–5 on:

- **Impact potential** — auth bypass, RCE, cloud creds, cross-tenant data = 5
- **Exposure** — unauthenticated or low-privileged = 5
- **Sink likelihood** — clear dangerous feature (fetch, eval, template, file) = 5
- **Attacker control** — can you choose the value or only observe it? = 1–5
- **Novelty / overlooked** — old API, mobile-only, newly shipped feature = +1

Start with highest `Impact × Exposure × Sink`. It is fine to ignore a hundred low-value reflected parameters when a single admin-only fetch endpoint accepts arbitrary URLs.

### 10.3 Input-to-sink hypotheses

| Feature | Likely sinks | Test classes |
|---|---|---|
| Search / filters / sorting | SQL, template, XSS | SQLi, NoSQLi, SSTI, XSS |
| Login / registration | SQL/NoSQL, LDAP, template | Auth bypass, SQLi, NoSQLi, enumeration |
| Profile fields | stored HTML/JS, JSON | Stored XSS, prototype pollution, mass assignment |
| URL fetch / preview / webhook | HTTP client | SSRF, XXE, command injection |
| File upload | filesystem, image parser | Upload RCE, path traversal, XXE, SSRF |
| Import (XML/CSV/JSON) | parser | XXE, CSV injection, deserialization, SQLi |
| PDF/report generator | template, headless browser | SSTI, SSRF, LFI, XSS |
| Password reset | token handling, URL builder | Host header, token leakage, race, IDOR |
| API endpoints | ORM/raw query, JSON | BOLA, mass assignment, SQLi, NoSQLi |
| Redirect / next param | URL validation | Open redirect, SSRF |
| GraphQL | resolvers | Introspection, BOLA, injection |

---

## 11. Automation with rate control

Safe first pass from the repository root before deeper manual mapping:

```bash
# Omit --yes to confirm authorization interactively.
./scripts/web-recon.sh --yes -o "recon/$HOST-firstpass" "https://$HOST"
```

The script performs a baseline fetch, well-known file checks, OPTIONS/TLS summary, fingerprint hints, JS URL extraction, optional rate-limited directory discovery, and writes a summary pointing at the raw artifacts. It does not brute-force subdomains, scan ports, exploit, run payload fuzzing, or perform state-changing requests.

Example end-to-end shell pipeline (adapt scope/wordlists):

```bash
#!/usr/bin/env bash
# recon/run-firstpass.sh — authorized targets only
set -euo pipefail
DOMAIN="${1:?usage: $0 example.com}"
OUT="recon/${DOMAIN}"; mkdir -p "$OUT"

subfinder -d "$DOMAIN" -all -silent > "$OUT/subs.txt" 2>/dev/null || true
cat "$OUT/subs.txt" | dnsx -silent > "$OUT/dnsx.txt" || true
httpx -l "$OUT/dnsx.txt" -status-code -title -tech-detect -json -silent -o "$OUT/httpx.json" || true
jq -r '.url' "$OUT/httpx.json" | sort -u > "$OUT/urls.txt" 2>/dev/null || true
katana -list "$OUT/urls.txt" -js-crawl -d 2 -silent > "$OUT/katana.txt" 2>/dev/null || true
gau "$DOMAIN" > "$OUT/gau.txt" 2>/dev/null || true
waybackurls "$DOMAIN" > "$OUT/wayback.txt" 2>/dev/null || true
cat "$OUT/katana.txt" "$OUT/gau.txt" "$OUT/wayback.txt" 2>/dev/null | sort -u > "$OUT/all-urls.txt"
```

Rate-control rules:

- Use `-rate`/`-threads`/`-t` limits appropriate to scope. For production bug bounty, 5–15 req/s is often already noisy for a single host.
- Exclude destructive methods during discovery (`-X GET,HEAD,OPTIONS` or equivalent where possible).
- Watch WAF ban pages; if 403/429 spikes, stop and slow down.
- Do not run the same scan across all subdomains without checking each scope.

---

## 12. Real-world recon patterns that lead to big bugs

1. **The forgotten API version** — `/api/v1` has an auth check; `/api/v2` or `/api/beta` does not. Version drift is found by comparing JS bundles, mobile apps, and docs.
2. **The staging vhost** — same IP, different `Host` header; exposes debug or an older build. Vhost brute + JS hostnames finds it.
3. **The source-map secret** — `.js.map` reveals source and/or internal endpoints, or a hardcoded non-rotated token. Check every `.map` and JS bundle.
4. **The sharp edge in JS** — client-side permission checks (`if (user.role === 'admin')`), endpoints not in the UI, hidden query params (`?debug=1`, `?impersonate=`).
5. **The mobile-only backend** — mobile apps often talk to APIs the web UI never calls; older endpoints may trust headers or lack rate limiting.
6. **The upload/preview pipeline** — uploading a file triggers parsing, thumbnails, or cloud conversion; recon should identify which service does it (route paths, response timing, errors).
7. **The redirect-to-cache** — CDN/cache layers with permissive cache keys; a `Host`/`X-Forwarded-Host` change can poison what other users receive.
8. **The partner integration** — OAuth/webhook endpoints are often less hardened and have distinct auth models.
9. **The custom 404 vs real endpoint** — always baseline; a soft-200 app makes ffuf results meaningless without filtering.
10. **The state transition** — map the workflow; biggest auth/logic bugs happen between steps, not on a single form.

---

## 13. Common recon mistakes

- **Skipping scope checks** — testing CDN/shared third-party hosts.
- **No baseline** — ffuf output flooded with soft-404s; fake findings.
- **Only scanning the front page** — ignoring JS, APIs, mobile paths, staging vhosts.
- **Only testing the UI** — hidden endpoints, HTTP method changes, and direct API calls are missed.
- **Not mapping roles/tenants** — missing IDOR/BOLA, the highest-paying class in real programs.
- **Blind automation** — mass scanning without reading responses.
- **Ignoring 401/403/500 responses** — these are often more interesting than 200s.
- **Forgetting cookies/headers** — auth proxy headers, JSON content types, and custom headers change everything.
- **Not saving evidence** — reproducing an exploit later takes twice as long.

---

## 14. Recon checklist

- [ ] Scope, exclusions, rules, accounts, tenants written down
- [ ] Engagement brief completed (`templates/agent-engagement-brief.md`) and Phase 2 review gate confirmed
- [ ] Passively collected subdomains, archived URLs, public code references
- [ ] Live hosts probed; tech stack, auth provider, CDN, cookies fingerprinted
- [ ] Vhosts discovered and added to `/etc/hosts`
- [ ] Directory/file fuzzing with baseline & filters, high-value files checked
- [ ] Parameters harvested from URLs, forms, JS, headers, APIs
- [ ] JS bundles downloaded; source maps checked; endpoints, params, secrets mined
- [ ] API docs/Swagger/OpenAPI/GraphQL discovered; versions compared
- [ ] Mobile/partner/internal API hints collected (within scope)
- [ ] Auth endpoints mapped; accounts created; roles/tenants/objects identified
- [ ] Workflows and state transitions mapped
- [ ] Attack-surface table scored and top hypotheses chosen
- [ ] `recon/endpoints.tsv` updated from `templates/attack-surface.tsv`; top hypotheses routed before exploit probes
- [ ] Evidence workspace initialized
- [ ] Rate limits and stop conditions understood before active testing

---

## 15. References

- PortSwigger Web Security Academy — recon and testing topics
- OWASP Web Security Testing Guide (WSTG) — Information Gathering
- ProjectDiscovery docs: `subfinder`, `httpx`, `katana`, `dnsx`, `nuclei`
- `tomnomnom` tools: `waybackurls`, `gau`, `assetfinder`, `unfurl`
- `hakluke` / `hackraw` JS mining workflows
- PayloadsAllTheThings — Discovery and Web Sockets sections

**Next:** [02-injection-primer.md](02-injection-primer.md) · [Vulnerability index](../README.md#vulnerability-classes--zero-to-advanced)
