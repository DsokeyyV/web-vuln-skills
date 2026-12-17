# 21 — Information Disclosure, Secrets, and Security Misconfiguration

> **Level:** Zero → Advanced · **Impact:** Credentials/API keys → cloud/internal access → ATO → full compromise · **CWE-200 / CWE-538 / CWE-16 / CWE-798 / CWE-312** · **OWASP A01/A02/A05:2021**

---

## TL;DR

**Information disclosure** is any leak of data the attacker shouldn't see: source code, config, credentials, API keys, tokens, internal hostnames, stack traces, user data, or infrastructure details. **Secrets** are the highest-value subset: leaked AWS/GCP/Azure keys, database URLs, JWT signing keys, OAuth client secrets, private keys, CI tokens, `.env` files, and hardcoded credentials in JS/mobile apps/Git history. **Security misconfiguration** is the root cause category: debug modes on, verbose errors, directory listing, exposed admin panels, default creds, unnecessary services (Actuator, phpMyAdmin, Swagger, Kibana, Jenkins), missing headers/TLS hardening, open cloud storage, permissive CORS, and stale backups/source maps.

Minimal proof: an exposed file/endpoint that reveals non-public configuration or source (redacted); a secret validated with a **read-only** call (e.g., cloud STS get-caller-identity, GitHub `/user`, Stripe balance) within authorized scope. Real impact: cloud takeover, database access, account takeover, lateral movement. Fix: remove secrets from client code/repos, use secret managers/instance roles, disable debug/verbose errors in production, lock down admin/ops endpoints, scan for exposed artifacts/buckets, and implement secret scanning/rotation.

> **Safety:** Secrets you discover are live credentials. Do not use them beyond the minimum read-only validation needed to prove impact and only within program scope; never exfiltrate real user data, create resources, or persist. Report immediately if the secret gives access to systems outside scope; rotate/coordinate with the owner. Redact all secrets in reports/notes; never commit them to this repo or public tickets.

---

## 1. First principles

### 1.1 What leaks and why it matters

Every piece of information is a potential link in a chain:

```text
Version/stack trace → known CVE / exact framework
Internal hostname/API path → SSRF target / hidden endpoint
Source code / JS bundle → endpoints, roles, secrets, logic flaws
.env / config → DB creds, cloud keys, signing secrets
JWT secret → forge admin tokens
Git history → deleted secrets, old vuln code
Cloud key → storage buckets, compute, IAM, metadata
```

Leaks happen because:

- Debug/dev settings ship to production (`DEBUG=True`, verbose errors, stack traces, SQL errors, `phpinfo()`, Spring Actuator, Django debug pages).
- Build artifacts are deployed: `.git/`, `.svn/`, `.env`, backups (`backup.zip`, `db.sql`, `config.php.bak`), source maps (`app.js.map`), `node_modules`, `composer.lock`, `.DS_Store`, CI configs (`.github/`, `.gitlab-ci.yml`), Dockerfiles, Terraform state (`terraform.tfstate`!), Kubernetes manifests.
- Secrets embedded in front-end JS, mobile apps, public repos, Postman collections, public S3 buckets, error messages, logs, URLs, analytics.
- Default/weak credentials on admin tools (Jenkins, Kibana, Grafana, phpMyAdmin, Tomcat manager, Spring Boot Actuator, RabbitMQ management, Jupyter, MinIO, Redis, Elasticsearch).
- Cloud storage misconfigured public (`s3://bucket`, GCS, Azure Blob), Firebase databases/rules open, open Elasticsearch/Redis/MongoDB, exposed Kubernetes API/dashboard, Docker API (2375), etc.
- Directory listing, autoindex, predictable file names, backup files, diff files, IDE files (`.idea`, `.vscode`).
- Third-party integrations/error trackers leak stack traces or user data; public issues/tickets contain tokens.
- Verbose API errors distinguish internal states (SQL errors, stack traces, object existence).

### 1.2 Secret vs. public identifier

Not every key is a secret. Distinguish:

| Item | Usually secret? | Notes |
|---|---|---|
| AWS access key ID | Identifier | Needs secret access key; but ID alone confirms exposure and can be used with leaked secret or permissive role |
| AWS secret access key | **Yes** | Full credential with key ID |
| GCP service account JSON / private key | **Yes** | Full access per role |
| Azure client secret / SAS token / connection string | **Yes** | Validate read-only |
| Firebase web API key | Usually public identifier | Misconfig comes from open Firebase rules / exposed admin SDK creds, not the web key in JS |
| Stripe publishable key (`pk_`) | Public | Secret key (`sk_`), restricted key (`rk_`) are secret |
| Google Maps / reCAPTCHA site key | Public | Server secret key differs |
| OAuth client ID | Public identifier | Client **secret** is secret (except public clients with PKCE where secret isn't used) |
| JWT signing key | **Yes** | Enables token forgery |
| API tokens / PATs (GitHub `ghp_`, GitLab `glpat-`, Slack `xoxb-`) | **Yes** | Validate with read-only endpoint |
| Private SSH keys / TLS keys | **Yes** | Direct infra access |
| Database connection strings | **Yes** | Often full DB access |
| SMTP creds, webhook URLs (Slack/Teams) | **Yes-ish** | Webhook URL allows posting messages; treat as secret |
| Internal hostnames, private IPs, stack traces | Info disclosure | Chain enablers |

### 1.3 Misconfiguration is the parent category

Most leaks come from **configuration and operational mistakes**, not a single line of code:

- Environments not separated (dev/staging reachable from internet, debug enabled).
- Unnecessary features/endpoints enabled (Actuator, H2 console, GraphQL playground, directory listing, WebDAV, TRACE).
- Missing hardening headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `frame-ancestors`).
- TLS/cookie misconfig (weak ciphers, missing `Secure`/`HttpOnly`/`SameSite`).
- Cloud/IAM over-permission and public buckets.
- Default accounts/passwords, weak admin paths, unauthenticated management interfaces.
- Outdated components with known CVEs (fingerprint versions via headers/assets/changelogs).
- Verbose errors and debug consoles (Django `DEBUG=True` yellow page, Werkzeug debugger with PIN, Laravel Ignition, Spring Whitelabel + stack traces, ASP.NET custom errors off, PHP `display_errors=On`).
- Source maps/artifacts deployed with production builds.

---

## 2. Where it lives

### 2.1 Common exposed files and paths

```text
# Source/repo/config
/.git/HEAD
/.git/config
/.git/index
/.svn/entries
/.hg/
/.env
/.env.local
/.env.production
/.env.bak
/config.php.bak
/config.json
/config.yml
/web.config
/wp-config.php
/wp-config.php.bak
/settings.py
/application.yml
/application.properties
/.aws/credentials
/.docker/config.json
/docker-compose.yml
/Dockerfile
/.github/workflows/*.yml
/.gitlab-ci.yml
/terraform.tfstate
/terraform.tfstate.backup
/kubernetes/*.yaml
/helm/values.yaml
/.npmrc
/.pypirc
/package.json
/package-lock.json
/composer.json
/composer.lock
/.DS_Store
/Thumbs.db
/backup.zip
/backup.tar.gz
/db.sql
/dump.sql
/site.zip
/www.zip
/source.zip
/app.js.map
/main.js.map
/*.map
/phpinfo.php
/info.php
/server-status
/server-info
/actuator
/actuator/env
/actuator/health
/actuator/heapdump
/actuator/mappings
/actuator/logfile
/actuator/beans
/actuator/configprops
/actuator/threaddump
/swagger-ui.html
/swagger-ui/
/swagger.json
/openapi.json
/api-docs
/v2/api-docs
/graphql
/graphiql
/playground
/debug
/console
/profiler
/_profiler
/__debug__/
/phpmyadmin
/pma
/adminer
/jenkins
/kibana
/grafana
/manager/html
/host-manager/html
/jmx-console
/web-console
/console/login/LoginForm.jsp
/redis
/minio
/_cat/indices
/.well-known/security.txt
/robots.txt
/sitemap.xml
/crossdomain.xml
/clientaccesspolicy.xml
```

WordPress/Drupal/Joomla specifics: `/wp-json/wp/v2/users` (user enumeration), `/xmlrpc.php`, `/?rest_route=/wp/v2/users`, `README.txt`, `license.txt`, `readme.html` (version), `CHANGELOG.txt` (Drupal), `/administrator/`, `/wp-content/debug.log`, backup plugins, `wp-cron.php`, `updraft` backups, `wp-config.php~`, `.swp`.

### 2.2 Modern app surfaces

| Surface | Leak examples |
|---|---|
| JS bundles/source maps | API endpoints, feature flags, internal hostnames, tokens/keys, admin routes, role names, comments |
| Mobile apps (APK/IPA) | Hardcoded API keys, endpoints, staging hosts, Firebase config, certificates, debug flags |
| Error responses | Stack traces, SQL queries, file paths, framework versions, internal IPs |
| API responses | Overly verbose fields (BOPLA, [15](15-api-graphql.md)), debug headers (`X-Debug-Token`, `Server-Timing`) |
| HTTP headers | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Drupal-Cache`, `Via`, `X-Cache`, `X-Amz-*`, custom debug headers |
| Cookies | Framework session cookies, debug flags, missing flags |
| Cloud storage | Open S3/GCS/Azure buckets, Firebase databases/rules, open Elasticsearch/Redis/MongoDB/CouchDB |
| Management interfaces | Spring Boot Actuator, Apache Tomcat manager, Jenkins, Kubernetes dashboard, Docker API, Consul, Nomad, Vault UI, CI panels |
| Git/public repos | Secrets in history, `.env` committed, internal docs, CI logs, Postman collections |
| Third parties | Public S3, Sentry/error pages, Jira/Confluence public spaces, Slack webhooks, analytics dashboards |
| TLS/DNS | Subdomain takeover candidates, zone info, certificate SANs for asset discovery |
| Debug endpoints | Laravel `_ignition/execute-solution` (CVE-2021-3129), Django debug, Werkzeug debugger, PHP info, Spring env/heapdump |
| Server status pages | `/server-status`, `/nginx_status`, `/metrics` (Prometheus), `/health`, `/debug/vars`, `/trace` |

### 2.3 Source maps

`.js.map` files referenced at end of bundles (`//# sourceMappingURL=app.js.map`) often contain full original source (`sourcesContent`), comments, endpoints, hidden feature flags, sometimes secrets. Fetch them:

```bash
curl -sk "https://$TARGET/static/js/main.js" | tail -c 300 | grep -o 'sourceMappingURL=.*'
curl -sk "https://$TARGET/static/js/main.js.map" | jq '.sources' | head -50
```

If present, download and reconstruct sources with `source-map` tools / `unwebpack-sourcemap` / `restore-source-tree`; search for `api`, `token`, `secret`, `key`, `admin`, `internal`, `password`, `aws`, `firebase`, `graphql`.

---

## 3. Detection ladder

### Level 0 — Passive fingerprinting and public data

- Fetch root, robots.txt, sitemap.xml, `/.well-known/security.txt`, favicon hash, headers, TLS cert, JS bundle names. Record server/framework versions and header anomalies.
- Browse normally with Burp; inspect JS bundles, source maps, comments, API responses, error pages.
- Enumerate subdomains via certificate transparency (crt.sh), passive DNS, search engines (`site:$TARGET`), Shodan/Censys (only public info; stay within scope for active tests).
- Review public repos/GitHub org for leaked secrets, internal docs, CI configs. Google/GitHub dorks for the target domain (authorized scope only; do not fetch leaked data from third parties without permission).
- Check cloud storage naming patterns cautiously — accessing external third-party buckets is out of scope unless explicitly included. For the target's own buckets/Naming, verify permission carefully; don't download user data.

### Level 1 — Active low-impact checks

Use small, targeted requests with rate limits. For each candidate path:

1. **Baseline:** compare 200/403/404 behavior; beware custom 404 pages returning 200.
2. **Check content:** is it actually sensitive (config/source/credentials) vs. a generic page?
3. **Don't download large files** (heapdumps/backups could be huge and sensitive); use `HEAD`, `Range: bytes=0-1023`, or first bytes to confirm exposure, then stop.
4. **Redact immediately**; do not store secrets in notes/chat.

Tools: `ffuf`/`gobuster` with curated lists (SecLists `Discovery/Web-Content/`, `raft-small-files`, `quickhits`, `sensitive-files`), `nuclei` exposure templates (verify manually), `nikto` (noisy), manual curl/Burp.

```bash
# Safe checks (authorized target only)
curl -sk -I "https://$TARGET/.git/HEAD"
curl -sk "https://$TARGET/.git/HEAD" | head -c 200
curl -sk -I "https://$TARGET/.env"
curl -sk -I "https://$TARGET/actuator/env"
curl -sk -I "https://$TARGET/server-status"
curl -sk "https://$TARGET/robots.txt" | head -50
```

### Level 2 — Focused high-value checks

- **Git exposure:** `/.git/HEAD` returns `ref: refs/heads/main` (or similar) → dump with `git-dumper` (`git-dumper https://$TARGET/.git/ ./repo`), inspect source, secrets, history. `.git` exposure often yields full source and credentials.
- **Env/config exposure:** `/.env` returns `APP_KEY=base64:...`, `DB_PASSWORD=...`, `AWS_ACCESS_KEY_ID=...`. Confirm a couple of lines only; redact; validate minimally if authorized.
- **Debug/Actuator:** `/actuator/env` (Spring) exposes environment properties (may include passwords/keys); `/actuator/heapdump` may contain tokens/sessions (large; don't download; report endpoint exposure as risk/verify small headers only); `/actuator/mappings` reveals all routes; `/actuator/logfile`; `/_ignition/health-check`; Django debug page on error (trigger a harmless error).
- **Source maps:** check each JS bundle; if `.map` present, inspect `sources`/`sourcesContent` for secrets and hidden endpoints.
- **Cloud storage:** resolve buckets referenced in JS/config; test if public listing/object read is allowed on target-owned buckets only. Use read-only checks (`ListBucket`/`GetObject` on a known harmless path); don't upload/delete. Firebase: check `firestore.rules`? via REST read if exposed and in scope; document.
- **Admin/management panels:** identify default credentials/vendor versions; test default creds only on authorized test instances or with explicit permission (login attempts are Tier 2; limited tries, no spraying). Check for known unauth CVEs (e.g., unauthenticated Jenkins script console, Spring Actuator env + restart, Tomcat manager) in labs/authorized scopes; don't exploit real production systems without explicit scope.
- **Third-party/public repo secrets:** if target owns repo, report exposure and validate only with minimal read-only API; coordinate with owner. Don't use leaked creds for broader access.
- **Headers/cookies:** check HSTS, CSP, X-Frame-Options/frame-ancestors, cookie flags, server version disclosure; determine if missing headers enable a chain (clickjacking? XSS? cookie theft?) rather than reporting purely cosmetic headers as high severity. Check CORS ([05](05-cors.md)), cache ([17](17-cache-poisoning-deception.md)), host header ([18](18-host-header-open-redirect-crlf.md)).
- **Verbose errors:** trigger invalid inputs/404/500 and inspect bodies/headers for stack traces, SQL, file paths, internal hostnames. Compare API error formats.

### Level 3 — Secret validation (minimal, read-only)

Only validate secrets needed to prove impact, using **read-only** API calls that don't expose user data or create resources. Always follow program rules; if a key grants broad access, stop at confirming the identity/permissions, don't enumerate resources.

| Secret | Safe read-only validation | Notes |
|---|---|---|
| AWS access key + secret | `aws sts get-caller-identity` (with keys in env) | Shows account/user/role; do not list buckets/data unless scope allows. Session token may also be needed. Report account ID/role as impact evidence. |
| GCP service account JSON | `gcloud auth activate-service-account --key-file=...`, then `gcloud auth list` / `gcloud projects list` (if the role permits); minimal permissions check | Avoid accessing data; report project/service account identity |
| Azure client secret | `az login --service-principal ...` + `az account show` | Read-only identity |
| GitHub token (`ghp_`, etc.) | `curl -H "Authorization: token $TOKEN" https://api.github.com/user` | Shows user/scopes; don't modify repos |
| GitLab token | `GET /api/v4/user` with `PRIVATE-TOKEN` | Read-only |
| Stripe secret key | `GET https://api.stripe.com/v1/balance` or `/v1/account` | Don't create charges/refunds |
| SendGrid/Mailgun/Slack webhook | Avoid sending messages/emails; report exposure based on format if validation would cause side effects, or use a safe read-only endpoint if available (e.g., Slack `auth.test` for bot token) | Do not send spam/messages |
| JWT signing secret | Verify the secret offline against a sample token's signature; forge a token only for your own test account in a lab; otherwise report the exposure | Don't escalate to admin on production unless explicitly authorized |
| Database connection string | Don't connect to production DB unless scope permits; report exposure; if allowed, `SELECT 1`/version only, minimal | No data dumps |
| Private SSH key | Don't log in to hosts outside explicit scope; `ssh-keygen -y -f key` fingerprint/identity is local-only | Coordinate |
| OAuth client secret | Validate via token endpoint only if needed; avoid account access | Report risk |

If validation is not permitted or safe, report the exposure (file path/content redacted, key type/scope visible from context) as a finding with potential impact and let the owner verify/rotate. Never paste live secrets into public reports or this repository.

---

## 4. Exploitation ladder (chains from disclosure to impact)

### 4.1 Source code exposure → wider compromise

- `.git` dump yields full source → find auth logic, hidden endpoints, hardcoded secrets, SQLi/SSRF/RCE bugs, feature flags, test credentials.
- Use source to find unprotected admin APIs, JWT signing keys, internal-only routes, SSRF targets, deserialization gadgets, etc.
- Source maps may not include server code but reveal API schema/endpoints/roles.

### 4.2 `.env`/config → database/cloud takeover

Example `.env` variables: `APP_KEY` (Laravel — decrypt cookies/forge serialized data), `SECRET_KEY` (Flask/Django — forge sessions), `JWT_SECRET`, `DATABASE_URL`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, `STRIPE_SECRET`, `SMTP_PASSWORD`, `REDIS_URL`, `SENTRY_DSN`, `GOOGLE_CLIENT_SECRET`, `ELASTICSEARCH_URL`.

Impact depends on scope: read-only validation → report; with explicit authorization, demonstrate minimum access (e.g., one DB query `SELECT 1`, one cloud `sts get-caller-identity`) and stop.

### 4.3 API keys in JS/mobile apps

- Extract keys from bundles/source maps/APKs using regexes for known prefixes plus entropy scanning.
- Validate read-only if authorized; map key scope (public vs secret).
- Chain: cloud key → storage bucket data → PII → ATO; Firebase misconfig → database read/write; Stripe secret key → customer/payment data; GitHub token → repo source/secrets/CI; Slack token → messages.

### 4.4 Debug/Actuator → RCE/secret access

- **Spring Boot Actuator:** `/actuator/env` + `/actuator/restart` (older Spring Cloud) or `/actuator/gateway/routes` + SpEL injection (CVE-2022-22947) → RCE; `/actuator/heapdump` → secrets/tokens; `/actuator/mappings` → hidden endpoints; `/actuator/logfile` → logs with tokens. Only exploit in labs/explicit scope.
- **Laravel Ignition (CVE-2021-3129):** debug mode + `_ignition/execute-solution` → RCE (lab). Don't run on production.
- **Werkzeug debugger:** debug PIN bypass to console → RCE (lab/authorized scope).
- **Django DEBUG=True:** stack traces, settings (secret key, DB creds, internal paths), SQL queries; sometimes `DEBUG` page leaks secrets directly.
- **phpinfo:** environment, paths, loaded modules, DB creds sometimes, SSRF/RCE hints.
- **Tomcat manager/JMX:** default creds/war deploy → RCE (authorized scope).
- **Jenkins script console / unauth build:** RCE via Groovy (only in authorized test instances).
- **Kubernetes dashboard/API:** anonymous access/service account tokens → cluster access.

Report unauth debug endpoints as high even without exploitation if they expose secrets/env or known RCE paths; demonstrate only minimally.

### 4.5 Cloud storage / database exposure

- **S3/GCS/Azure Blob:** public list/read on target-owned buckets → PII/backups/keys. Read only a minimal index or first bytes of one non-sensitive object to prove; report bucket URL and permissions; don't download bulk data.
- **Firebase:** open Realtime Database (`/.json` returns data) or Firestore rules allow read/write; test with a harmless read or write to your own test doc/path (if allowed by scope) and clean up. Report rules/misconfig.
- **Elasticsearch/Redis/MongoDB/CouchDB/Consul/Docker API:** exposed unauthenticated on internet; prove with `_cat/indices`/`INFO`/`version` or read-only ping; don't enumerate data. Report as critical; access to data beyond proof requires scope.
- **Public cloud snapshots/AMI/registries:** public EBS snapshots, container registries, package registries with secrets; report; minimal checks only.

### 4.6 Default credentials / admin panel access

- Test small set of default/vendor creds only on authorized targets or explicit scope; avoid account lockout/lockout DoS.
- If default creds grant admin, capture one screenshot/page (redacted) and stop; do not modify settings/create users.
- Chain: admin panel → file upload/RCE/template editing → host compromise.

### 4.7 Missing security headers / misconfig chains

- Missing `X-Frame-Options`/`frame-ancestors` → clickjacking; need a sensitive state-changing UI action with user interaction; demonstrate with an HTML PoC in lab.
- Missing `HSTS` → SSL stripping in active network attack (out of typical web bug bounty scope).
- Missing `HttpOnly` → cookie theft via XSS ([03](03-xss.md), [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md)).
- CORS misconfig → data read ([05](05-cors.md)).
- Directory listing → files not meant to be listed (backups, uploads, logs) → source/secrets.
- Verbose headers/README/CHANGELOG → exact versions → public CVEs/N-day exploits (validate in labs/authorized; don't run destructive exploit on production without scope).

---

## 5. Payloads and contexts

### 5.1 Discovery commands

```bash
# Headers/tech fingerprint
curl -sk -D - -o /dev/null "https://$TARGET/"

# Quick sensitive file checks (HEAD/small body)
for p in .git/HEAD .env .svn/entries .DS_Store config.json web.config backup.zip app.js.map actuator actuator/env server-status phpinfo.php swagger.json; do
  code=$(curl -sk -o /tmp/leakcheck.$$ -w '%{http_code} %{size_download}' "https://$TARGET/$p")
  echo "$p -> $code"
done
rm -f /tmp/leakcheck.$$

# Git dump (only authorized; store outside repo, redact secrets)
# git-dumper https://$TARGET/.git/ /tmp/target-git-dump

# Source map discovery
curl -sk "https://$TARGET/" | grep -oE 'src="[^"]+\.js[^"]*"' | head
curl -sk "https://$TARGET/static/js/main.js" | tail -c 200

# JS secret patterns (triage; verify before reporting)
# aws: AKIA[0-9A-Z]{16}; google api: AIza[0-9A-Za-z_-]{35}; slack: xox[baprs]-...;
# stripe: sk_live_[0-9a-zA-Z]{24,}; github: gh[pousr]_[A-Za-z0-9_]{36,};
# gitlab: glpat-[A-Za-z0-9_-]{20,}; private key: -----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----
```

### 5.2 Cloud metadata/credentials (from SSRF/LFI chains)

```text
http://169.254.169.254/latest/meta-data/iam/security-credentials/      (AWS IMDSv1; IMDSv2 requires token)
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token  (Header: Metadata-Flavor: Google)
http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/  (Header: Metadata: true)
```

See [06 SSRF](06-ssrf.md) and [chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md). Do not use retrieved tokens beyond authorized read-only proof.

### 5.3 Debug/Actuator quick checks (safe probes)

```bash
curl -sk "https://$TARGET/actuator" | head -c 2000
curl -sk "https://$TARGET/actuator/health" | head -c 1000
curl -sk "https://$TARGET/actuator/env" | head -c 2000     # redact immediately; may contain secrets
curl -sk "https://$TARGET/actuator/mappings" | head -c 2000
curl -sk "https://$TARGET/server-status?auto" | head -c 1000
curl -sk "https://$TARGET/phpinfo.php" | grep -iE 'HTTP_|SERVER_|DOCUMENT_ROOT|DB_' | head
```

### 5.4 Git exposure checks

```bash
curl -sk "https://$TARGET/.git/HEAD"
# "ref: refs/heads/main" or a commit hash indicates exposed repo
curl -sk "https://$TARGET/.git/config" | head -50
# Dump with git-dumper in an isolated directory, never inside this repo:
# git-dumper "https://$TARGET/.git/" /tmp/dump-7f3a
# cd /tmp/dump-7f3a && git log --all --oneline | head
```

### 5.5 Secret validation cheat sheet (read-only only, authorized)

```bash
# GitHub token
curl -s -H "Authorization: token $GH_TOKEN" https://api.github.com/user | jq '{login,scopes:.headers}'
# AWS (use a clean profile/env; never write keys to committed files)
AWS_ACCESS_KEY_ID="$KEY" AWS_SECRET_ACCESS_KEY="$SECRET" aws sts get-caller-identity
# GCP service account (avoid printing token)
gcloud auth activate-service-account --key-file=/tmp/sa.json --quiet && gcloud config list account
# Stripe secret key (read-only balance)
curl -s https://api.stripe.com/v1/balance -u "$STRIPE_SK:"
```

Do not run these on keys outside authorized scope; do not enumerate data beyond identity/permissions.

---

## 6. Bypass / hardening matrix

| Defense / assumption | What it blocks | Bypass / discovery idea | Notes |
|---|---|---|---|
| Blocked `/.env` at WAF | Exact path | Alternate paths (`/.env.bak`, `/.env.local`, `/.env.production`, `/app/.env`), encoded path, trailing slash/dot, case, backup extensions, subdirectories | Check JS/config references |
| Git directory blocked | `/.git/HEAD` | Case/encoding, `/.git/config`, packed-refs, alternate deploy paths, `/download/.git`, backup archives | WAF may only match `HEAD` |
| Directory listing off | Browsing directories | Predictable file names, backups, logs, manifests, source maps, WordPress/Drupal readmes, plugin readmes | Use lists/seclists |
| Debug off in prod | Debug pages | Staging/dev hosts with debug on; verbose API errors; third-party error pages; `X-Debug` headers | Check subdomains/environments |
| Source maps removed | JS source leaks | Old bundles in CDN/Wayback? (only within scope), chunk files, `.map` referenced in older assets, mobile bundles | Check build artifacts |
| Secrets removed from JS | Client secrets | Mobile app hardcoded keys, public repos/CI logs, npm packages, Postman collections, error messages, config endpoints, public buckets | Secrets often leak via third parties |
| Actuator secured/disabled | `/actuator/env` | Base path variants (`/manage`, `/management`, `/api/actuator`), old Spring Boot versions where endpoints exposed, `jolokia`, `heapdump` | Check `/actuator` index |
| Cloud buckets private | Public read | Bucket policy mistakes, signed URL leaks in JS/emails, public snapshots, subdomain takeover, Firebase rules, open DBs | Verify ownership/scope before testing |
| Security headers present | Some client attacks | Headers can be bypassed by misconfig (CSP, CORS, cache) — test behavior, not just presence | See bypass/CSP, CORS, cache pages |
| Default creds changed | Admin panel access | Vendor CVEs, auth bypass, exposed API tokens, backup configs with creds | Check version/readmes/changelogs |
| WAF blocks probes | Scanning | Rate-limited manual requests, alternate encodings, header-based routing; don't rely on scanners | Respect program rules |

---

## 7. Edge cases and research notes

- **Custom 404s returning 200:** check content/body, not just status. Use baseline diff (negative control) for file discovery.
- **Soft 404/SPA catch-all:** many SPAs return `index.html` (200) for any path; verify response matches the expected file type/content, not the SPA shell.
- **CDN/WAF caching of errors:** cache-buster + raw body inspection; don't confuse CDN error pages with origin leaks.
- **Secret rotation:** a leaked key may already be revoked; check validation response (401/403) and report exposure path regardless (the leak itself is a finding; rotation status affects severity).
- **Public vs private buckets:** S3 `ListBucket` 200 vs `AccessDenied`; object-level public access can exist without listing; confirm only target-owned buckets, don't probe unrelated buckets.
- **Firebase keys:** web API key is designed to be public; finding it alone is not a finding. Check Firestore/RTDB rules for public read/write, exposed service account creds, open Storage rules, and auth misconfig.
- **Source maps may be public by design** (OSS/front-end source) — assess whether they reveal secrets/internal endpoints/hidden features, not just that they exist.
- **JS "secrets" often public by design:** Stripe publishable keys, Firebase web config, reCAPTCHA site key, OAuth client IDs, Sentry DSNs (DSN can sometimes be abused to send events — assess), Algolia search-only keys, Mapbox public tokens (restrict by URL). Validate scope before reporting; never claim a finding for a public-by-design key.
- **Error-based info leaks** may only appear for certain content types/Accept headers, malformed JSON/XML, unusual methods, or authenticated vs unauthenticated.
- **Backup file extensions:** `.bak`, `.old`, `.orig`, `.save`, `.swp`, `.swo`, `~`, `.tmp`, `.zip`, `.tar.gz`, `.7z`, `.rar`, `.sql`, `.sql.gz`, `.txt`; known CMS backup plugins store in predictable paths.
- **CI/CD artifacts:** public CI logs, build artifacts, `.npmrc`/`.pypirc` publish tokens, GitHub Actions logs with secrets (masked but sometimes leaked via transformed values), test reports.
- **Subdomain takeover** (dangling CNAME to cloud) is discovered via info disclosure/DNS enumeration and chains to phishing/cookie/CORS ([05](05-cors.md)); mention only if in scope.
- **Nuclei/scanner false positives:** verify every hit manually; scanners often flag generic 200s, public keys, or soft 404s.
- **Out-of-scope data:** if you stumble on another company's bucket/repo/keys in scope-adjacent assets, do not access it; report to the program owner if relevant.

---

## 8. Chains

| Primitive | Next link | Impact |
|---|---|---|
| `.env` / source / Actuator env | DB/cloud/app secrets | Database/cloud access, session forgery |
| Git dump | Source review → auth logic/hidden endpoints/secrets | Wider compromise, RCE ([chains/03-sqli-to-rce.md](../chains/03-sqli-to-rce.md), [chains/04-lfi-to-rce.md](../chains/04-lfi-to-rce.md)) |
| JS/mobile secret (cloud key) | Cloud identity → storage/data/compute | Cloud takeover ([chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md)) |
| JS/mobile secret (API key) | API access with higher scope | Data breach, ATO |
| JWT signing key leak | Forge admin token | Admin takeover ([chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md)) |
| API docs / source | Hidden endpoints + BOLA/mass assignment | Data access ([chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md)) |
| Debug/Actuator RCE path | Server RCE | Host/cloud takeover |
| Missing headers/CORS/cache misconfig | XSS/CORS/cache chain | ATO, data theft ([05](05-cors.md), [17](17-cache-poisoning-deception.md)) |
| Directory listing/backup | Old source/config/secrets | ATO/infra access |
| User enumeration | + weak auth/reset | ATO ([14](14-auth-session-jwt-oauth-saml.md)) |

Full walkthroughs: [chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md), [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md). Checklists: [checklists/web-app.md](../checklists/web-app.md), [checklists/cloud.md](../checklists/cloud.md).

---

## 9. Real-world patterns

1. **Git repos and `.env` files on production web roots** remain a top source of critical findings: source code, DB creds, cloud keys, and signing secrets in one request. `git-dumper` and simple path checks catch them.
2. **Secrets in front-end JS/mobile apps** are extremely common: AWS keys, Stripe secret keys, Firebase service accounts, SendGrid/Slack tokens, internal admin keys. Regex + entropy scanning of JS bundles/source maps/APKs + read-only validation is a repeatable workflow.
3. **Spring Boot Actuator exposure** is a recurring enterprise bug: `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/gateway` routes. Even without RCE, env/heapdump leaks credentials/tokens. Often exposed via management port or misconfigured security.
4. **Verbose debug pages** (Django, Laravel Ignition, Werkzeug, ASP.NET) expose secrets and sometimes RCE. Debug mode in production is a classic misconfiguration; trigger errors safely and inspect.
5. **Public cloud storage** (S3/GCS/Azure/Firebase) misconfigurations leak data/secrets; focus on target-owned assets, verify permissions with minimal reads, and don't download user data. Firebase web keys are not secrets; open rules/database are.
6. **Source maps** are often deployed with production bundles and reveal full frontend source, hidden endpoints, feature flags, and sometimes API keys. Always check every JS chunk/bundle.
7. **Default credentials and unauthenticated admin panels** (Jenkins, Tomcat, Kibana, Grafana, phpMyAdmin, Docker API, Redis, Elasticsearch) are still found on internet-facing assets; report as critical with minimal proof (one page/identity check).
8. **Public repos/CI logs/Postman collections** leak secrets outside the target perimeter; GitHub secret scanning/`gitleaks`/`trufflehog` on authorized org repos helps. Report to owners; validate read-only if authorized.
9. **Info leaks chain:** internal hostnames → SSRF targets; stack traces → framework versions → known CVEs; API docs → hidden endpoints → BOLA; email/username enumeration → reset flows. Track them as chain enablers even when low severity alone.
10. **Defenders:** secret managers + workload identity (replace static cloud keys), secret scanning + pre-commit hooks + rotation, least-privilege keys, remove debug/Actuator in prod, security headers/cookies, cloud storage guardrails (Block Public Access), and regular external attack-surface monitoring.

---

## 10. Tooling

### 10.1 Discovery and scanning

- **Burp Suite** + **Param Miner**, **Logger++**, content discovery (Intruder/Discover) with curated wordlists.
- **ffuf/gobuster/feroxbuster** — content discovery (rate-limited, authorized); wordlists from **SecLists** (`Discovery/Web-Content/`, `quickhits.txt`, `raft-small-files.txt`, `sensitive-files`), Assetnote wordlists.
- **nuclei** — exposure/CVE/misconfig templates; verify manually; avoid noisy/destructive templates on production.
- **nikto** — classic server misconfig scanner (noisy; authorized/lab).
- **git-dumper** — dump exposed `.git` repos.
- **gitleaks / trufflehog / gitleaks** — secret scanning in repos/filesystem/CI logs (use on authorized repos/artifacts).
- **JS analysis:** `linkfinder`, `jsluice`, `SecretFinder`, `subjs`, `getJS`, `waybackurls` (scope-respecting), source map tools (`unwebpack-sourcemap`, `restore-source-tree`, `source-map`).
- **Mobile:** `apktool`, `jadx`, `strings`, `MobSF` (local), `frida` (dynamic; authorized).
- **Subdomain/asset discovery:** `subfinder`, `amass`, `assetfinder`, `crt.sh`, `dnsx`, `httpx` (authorized scope only).
- **Cloud:** `aws` CLI, `gcloud`, `az` (read-only validation); `cloud_enum`/`S3Scanner`/`GCPBucketBrute` (careful: scope, target-owned buckets only; don't enumerate third-party buckets).
- **Labs:** PortSwigger info disclosure labs, OWASP Juice Shop, DVWA, WebGoat, HackTheBox/TryHackMe rooms, custom containers with Actuator/debug/.git exposure.

### 10.2 Safe workflow

```bash
# 1. Curated content discovery (rate-limited)
ffuf -u "https://$TARGET/FUZZ" -w "$WORDLIST" -mc 200,204,301,302,307,401,403 -rate 20 -t 2 -o ffuf.json

# 2. Manual verify candidates (HEAD/small GET, baseline vs hit)
curl -sk -D - "https://$TARGET/.env" -o /tmp/env_head.txt
head -c 500 /tmp/env_head.txt   # if secrets: STOP, redact, do not store in repo

# 3. JS bundle/source map review
curl -sk "https://$TARGET/static/js/main.js" -o /tmp/main.js
tail -c 200 /tmp/main.js
curl -sk "https://$TARGET/static/js/main.js.map" -o /tmp/main.js.map
jq -r '.sources[]?' /tmp/main.js.map | head -50

# 4. Secret validation (ONLY if authorized + read-only)
# See §5.5; redact and stop at identity/scope proof
```

---

## 11. Remediation

### Secrets management

1. **Never ship secrets to clients.** Front-end JS/mobile apps must contain only public identifiers (publishable keys, public Firebase config, OAuth client IDs). Move privileged operations server-side behind authenticated/authorized APIs.
2. **Use secret managers/workload identity instead of static credentials:** AWS IAM roles/IRSA/ECS task roles, GCP Workload Identity/service accounts with minimal roles, Azure Managed Identity; HashiCorp Vault/AWS Secrets Manager/GCP Secret Manager/Azure Key Vault; Kubernetes External Secrets; environment injection at runtime.
3. **Rotate leaked secrets immediately** and audit usage; assume compromise. Short-lived credentials/tokens where possible. Least-privilege scopes/roles; restrict keys by referrer/IP/API scope where supported.
4. **Secret scanning and prevention:** pre-commit hooks (gitleaks/trufflehog), repo secret scanning + push protection, CI scanning, block `.env`/keys via `.gitignore` and code review; clean Git history if secrets committed (rotate first).
5. **Remove build artifacts/source maps from production** or ensure they contain no secrets/internal-only code; review what source maps expose.

### Misconfiguration hardening

1. **Production config:** `DEBUG=False`, disable detailed errors/stack traces, return generic error IDs; disable directory listing; remove default/example apps, docs, test pages, phpinfo, server-status from public access; disable TRACE; restrict Actuator/management endpoints to internal network/auth (separate management port + firewall).
2. **Remove backups/artifacts from web root:** `.git`, `.svn`, `.env*`, `*.bak`, `*.old`, archives, SQL dumps, `node_modules`, CI configs, `.DS_Store`. Deploy only built runtime artifacts with least files (multi-stage Docker builds, read-only root FS where possible).
3. **Lock down admin/ops surfaces:** allowlist IP/VPN/SSO + MFA; no default creds; change vendor defaults; keep admin panels off the public internet where possible; monitor login attempts.
4. **Headers and cookies:** HSTS, CSP (nonce/hash, no unsafe-inline), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `frame-ancestors`/`X-Frame-Options`, secure cookie flags (`Secure`, `HttpOnly`, `SameSite`, `__Host-` prefix), strict CORS allowlist, correct cache headers for authenticated content.
5. **Cloud storage:** account-level public access blocks, bucket policies least privilege, no public list/read unless intended, block public snapshots, scan for open buckets/Firebase rules, use signed URLs with short expiry; separate prod/non-prod data.
6. **Dependency and version hygiene:** remove version banners where feasible, patch known CVEs, SCA/dependency scanning, minimize installed components/services/ports; container image scanning.
7. **API responses:** DTOs/field allowlists (no internal fields, stack traces, debug headers); consistent error responses; don't leak whether resources exist when unauthorized ([15](15-api-graphql.md), [13](13-access-control-idor.md)).
8. **Monitoring/response:** external attack-surface monitoring (exposed files/buckets/secrets), alert on access to sensitive ops endpoints, secret-leak alerts from GitHub/CI, incident playbook for credential rotation and scope assessment.
9. **Headers/CORS/cache/Host:** audit as part of every engagement (links [04](04-csrf.md), [05](05-cors.md), [14](14-auth-session-jwt-oauth-saml.md), [17](17-cache-poisoning-deception.md), [18](18-host-header-open-redirect-crlf.md)).

---

## 12. Checklist

- [ ] Fingerprinted servers/frameworks/headers; reviewed robots.txt, sitemap, security.txt, TLS cert, favicon
- [ ] Enumerated JS bundles and source maps; reviewed sources for endpoints, hidden features, secrets (public vs secret keys distinguished)
- [ ] Checked mobile app artifacts (if in scope) for hardcoded endpoints/keys
- [ ] Probe exposed files: `.git`, `.svn`, `.env*`, backups, SQL dumps, configs, source maps, CI/deploy configs, `.DS_Store`, readmes/changelogs
- [ ] Probed debug/ops endpoints: Actuator, Swagger/OpenAPI, GraphQL playground, phpinfo, server-status, profiler, admin tools, default creds (authorized/lab only)
- [ ] Triggered error responses safely; checked stack traces, SQL errors, internal paths/hosts, debug headers
- [ ] Reviewed API responses for excessive data/internal fields/tokens (BOPLA; own accounts only)
- [ ] Checked cloud storage/database/Firebase exposures on target-owned assets only; minimal read proof; no bulk download
- [ ] Validated secrets only when authorized and read-only; stopped at identity/scope; redacted everything; rotated/coordinated with owner
- [ ] Tested headers/cookies/CORS/cache/Host/TLS config as chain enablers; reported only with concrete impact or clear risk
- [ ] Checked public repos/CI logs/third-party artifacts for target secrets (authorized scope only)
- [ ] Minimal proof; no data exfiltration/persistence; cleanup of any test artifacts
- [ ] Report includes exact exposed path/evidence (redacted), key type/scope validated, impact, root cause, and remediation/rotation steps

---

## 13. Labs and references

- **PortSwigger Web Security Academy** — information disclosure labs (source code via backups, exposed `.git`/`.svn` directories, error messages, debug pages, version control history, actuator endpoints) and security misconfiguration/header labs.
- **OWASP** — Top 10 A01/A02/A05:2021, WSTG-INFO (information gathering), WSTG-CONF (configuration), Secrets Management Cheat Sheet, Error Handling Cheat Sheet, HTTP Headers Cheat Sheet, Cloud/Storage guidance.
- **OWASP Juice Shop**, **DVWA**, **WebGoat**, **HackTheBox/TryHackMe** web rooms; custom labs with exposed `.env`, `.git`, Actuator, debug pages.
- **SecLists** (`Discovery/Web-Content/`, `quickhits`, `sensitive-files`, `raft-small-files`), Assetnote wordlists; **PayloadsAllTheThings** — Information Disclosure, HTTP Headers, Cloud Storage.
- **Tools:** git-dumper, gitleaks, trufflehog, SecretFinder/jsluice/linkfinder, nuclei, ffuf, source map tools, apktool/jadx, aws/gcloud/az read-only CLIs.
- **Cloud docs:** AWS IMDS/STS/Block Public Access/IAM best practices, GCP Workload Identity/service accounts, Azure Managed Identity; Firebase Security Rules docs.
- **CWE-200, CWE-538, CWE-16, CWE-798, CWE-312, CWE-209 (error message info leak), CWE-497.**
- **HackTricks** — Web info disclosure, cloud metadata, exposed services; **PortSwigger Research** on information disclosure and web cache/cache poisoning crossovers.

**Next:** [Chains: SSRF → cloud](../chains/01-ssrf-to-cloud.md) · [Chains: auth bypass → admin](../chains/08-auth-bypass-to-admin.md) · [Checklists: web app](../checklists/web-app.md) · [Checklists: cloud](../checklists/cloud.md) · [References](../references.md)
