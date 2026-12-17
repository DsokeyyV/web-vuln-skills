# Chain 06 — HTTP Request Smuggling → Cache Poisoning → Mass XSS / Access

> **Chain class:** Parser desync between HTTP intermediaries → response queue/cache poisoning → mass impact · **Typical severity:** High → Critical (mass XSS/ATO, auth bypass, WAF bypass) · **Related:** [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) · [vulns/17-cache-poisoning-deception.md](../vulns/17-cache-poisoning-deception.md) · [payloads/header-cache-smuggling.md](../payloads/header-cache-smuggling.md) · [bypass/00-waf-filter-bypass.md](../bypass/00-waf-filter-bypass.md)

---

## TL;DR

HTTP request smuggling (HTTP/1.1 CL.TE, TE.CL, TE.TE, H2.CL/TE, H2 downgrade, CRLF) exploits **parser differences** between a front-end (proxy/CDN/load balancer) and back-end (origin server): one component thinks a request ends earlier or later than the other. The attacker's "smuggled" prefix/suffix becomes the start of the **next request** on a shared connection.

The most impactful chain is **smuggling → cache poisoning**: make the cache store a response to a request the attacker controls under a URL other users visit (e.g., `/` or a static asset). If the poisoned response is attacker-controlled HTML/JS (or a redirect), every user hitting that cache entry gets mass XSS/redirect (`web cache poisoning` + `cache deception` concepts in [17](../vulns/17-cache-poisoning-deception.md)).

```text
Parser desync (front-end vs back-end disagree on request boundary)
  ├─ Poison next user's request on a shared connection:
  │     ├─ Smuggle a prefix that becomes start of next request (method/path/header injection) → 
  │     │     make next victim user get attacker's response / trigger reflected XSS with victim's request data
  │     ├─ Smuggle a request → attacker-chosen response queued for next victim → content spoofing/redirect
  │     └─ Bypass front-end access controls (WAF/ACL/path restrictions) → reach admin/internal endpoints
  ├─ Poison shared cache (chain with 17):
  │     ├─ Smuggle a request for a cacheable URL with attacker-controlled response (XSS payload via reflected parameter, 
  │     │     Host header, CRLF, redirect) → cached for all users → mass XSS/redirect
  │     ├─ Cache deception: smuggle a request that caches a dynamic/authenticated page under an attacker-chosen URL (victim data cache)
  │     └─ Poison response queue on shared connection to deliver attacker response to next user's cacheable request
  ├─ Response queue poisoning → session hijacking: next user's request gets previous response (auth tokens, CSRF) 
  │     (requires observing/owning both sides; high impact, delicate)
  ├─ Client-side desync / browser-powered desync (H2/H1) → victim's browser desyncs against server → 
  │     self-exploitation of reflected XSS/credentials via malicious site the victim visits (J. Kettle 2022/2023 research)
  └─ WAF/ACL bypass: front-end filters a benign request, back-end sees smuggled malicious request (bypass IP rules, 
        admin-only routes, rate limits)
```

Smuggling is delicate: shared connections, proxies, caches, and other users can be affected. **Only test in labs or explicitly authorized scopes; never poison production caches or affect real users.** Use harmless markers, unique URLs, stop on first evidence, and coordinate. Proof can be timing/differential in labs; cache poisoning impact should be demonstrated with a harmless marker or on a test host/controlled cache key.

> **Safety:** Request smuggling tests can break shared connections, corrupt caches, and disrupt other users. Real-world programs usually require explicit permission, staging/lab environment, or very careful single-connection testing. Never poison live shared caches, never aim payloads at other users, never leave cache entries poisoned (use cache-busting keys for tests; if a shared cache is accidentally poisoned, report immediately to the program/owner).

---

## 1. Preconditions and concepts

| Requirement | Details |
|---|---|
| **Chain of HTTP intermediaries** | Front-end (CDN/reverse proxy/LB) + back-end origin, ideally HTTP/1.1 keep-alive reused connections. HTTP/2 front-end with HTTP/1.1 back-end is a common source (H2.CL/TE, H2 downgrade) |
| **Parser disagreement** | Different handling of `Content-Length` vs `Transfer-Encoding`, duplicate headers, obfuscated TE, line endings/whitespace, chunked extensions, H2 downgrade headers, CRLF in H2 pseudo-headers/values |
| **Connection reuse** | Smuggled bytes affect the "next request" only if the back-end keeps the connection and processes another request from the pool |
| **Impact path** | Cache shared across users, or shared connection pool where attacker's request precedes a victim's; or front-end ACL/WAF bypass |
| **Cache involvement for mass impact** | Cache key must be predictable/poisonable; attacker can trigger cache fill via smuggled request; response cached for a URL others request (e.g., `/`, `/static/app.js`, login page) |
| **Authorization** | Lab or explicit written permission for desync/cache testing; use unique cache-buster URLs for tests; coordinate |

**Key primer (see [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) for full detail):**

- **CL.TE:** front-end uses `Content-Length`, back-end uses `Transfer-Encoding: chunked`.
- **TE.CL:** front-end uses TE, back-end uses CL.
- **TE.TE:** both support TE but one can be tricked by obfuscation (`Transfer-Encoding: chunked`, `Transfer-Encoding: xchunked`, duplicate TE headers, `Transfer-Encoding : chunked` with space, `\n`-only, etc.) to not treat it as chunked.
- **H2.CL / H2.TE:** HTTP/2 front-end forwards to H1 back-end, injecting `Content-Length`/`Transfer-Encoding` via H2 headers or downgrade; HTTP/2 request smuggling via CRLF in header values (older proxies).
- **Client-side desync (CSD):** browser (H1 or H2) gets desynced with server via a crafted request (e.g., server responds before reading body, or H2 response with leftover body interpreted as next request); attacker page can then poison victim's browser-origin connection → reflected XSS/credential leaks. See James Kettle's "Browser-Powered Desync Attacks" (2022) and "Exploiting HTTP/2 Request Smuggling" (2023).

---

## 2. Chain map

```text
[1] Detect desync potential (timing/differential) in lab/authorized scope
        │
        ▼
[2] Identify primitive:
        │  • bypass front-end controls (path/header/ACL) — easiest to prove safely
        │  • capture next request/response (queue poisoning) — proves connection sharing
        │  • smuggle into a cacheable URL — mass impact primitive
        ▼
[3] For cache poison chain:
        │  a. Choose target cacheable URL users visit (e.g., /, /login, /static/x.js, /en/)
        │  b. Construct smuggled request that produces attacker-controlled response
        │     (reflected param with XSS via concatenated body in next request, response queue, redirect, error page)
        │  c. Send smuggled prefix + "victim" request to fill cache (unique test key first: /?cb=rand or lab host)
        │  d. Verify cached response contains only harmless marker (e.g., `desync-7f3a`)
        ▼
[4] Demonstrate impact on own account/test host: cache serves attacker response → mass XSS/redirect
        ▼
[5] Stop, clean/expire test cache keys if possible, report with raw traffic and timing evidence
```

---

## 3. Step-by-step

### 3.1 Baseline and prerequisites

- Identify the front-end/proxy/CDN via response headers (`Server`, `Via`, `X-Cache`, `CF-Ray`, `X-Served-By`, `X-Amz-Cf-*`, `X-Azure-*`, `X-Varnish`, `Akamai` etc.), TLS, HTTP/2 support, connection behavior.
- Check response caching headers on target URLs (`Cache-Control`, `Age`, `X-Cache: HIT/MISS`, `ETag`, `Vary`). Some CDNs cache static assets by default; some cache HTML only if configured.
- Check whether requests to origin are keep-alive pooled; in labs you can observe with your own front/back-end setup. In authorized production tests, be careful and incremental.
- Review [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) for exact byte layouts, CL/TE framing, Burp Repeater extension (`HTTP Request Smuggler`), and caution notes.

### 3.2 Detect a desync (timing technique in lab/staging)

The classic timing test (Burp **HTTP Request Smuggler** extension automates detection; use it on authorized targets/labs):

**CL.TE timing probe (conceptual):**

```http
POST / HTTP/1.1
Host: $TARGET
Content-Length: 4
Transfer-Encoding: chunked

1
A
B
```

If back-end uses TE:chunked and waits for terminating chunk, the `B`/incomplete chunk causes a delay/timeout; front-end forwards whole request (sees CL=4, body "1\nA\n"). Variations and exact payloads are in [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) — follow that page's byte counts carefully (chunk sizes count `\r\n` and bytes exactly).

**TE.CL timing probe (conceptual):**

```http
POST / HTTP/1.1
Host: $TARGET
Content-Length: 6
Transfer-Encoding: chunked

0

X
```

Front-end uses TE: the `0` chunk ends the request and it forwards only the 5 bytes `0\r\n\r\n`. Back-end uses CL=6 and waits for the missing 6th byte, causing a response delay/timeout. For actual TE.CL smuggling, use a small `Content-Length` (e.g., 4) with a large chunk (e.g., `5c` hex = 92 bytes) so the backend consumes only the chunk-size line and treats the rest as a second request; see [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) for byte-exact payloads.

**Differential-confirmation (lab):**

Use a test backend you control (or a Burp Collaborator-like echo) to see whether a smuggled request reaches origin as a separate request. In authorized production scope, the **safe proof** is usually:
- Front-end rejects/blocks a request (`403`/`400`), but a smuggled variant reaches the back-end route (response reflects different status/body marker), or
- Timing delays consistent with desync (careful: no DoS; single requests; only lab/staging with permission).

### 3.3 Primitive: bypass front-end ACL/WAF (safest impactful proof)

If the front-end restricts paths (e.g., `/admin` blocked from internet) or blocks attacks, smuggling can deliver a second request to the back-end that bypasses the front-end check:

```text
Front-end sees: POST /allowed-path HTTP/1.1 ... (allowed)
Back-end sees:  after CL/TE slicing → "GET /admin HTTP/1.1" as next request → returns admin content
```

Proving with a harmless admin GET (read-only page) on your own/authorized user or lab is meaningful impact without touching users. In production scope, coordinate; do not modify state.

### 3.4 Primitive: request/response queue poisoning (conceptual, lab-first)

- If the attacker's request leaves the backend connection in a state where it responds to an attacker-chosen prefix before the victim's real request, the victim's request may be interpreted with attacker's prefix (e.g., Host header, path suffix) → **next user sees attacker response** or **victim's request becomes part of attacker's response**.
- This can leak victim's request (Cookies/CSRF tokens) in attacker-controlled response or cause the victim to receive attacker's response (e.g., redirect/XSS). Real-world testing requires a controlled lab or a program explicitly permitting; production testing can affect real users → do not.
- Variant: **response queue poisoning** with two connections (Burp Repeater "parallel" / HTTP Request Smuggler's "smuggle attack" modes) in labs.

### 3.5 Cache poisoning via smuggling

The goal: get a cache to store an attacker-controlled response for a cacheable URL (`/`, `/login`, `/static/app.js`, etc.). Two main approaches:

#### Approach A — Smuggle a prefix that turns the next (victim) request into a request for attacker content/reflected XSS

- Choose a cacheable URL plus a request that reflects a parameter unsafely (e.g., `/search?q=` reflected in HTML with no encoding) or a path that reflects request data in an error/redirect page.
- Smuggled prefix includes the start of the next request up to a point where the victim's own request line (which is the actual cacheable URL they request) completes it in a way that reflects attacker data into the response.
- The cache then stores that response under the victim URL (e.g., `/` or `/en/`). Modern research examples: using a smuggled request with `Host`/path/header that carries attacker data into a response later cached for `/`.
- In labs, validate with unique cache-buster URL and harmless marker (`desync-7f3a`) in the response body; confirm `X-Cache: MISS` then `HIT` shows marker for a fresh client/cookie-less request.

#### Approach B — Smuggle a full request to trigger response for a cache key, then reuse connection

- Smuggle a request for `GET /<cacheable>?<xss>` where the response reflects the payload and the cache key either ignores the query or normalizes it. If the cache key includes the full query, poisoning a unique query only affects users who request that exact URL, so mass impact requires cache-key confusion or an unkeyed parameter (see [17](../vulns/17-cache-poisoning-deception.md)).
- Or exploit cache key normalization/ignore rules (e.g., cache ignores some query params, `Vary` missing) so the smuggled request's response is cached under the clean URL.
- Alternatively, poison the **connection** so the next request's response (for the clean URL) is replaced by attacker response (queue poisoning) — this affects a single user per poisoned connection unless cache stores it; but if the next request is the cache's background fetch for the clean URL, the attacker response gets cached for everyone. This typically needs precise timing/lab conditions.

#### Cache-key and proxy behavior notes

- Cache keys usually include scheme+host+path+query (sometimes not all query params), vary by `Accept-Encoding`, cookies rarely unless configured. Check `Age`, `X-Cache`, `CF-Cache-Status`, `Cache-Control: public, max-age=...`.
- Buy/program rules: cache poisoning on real users is high risk; test with cache-buster keys (`?cb=random` where cache still works) or a staging host. If you must test on production to confirm, use a benign marker and coordinate; do not leave poison.
- Unkeyed header poisoning ([17](../vulns/17-cache-poisoning-deception.md)) may already suffice without smuggling; smuggling adds cache poisoning when the cache key/response relationship can't be manipulated otherwise.

### 3.6 Client-side desync (CSD) / browser-powered desync (research chain)

- A server can be desynced with a **victim's browser** (not just proxy-origin) when the server responds to a request while the browser still has unread request body/bytes queued on a reusable connection (e.g., server rejects early with 302/413/401 while ignoring `Content-Length` body; browser then sends the leftover body bytes as the start of the next request on that connection). If the victim visits an attacker page that triggers the crafted request to the target (e.g., via `fetch(..., {mode:'no-cors', body})` or form), the leftover bytes can be interpreted as a new request from the victim, enabling reflected XSS/XSS-on-self with victim's cookies (victim's browser desyncs).
- Common trigger patterns from research: server redirects/errors before reading full POST body; front-end/back-end disagreements; HTTP/2 to H1 downgrades. The attacker needs to know the victim's connection reuse timing, and the impact is often a **reflected XSS via victim's own browser** ("self-XSS" with attacker-provided URL/script).
- Use James Kettle's research and tooling for lab validation; production testing requires explicit scope and careful proof (victim account/test browser only). See "Browser-Powered Desync Attacks: A New Frontier in HTTP Request Smuggling" (2022) and "The Tick" (2023) / HTTP/2 desync research.

### 3.7 WAF/control bypass (safe proof ideas)

- If a path is blocked by front-end rules (e.g., `/admin` returns 403 from edge), a smuggled request might reach origin and return 200/302. Lab demo: set up Nginx (front) + Gunicorn/Node (back) with a rule blocking `/admin` at the front, craft CL.TE/TE.CL payload to reach `/admin`; show difference.
- Header/ACL bypass: smuggling can surface a request to the origin with different headers or path handling than the front-end validated (for example, front-end rules that add or check `X-Forwarded-For`/auth headers, or block a path by exact match). Do not use this to access real admin data beyond scope; prove it against a benign route.

---

## 4. Evidence standard

1. **Desync primitive proof (lab/staging preferred):** raw request bytes (hex/base64 if weird whitespace), timing differences or differential responses between normal and smuggled request, HTTP Request Smuggler output/screenshots, proxy/backend versions if known, explanation of which parser uses CL vs TE.
2. **Impact proof:**
   - **ACL bypass:** front-end returns 403 for direct `/admin`, smuggled request returns 200 (body marker/status) using same connection; no state changes.
   - **Cache poisoning:** cache key URL (with unique test key if allowed), `X-Cache: MISS` then `HIT`, response body contains harmless unique marker (not a harmful payload), evidence another client (fresh session/cookie-less) receives the marker response; timing and raw requests. Ideally on staging or with program coordination; never leave a poisoned live cache; ask owner to purge if accidental.
   - **Queue poisoning:** lab capture showing victim request data/response mix (use your own two sessions); no real victim traffic.
3. **No harm:** no other users' data, no cache poisoning for real URLs with harmful content, no DoS via hung connections; limit probes, use timeouts, report and stop.
4. **Severity:** ACL bypass to sensitive admin/features = High/Critical depending on capability; cache poisoning with XSS on main origin = Critical; smuggling primitive alone (no impact shown) is usually Medium/High pending chain; WAF bypass alone may be lower if no security boundary crossed.
5. **Report:** front/back-end versions if possible, exact payloads/framing, parser mismatch explanation, impact, test scope/limits (labs vs production), remediation layers (see below), cleanup of any test cache entries.

---

## 5. Obstacles and subtleties

| Obstacle | Notes / options (authorized scope only) |
|---|---|
| Both front-end and back-end reject weird TE | Try TE obfuscations (duplicate headers, whitespace, case, `xchunked`, line folding, `\n` vs `\r\n`, `Transfer-Encoding: chunked, identity`), H2 downgrade vectors, CRLF in H2 header values (older proxies), H2.CL via `content-length` pseudo-header or header injection |
| No cache in front of origin | Smuggling still impacts connection pools/ACL bypass/queue poisoning but mass-cache impact not available; chain with other users on shared connections is risky/out-of-scope on production — prove primitive safely in lab or focus on ACL/WAF bypass |
| HTTP/2 to origin (end-to-end H2) | Classic CL/TE smuggling not applicable; consider H2-specific desync (CL/TE injected via downgrade, CRLF, request splitting in H2), client-side desync research |
| Cache keys include all query params | Look for unkeyed headers/cookies/path normalization discrepancies ([17](../vulns/17-cache-poisoning-deception.md)), cache rules ignoring certain params, or response queue poisoning causing cache's own fetch to store attacker response |
| Cache doesn't cache HTML or requires cookies | Target static/JS/CSS cached resources (poisoning a JS file with attacker JS requires content-type/body control), or use redirect poisoning if the cache stores 301/302 responses; check `Vary`/cookie misconfiguration and cache config variations for `/login` and `/` by path normalization |
| WAF/CDN blocks probes (400) | Try alternate encodings/framing; don't brute-force noisy payloads on production; lab validation first; use Burp HTTP Request Smuggler with conservative settings and rate limits |
| Desync tools cause hangs/errors | Use timeouts, single attack at a time, monitor target health; stop if errors/5xx spike; never run flooding modes on production |
| Accidental cache poisoning | Immediately stop; report to program/owner with cache key/URLs/timestamps; help purge; do not attempt to exploit the poison |
| Client-side desync needs victim browser | Requires precise conditions (server responds before reading body, connection reuse); lab reproduce first with your own browser; in scope, proof may be limited to lab/own browser; don't target real users |
| HTTP/1.1 connection pool assignment | Front-end may use separate origin connections per client or close connections; shared-pool behavior is key for queue poisoning; timing/content differential tells you if reuse is shared |

---

## 6. Remediation

### Eliminate parser ambiguity

1. **Normalize at the edge:** front-end should reject or normalize conflicting/ambiguous framing (`Content-Length` + `Transfer-Encoding`, duplicate CL/TE, invalid chunk sizes, whitespace around TE, obs-fold) and forward only clean HTTP/1.1 or HTTP/2 to origin. Use proxy features/patches that enforce RFC-compliant strict parsing.
2. **Keep front-end and back-end consistent:** upgrade proxies/servers to versions with hardened HTTP parsing; avoid H2→H1 downgrade where possible, or use proxies with strict H2-to-H1 conversion that rejects forbidden headers (`transfer-encoding`, `content-length` in H2 unless valid), disallows CRLF in header values, normalizes pseudo-headers/authority.
3. **End-to-end HTTP/2** (or HTTP/3) between proxy and origin eliminates classic CL/TE ambiguity; configure correctly and keep components patched.
4. **Limit connection reuse** where feasible (performance tradeoff; some providers use separate backend pools per front-end client or close connections on suspicious mismatches; this is not a primary fix).
5. **Do not expose origin directly** bypassing the proxy; firewall origin to proxy IPs only; authenticate proxy-origin traffic.
6. **Cache hardening:** cache only static/allowlisted responses; include `Host`/scheme/path/query in cache keys correctly; respect `Vary`; don't cache error/redirect/dynamic responses with unkeyed headers; use cache-busting/`Cache-Control: private` for sensitive pages; purge mechanisms; monitor cache anomalies. Ensure cache doesn't serve responses based on poisoned connection state.
7. **Server-side hardening for client-side desync:** don't send responses before reading request bodies on keep-alive connections (or close the connection after early responses: `Connection: close`), mitigate CSD/early-response patterns; for H2, ensure server handles RST_STREAM/GOAWAY/flow control correctly; avoid H2→H1 conversion issues.
8. **ACL/WAF not solely at edge:** enforce authorization at origin as well; don't rely on front-end path blocks as the only control.

### Detection and monitoring

- WAF/edge alerts for malformed CL/TE, duplicate headers, unusual chunk sizes, H2 protocol errors; monitor origin for desync anomalies, unexpected 400s, request queue spikes, cache hit ratio anomalies/unexpected responses.
- Canary/cache integrity monitoring: track hashes of cacheable responses, alert on unexpected content.
- Keep HTTP Request Smuggler/desync checks in security testing for CDN/proxy changes; changelog review of proxies/CDNs for desync fixes.
- Incident: if suspected cache poison, purge affected cache keys, rotate any leaked tokens, review access logs for poisoned responses, notify CDN provider.

---

## 7. Checklist

- [ ] Mapped edge/CDN/proxy and origin stack; HTTP versions, caching headers, connection behavior; checked program rules for smuggling/cache testing
- [ ] Reviewed [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) and [vulns/17-cache-poisoning-deception.md](../vulns/17-cache-poisoning-deception.md); used HTTP Request Smuggler or manual byte-accurate probes in lab/staging first
- [ ] Tested CL.TE/TE.CL/TE.TE/H2 vectors safely; verified parser mismatch (timing/differential) without harming users
- [ ] Proved an impact primitive: front-end ACL/WAF bypass to origin route, or lab queue poisoning, or cache poisoning (unique test key/harmless marker)
- [ ] Cache poisoning: documented cache key/vary, MISS→HIT evidence, fresh-client marker response, did not use harmful payload on shared cache, did not leave poisoned entries
- [ ] Did not affect other users' requests/caches; stopped on first proof; coordinated with program for production-impact tests
- [ ] No DoS/hangs/5xx spikes; rate-limited tools; cleaned up/cache purge if needed
- [ ] Report includes raw framing bytes, parser versions, differential/timing evidence, impact, scope limits, and edge+origin hardening recommendations

---

## 8. References

- [vulns/16-request-smuggling.md](../vulns/16-request-smuggling.md) — mechanics, payload framing, tools, labs
- [vulns/17-cache-poisoning-deception.md](../vulns/17-cache-poisoning-deception.md) — cache keys, unkeyed headers/params, poisoning/deception
- [payloads/header-cache-smuggling.md](../payloads/header-cache-smuggling.md)
- PortSwigger Web Security Academy — HTTP request smuggling labs (CL.TE, TE.CL, TE.TE obfuscation, H2.CL, H2.TE, client-side desync) and cache poisoning labs.
- PortSwigger Research (James Kettle): "HTTP Desync Attacks: Request Smuggling Reborn" (2019), "HTTP/2: The Sequel is Always Worse" (2021), "Browser-Powered Desync Attacks" (2022), "The Tick" (2023), "Smashing the State Machine" (2023 race conditions, adjacent).
- Burp extension **HTTP Request Smuggler** documentation; RFC 9112 (HTTP/1.1) framing rules; RFC 9113 (HTTP/2); vendor desync advisories (CDN/proxy CVEs).
- OWASP WSTG, CWE-444 (inconsistent interpretation of HTTP requests).

**Next chain:** [07 IDOR → takeover](07-idor-to-takeover.md) · [00 Chain engineering](00-chain-engineering.md) · [Bypass: WAF/filter](../bypass/00-waf-filter-bypass.md)
