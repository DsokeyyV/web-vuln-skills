# Encoding, Normalization, and Parser Differentials

> **Level:** Practitioner → Research · **Applies to:** every injection class, WAF bypass, auth bypass, request smuggling, cache poisoning · **CWE-172 (Encoding Error), CWE-436 (Interpretation Conflict), CWE-20**

---

## TL;DR

A filter only sees **the representation it parses**. The sink sees **the representation after every transformation**. When those two representations differ, you get a bypass. Encoding attacks are not about hiding from a WAF; they are about exploiting **decode order, charset handling, Unicode normalization, and parser disagreements** between two components. Master three questions:

1. **How many times** is the input decoded, and by whom?
2. **Which parser** makes the security decision, and which one executes?
3. **What does the final sink treat as syntax?**

---

## 1. The decode-order model

Every request travels through layers. Each layer may decode, normalize, or re-encode.

```
attacker bytes
   │
   ▼
[TLS] → [HTTP parser] → [proxy/WAF] → [app framework] → [validator/filter] → [sink interpreter]
          decode           normalize       decode           decode             parse as code
```

The security rule holds only if:

```
bytes seen by filter  ≡  bytes interpreted by sink
```

A bypass exists when the bytes differ in a way that changes meaning.

### Example — double URL encoding

Request parameter: `q=%2527%2520OR%25201%253D1--%2520-`

| Layer | Action | Result |
|---|---|---|
| Proxy/WAF | URL-decodes once for inspection | `%27%20OR%201%3D1--%20-` — no literal quote, passes |
| App framework | Decodes again | `' OR 1=1-- -` |
| SQL sink | Concatenates | Injection |

If only one layer decodes, you get the literal string `%27...` at the sink and no injection. **Always confirm which layer decodes how many times** using reflections, error messages, or differential probes.

### Example — HTML entity decoding

The app HTML-encodes `'` to `&#39;` in an attribute — fine. But if a second component later decodes entities before placing the value into a `<script>` block, `&#39;` becomes `'` again and breaks out. The filter saw a safe entity; the sink saw a quote.

---

## 2. Encoding catalogue

| Encoding | Syntax examples | Decoded by | Used for |
|---|---|---|---|
| **URL / percent** | `%27` `'`, `%3C` `<`, `%20` space | HTTP servers, frameworks, proxies | Transport, WAF bypass, path tricks |
| **Double URL** | `%2527` → `%27` → `'` | Two decoders in sequence | Proxy + app mismatch |
| **HTML entities** | `&lt;`, `&#60;`, `&#x3c;`, `&apos;`, `&quot;` | Browser HTML parser | XSS filters, attribute breakouts |
| **JS escapes** | `\x3c`, `\u003c`, `\u{3c}`, `\134` | JS engine (string/template literals) | XSS filter/WAF bypass |
| **JSON Unicode** | `\u003c`, `\u0027` | JSON parser | WAF vs JSON body |
| **CSS escapes** | `\3c `, `\00003c`, `\6a` | CSS parser | Legacy CSS contexts |
| **Unicode normalization** | `＜` U+FF1C, `＇` U+FF07, `K` U+212A | NFKC/NFKD normalizers | Filters applied after normalization |
| **Charset encodings** | UTF-7 `+ADw-`, UTF-16 BOM, IBM037 | Server/Browser per charset | Content-type confusion, legacy stacks |
| **Base64 / hex** | `J3Nl...`, `0x27`, `27` | Application, DB | SQL literals, payload wrapping |
| **SQL comments/whitespace** | `/**/`, `/*!50000*/`, `%09`, `%0a` | SQL parser | WAF keyword/space bypass |
| **Gzip/deflate** | `Content-Encoding: gzip` | Server/proxy | Body inspection gaps |
| **Path encoding** | `..%2f`, `%2e%2e/`, `..\`, `....//` | Proxy, router, filesystem | Traversal, ACL bypass |

> **Key fact:** encoding is **context-dependent**. `%3C` is a `<` to a URL decoder, but the literal text `%3C` to an HTML parser. Match the encoding to the layer you are bypassing, then to the layer that must interpret it as syntax.

---

## 3. The five questions of every encoding test

1. **Where does the value enter?** Query, path, header, cookie, JSON, form, multipart, file name, XML, GraphQL.
2. **How many decoders touch it before the check?** (WAF, proxy, framework, app, validator.)
3. **How many decoders touch it after the check, before the sink?**
4. **What charset/normalization is applied, and in what order?**
5. **What is the final sink's grammar** (SQL, HTML, JS, shell, template, path, LDAP, XML)?

If the check and the sink use the **same parser and same canonical form**, pure encoding bypasses are unlikely. Then look at semantic equivalents or context shifts.

---

## 4. Parser differentials catalogue

| Pair | Difference | Exploit |
|---|---|---|
| **WAF ↔ App** | WAF decodes once/case-folds differently; app uses JSON/multipart; WAF checks query, app merges body | Payload encoded or placed in unparsed location |
| **Proxy ↔ Backend** | `Content-Length` vs `Transfer-Encoding`, duplicate headers, whitespace normalization, path normalization | Request smuggling ([16](../vulns/16-request-smuggling.md)), cache poisoning ([17](../vulns/17-cache-poisoning-deception.md)) |
| **Proxy ↔ Backend (paths)** | `/admin/..;/`, `%2f`, `//`, `/./`, trailing dot, backslash, case | ACL/auth bypass ([13](../vulns/13-access-control-idor.md)) |
| **Browser ↔ Server** | HTML parsing, entity decoding, JS escaping, charset sniffing, mXSS, mutation | XSS filter bypass ([03](../vulns/03-xss.md)) |
| **App ↔ Database** | Charset (`GBK`, `utf8mb4`), comments, numeric coercion, operator precedence, identifier quoting | SQLi bypass ([01](../vulns/01-sql-injection.md)) |
| **Validator ↔ Consumer (URLs)** | `@`, `#`, `?`, backslashes, scheme case, redirects, DNS, IPv6 | SSRF/open redirect allowlist bypass ([06](../vulns/06-ssrf.md), [18](../vulns/18-host-header-open-redirect-crlf.md)) |
| **Validator ↔ Consumer (JSON)** | Duplicate keys, comments, trailing commas, `__proto__`, number precision, type coercion | Mass assignment, auth bypass ([19](../vulns/19-prototype-pollution-client-side.md)) |
| **App ↔ OS filesystem** | `..\` vs `../`, trailing dots/spaces (Windows), `C:`, UNC paths, case-insensitivity, long paths, 8.3 names | Traversal, upload filter bypass ([08](../vulns/08-lfi-rfi-traversal.md), [11](../vulns/11-file-upload.md)) |
| **Template ↔ HTML** | Template escaping vs HTML context, double evaluation, entity decode | SSTI/XSS chains ([10](../vulns/10-ssti.md)) |
| **LDAP/XML parser ↔ App** | DN/filter syntax, entity expansion, comments, encodings | LDAP/XXE bypass ([02](../vulns/02-nosql-ldap-xpath.md), [07](../vulns/07-xxe.md)) |
| **OAuth/OIDC components** | Exact string match vs URL parsing for `redirect_uri` | Redirect URI bypass ([14](../vulns/14-auth-session-jwt-oauth-saml.md)) |

---

## 5. Unicode and charset tricks

### 5.1 Unicode normalization (NFKC / NFKD)

Some filters normalize input **before** checking, sometimes intentionally, sometimes via a database/index/search engine; the sink may not normalize the same way (or vice versa).

| Character | Code point | NFKC result | Notes |
|---|---|---|---|
| Fullwidth less-than `＜` | U+FF1C | `<` | If normalization happens after validation |
| Fullwidth apostrophe `＇` | U+FF07 | `'` | Same |
| Fullwidth solidus `／` | U+FF0F | `/` | Path filters |
| Kelvin sign `K` | U+212A | `K` | Case-fold oddities |
| Modifier apostrophe `ʼ` | U+02BC | `ʼ` (unchanged) | Homoglyph for visual/logic filters |
| Mathematical digits/letters | U+1D400+ | ASCII | Allowlist bypass |
| Superscript/subscript digits | U+00B2, U+2081 | `2`, `1` | Numeric filters |
| Fraction slash `⁄` | U+2044 | `/` | Path filters |

Also:

- **Case folding:** Turkish `İ`/`ı`, Greek sigma, German `ß` (uppercases to `SS`). If the filter lowercases and the backend doesn't (or vice versa), casing can create or collapse syntax.
- **Homoglyphs / confusables:** not usually code execution, but effective against username uniqueness checks, lookalike domains, and some keyword denylists if NFKC is applied inconsistently.
- **Zero-width characters:** U+200B, U+200C, U+200D, U+FEFF can split keywords for some filters while being ignored or treated as whitespace elsewhere.
- **Bidi control characters:** display spoofing; occasionally affects normalization/validation.

### 5.2 Legacy charset quirks (know them, don't assume)

- **UTF-7:** encoded `<` = `+ADw-`. Historically bypassed filters when the response was served as `text/html; charset=utf-7` while the filter assumed ASCII/UTF-8. Modern browsers don't support UTF-7 in HTML, but server-side decoders might.
- **Wide-byte charsets (GBK, SJIS, Big5):** the classic `addslashes` bypass with multi-byte characters (e.g., `%bf%27` in GBK). Modern PHP `mysql_real_escape_string` with the correct charset connection is safe; legacy custom escaping may not be. This is a real class of bug in old stacks; test only in labs/legacy targets.
- **UTF-16/UTF-32 with BOM:** XML/JSON parsers that auto-detect BOM may see a valid document where an ASCII scanner sees null-byte garbage. Useful for XXE/filter bypass: `FF FE` UTF-16LE, `FE FF` UTF-16BE.
- **Content-Type vs `meta charset` mismatch:** browser may sniff differently than the server/filter. Response-splitting + charset confusion is rare but real in legacy apps.
- **Overlong UTF-8:** `%c0%ae` for `.` — rejected by modern UTF-8 decoders (RFC 3629), but broken/custom decoders may accept.

> Do not memorize charset exploit strings. Ask: **which component decodes charset, and which validates?** Then test the canary.

---

## 6. Constructing a bypass — the method

```
1. Confirm the primitive with the unencoded payload (blocked/filtered).
2. Identify the filter's parse: does it decode URL? HTML? strip comments? trim? lowercase?
3. Send a canary in the same position and observe the exact output/reflection/error.
   e.g., value = A%27B&#39;C\u0027D → what does the response or sink show?
4. Determine the sink's grammar: quote-required or not? comment syntax? allowed chars?
5. Choose the minimal representation that is inert to the filter and active at the sink.
6. Verify the primitive fires (boolean diff, callback, executed marker).
7. Escalate with the same representation style, not the original blocked payload.
```

### Worked bypasses

**A — SQL keyword filter, string context**

- Blocked: `q=' OR 1=1-- -`
- Observation: `OR` and spaces trigger a 403; quotes are allowed; comment `-- -` gives a 500 unless there is a quote before it.
- Bypass: `q='/**/OR/**/1=1-- -` → mixed case/comment spaces bypass; boolean pair `q='/**/OR/**/1=2-- -` differs → primitive confirmed.

**B — XSS attribute filter**

- Input reflected in `<input value="$q">`. Probe each token separately (`"`, `onfocus=`, `<script>`, `alert(1)`) to learn what the filter removes.
- If quotes pass but `on*=` event handlers are blocked: try other event attributes (`autofocus onfocus`, `onanimationstart`, `ontoggle`) or tags; if `alert` is blocked, use `confirm(1)` or `(window['al'+'ert'])(1)`.
- If quotes are stripped: break out with an unquoted attribute using whitespace: `q=x autofocus onfocus=confirm(1)`.

**C — Traversal filter removing `../` once**

- Input: `....//....//....//etc/passwd`
- The filter removes `../` once from each `....//`, leaving `../`, so the result normalizes to `../../../../etc/passwd`. Confirm the bypass by requesting a known distinctive file in a lab.

**D — SSRF IP allowlist using regex**

- Filter blocks `127.0.0.1` and private ranges by string match.
- `http://2130706433/` (decimal) or `http://0x7f000001/` or `http://127.1/` passes the regex; the HTTP client resolves it to `127.0.0.1`.
- Confirm with a callback to `http://$COLLAB/` first, then internal endpoint.

**E — JSON body not inspected by WAF**

- Form request blocked. Send `Content-Type: application/json` with `{"q":"' OR 1=1-- -"}`; the backend accepts JSON for the same action. WAF only parsed form data → bypass.

---

## 7. Encoding in specific contexts

### 7.1 HTML parsing (browser)

- Entities are decoded **inside** attribute values and text, not inside `<script>` raw text (except in JS string escapes via parser rules).
- Tag/attribute names are ASCII-case-insensitive.
- `&#x6a;avascript:` is decoded by modern browsers when parsing attribute values, **before** the URL is interpreted, so `href="&#x6a;avascript:alert(1)"` still executes when clicked if a filter only checks for the literal `javascript:` scheme. This is an XSS filter bypass principle, not CSP.
- Null bytes/control chars in URLs: browsers strip tabs/newlines from URLs (`java\tscript:`), which some filters miss.
- mXSS: the DOM serializer re-serializes sanitized HTML and produces a different parse tree when re-inserted into `innerHTML` — parser differential inside a single browser. See [vulns/03-xss.md](../vulns/03-xss.md).

### 7.2 URL parsing for allowlists (SSRF/OAuth)

Implementations disagree on:

| Input | Node `URL` | Python `urllib`/`requests` | Java `URI` | Regex validators |
|---|---|---|---|---|
| `http://good.com@evil.com/` | host `evil.com` | host `evil.com` | host `evil.com` | may see `good.com` |
| `http://evil.com#@good.com` | host `evil.com` | host `evil.com` | host `evil.com` | may see `good.com` |
| `http://evil.com\@good.com` | parser error/obscure | differs | differs | sees `good.com` |
| `http://good.com.evil.com/` | host `good.com.evil.com` | same | same | `startsWith("http://good.com")` → pass |
| `http://good.com%2f@evil.com` | host `evil.com` | differs | differs | regex pass |
| `//evil.com/path` | scheme-relative | scheme-relative | — | `startsWith("http")` fails |
| `http:evil.com` | relative-ish | differs | differs | allowlist bypass |
| `https://127.0.0.1:80\@good.com` | error | error | weird | regex pass |

Test the **exact consumer** in your lab (the target's HTTP client/server), not your assumptions. For SSRF, the allowlist check and the actual fetch may use different libraries (e.g., validator in Go, fetch in Node worker).

### 7.3 Path parsing (proxy, router, filesystem)

| Input | What can happen |
|---|---|
| `/admin/..;/` | Proxy sees `/admin/..;/` as still under `/admin/` and allows it; the backend strips the `;` matrix parameter from the `..;` segment and normalizes the path, potentially escaping the `/admin/` prefix (e.g., to `/`) |
| `/admin%2f..%2fpublic` | Proxy doesn't decode, backend does |
| `/%2e%2e/admin` | Some normalize before ACL check |
| `//admin`, `///admin` | Nginx/Apache merge slashes differently |
| `/admin/.`, `/admin/` | Trailing slash/case rules differ |
| `/admin%00/` | Legacy null truncation |
| Windows: `/admin.. /`, `/admin::$DATA`, `C:\...` | Win32 path normalization |
| `\` in URLs | Some servers treat as separator, others as character |

### 7.4 Shell and SQL

- Shell: quotes, backslashes, `$IFS`, `$@`, newline, globbing (`?`, `*`), brace expansion `{cat,/etc/passwd}`, base64 pipes.
- SQL: quote doubling, comments, hex literals, `CHAR()`, `CONCAT()`, versioned comments, scientific notation, alternative operators, `LIKE`/`BETWEEN`.

---

## 8. Tools and hands-on commands

```bash
# URL encode/decode helpers
python3 - <<'EOF'
import urllib.parse
s = "' OR 1=1-- -"
print(urllib.parse.quote(s, safe=''))
print(urllib.parse.quote(urllib.parse.quote(s, safe=''), safe=''))
print(urllib.parse.unquote("%2527"))
EOF

# HTML entity encode/decode (quick)
python3 -c "import html; print(html.escape('<script>', quote=True)); print(html.unescape('&lt;script&gt;'))"

# Base64
printf '%s' 'id' | base64
printf '%s' 'aWQ=' | base64 -d

# Hex
printf '%s' 'admin' | xxd -p        # 61646d696e
printf '61646d696e' | xxd -r -p

# Burp: Repeater → right-click → Convert selection → URL/HTML/Base64/Hex
# CyberChef (https://gchq.github.io/CyberChef/) for chained transforms

# ffuf with URL encoder for a keyword probe
ffuf -u "https://$TARGET/search?q=FUZZ" -w probes.txt -enc url -rate 5 -t 2
```

For Unicode/NFKC experiments in a lab:

```python
import unicodedata
for s in ["＜script＞", "＇ OR 1=1-- -", "ａｄｍｉｎ"]:
    print(repr(s), "->", repr(unicodedata.normalize("NFKC", s)))
```

---

## 9. Testing checklist

- [ ] Identified every layer that decodes/normalizes (proxy, WAF, framework, app, DB, browser)
- [ ] Measured decode depth with a canary (`%2527`, then observe what arrives at the sink)
- [ ] Tested charset/normalization differences (UTF-8 vs UTF-16/BOM/UTF-7 where relevant; NFKC)
- [ ] Probed parser differences for URLs, paths, JSON, multipart, duplicate params, HTTP method
- [ ] Confirmed the bypassed primitive with a second payload / negative control
- [ ] Verified the bypass is not a coincidence (reproduce twice; check logs/callback)
- [ ] Recorded both the blocked request and the working bypass with explanations
- [ ] Checked whether a **second** layer (e.g., output encoding, CSP, DB escaping) still stops it
- [ ] Did not bypass out-of-scope components (WAF on shared CDN, third-party auth)

---

## 10. Defensive notes

- Decode and normalize **once**, at a single boundary, using the same rules as the sink; reject ambiguous inputs (mixed encodings, duplicate params, encoded slashes, both body types).
- Use **allowlists** on canonical values (schemes, hosts, identifiers, paths) after parsing with a well-tested URL/path library — not regex on the raw string.
- Prefer **contextual output encoding** and parameterized APIs over input sanitization; encoding fixes belong at the output, not at the input.
- Set explicit charsets (`UTF-8`) on requests and responses; disable charset sniffing where possible.
- Ensure proxies, WAFs, and backends are configured with identical path normalization rules; reject conflicting `CL`/`TE`.
- Add unit tests with known bypass corpora (e.g., OWASP CRS regression tests, PayloadsAllTheThings encodings) to your WAF/validator.
- Log the raw and normalized form of blocked requests to detect attempts.

---

## 11. References

- [docs/02-injection-primer.md](../docs/02-injection-primer.md) — contexts and encodings
- [bypass/00-waf-filter-bypass.md](00-waf-filter-bypass.md) — WAF characterization and bypass loop
- Unicode Standard Annex #15 (Normalization Forms), UTS #39 (Confusables)
- WHATWG URL Standard, HTML Standard (tokenizer, character references), Fetch Standard, RFC 9110/9112
- PortSwigger Research: "Bypassing WAFs with parser differentials", "URL parsing", "mXSS"
- OWASP CRS documentation: transformations, paranoia levels

**Next:** [bypass/00 — WAF and filter bypass](00-waf-filter-bypass.md) · [bypass/02 — CSP bypass](02-csp-bypass.md) · [bypass/03 — Auth logic bypass](03-auth-logic-bypass.md)
