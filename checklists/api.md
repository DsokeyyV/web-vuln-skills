# API, GraphQL, and Mobile Backend Checklist

> Authorized testing only. APIs expose more objects, roles, and versions than the web UI shows. Map the schema first, test authorization at object and function level, and keep data access to the minimum needed to prove impact. Pair with [templates/research-notes.md](../templates/research-notes.md) and [templates/finding.md](../templates/finding.md).

**Engagement:** `$ENGAGEMENT` · **Target:** `$TARGET` · **API base:** ____________ · **Roles tested:** ____________ · **Tenants:** `$TENANT`

---

## 0. Scope & Inventory

Reference: [vulns/15-api-graphql.md](../vulns/15-api-graphql.md) · [docs/01-recon-and-attack-surface.md](../docs/01-recon-and-attack-surface.md)

- [ ] API hosts, gateways, and base paths listed and confirmed in scope
- [ ] OpenAPI/Swagger specs found (`/swagger`, `/openapi.json`, `/api-docs`, `/v2/api-docs`, `/docs`)
- [ ] Postman collections, GraphQL schemas, SOAP WSDLs, and SDKs collected
- [ ] API versions enumerated (`/v1`, `/v2`, `/v3`, beta, internal, legacy, mobile-specific)
- [ ] Hostname variants checked (`api.`, `api-internal.`, `partner.`, `mobile.`, `gateway.`)
- [ ] Mobile app traffic captured (proxy + installed CA, or instrumentation) and endpoints extracted
- [ ] Mobile binaries/JS bundles strings-mined for hosts, API keys, and hidden paths
- [ ] Authentication schemes identified per endpoint (cookie, bearer, API key, OAuth, mTLS, HMAC)
- [ ] Content types identified (JSON, XML, form, multipart, protobuf, GraphQL, SSE, WebSocket)
- [ ] API gateway behavior fingerprinted (rate-limit headers, WAF blocks, error formats, versioning)
- [ ] Postman/Burp collection created with baseline requests for every endpoint and role
- [ ] Endpoint inventory table completed: method, path, auth, object IDs, role, tenant, notes

```bash
# Spec and endpoint discovery (rate-limited)
for p in openapi.json swagger.json swagger/v1/swagger.json api-docs v2/api-docs graphql; do
  curl -sk -o /dev/null -w "%{http_code} $p\n" "$TARGET/$p"
done
# Mobile bundle quick string scan (APK/IPA extracted locally)
grep -rhoE 'https?://[a-zA-Z0-9./_-]+' mobile-extracted/ | sort -u
```

---

## 1. Authentication

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [checklists/auth.md](auth.md)

- [ ] API keys tested for scope, rotation, and leakage (query, header, JS, mobile, logs)
- [ ] Tokens in URLs checked (query strings, referrer leakage, logs, cache)
- [ ] JWT claims inspected (`alg`, `kid`, `jku`, `x5u`, `aud`, `iss`, `exp`, role, tenant)
- [ ] JWT `alg:none`, algorithm confusion, weak HMAC secret, and key confusion tested
- [ ] Expired, revoked, and logged-out tokens replayed to test server-side invalidation
- [ ] OAuth flows tested (redirect_uri, state, PKCE, scope upgrade, token leakage, device flow)
- [ ] Refresh token behavior tested (rotation, reuse detection, lifetime, binding)
- [ ] mTLS / client-certificate endpoints identified; bypass attempts only if in scope
- [ ] API key / token in mobile app tested for broader permissions than the UI shows
- [ ] Anonymous and malformed-token error differences checked for info leakage
- [ ] Cross-role token confusion tested (mobile token on web API and vice versa)

---

## 2. Object-Level Authorization (BOLA / IDOR)

Reference: [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md) · [chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md)

- [ ] Every endpoint with an object identifier tested with another user's object (`$USER_ID`)
- [ ] Enumeration tested (sequential IDs, UUIDv1, short IDs, predictable slugs, email/username keys)
- [ ] Read, update, delete, export, and download variants tested separately
- [ ] Nested objects tested (`/users/$USER_ID/orders/...`, `owner_id`, `account_id`, `org_id`)
- [ ] Batch endpoints tested (mix own and foreign IDs, partial success, order-dependent checks)
- [ ] Bulk exports and report generators tested for missing tenant/user filter
- [ ] Tenant isolation tested with two tenants and both token and header/body tenant fields
- [ ] Indirect references tested (file IDs, job IDs, invoice numbers, invitation tokens)
- [ ] GraphQL object access tested via every field and nested resolver, not just top-level queries
- [ ] Authorization tested with tampered claims, cookies, and headers only where in scope
- [ ] Confirmed BOLA reproduced with two distinct accounts and raw request pairs saved

---

## 3. Function-Level Authorization (BFLA)

Reference: [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md) · [vulns/15-api-graphql.md](../vulns/15-api-graphql.md)

- [ ] Admin and internal endpoints discovered from specs, JS, mobile apps, and wordlists
- [ ] Lower-privileged roles calling higher-privileged endpoints (vertical escalation)
- [ ] Role checks tested per HTTP method (GET blocked, POST/PUT/DELETE allowed or vice versa)
- [ ] Method override headers tested (`X-HTTP-Method-Override`, `_method`, `X-Method-Override`)
- [ ] Hidden endpoints tested (spec-excluded routes, debug routes, internal prefixes)
- [ ] Shadow and deprecated API versions tested (older versions often miss newer checks)
- [ ] GraphQL mutation and subscription authorization tested per role
- [ ] Partner/vendor/service endpoints tested with regular user tokens
- [ ] Forced browsing on `/admin`, `/internal`, `/manage`, `/actuator`, `/debug` within scope
- [ ] Response differences (403 vs 404 vs 200) mapped to distinguish authz from routing
- [ ] Privilege escalation path documented step by step if confirmed

---

## 4. Input Handling

Reference: [vulns/01-sql-injection.md](../vulns/01-sql-injection.md) · [vulns/02-nosql-ldap-xpath.md](../vulns/02-nosql-ldap-xpath.md) · [vulns/06-ssrf.md](../vulns/06-ssrf.md) · [vulns/10-ssti.md](../vulns/10-ssti.md) · [vulns/12-deserialization.md](../vulns/12-deserialization.md) · [vulns/19-prototype-pollution-client-side.md](../vulns/19-prototype-pollution-client-side.md)

- [ ] SQLi tested in JSON body fields, path params, query params, sort/filter, and headers
- [ ] NoSQL injection tested (`$ne`, `$gt`, `$where`, `$regex`, `$expr`, operator injection via JSON)
- [ ] SSTI tested in template-like fields (names, subjects, notifications, report titles)
- [ ] SSRF tested in URL/webhook/callback/image/import fields; callback proof via `$COLLAB`
- [ ] Command injection tested in fields passed to converters, exporters, pingers, scanners
- [ ] Deserialization tested in JSON polymorphic types, Java/PHP/.NET session blobs, pickle, YAML
- [ ] Mass assignment tested (`role`, `is_admin`, `tenant_id`, `verified`, `balance`, `owner`)
- [ ] Prototype pollution tested (`__proto__`, `constructor.prototype`) in JSON bodies and merges
- [ ] JSON quirks tested (duplicate keys, type juggling `"1"` vs `1`, `null`, arrays vs scalars)
- [ ] Content-type confusion tested (JSON sent as `text/plain` or form, XML as JSON endpoint)
- [ ] XXE tested in XML/SOAP/SVG upload or import endpoints (file read, SSRF, OOB)
- [ ] XML/SOAP tested for XPath injection, WSDL disclosure, and oversized/odd payload parsing
- [ ] Server-side prototype pollution oracles checked (error messages, status, timing)
- [ ] GraphQL argument injection tested across queries and mutations (filters, sort, raw JSON)

```bash
# Content-type confusion probe
curl -sk -X POST "$TARGET/api/v1/login" -H 'Content-Type: text/plain' \
  --data '{"username":"user","password":"pass"}'
# JSON duplicate-key probe
curl -sk -X POST "$TARGET/api/v1/update" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data '{"role":"user","role":"admin"}'
```

---

## 5. Data Exposure

Reference: [vulns/15-api-graphql.md](../vulns/15-api-graphql.md) · [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md)

- [ ] Responses reviewed for excessive data (password hashes, tokens, internal IDs, PII, metadata)
- [ ] Pagination behavior tested (`limit`, `offset`, `page`, `cursor`, `per_page` tampering)
- [ ] Field selection and filters tested (`fields`, `include`, `expand`, `select`, `filter`, `sort`)
- [ ] GraphQL introspection and field suggestions reviewed for hidden types and fields
- [ ] Verbose errors reviewed (stack traces, SQL errors, validation details, internal hostnames)
- [ ] Export endpoints tested for over-broad fields or missing authorization
- [ ] Object versioning / history endpoints checked for deleted or old sensitive data
- [ ] Public/shared links and signed URLs checked for expiry and access scope
- [ ] Debug headers, timing, and response size differences reviewed for side-channel leakage
- [ ] Data minimization: only the minimum records needed for proof accessed and redacted

---

## 6. Rate Limits & Resource Abuse

Test only to the degree explicitly permitted. Avoid denial of service; prove limits with a handful of requests and stop.

- [ ] Rate limits checked on login, OTP, reset, search, and write endpoints (low volume)
- [ ] Pagination blowup tested with large page sizes and stop when limits engage
- [ ] Batch endpoint limits checked (max items, nested batches, partial failures)
- [ ] GraphQL aliasing and depth limits checked with small, non-exhausting queries
- [ ] Query complexity/cost limits checked (nested fields, cyclic fragments, `@include`/`@skip`)
- [ ] File upload size/count limits checked without uploading huge files
- [ ] Long-running or async job endpoints checked for unbounded queueing (one request only)
- [ ] Rate-limit bypass tested (key rotation via headers, case changes, HTTP/2, multiple tokens)
- [ ] Findings reported as abuse risk only when limits are missing or trivially bypassed

---

## 7. GraphQL-Specific

Reference: [vulns/15-api-graphql.md](../vulns/15-api-graphql.md)

- [ ] Introspection queried (full, `__schema`, `__type`); disabled-introspection bypasses noted
- [ ] Field suggestions (`did you mean`) tested for schema discovery when introspection is off
- [ ] Queries and mutations mapped with required arguments, roles, and object ownership
- [ ] Field-level authorization tested (nested user objects, admin-only fields, private fields)
- [ ] `node(id:)` / global ID decoding and cross-type access tested
- [ ] Batching tested (array queries, aliases, `@defer`/`@stream` if supported)
- [ ] Mutations tested for mass assignment, CSRF (GET mutations, content-type), and replay
- [ ] Subscriptions tested for auth on connect, per-message authz, and cross-tenant events
- [ ] Directives and custom scalar inputs tested for injection and type confusion
- [ ] File upload via GraphQL (multipart spec, base64 fields) tested for upload abuse
- [ ] Error messages and partial data responses reviewed for internal details
- [ ] Persisted queries tested for allowlist bypass via arbitrary query body

```graphql
# Schema discovery
{ __schema { queryType { name } mutationType { name } types { name kind } } }
# Object access check with a known foreign ID
{ node(id: "$USER_ID") { ... on User { id email } } }
```

---

## 8. WebSocket

- [ ] Handshake reviewed (auth cookie/token, subprotocols, origin validation)
- [ ] Cross-site WebSocket hijacking tested (Origin check, cookie-only auth)
- [ ] Per-message authorization tested (actions, room/channel IDs, user IDs in frames)
- [ ] Message schema fuzzed for injection (SQLi, NoSQLi, SSTI, command, deserialization)
- [ ] Room/tenant subscription tested for eavesdropping across users or tenants
- [ ] Token expiry and logout invalidation tested on open connections
- [ ] Rate limiting and message-size limits checked with a few frames only
- [ ] Server-to-client messages reviewed for XSS sinks in web clients

---

## 9. Mobile-Specific

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md)

- [ ] Hardcoded secrets and API keys searched in mobile binaries, configs, and JS bundles
- [ ] Endpoints identified that the web UI does not use (mobile-only, legacy, internal)
- [ ] Certificate pinning identified; bypass handled per authorized mobile test procedure
- [ ] Root/jailbreak and integrity checks noted; bypass only in authorized test builds
- [ ] Deep links / custom URL schemes checked for open redirect, token leakage, intent abuse
- [ ] Local storage reviewed for tokens, PII, cached API responses, logs
- [ ] Push notification payloads reviewed for sensitive data and deep-link handling
- [ ] Biometric / device-bound auth flows tested for server-side enforcement
- [ ] Mobile API version tested for missing features/fixes present on web

---

## 10. Business Logic

Reference: [vulns/20-race-conditions.md](../vulns/20-race-conditions.md) · [vulns/04-csrf.md](../vulns/04-csrf.md)

- [ ] API state machines mapped (order, payment, invite, approval, subscription)
- [ ] Step skipping and out-of-order calls tested on multi-step APIs
- [ ] Idempotency tested (replay of payment, transfer, redeem, and create requests)
- [ ] Race conditions tested on limits, coupons, balances, and invite acceptance (permitted scope)
- [ ] Negative/zero/huge amounts and type confusion tested in money and quantity fields
- [ ] Coupon, trial, credit, and quota logic tested for reuse and stacking
- [ ] Ownership transfer and sharing flows tested for authorization gaps
- [ ] Deletion/cancellation tested for residual API access
- [ ] Findings tied to business impact (financial loss, data exposure, account takeover)

---

## 11. Evidence, Reporting & Cleanup

- [ ] Every finding reproduced with raw HTTP requests and responses per role
- [ ] Paired requests saved (attacker account vs victim account, tenant A vs tenant B)
- [ ] Minimal proof only: one foreign record, one callback, one state change
- [ ] Redaction applied to tokens, PII, and internal identifiers in the report
- [ ] Root cause stated (missing object check, missing role check, weak parser, config)
- [ ] Impact separated into demonstrated vs potential; chain labeled validated vs hypothetical
- [ ] CVSS 3.1 vector calculated; API-specific context (auth required, user interaction) noted
- [ ] Remediation includes root-cause fix plus tests (authorization unit tests, schema checks)
- [ ] Test objects, API keys, uploads, webhooks, and accounts removed or revoked
- [ ] Mobile test builds, proxy certs, and instrumented hooks removed from test devices
- [ ] Cleanup log and retest steps included in the final report

---

**Related:** [checklists/web-app.md](web-app.md) · [checklists/auth.md](auth.md) · [checklists/cloud.md](cloud.md) · [templates/finding.md](../templates/finding.md) · [templates/chain-worksheet.md](../templates/chain-worksheet.md)
