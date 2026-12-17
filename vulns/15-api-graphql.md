# 15 — API and GraphQL Security

> **Level:** Zero → Advanced · **Impact:** BOLA/BFLA data access → mass assignment privilege escalation → tenant breach → GraphQL data exfiltration · **CWE-284 / CWE-639 / CWE-915 / CWE-200** · **OWASP API Security Top 10 (2023)**

---

## TL;DR

APIs expose the same logic as web apps without the HTML UI — and often with older versions, mobile clients, and richer object graphs. The dominant risk is **broken authorization**: **BOLA** (object-level, API1), **BOPLA** (property-level excessive data exposure, API3), and **BFLA** (function-level, API5), plus **mass assignment** (API6), **unrestricted resource consumption** (API4), and **SSRF** (API7). **GraphQL** concentrates these in one endpoint: introspection/schema discovery, nested object traversal across tenants, batching/aliasing, query depth/complexity abuse, and resolver-level authz gaps. Minimal proof: access your own second test account's object or a non-sensitive admin-only field via a request you can replay. Fix: server-side authorization at the object/property/field level, allowlisted DTOs, per-field/role policies, query cost limits, and strict API version/method parity.

---

## 1. First principles

### 1.1 REST vs GraphQL trust model

**REST** maps URLs + methods to resources. Authorization must be enforced per **object** (row/tenant), per **property** (readable/writable fields), and per **function** (role/scope), not just per route. API gateways may check authentication at the edge; they rarely know object ownership.

**GraphQL** exposes a typed graph: one endpoint (`/graphql`), a schema of types/queries/mutations/subscriptions, and resolvers that fetch data. Clients choose fields and traverse relations (`user → orders → invoices → attachments`). Resolver functions run independently; an auth check on the top-level query doesn't automatically apply to nested fields or sibling edges. GraphQL also supports **aliases** (many operations in one request), **fragments**, **variables**, **directives**, and optional **persisted queries**.

### 1.2 OWASP API Security Top 10 (2023) map

| Risk | Meaning | Typical bug |
|---|---|---|
| API1 BOLA | Broken object-level authorization | `/api/users/1042/invoices/77` only checks user 1042, not invoice 77; or swaps ID |
| API2 Broken authentication | Weak auth on APIs | JWT flaws, API keys in URLs, mobile endpoints skipping MFA |
| API3 BOPLA | Broken object-property-level authorization | Response includes `password_hash`, `ssn`, `internal_notes`, `role`; or client can write fields it shouldn't |
| API4 Unrestricted resource consumption | No limits | Pagination `limit=100000`, expensive search, GraphQL deep queries, file upload size, SMS/email sending |
| API5 BFLA | Broken function-level authorization | Normal user calls admin endpoint/mutation; hidden versions still active |
| API6 Unrestricted access to sensitive business flows | Abuse of legitimate flows | Coupons, referrals, signups, password reset, purchases, votes |
| API7 SSRF | Server-side request forgery | URL import, webhooks, image fetch ([06](06-ssrf.md)) |
| API8 Security misconfiguration | Headers, CORS, errors, defaults | CORS reflection, verbose errors, default keys ([05](05-cors.md), [21](21-information-disclosure-secrets-misconfig.md)) |
| API9 Improper inventory management | Old/undocumented versions | `/v1`, `/v2`, `/beta`, `/internal`, staging, mobile APIs |
| API10 Unsafe consumption of APIs | Trusting third-party API data | Forwarding tokens, trusting webhook fields without verification |

### 1.3 Why APIs are different in practice

- **Multiple consumers:** web, mobile, partner, internal. Older versions lack checks added later; mobile binaries leak endpoints and headers.
- **Rich responses:** APIs return full database objects by default, causing excessive data exposure; the UI hides fields, the API still sends them.
- **Mass assignment:** generic ORM model binding accepts extra fields (`role`, `is_admin`, `org_id`, `balance`).
- **GraphQL introspection** makes the attack surface self-documenting when enabled — useful for testers, often left on in production.
- **No CSRF for bearer tokens**, but cookies + permissive CORS or no custom headers can reintroduce CSRF ([04](04-csrf.md), [05](05-cors.md)).
- **Rate limiting by IP** misses distributed clients; per-account limits matter for BOLA enumeration and OTP/brute-force.

---

## 2. Where it lives

| Surface | Examples | Risks |
|---|---|---|
| REST resources | `/api/v1/users/{id}`, `/orders/{id}/invoices/{id}` | BOLA, nested authz gaps, BOPLA |
| Bulk/batch endpoints | `POST /api/batch`, `ids[]=`, export endpoints | Object checks per element missing |
| Search/filter/sort | `?filter[org_id]=`, `?sort=`, `?q=` | Tenant filter bypass, injection, enumeration |
| Mass assignment | `PATCH /api/users/me`, JSON merge patch, nested objects | `role`, `is_admin`, `permissions`, `org_id`, `verified`, `balance` |
| Versioning/legacy | `/v1`, `/v2`, `/beta`, date versions, mobile endpoints | Missing checks, weaker auth, exposed debug fields |
| Admin APIs | `/api/admin/*`, `/internal/*` | BFLA via missing role check, method override, hidden endpoints |
| API docs | `/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql` introspection | Undocumented endpoints, schemas, hidden mutations |
| GraphQL | `/graphql`, `/graphiql`, `/api/graphql`, `/query` | Introspection, IDOR via global IDs, field-level authz, batching, DoS |
| WebSockets/SSE | `/ws`, `/socket.io`, subscriptions | Auth at connect only, per-room/topic authz gaps |
| Webhooks/integrations | Outbound/inbound webhooks, URL import | SSRF, signature bypass, secret leakage |
| Mobile backend | `/api/mobile/*`, older versions | Bypassed web checks, hardcoded keys, debug flags |

---

## 3. Detection ladder

### Level 0 — Discover the API

- **Docs and schemas:** `/swagger.json`, `/swagger-ui.html`, `/openapi.json`, `/api-docs`, `/v2/api-docs`, `/graphql` (introspection), `/graphiql`, `/playground`, `/altair`, `/.well-known/openapi`.
- **JS bundles:** search for `/api/`, `graphql`, `mutation`, `query`, `Authorization`, `version`, `internal`, feature flags.
- **Mobile apps:** `apktool`/`jadx`/`strings` for endpoints, API versions, headers (`X-API-Version`, `X-Client`, `User-Agent`), hardcoded hosts/keys.
- **Traffic:** browse the app with Burp; every XHR/fetch/GraphQL call is a candidate. Record method, path, auth, content-type, body, response fields.
- **Methods:** test `OPTIONS`, `TRACE` (usually disabled), `HEAD`; try `GET/POST/PUT/PATCH/DELETE` on discovered paths; look at `Allow` headers and 405 vs 404 differences.
- **Version/host fuzzing:** `/v1/` vs `/v2/`, `api.` vs `internal.`, date-based versions, `X-API-Version` headers.

### Level 1 — Authorization matrix (REST)

Use at least two accounts you own (user A, user B) and, if available, a second tenant and an admin/test role. For each endpoint:

1. Baseline: request as owner (A on A's object) → 200.
2. Horizontal: A requests B's object → expect 403/404; any data → BOLA.
3. Negative control: nonexistent object ID → compare status/body/length to foreign-object response (avoid false positives from generic error pages).
4. Vertical: A calls admin-only endpoint/action → expect 403; if 200 or action occurs → BFLA.
5. Unauthenticated: no token → expect 401 (not 200 with data).
6. Property-level: inspect JSON for fields the UI doesn't show (password hashes, tokens, PII, internal flags, other users' data); test writing forbidden fields.
7. Every method/content-type/version: a check may exist on `GET /v1` but not `PATCH /v2`, JSON vs form vs multipart vs XML.

### Level 2 — Mass assignment and business logic

- Send extra fields on create/update: `role`, `is_admin`, `admin`, `permissions`, `org_id`, `tenant_id`, `user_id`, `verified`, `email_verified`, `balance`, `credits`, `status`, `plan`, `internal`, `created_at`, nested objects (`profile: {role: "admin"}`), JSON Patch (`[{"op":"replace","path":"/role","value":"admin"}]`), form-encoded variants (`role=admin&role=user`), GraphQL input fields.
- Check whether response reflects accepted fields and whether a follow-up request proves the change (e.g., access an admin endpoint or see elevated role). Revert after.
- Test business-flow limits: coupon reuse, negative quantities, rounding, currency confusion, referral self-invites, order state transitions, cancellation after shipment, trial extension.
- Batching/pagination: `ids=1..1000`, `limit=100000`, `offset=-1`, page `0`, cursor manipulation, `fields=*`, sparse fieldsets.
- Search/filter abuse: filter by `org_id`, `tenant_id`, `user_id`, `email` with injected values; check whether filters are ANDed with the caller's tenant.

### Level 3 — GraphQL discovery and mapping

1. **Introspection:**
   ```graphql
   query { __schema { queryType { name } mutationType { name } types { name kind fields { name args { name type { name kind ofType { name kind } } } type { name kind ofType { name kind } } } } } }
   ```
   Use **GraphQL Voyager** / **InQL** / **GraphQL Raider** to visualize. If introspection is disabled, try `__typename`, field suggestions ("Did you mean ..."), and error messages to infer fields; check for persisted queries/allowlists and old schema copies in JS.
2. **Enumerate queries and mutations:** list names, arguments, return types, ID types (global IDs often base64 `Type:ID`).
3. **Test each query/mutation** with A/B accounts and admin role if available. Nested edges are prime: query user B's `orders` via your own `user(id: A)` node? Aliases can query many IDs at once.
4. **Batching/aliasing:** multiple aliases in one query (`a: user(id: 1) { email } b: user(id: 2) { email }`) bypass per-request rate limits; check per-field authz. JSON array batching (`[{query:...},{query:...}]`) may bypass rate limits too.
5. **Depth/complexity:** understand limits without DoS. A query with deeply nested relations or many aliases may be rejected; note if there is no depth/cost limit (report as risk, don't actually exhaust resources).
6. **Mutation abuse:** mass assignment in input types; updating another user's object; changing email/role/org; invoking admin mutations; file upload mutations; SSRF via URL fields.

### Level 4 — Version, host, and parser edges

- Old API versions on different hosts/paths (`/api/v1` vs `/api/v2`, `/mobile/`, `/legacy/`, `internal-api.`); compare behavior on the same object.
- Alternate content types: JSON vs form vs XML vs gRPC/JSON transcoding; different binders may skip checks or allow mass assignment.
- Method tunneling (`_method`, `X-HTTP-Method-Override`), trailing slashes, `.json` suffixes, case, encoded path segments (`/api/users%2f1042`).
- API gateways: enforces auth on `/api/*`, but routes like `/internal/*`, `/actuator/*`, alternate ports, or WebSocket paths may bypass middleware.
- CORS on JSON APIs with cookie auth ([05](05-cors.md)); error verbosity ([21](21-information-disclosure-secrets-misconfig.md)).

---

## 4. Exploitation ladder

### 4.1 BOLA/BFLA proof that survives triage

- Use two accounts **you own**: A and B (optionally different tenants/orgs).
- Show the object belongs to B (e.g., B's profile/email/order ID from B's session).
- Show A's request with B's ID returns B's data or modifies B's object (response snippet, minimal one object, redact PII of others).
- Negative control: random/nonexistent ID returns 404/different body, proving the 200 isn't a generic page.
- If the ID is a UUID/slug not guessable, show how you obtained it legitimately (your own share link, JS bundle, B's session) — authorization is still required regardless of ID secrecy.
- Verify write impact using a marker change on B and restore it (e.g., update B's display name, then restore).

### 4.2 BOPLA / excessive data exposure

- Compare what the UI displays vs what the API returns. Use `jq` to enumerate keys; search for `password`, `hash`, `secret`, `token`, `ssn`, `phone`, `address`, `internal`, `role`, `permissions`, `deleted_at`, `notes`.
- Test field-level write protection: send `PATCH` with fields the UI doesn't allow (`role`, `verified`, `org_id`, `email`) and see what changes.
- GraphQL: request fields directly that the UI/client doesn't request (`passwordHash`, `internalNotes`, `adminOnlyField`, `email` on nested `user`); if the schema exposes it and resolvers don't check, it returns.
- Impact: a single test account's own hidden fields vs other users' fields. Do not dump real user data.

### 4.3 Mass assignment escalation

```http
PATCH /api/v1/users/me HTTP/1.1
Host: $TARGET
Authorization: Bearer $TOKEN_A
Content-Type: application/json

{"display_name":"test-7f3a","role":"admin","is_admin":true,"org_id":"$ORG_VICTIM"}
```

Variants:

- Nested: `{"profile":{"role":"admin"}}`, `{"settings":{"beta":true,"credits":9999}}`
- JSON Patch: `[{"op":"add","path":"/role","value":"admin"}]`
- Form: `role=admin` with `Content-Type: application/x-www-form-urlencoded`
- Duplicate keys / arrays: `{"role":["user","admin"]}`, `role=user&role=admin`
- Update vs create vs invite vs import endpoints: the same model may be bound differently in each.
- Unset fields (`null`), case (`Role`, `isAdmin`), aliases (`admin`, `superuser`), hidden fields leaked in GET responses (e.g., `is_admin` returned as false → set true).
- Verify by re-fetching `/api/me` or accessing an admin-only endpoint as your test user, then revert the role/org.

### 4.4 GraphQL exploitation

**Introspection + visualization:**

```graphql
query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } } }
fragment FullType on __Type { kind name description fields(includeDeprecated: true) { name description args { ...InputValue } type { ...TypeRef } isDeprecated } inputFields { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name description isDeprecated } possibleTypes { ...TypeRef } }
fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue }
fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }
```

Send to `/graphql` with `Content-Type: application/json` and `{"query":"..."}`. Save the JSON schema and load it into a local viewer (`graphql-voyager`, `graphql-inspector`, `InQL`).

**Nested object / IDOR probes:**

```graphql
query {
  me {
    id
    email
    orders {
      id
      total
      invoices { id pdfUrl }
    }
  }
}
```

```graphql
query {
  a: user(id: "VXNlcjox") { email role }
  b: user(id: "VXNlcjoy") { email role }
}
```

- **Global IDs:** decode `base64("User:1042")` → try `User:1041`, `Order:...`, other types. Relay `node(id:)` queries are common IDOR points.
- **Fields:** request `passwordHash`, `apiToken`, `internalNotes`, `adminNotes`, `cost`, `supplier`, `deletedAt`; check error messages for hidden fields.
- **Mutations:** test `updateUser`, `updateProfile`, `changeRole`, `createInvite`, `updateOrder`, `deleteAccount` with B's IDs and extra input fields; check whether `input` objects accept unknown fields (GraphQL validation usually rejects unknown fields, but hidden schema fields or mass assignment via JSON scalar may accept them).
- **Aliases/batching:** one request with many aliases to enumerate IDs; check per-request vs per-alias rate limiting. Use small counts and stop; don't mass-enumerate.
- **Directives:** `@include`, `@skip` are standard; custom directives may bypass or alter auth logic if misused.
- **Subscriptions/WebSockets:** authenticate connection, then try subscribing to another user's topic/room; check message-level authz.
- **Persisted queries / APQ:** if only allowlisted queries are accepted, look for query IDs in JS bundles and test whether arbitrary queries are rejected; test GET query parameters (`?query=...`) and `application/graphql` content type.
- **CSRF:** if `/graphql` accepts cookies and simple content types (form/text/plain or GET), CSRF may apply ([04](04-csrf.md)).
- **Introspection off:** use field suggestions (`Did you mean "email"`), `__type(name:"User")`, error timing/content, JS bundle strings, mobile app schemas, and old schema copies in docs.

**Avoid GraphQL DoS:** do not send deeply nested/repeated queries or huge aliases on production. Demonstrate the lack of limits with a small complexity probe and report; use local copies to test depth/cost limits.

### 4.5 REST API exploitation details

- **Pagination and enumeration:** `limit=100` max? Test `limit=1000`, `page=0`, `offset=-1`, cursor tampering (`after=...`), `ids[]` arrays. Don't mass-download; prove with a few IDs.
- **HTTP parameter pollution:** duplicate params (`user_id=A&user_id=B`), arrays (`user_id[]=A&user_id[]=B`), JSON duplicate keys; downstream may authorize one and use another.
- **Content-type confusion:** send JSON body with `Content-Type: text/plain`, form-encoded, multipart, XML; app may parse regardless while gateway/WAF inspects differently.
- **Method override:** `X-HTTP-Method-Override: DELETE`, `_method=DELETE` on POST; route auth may differ.
- **Race conditions on API flows:** coupon redeem, transfer, invitation acceptance, limited stock ([20](20-race-conditions.md)).
- **WebSocket authz:** connect with A's token, subscribe/send message to B's room/resource; check whether authorization only happens at handshake.
- **Export/report endpoints:** often async and less protected; check status/list/download endpoints for job IDs of other users ([13](13-access-control-idor.md)).

---

## 5. Payloads and contexts

### 5.1 REST mass-assignment fields

```json
{"role":"admin","is_admin":true,"admin":true,"permissions":["*"],"org_id":"$ORG_B","tenant_id":"$ORG_B","user_id":"$USER_B","owner_id":"$USER_B","email":"attacker@$ATTACKER","email_verified":true,"verified":true,"status":"active","plan":"enterprise","credits":999999,"balance":999999}
```

### 5.2 GraphQL starter queries

```graphql
# Schema overview
{ __schema { queryType { fields { name } } mutationType { fields { name } } subscriptionType { fields { name } } } }

# Type details
{ __type(name: "User") { name fields { name type { name kind ofType { name } } } } }

# Current user and nested objects
query { me { id email role profile { phone address } orders { id status total items { name price } } } }

# Aliases (keep the count tiny on live targets)
query { u1: user(id: "1") { email } u2: user(id: "2") { email } }

# Mutation (adapt names/fields from introspection)
mutation { updateProfile(input: {displayName: "test-7f3a", role: "admin"}) { user { id role } } }
```

### 5.3 GraphQL content-type/transport variants

```http
POST /graphql HTTP/1.1
Content-Type: application/json

{"query":"{__typename}"}
```

Also try:

```text
Content-Type: application/graphql          → raw query body
GET /graphql?query={__typename}            → query in URL (CSRF/cache considerations)
POST /graphql with form body: query=...&variables=...
Batch array: [{"query":"{__typename}"},{"query":"{__typename}"}]
```

### 5.4 API URL/version/route variants

```text
/api/v1/users/1042
/api/v2/users/1042
/api/beta/users/1042
/api/internal/users/1042
/api/users/1042.json
/api/users/1042/
/api/users%2f1042
/api/users/1042?role=admin
/api/users/1042?org_id=$ORG_B
```

### 5.5 Hidden parameters / headers

- `X-HTTP-Method-Override`, `_method`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For: 127.0.0.1`, `X-API-Version`, `X-Client: mobile`.
- `fields=*`, `include=`, `expand=`, `with=`, `populate=`, `debug=true`, `admin=true`, `raw=true`.
- GraphQL `operationName`, `extensions` (persisted query fields), `variables` with unexpected keys.

---

## 6. Bypass matrix

| Defense | What it blocks | Bypass idea | Example |
|---|---|---|---|
| Route-level auth middleware | Unauthenticated access | Alternate route/version/host without middleware; case/trailing slash/encoded path | `/api/v2/users/1042`, `//api/users/1042` |
| Object ownership check on `GET` | Read IDOR | Write/export/bulk/async endpoints lack check; GraphQL nested fields | `POST /api/export {"ids":[B_ID]}` |
| Check on parent object | Nested resource IDOR | Swap child ID while parent belongs to you | `/users/A/invoices/B_INVOICE` |
| UI hides admin actions | Vertical access | Call API directly; hidden endpoints in JS/mobile; old version | `/api/admin/users` |
| Unknown-field rejection (GraphQL) | Extra input fields | Hidden schema fields, JSON scalar inputs, REST mass assignment instead | Introspect input types |
| Introspection disabled | Schema discovery | Field suggestions, `__type`, JS bundles, mobile app, persisted query IDs, error messages | `{__type(name:"User"){fields{name}}}` |
| Rate limit per request | Enumeration/brute force | Aliases/batching in one GraphQL request; pagination; batch endpoint with many IDs | `a:user(id:1){email} b:user(id:2){email}` |
| `limit` capped on page | Mass data pull | Offset/limit bypasses, cursor manipulation, export endpoints, `fields` abuse | `limit=100000`, `page=-1` |
| UUIDs unguessable | Enumeration | Leaks in JS/emails/public pages/share links; UUIDv1 predictability; GraphQL global IDs | Decode `base64("User:1042")` |
| CORS denies arbitrary origins | Browser cross-origin reads | Server-side SSRF to API? Cookie auth with `SameSite` gaps; same-site subdomain | See [05](05-cors.md), [06](06-ssrf.md) |
| GraphQL depth limit | Deep-query DoS | Wide queries via aliases/fragments; batching; expensive resolvers at shallow depth | Report weak cost limit; don't exhaust |
| Persisted queries only | Arbitrary queries | Query ID confusion, GET arbitrary query accepted, old client query IDs, APQ registration allowed | Test `?query=` and APQ |
| Gateway auth on `/api/*` | Unauthenticated access | `/internal/*`, `/actuator/*`, alternative ports/hosts; encoded path normalization gaps | Direct internal host if in scope |
| JWT validation on web | Token forgery | Mobile/legacy endpoints validate differently or not at all | Compare `/api/mobile/` |
| Mass-assignment allowlist | Extra fields | Missing fields on nested objects, JSON Patch, form/XML binder, update method not create | Try PATCH/PUT form |
| Cursor pagination | Offset enumeration | Forged cursor/decoded base64 cursor (e.g., `base64("id:1042")`) | Decode and modify cursor |

---

## 7. Blind, async, and edge cases

- **Async exports/reports/jobs:** create job as A, guess/poll job status by ID; result file URLs may be public or signed with weak scoping. Check email notifications to B.
- **GraphQL errors:** partial data + errors array can confirm field existence even when unauthorized (`{"data":{"user":null},"errors":[{"message":"Forbidden"}]}`). Compare errors for existing vs nonexistent IDs (existence oracle).
- **Field suggestions as oracle:** with introspection off, sending a wrong field (`{ usre }`) returns "Did you mean ...?" — use to enumerate schema gradually.
- **GraphQL federation / microservices:** `_entities`/`_service` queries, `__resolveReference` can bypass top-level authz; look for gateway + subgraph differences.
- **WebSocket/SSE:** auth only at handshake; token expiry not enforced mid-connection; subscribe to other rooms; GraphQL subscriptions.
- **Mobile/partner API drift:** endpoints from APK/IPA often lack checks added to web. Search JS/mobile for `/api/` paths and version headers.
- **CORS + GraphQL:** if cookies accepted and CORS reflects, an attacker site can read query results (`GET /graphql?query=...` may avoid preflight) — see [05](05-cors.md).
- **Caching:** GraphQL GET queries may be cached by CDN with user-specific data if `Vary`/auth headers ignored ([17](17-cache-poisoning-deception.md)).
- **API key leakage:** keys in JS bundles, mobile apps, query strings, logs, Git repos ([21](21-information-disclosure-secrets-misconfig.md)).
- **LLM/AI API features:** prompt injection/sensitive data in responses is a separate class; treat model outputs as untrusted and don't exfiltrate data.

---

## 8. Chains

| Primitive | Next link | Impact |
|---|---|---|
| BOLA read | PII/email → reset/credential attacks | Account takeover ([chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md)) |
| BOLA write (email/role/org) | Change victim email or own role | ATO / admin |
| Mass assignment `role=admin` | Admin API access | Full tenant/app compromise |
| BOPLA token/secret leak | API keys, session tokens, webhook secrets | Impersonation, integrations |
| GraphQL nested IDOR | Cross-tenant data + admin fields | Mass data exposure |
| GraphQL aliasing + weak rate limit | Enumeration/OTP brute force (authorized only) | Account compromise |
| API version drift | Bypass web MFA/role checks | Privilege escalation |
| SSRF via URL field | Cloud metadata | Cloud takeover ([chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md)) |
| Race on redeem/transfer | Double spend / over-credit | Financial impact ([20](20-race-conditions.md)) |

Full walkthrough: [chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md), [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md).

---

## 9. Real-world patterns

1. **BOLA is consistently the #1 API risk.** It hides in nested routes, bulk endpoints, exports, GraphQL nested resolvers, and mobile/legacy versions. Automated scanners rarely find it; manual two-account testing does.
2. **BOPLA/excessive data exposure** is everywhere: APIs return ORM entities with all columns; the UI filters fields client-side. Inspect raw responses, not the UI.
3. **Mass assignment survives in modern frameworks** through nested DTOs, JSON Merge Patch, NoSQL documents, and ORM `fillable` gaps. Look for fields present in responses (`is_admin`, `verified`, `credits`) and try setting them.
4. **GraphQL introspection** is often enabled in production, or disabled while field suggestions/errors still leak the schema. Global IDs are frequently base64 and trivially tamperable.
5. **Mobile/partner APIs lag.** Old versions lack MFA, BOLA checks, and rate limits; extract endpoints and headers from apps and test them within scope.
6. **Exports and reports are a blind spot.** They aggregate cross-object data and run async; job IDs and result URLs are often inadequately protected.
7. **API gateways give false confidence.** Edge auth (API key/JWT presence) doesn't imply object-level authorization inside services; alternate paths/ports and internal hosts bypass edge checks.
8. **Rate limits must be per-account/per-object, not just per-IP.** GraphQL aliasing and batch arrays concentrate many operations in one HTTP request.

---

## 10. Tooling

### 10.1 Discovery and testing

- **Burp Suite** + **Autorize** (authz matrix replay), **GraphQL Raider**, **InQL**, **Param Miner**, **Logger++**.
- **Postman/Insomnia** collections; **curl** for raw requests; **jq** for field diffing.
- **ffuf/gobuster** for endpoint/version discovery (rate-limited, authorized). Wordlists: `SecLists/Discovery/Web-Content/api/`.
- **Kiterunner** — API endpoint discovery with wordlists and replay.
- **GraphQL:** `graphql-voyager`, `graphql-inspector`, `InQL`, `clairvoyance` (schema inference when introspection disabled), `graphql-cop` (misconfig checks), `graphw00f` (engine fingerprinting).
- **jwt_tool**, **SAML Raider**, **sqlmap** (API injection, careful risk), **nuclei** (heuristic templates; verify manually).
- **mitmproxy** for mobile app API capture; **apktool/jadx** for static endpoint extraction.

### 10.2 Useful curl patterns

```bash
# GET with bearer token
curl -sk -H "Authorization: Bearer $TOKEN_A" "https://$TARGET/api/v1/users/$USER_B" | jq .

# PATCH JSON
curl -sk -X PATCH "https://$TARGET/api/v1/users/me" \
  -H "Authorization: Bearer $TOKEN_A" -H 'Content-Type: application/json' \
  -d '{"display_name":"test-7f3a","role":"admin"}' | jq .

# GraphQL introspection to file
curl -sk "https://$TARGET/graphql" -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{queryType{fields{name}} mutationType{fields{name}}}}"}' | jq . > schema.json

# Check content-type coercion on API endpoint
curl -sk -X POST "https://$TARGET/api/v1/login" -H 'Content-Type: text/plain' \
  -d '{"email":"your-test@example.com","password":"..."}' -D -
```

### 10.3 Testing discipline

- Build an **authorization matrix** (roles × endpoints × read/write × versions) before mass testing.
- Test one object, one field, one role change per finding; record raw request/response; revert changes.
- Do not run GraphQL DoS, mass enumeration, or real-user data pulls. Use small ID ranges and own accounts.

---

## 11. Remediation

### Primary: authorization

1. **Object-level authorization on every access path.** Load the object by ID, then check the session principal's ownership/tenant/role before returning or mutating. Apply to nested objects, batch elements, exports, async jobs, and GraphQL nested resolvers/fields.
2. **Deny by default.** Central policy layer (middleware + service-layer policy checks). Routes without explicit policy fail closed. Use policy-as-code (OPA/Cedar/OpenFGA) or a well-tested library where feasible.
3. **Function-level authorization.** Admin/staff/partner endpoints and mutations require explicit roles/scopes. Don't rely on UI hiding or API gateway presence; deprecate old versions/hosts.
4. **Property-level authorization and DTOs.** Return explicit response DTOs (not ORM entities); never include password hashes, tokens, internal notes, or other tenants' data. On input, bind allowlisted fields per role/context; reject unknown/sensitive fields (`role`, `is_admin`, `org_id`, `verified`, `balance`). Use denylist only as secondary.
5. **Tenant scoping in queries.** Every query includes `tenant_id = session.tenant` (or equivalent) at the repository layer; test that filters/search/sort/export cannot override it.
6. **Never trust client IDs/claims.** Derive user/tenant/role from the validated session/token, not body/query/header parameters.

### GraphQL-specific

- Add **field/object authorization** at resolver level, including nested resolvers and federation `__resolveReference`; don't assume parent checks cover children.
- Enforce **query cost/depth/complexity limits**, disable or protect introspection in production (it helps attackers but is not the root cause), restrict aliases/batching, cap page sizes, and rate-limit per account/operation.
- Disable arbitrary GET queries/APQ registration if not needed; require POST JSON + custom header for cookie-authenticated endpoints (CSRF defense).
- Validate `input` types strictly; avoid JSON scalar blobs for writable models.
- Monitor schema changes and deprecate old fields; avoid exposing internal/admin types to all clients.

### API lifecycle and defense in depth

- **Inventory and versioning:** document all APIs (including mobile/partner/internal), deprecate old versions, require authz parity across versions, block internal paths at the gateway.
- **Rate limits per account/object/operation**, not just IP; pagination caps; request size limits; timeouts.
- **Error handling:** generic errors for unauthorized/nonexistent objects (avoid existence oracles), no stack traces, no verbose GraphQL suggestions in production if schema is sensitive.
- **Transport/auth:** short-lived tokens, proper scopes/audiences, mTLS for internal services, no API keys in URLs.
- **Automated authz tests in CI:** for each endpoint, assert 403/404 for foreign objects/fields/roles; use contract tests and fuzzing for mass assignment.
- **Logging/alerting:** log authz denials with actor/object/action; alert on enumeration patterns and admin mutations.
- **CORS/cache:** strict CORS allowlist, `Vary: Origin`, `Cache-Control: private` for authenticated API responses ([05](05-cors.md), [17](17-cache-poisoning-deception.md)).

---

## 12. Checklist

- [ ] Discovered all API surfaces: docs/swagger/openapi, JS bundles, mobile apps, versions, hosts, GraphQL endpoints, WebSockets
- [ ] Built authorization matrix: anon, user A, user B, other tenant, admin/test role; read + write + delete
- [ ] Tested BOLA on nested routes, bulk/batch, export/report/async jobs, search/filter/sort, GraphQL nested/resolver fields
- [ ] Tested BOPLA: response fields vs UI, sensitive fields, write-protection of hidden fields
- [ ] Tested mass assignment on create/update/invite/import: JSON, form, multipart, XML, JSON Patch, nested, duplicate keys
- [ ] Tested BFLA: admin/staff endpoints, mutations, hidden routes, method override, old versions/hosts
- [ ] Tested content-type variants, method override, path normalization, HTTP parameter pollution
- [ ] GraphQL: introspection (or inference via suggestions/errors/JS), schema mapping, aliases/batching (small counts), global ID decoding, mutations, directives, subscriptions, persisted queries, CSRF, field-level authz
- [ ] Checked pagination/export limits and business-flow abuse without mass enumeration/DoS
- [ ] Checked API keys/tokens in JS/mobile/logs/errors; CORS and cache behavior
- [ ] Minimal proof on own accounts/objects; redacted; changes reverted
- [ ] Cleanup: deleted test objects/invites/jobs, restored roles/fields
- [ ] Report includes raw requests/responses, authorization matrix, root cause, impact, and DTO/policy fixes

---

## 13. Labs and references

- **OWASP API Security Top 10 (2023)** and **OWASP API Security Cheat Sheet**; **OWASP GraphQL Cheat Sheet**; **OWASP WSTG** (recon, configuration, authorization, input validation, and business-logic testing guidance).
- **crAPI** (Completely Ridiculous API), **VAmPI**, **DVGA** (Damn Vulnerable GraphQL Application), **OWASP Juice Shop** (REST/GraphQL challenges), **PortSwigger** API testing labs, **HackTheBox/TryHackMe** API rooms.
- **PayloadsAllTheThings — GraphQL**, **HackTricks — GraphQL**, **InQL**, **GraphQL Voyager**, **clairvoyance**, **graphql-cop**, **graphw00f**.
- **Kiterunner**, **Autorize**, **Param Miner**; PortSwigger Research on GraphQL/API authorization and BOLA.
- **JSON:API**, OpenAPI 3.x specifications (for understanding schemas and endpoints).

**Next:** [16 Request smuggling](16-request-smuggling.md) · [17 Cache poisoning and deception](17-cache-poisoning-deception.md) · [Chains: IDOR → takeover](../chains/07-idor-to-takeover.md) · [Checklist: API](../checklists/api.md) · [Payload card: JWT/OAuth](../payloads/jwt-oauth.md)
