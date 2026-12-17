# Chain 07 — IDOR / BOLA → PII → Account and Admin Takeover

> **Chain class:** Missing object-level authorization → cross-user data access → privilege escalation/ATO · **Typical severity:** Medium (single read) → High → Critical (mass PII/ATO/admin) · **Related:** [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md) · [vulns/15-api-graphql.md](../vulns/15-api-graphql.md) · [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [checklists/api.md](../checklists/api.md)

---

## TL;DR

IDOR/BOLA is about **objects** (records, documents, invoices, users, tenants, files, messages, exports). The app checks "is the requester logged in?" but not "does the requester own/can access this object?". Chains multiply impact:

```text
IDOR/BOLA (object ID/ref control, missing ownership/tenant check)
  ├─ Read other users' data → PII, tokens, private files, messages, invoices → privacy breach/data exposure
  ├─ Read sensitive artifacts → password-reset tokens, invite codes, API tokens, MFA backup codes, 
  │     support ticket contents, email addresses → ATO ([14], [chains/08])
  ├─ Write/update objects → change another user's email/password/role, add attacker as owner/admin, 
  │     modify invoices/payouts, inject stored XSS into victim's view (admin) ([02])
  ├─ Object ID enumeration + weak IDs → mass scraping/exposure (bounded proof only; no bulk PII)
  ├─ Tenant boundary (multi-tenant SaaS) → cross-organization access, admin functions in another tenant
  ├─ Nested/related objects: order → invoice → payment method → user → team → org (chain escalation)
  ├─ GraphQL/API: node(id), edges, aliases, batching, field-level auth gaps; BOPLA (over-exposed fields) ([15])
  ├─ Files/media: private attachments, exports, signed URLs, direct object storage keys → unauthorized download
  └─ Write IDOR → account takeover: change victim email to attacker's, trigger reset → ATO; or set role/isAdmin
```

Authorization must be enforced **server-side per object and per action**, using the authenticated principal + tenant + relationship. Proof: use two accounts you own (A and B) or lab users; show A accessing/modifying B's object; never touch real users' data. Stop at minimal read/write evidence and clean up.

> **Safety:** Object access tests touch other users' data. In bug bounty, create **two of your own accounts** and prove cross-account access between them; never enumerate or read real users' PII, never modify others' accounts/data. If IDs are sequential and unavoidable, use the smallest possible proof (one test account object you own in both roles) and avoid mass scraping; if you accidentally access real data, stop, note only the technical proof, report immediately, and do not store/download/redistribute data.

---

## 1. Preconditions and object model

Before testing, map the object graph from your own account's workflows:

- **Identifiers:** integer/sequential IDs, UUIDv1 (time-based), UUIDv4 (random, harder to enumerate but leaked in URLs/emails/logs), slugs, composite keys (`org_id/user_id/...`), base64/hashed IDs, GraphQL global IDs (`gid://...`).
- **Object relationships:** user → posts → comments; org → projects → files → exports; invoice → payment method; ticket → attachments; team → members → invitations; project → API keys → webhooks.
- **Endpoints & methods:** REST (`GET/PUT/PATCH/DELETE /api/.../{id}`), nested routes (`/api/orgs/{org}/users/{user}`), query params (`?user_id=`, `?account=`), headers (`X-User-Id`, `X-Tenant`), POST bodies with object references, GraphQL queries, batch endpoints, export/download endpoints, WebSocket messages, mobile API endpoints, legacy v1 APIs.
- **Access checks to look for:** authentication only vs role check vs ownership (`user_id == current_user`), tenant check (`org_id == current_org`), relationship check (shared/private), state check (draft/published), field-level auth (admin-only fields).

**Common IDOR/BOLA patterns:**

| Pattern | Example | Why it fails |
|---|---|---|
| Direct object reference in path | `GET /api/invoices/1042` | No owner check on invoice 1042 |
| Predictable IDs | sequential integers, UUIDv1 | Enumeratable; random UUIDs still exploitable when leakable |
| Hidden/undocumented field | `?user_id=123`, `{"userId":123}` | Server trusts client-supplied owner/tenant field (mass assignment companion) |
| Nested route confusion | `/api/teams/1/members/2` | Check on team 1 but not member 2 belongs to team 1 |
| Query filter bypass | `GET /api/users?role=admin` or `/api/users/{id}?fields=...` | Role/filter param not enforced |
| Method confusion | `GET /api/users/me` safe; `PUT /api/users/123` no check | Different handlers, inconsistent auth middleware |
| GraphQL node/edges | `node(id: "...")`, field resolvers | Global object fetch without per-field auth |
| Batch endpoints | `POST /api/batch` with many sub-requests | Auth applied to batch request, not each sub-object |
| Exports/reports | `/api/export?userId=123` | Export endpoint generates file for any user |
| Signed URL/key leak | S3 key with predictable path, signed URL in email/HTML | Direct object storage access; check bucket auth |

---

## 2. Chain map

```text
[1] Map objects & endpoints from your own account; note identifiers and ownership checks
        │
        ▼
[2] Create two test accounts A and B (same and, if available, different tenant/role)
        │
        ├─► [A] Read IDOR: A requesting B's object by ID (path/query/body/GraphQL)
        │        → PII/data exposure; minimal proof (B's marker data)
        ├─► [B] Write IDOR: A updating/deleting/adding to B's object
        │        → change B's email/password/role/owner; add attacker as admin/member
        │        → ATO via email change/reset; privilege escalation
        ├─► [C] Token/reset/invite leak: read B's tokens/reset links/backup codes → ATO
        ├─► [D] GraphQL/BOLA: node()/edges/aliases/batch; field-level auth gaps
        ├─► [E] Tenant boundary: A from org1 accesses org2 (if multi-tenant) → admin/tenant takeover
        ├─► [F] File/media: private attachments/exports/signed URLs → download other users' files
        └─► [G] Stored XSS via write IDOR into victim/admin-viewed objects → [02 XSS chain]
```

---

## 3. Step-by-step

### 3.1 Map from your own account (A)

- Use the app normally with test account A (email A, unique marker data like `A-marker-7f3a`). Capture all API requests (Burp/DevTools).
- List every object ID and every endpoint. Note anything that returns user-specific data, accepts IDs, or has role/admin equivalents.
- Check API docs/Swagger/OpenAPI/JS bundles for hidden endpoints and parameters ([vulns/15-api-graphql.md](../vulns/15-api-graphql.md), [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md)).
- Check GraphQL introspection/schema if available.

### 3.2 Set up test accounts B (and admin/tenant test accounts if possible)

- Account B (same role) with marker data `B-marker-7f3a`; verify B can see its own data.
- If the app has roles/tenants, get a second test account in another role/tenant using legitimate signup/invite features **you are authorized to use**. Do not use real other tenants.
- Keep cookies/tokens separate in Burp (session handling rules) or browser profiles.

### 3.3 Read IDOR / BOLA

For each A-endpoint referencing object IDs, replace A's object ID with B's object ID while **authenticated as A**:

```http
GET /api/v1/documents/<B_DOC_ID> HTTP/1.1
Host: $TARGET
Authorization: Bearer <A_TOKEN>
Cookie: session=<A_SESSION>

→ 200 with B-marker-7f3a content? → BOLA confirmed
```

Try variants:

- Path/query/body: `GET /api/doc?id=<B_ID>`, `POST /api/doc/get {"id":<B_ID>}`, JSON `{"userId": <B_ID>}`.
- HTTP method override headers (`X-HTTP-Method-Override: PUT`), `X-Original-URL`, `X-Rewrite-URL` (only in authorized scope).
- Numeric encodings: `1043-0`, `1043.0`, `1043%00`, `+1043`, `01043`, hex, base64 decode/encode IDs, UUID case changes.
- Nested resources: `/api/orgs/<A_ORG>/projects/<B_PROJECT>` (mix IDs).
- Wildcards/bulk: `/api/users?ids=1,2,3` — only test with accounts you own; avoid enumerating real users.
- Batch endpoints: submit multiple sub-requests in one; check if per-object auth is enforced.
- GraphQL: `node(id: "<B_GID>") { ... on User { email } }`, aliases/batching to test multiple, fragment spreads, nested fields; see [vulns/15-api-graphql.md](../vulns/15-api-graphql.md) for query examples and safe practices.
- Old API versions/mobile endpoints/hidden JSON fields may lack the ownership check the current UI has.

**Minimal proof:** A's request to B's object returns B's marker/field (e.g., B's email/private note) — use the two test accounts' data only. Stop; do not enumerate real IDs.

### 3.4 Write IDOR / action-level authorization

If A can modify B's object, impact jumps from data exposure to ATO/privilege escalation:

- **Update profile fields of B:** `PUT /api/users/<B_ID> {"email":"attacker-test@$ATTACKER"}` or `{"name":"x"}` (start with harmless field like B's display name marker; check if other fields are mass-assignable — see below).
- **Change B's email → password reset takeover (own accounts):** If A can set B's email to an address A controls, A triggers password reset for B → receives token → sets password → logs in as B. (Do this with your own accounts B and attacker mailbox; then revert. Some apps require B to confirm email; check response/flows.)
- **Set role/admin/owner fields:** mass assignment + IDOR: `PATCH /api/users/<A_ID> {"role":"admin"}` (self-escalation) or add A to B's org/team with owner role (`POST /api/teams/<B_TEAM>/members {"user_id": A_ID, "role":"admin"}`). If A is admin in B's team/org → admin takeover of B's tenant (own test tenant).
- **Object ownership transfer:** change document/team/project owner to A; if that grants access to related secrets/exports/payment methods.
- **Nested write:** modify B's invoice/order/bank/payout details? Do not touch real financial resources; in labs only.
- **Invitation/join bypass:** accept invite meant for B's email; join org you shouldn't; duplicate owner.
- **Delete/overwrite:** test only on your own B objects; destructive tests can cause data loss — prefer `PUT` to a benign field or check `DELETE` response without executing on real data.

### 3.5 Token/reset/invite/PII leak chains

Some IDOR reads yield artifacts that directly allow ATO:

- **Password reset tokens / one-time links stored in objects:** `GET /api/support/tickets/<B_ID>` may show email contents with reset links, or `/api/notifications`/`/api/emails` endpoints expose messages. If you read B's reset token (your own test account B), use it to reset B and prove ATO; report access path.
- **MFA backup codes/secret:** `/api/users/<B_ID>/mfa` returns backup codes/secret → bypass MFA (own accounts only).
- **API tokens/keys:** token listing endpoint returns other user's tokens (or `/api/users/<B_ID>/api-keys`); validate read-only on own B account.
- **Session IDs:** endpoint returning session data → replay as B (test with own accounts).
- **Email/phone/user list enumeration:** enables phishing/reset; if mass PII access is possible, report as high severity; prove with a few of your own accounts only, not real user scraping (program-specific; some allow `limit` small proof).

### 3.6 Field-level authorization / BOPLA (over-exposed fields)

Even when the object is yours, responses may include fields not meant for your role:

- Inspect API responses for `role`, `isAdmin`, `internalNotes`, `password_hash`, `mfa_secret`, `api_key`, `owner_id`, `tenant_id`, `private`, `hidden`, other users' emails/phones, admin-only fields.
- On write, try sending fields not in the UI: role/is_verified/plan/credits/owner (`mass assignment` patterns). See [vulns/15-api-graphql.md](../vulns/15-api-graphql.md), [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md).
- Response fields might enable chains: e.g., hidden admin endpoint paths, internal user IDs to target in IDOR, tenant IDs for cross-tenant tests, tokens.
- Don't report mere extra fields without security impact (public identifiers/design choices); report only sensitive/internal/role-bypass data.

### 3.7 Tenant isolation & role boundaries

For multi-tenant apps:

- Use two test tenants you create. Try A (org1 admin) accessing org2's objects using mixed IDs (`/api/orgs/<org2>/...` with A token), switching `X-Tenant-ID`/`org_id` headers/params, or accepting invite into another org (only your test org).
- Roles: regular user accessing admin endpoints (`/api/admin/users`, `/api/admin/export`), role checks based on client-supplied role param/header, forced browsing, GraphQL fields/resolvers lacking role checks.
- Admin-only UI endpoints may be hidden but server checks missing; test with your own non-admin A account.

### 3.8 Files/media/exports

- Private file endpoints: `/api/files/<B_FILE_ID>/download`, `/api/invoices/<B_ID>/pdf`, `/api/exports/<B_JOB_ID>`. If A downloads B's file → verify content marker.
- CDN/object storage: objects named: `s3://bucket/<user_id>/<file>`, public bucket, signed URLs with predictable keys; check ACLs/bucket policy in scope; never download other real users' files. Use own B files.
- Export/import jobs may be queued with IDs and results accessible cross-user; check job status endpoints; also template injection in export formats (CSV formula injection, HTML→PDF SSRF) if relevant.
- Thumbnails/resized variants may have different auth behavior than originals.

### 3.9 GraphQL-specific BOLA

- Use [vulns/15-api-graphql.md](../vulns/15-api-graphql.md) for query structure, introspection, batching/aliases, directives, field-level checks.
- Try global `node(id: ...)` with B's ID; nested resolvers (`user(id){ invoices { ... } }`) might authorize top-level `user` but not nested objects; fragments on different types can expose fields.
- Errors and nullability can leak existence of private objects; use safe queries on own accounts.

---

## 4. Evidence standard and cleanup

- **Proof quality:** raw request from A with A's token accessing B's object (ID replaced), response showing B-only data marker or state change. Show B's own view before/after if write. Include two-account setup notes (both owned by you).
- **Minimal data:** only B's marker fields (e.g., name/email of your test account). Do not include real users' PII, hashes, tokens (redact).
- **Write IDOR proof:** show before/after state on your B account, revert the change, capture cleanup evidence. If email changed → reset flow → login as B → revert email/password. Delete test data where possible.
- **Scope:** clearly state if you stopped at read-only minimal proof vs demonstrated ATO on own accounts; what was not accessed (real users, other tenants, bulk enumeration).
- **Severity:** read access to own/limited objects may be Medium; cross-tenant/PII at scale High; write IDOR enabling ATO/admin escalation Critical. Always tie to demonstrated impact + realistic exploitability (ID predictability, auth requirements, victim interaction).
- **Cleanup:** revert profile/email/role/object changes, delete test accounts/objects if allowed, remove any tokens created, stop before leaving residual access.

---

## 5. Obstacles and bypasses

| Obstacle | Notes / options |
|---|---|
| UUIDv4 random IDs not enumerable | Look for ID leaks: emails, notifications, exports, HTML/JS, GraphQL global IDs, URLs shared between users, invite links, logs, `Location` headers, `node(id:)`; use leaked IDs of your own B objects (shared doc links) to test authorization; random IDs don't replace authorization |
| Object check uses current user from session correctly | Try nested/related objects (`GET /api/users/{A_ID}/orders/{B_ORDER_ID}`), method/path bypass, alternate API versions/endpoints (mobile, legacy, GraphQL), batch endpoints, export endpoints, WebSocket/event streams |
| Per-object checks on GET but not on PATCH/PUT/DELETE | Test all methods; write IDOR often missed; method override headers, `_method=PUT`, JSON body IDs |
| Tenant from JWT claim only | Try changing org/tenant headers/params; find endpoints trusting request body `org_id`/`tenant_id`; force-bind to another org (your test org2) |
| Role checks in UI only | Call admin API endpoints directly with non-admin token ([checklists/api.md](../checklists/api.md)); check GraphQL admin mutations |
| Rate limits prevent enumeration | Limited proof with two own accounts; do not bypass to scrape real data; if program allows, use small N + report feasibility |
| WAF blocks suspicious IDs/params | Encoding, parameter pollution, JSON vs form, path normalization; only if it doesn't harm scope; see [bypass/00](../bypass/00-waf-filter-bypass.md) |
| Signed URLs/cookies bound | Check leaked URL query params, expiration, signature scope; direct object storage misconfig (scope only) |
| GraphQL field auth per resolver | Test nested resolvers/edges/nodes; use aliases/fragments; introspection; check batching; careful not to DoS |

---

## 6. Remediation

### Authorization architecture

1. **Enforce object-level authorization on every request, server-side, at the data access layer:** derive the scope from the authenticated principal (user ID, org/tenant, roles, relationships) and filter queries accordingly (`WHERE id = ? AND owner_id = ?`, `WHERE org_id IN (user's orgs)`), not just a check after fetch; deny by default. Centralize policy (authorization library/middleware, OPA/Cedar/OpenFGA/SpiceDB, framework policies) and test it.
2. **Never trust client-supplied ownership/role/tenant fields** (`user_id`, `org_id`, `role`, `isAdmin`, `plan`, `owner`, `parent_id`) for authorization or mass assignment. Use allowlists (DTOs) for writable fields; set ownership server-side from session.
3. **Check all methods and paths:** apply the same policy to GET/POST/PUT/PATCH/DELETE, nested routes (validate parent-child relationship!), batch/bulk endpoints (each item), exports/downloads, GraphQL resolvers, WebSockets, mobile/legacy API versions, signed URLs (tie to user/scope/expiry). Deprecate old API versions that miss checks.
4. **Avoid enumerable IDs where feasible** (UUIDv4/random opaque IDs) — but treat as defense-in-depth, not authorization. Prefer server-side opaque keys mapped to objects with ownership scope.
5. **Field-level authorization:** response DTOs exclude internal/sensitive fields for each role/context; intentional decisions for public fields. On GraphQL, field-level middleware/auth + query complexity limits.
6. **Admin/tenant isolation:** separate admin authorization checks at every admin endpoint; verify tenant scoping in all queries; `tenant_id` from session/claims validated against membership; deny cross-tenant object access with 404 (not 403 with existence leaks) consistently.

### Detection and defense in depth

- **Automated tests:** authorization matrix tests (accounts A/B/tenant1/tenant2, roles) for each endpoint; negative tests required in CI. Track endpoint auth coverage; tools: OWASP ZAP Authorize/Access Control scanner, Burp Autorize/Authz plugins (run in labs/authorized scopes with own accounts).
- **Audit logs/monitoring:** log access denied/cross-tenant attempts, abnormal object ID enumeration patterns, admin endpoint access; alert on spikes.
- **Rate limiting** on enumeration-prone endpoints; don't replace authorization with rate limits.
- **Error handling:** return 404 for unauthorized object access (avoid existence oracle); consistent responses; avoid leaking IDs in emails/URLs/logs unnecessarily.
- **Secrets/PII minimization:** don't store reset tokens in readable objects; redact PII in logs; encrypt sensitive fields; scope signed URLs tightly (short TTL, bound to user/session); limit exports.
- **Product design:** share links with unguessable tokens + access controls; permission models documented and reviewed for each feature; privacy-by-design for PII.

---

## 7. Checklist

- [ ] Mapped object types, IDs, endpoints, roles, tenants from own account; reviewed API docs/JS/GraphQL schema
- [ ] Created two test accounts A/B (and second tenant/role where relevant) with marker data; kept sessions separate
- [ ] Tested read BOLA per object type (path, query, body, nested, batch, GraphQL, legacy/mobile/alternative endpoints)
- [ ] Tested write/action IDOR (benign field updates, role/owner/membership changes, email change → reset ATO) on own accounts only
- [ ] Tested token/reset/MFA/API key leak endpoints and validated impact only on own accounts
- [ ] Tested field-level auth / mass assignment / response over-exposure for role escalation and secrets
- [ ] Tested tenant/role boundaries with own test tenants/roles; admin endpoints with non-admin token
- [ ] Tested file/media/export access controls; didn't download real users' files; checked signed URL/object storage scope
- [ ] Did not enumerate/scrape real users' PII; minimal proof only; stopped if real data encountered and reported
- [ ] Cleanup: reverted state changes, deleted test data/tokens, documented two-account reproduction
- [ ] Report includes A→B raw requests/responses, ID predictability analysis, validated chain steps vs potential, impact, and authorization-layer fix

---

## 8. References

- [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md), [vulns/15-api-graphql.md](../vulns/15-api-graphql.md), [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md)
- [checklists/api.md](../checklists/api.md), [checklists/auth.md](../checklists/auth.md)
- [chains/02-xss-to-account-takeover.md](02-xss-to-account-takeover.md), [chains/08-auth-bypass-to-admin.md](08-auth-bypass-to-admin.md)
- OWASP API Security Top 10 (API1:2023 BOLA, API3 BOPLA, API5 BFLA), OWASP Authorization Cheat Sheet, Access Control Cheat Sheet, WSTG-ATHZ; CWE-639 (authorization bypass via user-controlled key), CWE-284/285/862/915.
- PortSwigger Web Security Academy — IDOR/access control labs, API testing labs, GraphQL labs; Burp **Autorize**/**Authz** extensions; OWASP ZAP Access Control Testing automation.
- Bug bounty write-ups on IDOR → ATO (email change, reset token leak, GraphQL node), tenant isolation; OWASP Juice Shop access-control challenges.

**Next chain:** [08 Auth bypass → admin](08-auth-bypass-to-admin.md) · [00 Chain engineering](00-chain-engineering.md) · [Checklist: API](../checklists/api.md)
