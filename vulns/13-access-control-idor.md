# 13 — Access Control, IDOR, and BOLA

> **Level:** Zero → Research · **Impact:** Cross-user data theft → cross-tenant breach → privilege escalation → admin takeover · **CWE-639 / CWE-284 / CWE-862 / CWE-863 / CWE-915** · **OWASP A01:2021 · API1/API3/API5:2023**

---

## TL;DR

Authentication proves **who** the caller is; authorization decides **whether this principal may perform this action on this object, in this context, right now**. Broken access control is OWASP A01:2021 and BOLA (API1:2023) is the #1 API risk. It appears whenever the server accepts a client-supplied reference (numeric ID, UUID, slug, filename, GraphQL global ID) or a client-supplied claim (`role`, `org_id`, `is_admin`, `X-User-Id`) without binding it to the verified session and evaluating an explicit policy on `(principal, action, object)`. **A UUID is an identifier, not an authorization check. A hidden admin button is not an authorization check.** The proof is always paired requests from two accounts you control: same session, different object; or same object, different role.

---

## 1. First principles

### 1.1 The broken trust boundary

The browser is an untrusted rendering engine. Everything it sends — path segments, query strings, JSON bodies, headers, cookies, JWT payloads — is attacker-controlled. The server-side authorization decision must therefore be derived from **two verified inputs**:

1. **Principal** — extracted from a validated session cookie or signature-verified token (never from a header the client can set).
2. **Object** — loaded from the database by the supplied reference, then checked against a policy that binds it to that principal.

Broken access control is the gap between those two inputs. The classic handler:

```python
@app.get("/api/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    return db.query("SELECT * FROM invoices WHERE id = ?", invoice_id)   # authenticated, not authorized
```

The developer replaced `WHERE id = ? AND user_id = session.user_id` with "the client sent the ID, so the client must own it". Authentication ran (the session is valid); authorization did not. Swap the ID and the server returns someone else's invoice.

The inverse bug is equally common: the server trusts the client for the **principal** or its **attributes** — `X-User-Id` headers, `role` in the request body, an unverified JWT payload, or a cookie like `org_id=...` that is read and used for scoping. The trust boundary is crossed before any policy check happens, and the policy check, if it exists, evaluates attacker-chosen facts.

**Authorization invariant:** every object read or write must be filtered by the authenticated principal's ownership/tenant scope **at the query or policy layer**, and every function must be reachable only by principals holding the required permission — regardless of which URL, method, version, or content type the client used.

### 1.2 Taxonomy

| Term | Question it answers | Example |
|---|---|---|
| **Horizontal privilege escalation** | Can principal A act on principal B's object at the same privilege level? | `GET /api/invoices/1042` with A's session returns B's invoice |
| **Vertical privilege escalation** | Can a low-privilege principal perform a high-privilege action? | Regular user calls `DELETE /api/admin/users/7` |
| **IDOR** (Insecure Direct Object Reference) | Does the app expose an internal reference and fail to check authorization on it? | `/documents?file=report-2026-q1.pdf` → change filename |
| **BOLA** (API1:2023, Broken Object Level Authorization) | Does the API authorize the *object* named in the request? | `GET /api/v1/users/501/orders` with another user's token |
| **BFLA** (API5:2023, Broken Function Level Authorization) | Does the API authorize the *action/endpoint* for this role? | Non-admin reaches `/api/admin/export` or `DELETE /users/{id}` |
| **BOPLA** (API3:2023, Broken Object Property Level Authorization) | Does the API expose or accept *fields* it should not? | Response leaks `password_hash`; body accepts `is_admin` or `role` |
| **Mass assignment** (CWE-915) | Does request→model binding let the client set privileged attributes? | `PATCH /me {"role":"admin"}` |
| **Missing authorization** (CWE-862) | Is the check absent entirely? | `/internal/reports` has no auth middleware |
| **Incorrect authorization** (CWE-863) | Is the check present but wrong? | Checks `user.role == "admin"` for one method, forgets the others |
| **Tenant isolation failure** | Can data cross organization/workspace boundaries? | Changing `org_id` in URL or body; `Host`-based tenant routing |
| **Context-dependent authorization** | Does permission depend on relationship, state, time, or delegation? | Shared links, draft vs published, support impersonation, trial expiry, admin-of-another-org |
| **Workflow/state authorization** | Are only some steps of a multi-step flow guarded? | Skipping MFA or approval step; posting directly to step 3 |

### 1.3 Root causes

1. **Client-trusted identifiers** — the handler loads `WHERE id = ?` and never applies `AND owner_id = ?` / `AND tenant_id = ?`. The client is assumed to only send its own IDs.
2. **UI-only checks** — the frontend hides routes/buttons for non-admins; the API route performs no role check. SPA bundles, mobile apps, and API clients show the truth.
3. **Inconsistent ownership checks** — listing endpoints scope by user, but `GET /{id}`, `PATCH`, `DELETE`, `search`, `export`, bulk actions, or the "latest" shorthand (`/invoices/latest`) miss it. One handler without the predicate is enough.
4. **Middleware gaps** — route-prefix matching (`/api/admin`), allowlists, or path-based proxies miss sibling paths, trailing slashes, case variants, alternate versions, or non-HTTP surfaces (GraphQL, WebSocket, gRPC-web, queue handlers).
5. **Client-supplied identity/claims** — `X-User-Id`, `X-Role`, `X-Org-Id`, `?as_user=`, `role` in body, or unsigned/symmetric-only JWTs. Gateways are supposed to strip these headers; direct-to-origin or a misconfigured proxy breaks that assumption (see [14 — Authentication, Sessions, JWT, OAuth, and SAML](14-auth-session-jwt-oauth-saml.md)).
6. **Tenant scoping by convention** — every query is supposed to remember `tenant_id = ?`; there is no row-level security or repository-level enforcement. One forgotten `where` leaks across tenants.
7. **Mass assignment / autobinding** — `User.update(req.body)`, `Object.assign(user, req.body)`, Rails `permit!`, Django `ModelForm` with `exclude = []`, Jackson binding onto entities. Client chooses `role`, `plan`, `org_id`, `owner_id`, `permissions`.
8. **Implicit sharing and delegation** — public links, invite codes, support impersonation, "admin of org A is admin of org B through a shared project", inherited folder permissions, time-boxed access that is never re-checked.
9. **Generated artifacts** — PDFs, CSV exports, invoice downloads, report snapshots stored under guessable URLs and served without authorization; cached authenticated responses at the CDN.
10. **Workflow/state flaws** — step 1 is validated, step 3 trusts the state set by step 2; price/quantity/status accepted from the client at checkout; approval status settable via `PATCH`.

### 1.4 Variants map

| Variant | Reference travels in | Typical failure |
|---|---|---|
| Path IDOR | `/users/1042/invoices/88` | ID loaded without owner/tenant predicate; route param swapped |
| Query-param IDOR | `?user_id=1042`, `?org=acme`, `?account=88` | Filter param trusted for scoping; authorization uses session only for "is logged in" |
| Body IDOR | `{"invoice_id": 88}` on create/update | Foreign key chosen by client; nested create attaches to another user's parent |
| Header/cookie authz | `X-Org-Id`, `X-User-Id`, `org_id` cookie | Scoping/identity read from client-controlled value |
| Mass assignment | Any JSON/form body bound to a model | `role`, `is_admin`, `org_id`, `plan`, `owner_id`, `email_verified` writable |
| BFLA | Admin route, admin HTTP method, admin GraphQL mutation | Role check missing on one method, version, or alternate path |
| GraphQL BOLA | `node(id:)`, `nodes(ids:)`, nested resolvers | Global ID decoded and loaded without ownership check |
| Tenant isolation | `org_id`, subdomain, `tenant` slug, JWT claim vs URL | First path segment checked, nested object not; slug trusted from `Host` |
| Export/PDF IDOR | `/invoices/{id}/pdf`, `/exports/{job}.csv` | Async artifact public/predictable; inline ID param not scoped |
| Workflow authz | Step endpoints, status fields | Later steps skip earlier checks; client sets state or price |
| Impersonation/support | `X-Act-As`, `?impersonate=`, `POST /support/impersonate` | Feature reachable by non-staff or with arbitrary user ID |

---

## 2. Where it lives

| Surface | What to look for | High-value targets |
|---|---|---|
| REST resources | `/api/v1/<resource>/{id}` and nested paths | `users`, `invoices`, `orders`, `documents`, `messages`, `files`, `payments` |
| List/search/filter endpoints | `?user_id=`, `?org_id=`, `?tenant=`, `?filter[...]`, sort/include/expand | Bulk data behind a scoping param |
| Mutating endpoints | `PATCH`, `PUT`, `DELETE`, bulk actions (`/bulk`, `ids[]=`) | Write BOLA, mass assignment |
| Auth/account endpoints | `/me`, `/profile`, `/settings`, `/members`, `/invites` | Role, email, org, owner fields |
| Admin/staff panels | `/admin`, `/internal`, `/staff`, `/support`, `/backoffice` | BFLA, hidden routes, impersonation |
| Exports and artifacts | PDF invoices, CSV/XLSX exports, report jobs, attachments | Predictable artifact URLs, missing authz |
| API versions and alt hosts | `/v1` vs `/v2` vs `/v3-beta`, `/internal`, `/mobile`, `api.`, `legacy.` | Old version missing the ownership fix |
| GraphQL | Single endpoint, `node(id:)`, mutations, subscriptions | Per-resolver BOLA, property exposure |
| Mobile/partner APIs | Separate paths, header-based versioning, API keys | Looser checks, extra fields, no rate limits |
| Front-end bundles | JS/TS chunks, source maps, mobile strings | Hidden admin routes, internal IDs, feature flags |
| Support/impersonation | "View as user", `X-Act-As`, share links | Arbitrary-account access, audit gaps |
| Webhooks/integrations | Outbound payloads with IDs, callback URLs | Leaked IDs, cross-tenant events |
| Caches/CDNs | Authenticated responses cached under static-looking paths | Cache deception (see [17](17-cache-poisoning-deception.md)) |

---

## 3. Detection ladder

### Level 0 — Recognize the signs

- Object references in URLs, bodies, and headers: sequential integers, UUIDs, slugs, base64 blobs, hashes, prefixed IDs (`usr_`, `inv_`, `org_`).
- Identity/scoping parameters outside the session: `user_id`, `owner_id`, `org_id`, `tenant_id`, `account_id`, `project_id`, `as_user`, `impersonate`.
- Role/plan/privilege fields visible in JSON responses or hidden form inputs (`role`, `is_admin`, `plan`, `permissions`, `status`, `verified`).
- Response JSON contains more fields than the UI renders (hash, internal notes, cost, other owners).
- Admin routes in JS bundles (`/admin/users`, `/internal/export`) or "role-gated" menu items.
- 403 vs 404 inconsistency between nonexistent and existing-but-foreign IDs.
- `OPTIONS` responses advertising methods the UI never calls.

### Level 1 — Map principals, objects, and routes

If authorized, create **two accounts you own in different tenants/orgs plus one admin** (or use provided test accounts). Never use real users as the second principal. Record them in a worksheet from [templates/research-notes.md](../templates/research-notes.md).

```text
principal      role      tenant/org    session artifact
user_a         member    org_a         cookies_a.txt
user_b         member    org_b         cookies_b.txt
admin_a        admin     org_a         cookies_admin.txt
anonymous      —         —             none
```

Enumerate the surface before testing individual objects: crawl authenticated areas, replay Burp history into `ffuf`/`kiterunner`, grep JS bundles for route strings, and collect every `(method, path, params, body fields)` tuple. Bundle paths for Next.js/React SPAs: `/app.js`, `/main.*.js`, `/_next/static/chunks/*.js`, `*.map`.

### Level 2 — Build the authorization matrix

For each route, every cell is one request. Expected vs observed; any "allowed" where expected "denied" is a finding.

| # | Principal | Request | Expected | Broken means |
|---|---|---|---|---|
| 1 | user_a | `GET /api/v1/invoices/1041` (own) | 200 | baseline |
| 2 | user_a | `GET /api/v1/invoices/1042` (user_b's) | 403/404 | **BOLA** if 200 with user_b's data |
| 3 | user_a | `GET /api/v1/invoices/999999999` | 404 | 403 here + 200 on #2 = existence oracle |
| 4 | anonymous | `GET /api/v1/invoices/1041` | 401 | missing authentication |
| 5 | user_a | `GET /api/v1/admin/users` | 403 | **BFLA** if 200 |
| 6 | user_a | `PATCH /api/v1/users/me {"role":"admin"}` | field rejected | **mass assignment** if role changes |
| 7 | admin_a | `GET /api/v1/invoices/2001` (org_b's) | 403/404 | **tenant isolation failure** |
| 8 | user_a | `DELETE /api/v1/invoices/1042` | 403/404 | write BOLA (do not test on real data; use your own user_b) |
| 9 | user_a | `GET /api/v1/invoices/1042` via `/api/v2/...` or `api.` | same as #2 | version drift |
| 10 | user_a | `POST /api/graphql` `node(id: <user_b gid>)` | 403/null | GraphQL BOLA |

Build this as a table per resource family; automate the comparison with the scripts in §10 rather than clicking.

### Level 3 — Find and substitute object references

**ID discovery cheatsheet**

| ID type | Example | Discovery / predictability |
|---|---|---|
| Auto-increment integer | `1042` | Enumerate ±1; use IDs from your own test accounts |
| UUID v4 | `550e8400-e29b-41d4-a716-446655440000` | Not enumerable; find leaks in JS, API responses, email links, PDFs, exports |
| UUID v1/v6/v7 | `...-1ed...`, `0190...` | Time-ordered; v1 embeds timestamp + node (MAC-derived). Not cryptographically random |
| MongoDB ObjectId | `507f1f77bcf86cd799439011` | First 4 bytes = timestamp, then random, then counter; same-second IDs cluster |
| ULID / Snowflake | `01ARZ3NDEKTSV4RRFFQ69G5FAV` | Time-prefixed/ordered; leaks creation time and worker bits |
| Hashids / short IDs | `aB3xK9`, `xY7pQ2` | Reversible/brute-forceable if salt leaks or alphabet is small |
| Derived hash | `md5(1042)`, `sha1(email)`, base64 | Single-encode of a known value; test offline against candidates |
| Slug / username | `acme-corp`, `jane.doe` | Enumerate via search, public profiles, company directory |
| GraphQL global ID | `WyJ1c2VyIiwxXQ==` | Base64 of `["user",1]`, `gid://app/User/1`, `User:1` |
| Prefixed internal ID | `usr_8f3a...`, `inv_1042` | Prefix leaks type; suffix may be sequential |
| Encrypted/signed token | JWT, Fernet, Laravel `eyJ...` | Decode; look for `uid`, `org`, `sub`; test key confusion (see [14](14-auth-session-jwt-oauth-saml.md)) |

**Where to harvest IDs** (all in scope, all legitimate): `GET /api/me` / `/api/session` (often returns `org_id`, `tenant_id`, `team[]`), member/team lists, invitation emails, invoice and receipt PDFs, notification payloads, webhook deliveries, `Location` headers, sitemap and RSS, JS bundles and source maps, error messages containing object URLs, `Referer` headers sent to third-party assets, public support forums, and the object IDs returned for your own created resources.

**Substitution passes**

1. **Same session, foreign ID** — replace path/query/body ID with user_b's ID; keep user_a's cookie/token.
2. **Token swap** — same request/ID with user_b's token (baseline for BFLA and response filtering).
3. **No token** — remove `Authorization`/cookie entirely; try `Authorization: Bearer null`, an expired token, an empty cookie, and an anonymous session.
4. **Reference location swap** — ID in path → query → JSON body → form field → header → cookie. Handlers read different sources; one may skip checks.
5. **Nested/related objects** — `/orgs/org_a/projects/1042` where `1042` belongs to org_b; `/users/me/orders/1042`; `/invoices/1041/attachments/1042`.
6. **Method swap** — GET denied, try `HEAD`, `OPTIONS`, `PATCH`, `PUT`, `POST` with `_method=DELETE`, or the bulk variant.
7. **Route variants** — trailing slash, case, `/api/v2`, `/api/internal`, mobile host; see §6.
8. **Property swap** — add/change fields the UI never sends (`role`, `org_id`, `owner_id`, `status`, `plan`, `is_admin`, `permissions`, `verified`).

**Confirm twice, independently** (from [docs/00-reading-guide.md](../docs/00-reading-guide.md)): show the foreign object's distinguishing content (an email/name you created for user_b) and reproduce with a second request shape (e.g., path ID and body ID, or `GET` and `PATCH`). A 200 with an empty list is not proof; a 200 containing user_b's uniquely named test record is.

### Level 4 — Characterize the edges

- **UUID/GUID myths** — see §3.1; find the leak path and test read/write/delete on the leaked object.
- **Path normalization** — does `/admin`, `/admin/`, `/ADMIN`, `/admin/..;/`, `/%61dmin` behave differently? §6.1.
- **Header overrides** — `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-User-Id`, `X-Role`; §6.2.
- **Method overrides** — `X-HTTP-Method-Override`, `_method`; §6.3.
- **Unauthenticated siblings** — `/health`, `/metrics`, `/actuator`, `/debug`, `/internal`, `/v1` without middleware; §6.4.
- **GraphQL** — `node(id:)`, unscoped nested fields, mutation inputs; §6.5 and [15](15-api-graphql.md).
- **Artifacts/caches** — export URLs, PDF generation, CDN caching of authenticated data; §6.6 and [17](17-cache-poisoning-deception.md).
- **Version/host drift** — older API accepts the same token with weaker checks; test each version separately.
- **Workflow order** — call the final step directly with a fresh session and a forged state/status field.
- **Second-order** — object IDs and data embedded in emails/PDFs that arrive at a different recipient.

### 3.1 UUID/GUID myths

- **"UUIDs are unguessable, so authorization is unnecessary."** False. Unguessability only raises the cost of *discovering* the reference. One leaked UUID (JS bundle, API response for a related object, email link, PDF metadata, support ticket, shared link) gives full access if no ownership check exists. UUIDs are defense in depth against enumeration, never a substitute for authorization.
- **"v4 is random, therefore all UUIDs are random."** v1 embeds a 60-bit timestamp, clock sequence, and node identifier (often MAC-derived); v6 reorders v1 for sorting; v7 starts with a Unix timestamp. Time-ordered variants leak creation time and narrow the search space. v4 is random but frequently generated client-side or exposed by the API itself.
- **"I can't enumerate it, so there's no bug."** Report the access-control flaw with the leaked ID as evidence; do not spend time brute-forcing v4. Spend it finding the leak: `grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'` across saved JS, JSON, and HTML.
- **"The ID is hashed/encrypted."** Test whether it is `md5(id)`, `sha1(email)`, base64, or an ECB-encrypted block; create two accounts and compare how IDs differ for consecutive objects.

---

## 4. Exploitation ladder

Escalate one tier at a time. Each tier states the **impact class** you are proving; stop when the report has enough evidence for the bug's severity, and never test writes/deletes against real users' objects.

| Tier | Impact class | Proof | Authorization needed |
|---|---|---|---|
| 1 | Read, own test accounts | Own object → own second account's object | Standard authorized testing |
| 2 | Horizontal/cross-tenant read | Other user's or other tenant's data, minimum records | Explicit authorization for data access; redact |
| 3 | Write/delete/state change | Modify your second test account's object, then confirm as that account | Explicit authorization for state changes |
| 4 | Vertical escalation / takeover | Role or org change on your own account; admin function on test data | Explicit authorization; stop at admin panel login |

### 4.1 Tier 1 — Minimal safe proof (read-only)

```http
# Baseline: user_a reads own invoice
GET /api/v1/invoices/1041 HTTP/1.1
Host: $HOST
Authorization: Bearer $TOKEN

# Negative control: nonexistent ID
GET /api/v1/invoices/999999999 HTTP/1.1
Host: $HOST
Authorization: Bearer $TOKEN
# → 404

# Positive probe: same session, user_b's invoice ID
GET /api/v1/invoices/1042 HTTP/1.1
Host: $HOST
Authorization: Bearer $TOKEN
# → 200 {"id":1042,"owner":"user_b@example.test","amount":"..."}  = BOLA confirmed
```

```bash
curl -s -H "Authorization: Bearer $TOKEN" "https://$TARGET/api/v1/invoices/1041" | jq '{id,owner,amount}'
curl -s -H "Authorization: Bearer $TOKEN" "https://$TARGET/api/v1/invoices/1042" | jq '{id,owner,amount}'
```

Report it as: *"Broken object-level authorization on `GET /api/v1/invoices/{id}`: authenticated user A can read user B's invoice by changing the path ID; confirmed with user B's test account and reproduced on two IDs."* One foreign record that you created is enough; do not page through other users' data.

### 4.2 Tier 2 — Horizontal and cross-tenant reads

Once one object leaks, map the *scope* of the read primitive without mass-collecting data:

- **Neighboring resources** — does `/users/1042` leak, or only `/invoices/1042`? Test each resource family in the matrix.
- **List/search/bulk reads** — `?user_id=`, `?org_id=`, `ids=`, `include=`, `expand=`, `fields=`, CSV export. A list endpoint returning other users' rows is the same bug at scale.
- **Nested objects** — `GET /api/orgs/org_a/projects/1042` where 1042 belongs to org_b; `GET /api/users/1042/invoices/1041`; `GET /api/invoices/1041/attachments/1042`.
- **Cross-tenant checks** — login as tenant B's user and request tenant A's IDs (and vice versa). Check both path and body scoping parameters; look at what happens when `org_id` in the body differs from the session's org.
- **Sensitive content** — profile/settings (email, phone, address, tax ID), API keys and integration secrets, billing/payment data, private files, messages, audit logs. Access **one** record, save a redacted snippet (e.g., `"email":"u***@example.test"` with a length/hash), and stop.

### 4.3 Tier 3 — Write, delete, and state changes

Create a throwaway object as user_b (draft invoice, test document, saved search). Then attack it as user_a:

| Vector | Example | Confirm as user_b |
|---|---|---|
| Field update | `PATCH /api/v1/invoices/1042 {"note":"idor-test"}` | `GET` shows note |
| Full replace | `PUT /api/v1/documents/1042 {"title":"x","body":"x"}` | Content replaced |
| Delete | `DELETE /api/v1/drafts/1042` | `GET` returns 404 |
| Child create | `POST /api/v1/invoices/1042/comments {"text":"x"}` | Comment appears on B's invoice |
| Bulk | `POST /api/v1/bulk {"action":"delete","ids":[1042]}` | Object gone for B |
| Status/state | `PATCH /api/v1/orders/1042 {"status":"shipped"}` | B's order state changed |
| Ownership transfer | `PATCH /api/v1/invoices/1042 {"owner_id":<user_a>}` | B loses access, A gains it |

More dangerous write primitives, only to be verified on your own second account:

- Changing user_b's **email or phone** → enables password reset / MFA reset to an address you control only if you control it; do not touch real accounts. Report as chain risk (see §8).
- Writing into a field rendered to an admin → stored XSS chain ([chains/02-xss-to-account-takeover.md](../chains/02-xss-to-account-takeover.md)).
- Creating an **API key**, **webhook**, **invite**, or **integration** inside user_b's/org_b's workspace.

### 4.4 Tier 4 — Vertical escalation and mass assignment

Send privileged fields that exist in the model but not in the UI. Try **one field per request** so you know which one is writable; compare `GET /me`, re-login to refresh token claims, then call an admin-only route.

```json
{
  "name": "Test User",
  "role": "admin",
  "is_admin": true,
  "isAdmin": true,
  "admin": true,
  "superuser": true,
  "roles": ["admin"],
  "permissions": ["users:read", "users:write", "billing:manage"],
  "plan": "enterprise",
  "tier": "premium",
  "credits": 1000000,
  "balance": 1000000,
  "org_id": "org_b",
  "tenant_id": "org_b",
  "company_id": "org_b",
  "owner_id": "1041",
  "user_id": "1041",
  "created_by": "1041",
  "email_verified": true,
  "verified": true,
  "status": "active",
  "approved": true,
  "price": 0,
  "discount": 100
}
```

| Field family | Effect if writable | Why it matters |
|---|---|---|
| `role`, `is_admin`, `roles[]`, `permissions` | BFLA via identity change | Admin routes, exports, user management |
| `org_id`, `tenant_id`, `company_id` | Move self into another tenant | Cross-tenant data, invites, billing |
| `owner_id`, `user_id`, `created_by` | Reassign objects or create objects owned by others | Takeover of resources, planting data |
| `plan`, `tier`, `credits`, `balance` | Billing/entitlement bypass | Financial impact, feature gating |
| `email_verified`, `status`, `approved`, `active` | Skip verification/moderation/approval | Onboarding, KYC, payouts |
| `email`, `phone` | Change identity fields without verification (where endpoint skips re-auth) | Account takeover chain |
| `price`, `amount`, `discount` | Client-set pricing | Business-logic abuse (see [20](20-race-conditions.md) for timing variants) |

Wire-format variants: nested object (`{"user":{"role":"admin"}}`), Rails/PHP form (`user[role]=admin`), array (`roles[]=admin`), JSON Patch (`[{"op":"replace","path":"/role","value":"admin"}]`), and HTTP headers (`X-Role: admin`, `X-User-Id: 1041`, `X-Org-Id: org_b`). See §5.2 for the full catalogue.

### 4.5 GraphQL `node(id:)` and nested-object escalation

Global IDs are encodings, not secrets. Decode the ID from your own account and re-encode user_b's:

```graphql
# gid = base64('["user",1042]') or base64('gid://app/User/1042') or 'User:1042'
query {
  node(id: "Z2lkOi8vYXBwL1VzZXIvMTA0Mg==") {
    id
    ... on User { email role orgId }
  }
}
```

Also test: `nodes(ids: ["...","..."])`, top-level `user(id: 1042) { email invoices { id amount } }`, nested resolvers (`viewer { org { invoices { id } } }` may ignore the viewer's own scope), and mutations taking `id` + `input` (`updateUser(id: 1042, input: {role: "admin"})` — BOPLA + BFLA). See [15 — API and GraphQL Exploitation](15-api-graphql.md).

### 4.6 Workflow, state-machine, and business-logic authorization

Multi-step flows often authorize step 1 and trust everything after it:

- **Step skipping** — call `POST /api/onboarding/step3` or `POST /api/checkout/pay` directly with a fresh session; the server may only check "has a cart/state object", not that earlier steps ran.
- **Client-set state** — `PATCH /api/expenses/55 {"status":"approved"}` as an employee; `{"mfa_verified":true}`; `{"kyc_status":"verified"}`; `{"approval_required":false}`.
- **Price/quantity/limits** — negative quantity, `total` in body, coupon owned by another tenant, seat count above plan.
- **Cross-tenant workflow** — inviting your own email into org_b, accepting an invite meant for another email by changing `email` in the accept request, changing `org_id` on the accept endpoint.
- **Replay** — re-submit a used "complete step" request; see [20 — Race Conditions and TOCTOU](20-race-conditions.md) for single-packet race checks on one-time steps.

### 4.7 Exports, PDFs, invoices, and stored artifacts

Artifacts leave the request/response cycle and often lose the authz check:

- **Inline generators** — `GET /api/invoices/1042/pdf`, `GET /api/reports/export?user_id=1042`, `POST /api/export {"ids":[1042]}`.
- **Async jobs** — response returns `job_id` or URL; the download endpoint `/exports/{job_id}.csv` or `/files/{uuid}` may be unauthenticated, guessable, or shared across tenants.
- **Download-by-filename** — `GET /files/download?name=../../...` merges into path traversal ([08](08-lfi-rfi-traversal.md)); check whether the download handler authorizes the file record, not just the path.
- **Preview endpoints** — `/preview?url=...` or HTML→PDF conversion can be SSRF ([06](06-ssrf.md)) or XSS-in-PDF; note as separate findings.

Proof: create a test export for user_b containing a unique marker string; fetch it as user_a (or anonymously) and show the marker.

### 4.8 API version drift and alternate surfaces

Fixes land in `/v2`; `/v1`, mobile builds, and internal routes keep the vulnerable handler. Replay every confirmed request against:

- Version segments: `/v1/`, `/v2/`, `/v3/`, `/beta/`, `/internal/`, `/legacy/`, `/mobile/`, `/api/2023-06-01/` (date-based), header `X-API-Version: 1`, query `?version=1`, `Accept: application/vnd.app.v1+json`.
- Hosts in scope: `api.`, `internal.`, `admin.`, `legacy.`, `m.`, regional hosts.
- Content types: JSON vs form vs XML (same handler, different binder; mass assignment may be blocked only in one).
- Mobile app binaries: `apktool d app.apk`, `jadx`, `strings` for `/api/` paths and version headers; mobile backends frequently retain old behavior.

### 4.9 Impersonation and support features

"View as user" and support tooling concentrate access-control risk:

```http
POST /api/support/impersonate HTTP/1.1
Host: $HOST
Authorization: Bearer $TOKEN
Content-Type: application/json

{"user_id": 1042}
```

- Headers/params: `X-Act-As: 1042`, `X-Impersonate-User: 1042`, `X-On-Behalf-Of`, `?impersonate=1042`, `?as_user=1042`, cookie `actor_id`/`user_id` pairs.
- Regular user calling the staff-only impersonation endpoint = BFLA. Tokens minted with an `act` (actor) claim must still restrict the actor to staff and scope; test whether the impersonated token can reach staff-only routes.
- If impersonation exists, review audit logging and whether sessions created this way are distinguishable.

---

## 5. Contexts and payloads

### 5.1 Where object references travel

| Location | Example | Notes |
|---|---|---|
| Path segment | `/api/v1/users/1042/settings` | Swap with your second account's ID |
| Query parameter | `?invoice_id=1042&org_id=org_b` | Scoping params are the highest-yield test |
| JSON body | `{"document_id": "doc_8f3a"}` | Foreign keys chosen on create/update |
| Nested JSON | `{"invoice":{"id":1042},"note":"x"}` | Nested writes bind parent/child independently |
| Form field | `user_id=1042&role=admin` | PHP/Rails/Java binder quirks; duplicates |
| Header | `X-User-Id: 1041`, `X-Org-Id: org_b`, `X-Role: admin` | Should be stripped by gateway; test with and without |
| Cookie | `org_id=org_b`, `tenant=acme`, `impersonate=1042` | Signed vs plain cookie; compare two tenants |
| Filename/URL | `/files/report-1042.pdf`, `/s/abc123` share token | Predictable names, shared-link tokens |
| GraphQL argument | `node(id:)`, `user(id:)`, mutation `input` | Global ID base64; per-resolver authorization |
| Token claim | JWT `sub`, `org`, `role`, `tenant_id` | Only after signature bypass/cracking ([14](14-auth-session-jwt-oauth-saml.md)) |

### 5.2 Mass-assignment payload catalogue

```json
// JSON body — one field per request when probing; combined here for reference
{"role":"admin"}
{"is_admin":true}
{"roles":["user","admin"]}
{"permissions":{"*":["read","write","delete"]}}
{"org_id":"org_b"}
{"owner_id":1041}
{"email_verified":true,"status":"active"}
{"profile":{"role":"admin","plan":"enterprise"}}
{"settings":{"is_admin":true}}
{"__proto__":{"isAdmin":true}}          // JS stacks; see 19-prototype-pollution-client-side.md
```

```http
# Form-encoded (Rails / PHP / Spring binding)
PATCH /api/v1/users/me HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=Test&user[role]=admin&user[org_id]=org_b&roles[]=admin

# JSON Patch
PATCH /api/v1/users/me HTTP/1.1
Content-Type: application/json-patch+json

[{"op":"replace","path":"/role","value":"admin"}]

# GraphQL mutation input
mutation { updateUser(id: "1041", input: {role: "admin", orgId: "org_b"}) { id role orgId } }
```

### 5.3 Property-level read exposure (BOPLA)

Compare what the UI shows with the raw JSON. Flatten every field:

```bash
curl -s -H "Authorization: Bearer $TOKEN" "https://$TARGET/api/v1/users/1041" \
  | jq -r 'paths(scalars) as $p | "\($p | join(".")) = \(getpath($p))"' | sort
```

High-signal keys: `password`, `password_hash`, `hash`, `salt`, `mfa_secret`, `totp_secret`, `api_key`, `secret`, `token`, `refresh_token`, `ssn`, `tax_id`, `salary`, `internal_notes`, `admin_notes`, `role`, `roles`, `permissions`, `is_admin`, `org_id`, `owner_id`, `deleted_at`, `email`, `phone`, `address`, `ip_address`, `stripe_customer_id`. Also compare `GET /api/users/1041` (as user_a) versus `GET /api/users/1042` (as user_b): field sets often differ by caller relationship ("self" view returns secrets, "public" view is narrower — the bug is when the self view is returned for other users).

### 5.4 Identity/scoping headers to test

```http
X-User-Id: 1041
X-User: admin
X-Username: admin
X-Role: admin
X-Org-Id: org_b
X-Tenant-Id: org_b
X-Account-Id: 2001
X-Act-As: 1042
X-Impersonate-User: 1042
X-Forwarded-User: admin
X-Remote-User: admin
X-Authenticated-User: admin
X-Auth-Request-User: admin
```

Send them with your normal session token; if behavior changes (tenant, role, visible data), the backend trusts a client header. Confirm by sending an invalid value (e.g., `X-Org-Id: nonexistent` → error/empty) and a second header spelling.

### 5.5 Parameter pollution and duplicate keys

When the authorization layer and the data layer parse the same request differently, a duplicate parameter can pass the check with one value and use the other:

```http
GET /api/v1/invoices?user_id=1041&user_id=1042 HTTP/1.1      # PHP/qs last-wins vs Express/Flask first-wins
POST /api/v1/invoices HTTP/1.1
Content-Type: application/json

{"org_id":"org_a","org_id":"org_b"}                          # first-wins vs last-wins JSON parsers
```

Also try `ids=1041,1042`, `id[]=1041&id[]=1042`, `filter[org_id]=org_b&org_id=org_a`, and `org_id=org_a%26org_id%3Dorg_b`. The goal is a response containing the foreign object — show the inconsistency, not just a changed status code.

## 6. Bypass matrix

Access-control bypasses are usually about **making two components disagree** on which resource or identity the request refers to.

| Defense / check | What it blocks | Bypass ideas | Example |
|---|---|---|---|
| Path-based middleware (`/admin/*`) | Direct admin paths | Path normalization, case, trailing chars, alternate routes | `/admin/..;/`, `/ADMIN`, `/admin/`, `//admin`, `/%61dmin`, `/admin%2f..%2fpublic` |
| Front-end route guard | UI hides admin links | Call the API directly; hidden routes in JS; old versions | `GET /api/v1/admin/users` from a user session |
| Object ownership check on read | Reading another user's object | Write/export/batch paths without the same check; nested objects; GraphQL resolver | `GET /api/invoices/1042` blocked, `POST /api/invoices/export {"ids":[1042]}` allowed |
| Role check in middleware | Vertical escalation | Method override, content-type switch, route aliases, version drift | `POST /admin/delete` blocked, `X-HTTP-Method-Override: DELETE /admin/delete` allowed |
| Tenant scoping from client | Cross-tenant access | Duplicate `org_id`, body vs query, nested tenant, header vs session | `?org_id=org_b` with session in `org_a` |
| Identity from header | Impersonation | `X-User-Id`, `X-Org-Id`, `X-Act-As` trusted by backend | Session user A + `X-User-Id: admin` |
| ID format validation | Enumeration | UUIDv1 time-ordered, leaked UUIDs in JS/emails, GraphQL global IDs | Decode base64 `User:1042` → swap to `User:1041` |
| CSRF/Origin checks | Cross-site writes | Same-site subdomain, CORS misconfig, XSS, `null` origin | See [04](04-csrf.md), [05](05-cors.md) |
| Rate limits | Enumeration | Batch endpoints, pagination, exports, GraphQL aliases | `ids=1..1000` in one request |
| Cache/authz | Reuse of another user's cached page | Cache deception, `Vary` gaps | See [17](17-cache-poisoning-deception.md) |

### 6.1 Path and routing tricks

```http
GET /admin/..;/ HTTP/1.1                 # proxy sees /admin/..; backend normalizes to /admin
GET /admin/%2e%2e/public HTTP/1.1
GET /%2e/admin HTTP/1.1
GET //admin HTTP/1.1
GET /admin/ HTTP/1.1
GET /ADMIN HTTP/1.1
GET /admin.json HTTP/1.1
GET /admin?x=1 HTTP/1.1
```

Also try: `/admin/..%2f`, `/.;/admin`, `/admin;.css`, `/admin%00`, `/admin..;/`, `/admin/..%00/`, double slashes, backslashes on Windows/IIS, and route suffixes (`.json`, `.xml`, `.html`) that the backend strips but the proxy does not.

### 6.2 Method and content-type switching

```http
POST /api/users/1041/role HTTP/1.1
X-HTTP-Method-Override: PUT
Content-Type: application/x-www-form-urlencoded

role=admin
```

Test `POST` ↔ `PUT` ↔ `PATCH` ↔ `DELETE`, `_method=PUT`, `X-Method-Override`, and JSON vs form vs multipart. Authorization may be attached to one route/method and not another.

### 6.3 Identity headers and gateway trust

Only test headers that the app might actually consume. A header that changes the response is a finding; a header that changes nothing is noise.

```http
X-User-Id: 1
X-Org-Id: org_victim
X-Role: admin
X-Forwarded-For: 127.0.0.1
X-Original-URL: /admin
X-Rewrite-URL: /admin
```

A backend that trusts `X-Forwarded-For` for "internal" access is a classic vertical bypass. Confirm with a negative value and a second header spelling; don't assume from a single 200.

---

## 7. Blind, asynchronous, and edge cases

### 7.1 Write-only and asynchronous IDOR

The read endpoint may be protected while the write/queue/export path is not:

- `POST /api/reports` with `{"user_id": 1042}` creates a report for another user; the response only says "queued".
- `POST /api/export` with a list of IDs emails the file to the *victim*, or stores it at a predictable URL.
- `PATCH /api/users/1042` returns 403, but `PUT /api/users/1042/profile` succeeds.
- Background jobs (`/api/jobs/{id}`) may expose logs/results of another tenant's job.
- WebSocket subscriptions may authorize the connection but not each channel/room.
- GraphQL mutations may check the parent object but not the nested `input` fields.

Test both directions (read and write), and test the **async result** (poll the job, check email, inspect the export URL).

### 7.2 Batch, export, and search endpoints

These often accept arrays/filters and implement a different authorization path:

```json
{"ids": [1041, 1042, 1043]}
{"filter": {"org_id": "org_b"}}
{"query": "email:*@victim.example"}
```

Search can leak existence or field values (e.g., autocomplete returns names/emails from other tenants). Pagination can bypass limits (`limit=100000`, `page=-1`, `offset=0&limit=all`).

### 7.3 UUIDs are not authorization

- UUIDv1 is time-based and partially predictable; UUIDv4 is random but often leaked in JS bundles, emails, invite links, API responses, and logs.
- GraphQL global IDs are commonly `base64("Type:ID")`; decode, swap, re-encode.
- Slugs and public share tokens (`/s/abc123`) are object references too. Test revocation and expiry.
- "Unguessable" is not "authorized": if you obtain the ID legitimately (your own object, a share link, a public page), swapping it must still be denied.

### 7.4 Deleted, archived, and draft objects

Soft-deleted or draft objects sometimes skip authorization filters:

```http
GET /api/invoices/1042?include_deleted=true
GET /api/documents/1042/versions/1
GET /api/drafts/1042
```

### 7.5 Impersonation and support tooling

"View as user" is high-risk. Check whether a normal user can call it, whether the resulting token is scoped, whether the audit log records the actor, and whether the impersonated session can reach staff routes. See §4.9.

### 7.6 Access control at the edge

- CDN/cache may serve another user's authenticated page (cache deception, link [17](17-cache-poisoning-deception.md)).
- API gateways may enforce auth on `/api/*` but not on `/internal/*` or alternate ports.
- Mobile/legacy hosts often have weaker middleware; enumerate hosts/versions.
- GraphQL often exposes a single endpoint where per-field authorization is easy to miss.

---

## 8. Chains

| Primitive | Next link | Final impact |
|---|---|---|
| Read another user's profile | Leaked email + password reset flow | Account takeover |
| Read another user's invoice/export | PII, tokens, internal IDs | Data breach, regulatory impact |
| Write another user's email | Trigger password reset to attacker email | ATO |
| Mass assignment `role=admin` | Admin panel access | Full application takeover |
| Tenant ID swap | Cross-tenant data | SaaS isolation breach |
| IDOR on reset token | Reset victim password | ATO |
| GraphQL `node(id:)` | Admin object read/write | Privilege escalation |

Full walkthrough: [chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md). For auth flows, [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md).

---

## 9. Real-world patterns

1. **BOLA is the #1 API risk.** Most programs see it in nested resources (`/users/{id}/invoices/{invoice_id}`), bulk endpoints, and GraphQL. The outer object is checked; the inner one is not.
2. **Tenant isolation fails at the query, not the route.** A `WHERE org_id = ?` missing in one repository method leaks everything. Test every list/search/export endpoint, not just detail pages.
3. **The UI is not the policy.** Admin buttons hidden in the UI mean nothing if the API accepts the request. Always replay the underlying request.
4. **Mobile and partner APIs lag behind.** Older versions often lack the object-level checks added to the web API; version drift is a reliable source of BOLA.
5. **Support/impersonation features are gold.** They intentionally cross identity boundaries; a missing actor/role check turns a support tool into an admin backdoor.
6. **Exports and reports are overlooked.** They aggregate data and often run with elevated privileges; an IDOR there is a mass breach, not a single record.
7. **UUIDs leak everywhere.** JS bundles, emails, public profiles, invite links, GraphQL responses. Treat them as identifiers, not secrets.
8. **Mass assignment is still common** in Rails/PHP/Spring/Node apps using generic model binding; allowlists are often incomplete.

---

## 10. Tooling

### 10.1 Burp extensions

- **Autorize** — replays requests with a low-priv session and flags responses that look authorized.
- **AuthMatrix** — define roles/requests and test the matrix systematically.
- **Authz** — compares responses across users.
- **Param Miner** — finds hidden parameters/headers that may influence authz.
- **GraphQL Raider / InQL** — GraphQL schema and query testing.

### 10.2 Manual workflow

```bash
# Two accounts: A (attacker) and B (victim), both yours
# 1. Capture B's object IDs from B's session
curl -s -H "Authorization: Bearer $TOKEN_B" "https://$TARGET/api/v1/invoices" | jq -r '.items[].id'

# 2. Request B's object with A's token
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $TOKEN_A" "https://$TARGET/api/v1/invoices/$OBJECT_ID"

# 3. Negative control: nonexistent ID with A's token
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $TOKEN_A" "https://$TARGET/api/v1/invoices/999999999"

# 4. Compare field sets (BOPLA)
curl -s -H "Authorization: Bearer $TOKEN_A" "https://$TARGET/api/v1/users/$USER_B" | jq 'keys'
```

Use `ffuf` only for small, authorized ID ranges with rate limits; do not enumerate production users at scale.

### 10.3 Matrix template

| Endpoint | Method | Anon | User A | User B | Manager | Admin | Notes |
|---|---|---|---|---|---|---|---|
| `/api/invoices/{id}` | GET | 401 | own | **B's?** | ? | all | BOLA candidate |
| `/api/users/{id}` | PATCH | 401 | own | **B's?** | ? | all | Write IDOR |
| `/api/admin/export` | POST | 401 | ? | ? | ? | admin | BFLA |

Fill the `?` cells with two accounts per role. Any 200 with foreign data is a finding; a 200 with an empty body may be a soft denial — inspect the body.

---

## 11. Remediation

### Primary

1. **Server-side authorization on every object and action.** Do not rely on route middleware alone; enforce at the repository/service layer where the object is loaded, using the **session-derived** principal.
2. **Deny by default.** A route without an explicit policy should fail closed.
3. **Object-level policy:** `can(user, action, object)` checks ownership/tenant/role, including nested objects and batch elements.
4. **Function-level policy:** admin/staff routes require explicit roles/scopes, not "authenticated".
5. **Never trust client identity/tenant fields.** Ignore `user_id`, `org_id`, `role` from the body/query/header for authorization; derive from the session/token and verify membership.
6. **DTOs / allowlists for mass assignment.** Bind only expected fields; reject or ignore `role`, `is_admin`, `org_id`, `permissions`, `owner_id` unless explicitly allowed and authorized.

### Defense in depth

- Central policy engine (OPA/Cedar/OpenFGA) or a well-tested authorization library.
- Automated authorization tests: for each endpoint, assert 403/404 for foreign objects; run in CI.
- Log authorization decisions with actor/object/action; alert on repeated 403s and cross-tenant attempts.
- Prefer 404 for unauthorized object reads (avoid existence leaks) where appropriate.
- Rate-limit enumeration and batch endpoints; cap IDs per request.
- Review new endpoints and API versions against the authorization matrix; include mobile/partner APIs.
- Cache authenticated responses only with correct `Vary`/private directives; never share across users.

---

## 12. Checklist

- [ ] Mapped roles, tenants, and every object type with its identifiers
- [ ] Built an authorization matrix (anon/user A/user B/manager/admin) for read and write
- [ ] Tested path/query/body/header/cookie/GraphQL ID swaps with two own accounts
- [ ] Tested batch, export, search, pagination, async job, and websocket paths
- [ ] Tested mass assignment on create/update (JSON, form, JSON Patch, nested)
- [ ] Tested method/content-type/version/host variants and path normalization
- [ ] Tested identity/scoping headers with a negative control
- [ ] Checked UUID/global-ID decodability and leakage (JS, emails, links)
- [ ] Verified impact with foreign-object data, not just status codes
- [ ] Used only own test accounts; no real-user data retained; redacted
- [ ] Cleanup: removed test objects/roles, restored state
- [ ] Report includes root cause, matrix, minimal evidence, chain, remediation

---

## 13. Labs and references

- **PortSwigger Web Security Academy** — access control labs (IDOR, horizontal/vertical, user role, GUID, data leakage).
- **OWASP API Security Top 10** — API1 BOLA, API3 BOPLA, API5 BFLA.
- **OWASP Juice Shop** — access-control challenges (basket, admin section, forged feedback).
- **crAPI**, **VAmPI**, **DVGA** — API/GraphQL authorization practice.
- **HackTheBox / TryHackMe** — web and API rooms.
- OWASP Authorization Cheat Sheet, WSTG-ATHZ, ASVS V4.
- PortSwigger Research: "Hunting BOLA", GraphQL authorization, tenant isolation.

**Next:** [14 Auth, sessions, JWT, OAuth, SAML](14-auth-session-jwt-oauth-saml.md) · [Chains: IDOR → takeover](../chains/07-idor-to-takeover.md) · [API/GraphQL](15-api-graphql.md) · [Checklist: API](../checklists/api.md)
