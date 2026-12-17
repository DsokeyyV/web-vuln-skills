# Chain 08 — Auth Logic / JWT / OAuth / SAML → Admin Takeover

> **Chain class:** Authentication/authorization logic flaw → identity or role confusion → admin access → RCE/data · **Typical severity:** High → Critical · **Related:** [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md) · [payloads/jwt-oauth.md](../payloads/jwt-oauth.md) · [vulns/13-access-control-idor.md](../vulns/13-access-control-idor.md) · [checklists/auth.md](../checklists/auth.md)

---

## TL;DR

Most "admin takeover" paths don't break crypto — they break **state machines and trust assumptions** in login, reset, MFA, JWT, OAuth, and SAML flows:

```text
Auth logic flaw
  ├─ Password reset / recovery
  │     ├─ Host header poisoning → reset link to attacker ([18]) → token capture → ATO
  │     ├─ Token leakage in response/Referer/JS/emails; token in predictable IDs; token reuse
  │     ├─ Reset flow parameter tampering: reset userId/email/token; verify-code race; pre-account takeover
  │     └─ OTP/verification code: response manipulation, brute force (no limit), reuse, race ([20])
  ├─ Login / MFA bypass
  │     ├─ Response/status manipulation (client trusts JSON/HTTP code), forced browsing to post-login pages
  │     ├─ Logic: skip MFA step via direct endpoint call, alternate login paths (OAuth/SSO/social/API/mobile)
  │     ├─ OTP/MFA factor swap: enroll attacker factor, reuse old codes, TOTP secret leakage/readable, 
  │     │     backup codes, "remember device" cookie forgery, MFA disable without re-auth/CSRF
  │     └─ Rate limit/race weaknesses ([20])
  ├─ JWT flaws
  │     ├─ alg:none / algorithm confusion (RS256→HS256 with public key as secret) / kid injection (path/SQL/command) / 
  │     │     jku/x5u header injection to attacker JWKS / jwk embedded key / weak HMAC secret crack → forge admin token
  │     ├─ Claim trust: role/isAdmin/email/verified/sub from client token; aud/iss/exp not validated; token not bound to session
  │     └─ Key leakage via JWKS/JS/config/source → forge tokens (own test account/lab; admin only with explicit scope)
  ├─ OAuth / OIDC flaws
  │     ├─ redirect_uri open redirect/mix-up → authorization code/token theft → ATO
  │     ├─ missing state/PKCE → login CSRF/account linking CSRF → account confusion/takeover
  │     ├─ email_verified not checked / unverified email linking → pre-account takeover
  │     ├─ token leakage (fragment/Referer/logs), implicit flow, weak client secret in public app
  │     └─ SSO misconfig: allow any IdP/domain, ACS URL confusion, IdP-initiated flows
  ├─ SAML flaws
  │     ├─ XML Signature Wrapping (XSW) → inject asserted identity/role
  │     ├─ signature not verified/only on part of document, comment/CDATA tricks, XXE in SAML ([07])
  │     ├─ assertion replay (no InResponseTo/NotOnOrAfter/ID tracking), recipient/audience/issuer not validated
  │     └─ self-signed IdP cert accepted, ACS URL/RelayState open redirect, attribute role mapping confusion
  └─ Session flaws
        ├─ Session fixation (attacker-chosen ID accepted after login), predictable tokens, no rotation
        ├─ Session not invalidated on logout/password change/MFA change/role change
        └─ Remember-me/JWT refresh token long-lived/not revocable; cookie scope on shared subdomains ([05])
  ↓
Admin panel access → user data/secrets exports, template/plugin/upload features, SSO settings/webhooks, 
  user impersonation, payout/admin actions → RCE via admin features ([chains/05]) or data breach
```

Proof discipline: use your own accounts and lab environments; demonstrate admin-role escalation on a **test instance** or your own account's role within an authorized scope; never target real admin accounts or real user data. Minimal proof: a session/token for an admin-equivalent test account, or a specific admin-only read endpoint returning admin data marker; stop before modifying real state.

> **Safety:** Authentication tests can lock accounts, send emails/OTPs, and trigger alerts. Use your own accounts; never brute-force real users; rate-limit carefully; don't spam reset emails. For admin escalation, use a lab/CTF/own deployment or a program-approved test tenant. JWT/OAuth/SAML tests on live systems must stay within scope; forged admin tokens on production with real impact require explicit authorization — otherwise show the cryptographic/logic flaw with your own account and explain impact.

---

## 1. Preconditions and attack surfaces

| Surface | What to collect |
|---|---|
| Login flow(s) | Web form, API, mobile, SSO/OAuth/SAML buttons, social login, magic links, legacy endpoints, hidden parameters (`debug`, `redirect`, `role`) |
| Token formats | Session cookie (opaque/JWT), `Authorization: Bearer`, refresh token, ID token, remember-me cookie, CSRF tokens, device cookies |
| JWT details | Header (`alg`, `typ`, `kid`, `jku`, `x5u`, `jwk`), payload claims (`sub`, `role`, `isAdmin`, `email`, `aud`, `iss`, `exp`, `iat`, `nbf`, `scope`), signature verification on server (test tampering) |
| OAuth config | Client ID (public), redirect URIs, scopes, response types, PKCE usage, state, account linking flows, OAuth apps/integrations |
| SAML config | Metadata URL, ACS endpoint, certificate(s), SP-initiated vs IdP-initiated, attribute/role mapping, RelayState usage |
| MFA | TOTP, SMS/email codes, backup codes, WebAuthn, remember-device, disable/re-enroll endpoints, recovery flows |
| Sessions | Cookie flags/scope/domain/path, rotation on login/logout/password change, invalidation on role change, session ID entropy, concurrent sessions |
| Roles/admin | Role names, admin routes/APIs, role enforcement points (UI vs API), impersonation features, support/backdoor accounts |

---

## 2. Chain map

```text
[1] Recon auth flows + token/session model
        │
        ├─► [A] Logic bypass (no MFA, reset flow tamper, response trust, alternate flows)
        │        → login as test account without factor / as wrong identity → ATO
        ├─► [B] Account recovery/token leaks (Host header [18], token in referer/response/JS, code reuse/race)
        │        → reset admin/test account → ATO
        ├─► [C] JWT forgery/claim tampering (alg none/confusion, kid injection, jku, weak secret, claim trust)
        │        → forge token for own/admin test role → admin
        ├─► [D] OAuth/OIDC (redirect_uri chain, state/PKCE missing, unverified email linking, token leak)
        │        → login as victim/test account or link attacker IdP → ATO
        ├─► [E] SAML (XSW, validation gaps, replay) → assert admin role/test account → admin
        ├─► [F] Session weaknesses (fixation, no rotation/invalidation, predictable, cookie toss)
        │        → session hijack/fixation → account/admin access
        ▼
[2] Admin access → prove with admin-only read endpoint on own test tenant/account; map capabilities
        │   (user data exports, settings/SSO/webhooks, templates/plugins/uploads → RCE chain [05], impersonation)
        ▼
[3] Stop at minimal proof, revert changes, report
```

---

## 3. Step-by-step playbook

### 3.1 Auth logic and MFA bypass

1. **Map the flow states:** username/password → MFA challenge → authenticated. Note tokens/cookies set at each step (pre-auth vs full session), endpoints called, parameters.
2. **Test skipping steps:**
   - After step 1 (password correct), try calling authenticated endpoints directly with the pre-auth token/cookie (partial session), or submit extra parameters such as `mfa=false`/`otp=000000` to see whether the server trusts client-supplied step flags.
   - Try accessing post-login pages/URLs (`/dashboard`, `/admin`) with the pre-auth cookie; look for a "partial" session cookie that middleware treats as full on some routes.
   - Try alternate login paths that may skip MFA: OAuth/social login linked to the same email, API/basic auth, password reset completion (check whether completing reset issues a full session without an MFA challenge), magic link, mobile app endpoints, legacy `/login2`/`/api/auth`.
3. **Response/status trust:** intercept failed login/MFA responses and change JSON/HTTP status in Burp (`{"success":false}` → `true`, `"mfa_required":true` → `false`, 401→200 if client-side only); check if front-end redirects to dashboard and server trusts client state (often not real auth; verify whether backend issues session/accepts requests).
4. **OTP/verification code weaknesses:**
   - No rate limit/lockout or per-IP only; code in response/debug headers/logs; code length/entropy; reuse after use; old code still valid after new request; code bound to account vs session; race with multiple verifies ([20](../vulns/20-race-conditions.md)).
   - Test only on your own account; don't brute force real users. If no limit, show with a few guesses/response differences and report logic risk.
5. **MFA enrollment/disable logic:**
   - Can you disable MFA/change the MFA method without password/re-auth? Test CSRF on disable with your own account (CSRF on MFA disable combined with session riding is a chain).
   - Re-enroll a TOTP secret or add a factor without re-authentication; test on your own accounts, never on real victims.
   - Backup codes: readable, predictable, unlimited reuse, leaked in response; try on your own account.
   - Remember-device cookie: decode it, check whether it is just `user_id` (or unsigned base64), test tampering/signature validation on your own account, copy it to another browser/session, and test reuse after logout or MFA reset.
6. **Reset/password recovery logic:**
   - Token in URL/query leaks via `Referer` to third-party resources (analytics, images) or cached pages ([17](../vulns/17-cache-poisoning-deception.md)); token reuse; token not bound to user; token sent as response field; short/predictable token; token still valid after password change.
   - Parameter tampering: `email` vs `token` vs `user_id`; `Host` header poisoning ([18](../vulns/18-host-header-open-redirect-crlf.md)); reset link building from `X-Forwarded-Host`; open redirect in reset link; reset link with token in fragment/JS.
   - Email change verification races / pre-account takeover: register with victim@example.com unverified; victim registers later or resets; unverified account merged/claimed (own test mailboxes/lab).
   - **Reset flow → ATO proof:** with your test account B, trigger reset, capture token from your mailbox, complete password change, login → show admin/test role access. If reset requires email access, that's inherent; the flaw is if reset token can be obtained/forged or email change lets attacker get it.

### 3.2 JWT testing

Use [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) and [payloads/jwt-oauth.md](../payloads/jwt-oauth.md) for detailed payloads and tooling (jwt_tool, Burp JWT Editor). High-level steps:

1. **Decode** all tokens (access, refresh, ID token). Identify claims and how the server uses them: change a claim like `role`/`sub` without re-signing and observe whether the server rejects the token or trusts the claim, then test changes signed with a key you control in a lab.
2. **Signature verification tests:**
   - **alg:none:** header `{"alg":"none","typ":"JWT"}` + empty signature (variants `None`, `NONE`, `nOnE`; with/without trailing dot).
   - **Algorithm confusion (RS256 → HS256):** if server verifies RS256 with public key, try signing HS256 using the public key (from JWKS/`/.well-known/jwks.json`, TLS cert, JS) as HMAC secret.
   - **jwk header injection:** embed attacker's public key in `jwk` header; if server trusts it.
   - **jku/x5u header injection:** point to attacker JWKS URL (`https://$COLLAB/jwks.json`) with matching kid; server fetches and trusts.
   - **kid injection:** path traversal (`kid=../../../../dev/null` → empty key, then sign HMAC with empty key), SQL injection (`kid` lookup in DB → union select), command injection (`kid` passed to shell), local file read as key.
   - **Weak HMAC secret:** crack offline with `hashcat -m 16500`/`jwt_tool` wordlists on your own token's signature; if cracked, forge `role: admin` for **your own account** in lab/authorized scope.
3. **Claim trust tests:**
   - Modify `sub`/`userId`/`email`/`role`/`isAdmin`/`scope`/`tenant` claims after signing with a key you have (lab) or via server-side misconfig; check if app re-reads role from DB or trusts token. If you can change `sub` to an admin's ID and sign (weak key/confusion), that's admin ATO; only on lab/authorized test instances.
   - Expiry/aud/iss not checked: an expired token still works; a token issued for another audience or environment (e.g., a staging token accepted by production) is accepted; signature stripping works. Test only within scope.
   - Check whether the token is bound to the session: if not, a stolen token works until expiry. Test refresh-token rotation and revocation on logout, password change, and MFA reset.
4. **Proof:** forged token accepted by server for an admin-only endpoint on your test account/role; show raw token (redacted) and response; no real admin accounts. JWT secret/key leakage from JS/source/config is info disclosure chain ([21](../vulns/21-information-disclosure-secrets-misconfig.md)) → forge own/admin-test token.

### 3.3 OAuth / OIDC chains

1. **Authorization code/token theft via redirect_uri:**
   - Test redirect_uri validation: prefix/suffix/path traversal, `@`, open redirect on allowed callback paths ([18](../vulns/18-host-header-open-redirect-crlf.md)), subdomain takeover on callback domain, wildcard subdomains, multiple params (`redirect_uri` duplicate), `response_type=token` (implicit) leaks in fragment via Referer/JS.
   - If code can be sent to attacker domain and exchanged (client secret or PKCE verifier leaked/absent), attacker gets victim's identity. Test with **your own two accounts/authorization flow**; don't steal real users' codes.
   - PKCE: test whether `code_challenge` is required and whether PKCE can be omitted or downgraded (`plain`, verifier not bound to the code). Public clients without PKCE can have authorization codes intercepted (chain with redirect leaks/logs/XSS).
   - `state` missing/not validated → login CSRF (victim logs into attacker's account or vice versa), account linking CSRF.
2. **Unverified email / account linking:**
   - Register at IdP with email `victim@example.com` but **unverified** (use your own test email/lab IdP); app links by email and logs you into victim's local account. Classic pre-account takeover; test with your two own accounts/lab.
   - Account linking flow: link attacker's social account to victim account without confirmation (CSRF/linking by email/state missing).
   - Trust of IdP claims: `email_verified=false` accepted, `hd` (Google hosted domain) not enforced, role/group claims trusted from arbitrary IdP.
3. **Token leakage:** `id_token`/`access_token` in URL fragment/query (implicit), in `Referer` to external resources, in logs, in postMessage with `*`. Check app's OAuth callback page JS.
4. **SSO configuration issues:** login CSRF via `RelayState` open redirect, missing `nonce` (replay ID token), audience not verified, mixing up IdPs (IdP A token accepted for IdP B config), allowing any IdP/domain to authenticate, self-registered IdP.

### 3.4 SAML chains

SAML assessments are tool-supported and delicate; use labs (e.g., SAML Raider, saml-toolbox, PortSwigger labs) before production.

1. **Inspect SAMLResponse** (base64) after own login; decode XML; identify IdP cert, signature location, assertions, attributes (`role`, `email`, `NameID`), conditions.
2. **XML Signature Wrapping (XSW):** craft SAMLResponse where a valid signed assertion/response exists but the app processes a different injected assertion (e.g., attacker admin NameID/attributes) — classic XSW1–8 techniques. Requires importing/keeping valid signature of your own assertion and repositioning; use Burp SAML Raider.
3. **Signature validation gaps:** remove signature or alter assertion; some apps only check signature exists or only validate part; comment injection in NameID (`admin@example.com<!-- -->.attacker@example.com`), CDATA tricks, entity expansion ([07](../vulns/07-xxe.md)).
4. **Assertion replay:** resend captured SAMLResponse; check `InResponseTo`, `NotOnOrAfter`, `OneTimeUse`, ID tracking. If replay works, note window/impact.
5. **Recipient/audience/issuer validation:** change `Recipient`/`Audience`/`Issuer`/`Destination` to other SP/env; if accepted, cross-app token reuse. Change `ACS URL`/`RelayState` for open redirect or token leak.
6. **Cert confusion:** self-signed cert or your own IdP metadata accepted (if SP allows config by user/admin or trusts metadata URL); signature verification disabled in some integrations.
7. **Attribute/role mapping:** add/modify `role=admin`/group claim in lab; if SP maps attributes without verifying assertion (or signature wrapping), admin escalation.
8. **XXE in SAML parsing:** external entity in NameID/AttributeValue ([vulns/07-xxe.md](../vulns/07-xxe.md)) → SSRF/file read; test in lab with `$COLLAB` callback.

### 3.5 Session weaknesses

- **Session fixation:** test whether the app accepts a client-chosen session ID before login (e.g., an arbitrary `Set-Cookie` value or URL `;jsessionid=`). If the same ID becomes authenticated after login, anyone who planted it shares the session. Test on your own account or in a lab. Session IDs must rotate on login and privilege change.
- **No invalidation:** test whether old sessions/tokens remain valid after logout, password change, MFA change, or role removal. Capture the old cookie, perform the action, then replay it; if it still works, report it. Also check that refresh tokens are revoked on password change/logout and whether multiple concurrent sessions are allowed.
- **Entropy/predictability:** weak session IDs, sequential tokens, JWT in cookie without `HttpOnly`/`Secure`/`SameSite`.
- **Cookie scope:** session cookie `Domain=.example.com` accessible to subdomains (subdomain takeover/XSS on any subdomain → admin session); check cookie flags/prefixes (`__Host-`).
- **Remember-me/device cookies:** unsigned/base64 `user_id`/`role` or weak HMAC; test tampering with your own account; verify server rejects.

### 3.6 From admin access to impact (safe proof)

Once you have valid admin-equivalent access on a test/lab or your own role escalation is authorized:

1. **Confirm scope read-only:** call admin-only `GET` endpoints (user list count, settings, audit log) and capture minimal redacted evidence; don't export real PII.
2. **Map capabilities:** user management (create/edit/impersonate), exports, integrations/webhooks (SSRF/data exfil), templates/plugins/themes (stored XSS/RCE), file uploads ([chains/05-upload-to-rce.md](05-upload-to-rce.md)), SSO/SAML settings (auth bypass persistence), API key generation, database/backup tools, billing/payout changes.
3. **Prove one safe action** if the program allows a state change: create a new admin user only for your test account; otherwise prefer non-destructive proof — view the admin settings page, show an admin API returns 200 vs 403 for non-admin, or promote only your own test user in a test tenant, then revert.
4. **Chain to RCE** only with explicit permission and lab/authorized scope; follow benign marker rules, clean up.
5. **Do not persist:** no backdoor admins, no MFA changes on real accounts, no exfiltration; report immediately for critical admin compromise.

---

## 4. Evidence standard and cleanup

- **Evidence:** raw auth requests/responses (credentials/tokens redacted), token before/after (header/payload shown; signature truncated/redacted), endpoint responses proving role difference, decoded SAML/OAuth responses with injected claims (redacted), timestamps.
- **Two-account/role proof:** show account A (normal) vs account B (admin/test tenant) for authorization boundary; when forging tokens, show original token and forged token accepted on lab/test account, not real admin.
- **Impact statement:** what admin access enables (read user data, modify settings, RCE path) — validated vs potential; note what you did not touch (real users, real admin accounts, production state).
- **Cleanup:** revert role/email/password/MFA/session changes on test accounts; delete created tokens/API keys; log out sessions; remove uploaded artifacts; report if any session/credential of another real account was accidentally exposed (should not happen).
- **Severity:** auth bypass to admin = Critical typically; self-role escalation to admin = Critical; MFA bypass on own account = High/Critical depending on exploitability; JWT weak secret = Critical if admin forgery feasible; OAuth/SAML account takeover = Critical; logic leaks without direct account impact may be Medium.
- **Report:** flow diagram, exact steps/requests, root cause (state machine/JWT/SAML validation), fix at each layer, test limitations.

---

## 5. Obstacles and bypasses

| Obstacle | Notes / options |
|---|---|
| Session cookie `HttpOnly`/`Secure`/`SameSite` | Cookie theft not needed: XSS same-origin actions ([02](02-xss-to-account-takeover.md)); CSRF if SameSite missing and no token; token in JS/localStorage via XSS |
| MFA enforced on password login | Check alternate flows (OAuth/social/password reset/magic link/API/mobile/legacy), pre-auth session routes, MFA disable/enroll endpoints, remember-device cookie, session created before MFA completes (race/partial construction [20](../vulns/20-race-conditions.md)) |
| JWT signature properly verified, strong secret | Look for algorithm confusion/kid/jku bugs; token leakage via logs/Referer/XSS ([02](02-xss-to-account-takeover.md)); claim tampering via token substitution using tokens from your own test accounts (never a real admin's token); weak session tokens elsewhere; OAuth/SAML paths |
| OAuth redirect_uri exact match | Find an open redirect on the exact allowed path/domain ([18](../vulns/18-host-header-open-redirect-crlf.md)), path traversal, subdomain takeover, mobile custom scheme interception, absent PKCE; check other clients with looser validation |
| SAML signatures verified properly | Try XSW, comment/CDATA/encoding tricks, replay, XXE; check IdP metadata/cert trust; other SP integrations with weaker validation |
| Rate limits on OTP/login | Race condition bypass ([20](../vulns/20-race-conditions.md)), per-IP vs per-account limits, IPv6 or header variants within scope, code reuse/entropy issues; don't brute force real accounts |
| Reset emails not received in test mailbox | Use your own mail domain/mailbox; check response timing/headers for token leaks, and test Host header poisoning with your own mail domain; don't intercept others' email |
| Admin route returns 403 even with admin token | Token may lack scope/role mapping; test admin-only endpoints via API docs/JS, impersonation endpoints, GraphQL admin mutations; check role source (DB vs token) |
| WAF blocks JWT tampering/OAuth probes | Encoding/header case, alternate content types, Burp extensions; avoid noisy brute-force; [bypass/00](../bypass/00-waf-filter-bypass.md) |
| Account lockout | Use test accounts; avoid password brute force; test lockout behavior on own account and report policy; auth logic flaws don't require brute force |

---

## 6. Remediation

### Authentication logic & state machine

1. **Model auth as a server-side state machine:** issue short-lived, single-purpose pre-auth tokens (scoped only to MFA verify), never a full session before all factors complete. Enforce factor completion server-side on every protected route; deny by default. Don't trust client-provided step flags/JSON success.
2. **MFA hardening:** require re-auth (password/WebAuthn) to disable/change MFA or enroll new factors; notify user; invalidate sessions on MFA changes; cryptographically random OTPs (≥6 digits/entropy), single-use, short TTL, atomic attempt limits + lockout/backoff, bind OTP to account+session+purpose; rate limit resend; prevent OTP reuse and factor-swap (can't replace factor without old factor/password); backup codes single-use, hashed, regenerate on use; no OTP in responses/logs.
3. **Password reset:** generate high-entropy single-use tokens bound to user + purpose, store hashed, short expiry, invalidate on use/password change, constant-time compare, don't expose in responses/logs/Referer; build links from server-configured canonical URL (never Host/`X-Forwarded-Host` — [18](../vulns/18-host-header-open-redirect-crlf.md)); no open redirect on reset links; re-authenticate/MFA after reset; notify user; prevent email-change-verify races with atomic verification bound to the exact new address and authenticated session.
4. **Session management:** rotate session ID on login/privilege change; invalidate on logout/password/MFA/role change via server-side session store/versioning; secure cookies (`__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Lax/Strict`), no session IDs in URLs; short-lived access tokens, rotating/revocable refresh tokens bound to device/session; remember-device tokens signed/encrypted server-side and invalidated on logout/password change.

### JWT

- Enforce server-side algorithm allowlist per token type (reject `none`, reject mismatched alg); verify signature with trusted key from server config/JWKS only (never `jku`/`x5u`/`jwk` from token; if must, strict allowlist of IdP origins + TLS validation + issuer binding).
- Validate all claims: `iss`, `aud`, `exp`, `nbf`, `iat`, `sub`, `token_use`; map roles from authoritative server-side store/claim with issuer trust, not client-editable claims; bind access tokens to session/device or use sender-constrained tokens (DPoP/mTLS) where high value.
- Strong random HMAC secrets (≥256-bit) or asymmetric keys (RS256/ES256 with proper key management/rotation); never commit private/signing keys; publish only public JWKS; protect `kid` lookup (no path/SQL/shell injection; fixed key set); don't accept token from another env/audience.
- Keep libraries updated, test for algorithm confusion/header injection in CI; short expirations + refresh rotation + revocation list for sensitive actions.

### OAuth / OIDC

- **Exact-match redirect_uri** registration (no wildcards), full-string comparison at authorize and token endpoints, reject unregistered/duplicate params; disallow open redirects on callback paths; use PKCE (S256) for all clients, require `state` bound to user session (and `nonce` for OIDC) with single-use validation.
- Never trust unverified emails for linking/SSO: require `email_verified` from trusted IdP and local email verification; use `sub` (issuer+subject) as identity key, not email; account linking requires authenticated session + confirmation/CSRF protection; prevent linking to existing accounts without proving control of both.
- Validate ID token signature/issuer/audience/nonce/exp; use authorization code flow, no implicit tokens in URLs; secure callback pages against token leaks (Referer policy, no third-party scripts); treat client secrets/public clients carefully; restrict allowed IdPs/domains; monitor for suspicious OAuth grants.

### SAML

- Verify XML signature over the exact assertion/response according to profile (signed assertions and/or response; strict schema/validation, no XSW), using trusted IdP certs from metadata allowlist (no self-registered/arbitrary IdP unless intended & validated); disable DTD/XXE ([07](../vulns/07-xxe.md)); canonicalize carefully to avoid parser differentials; validate `Issuer`, `Audience`, `Recipient`, `Destination`, `InResponseTo`, `NotBefore`/`NotOnOrAfter`, `OneTimeUse`/replay cache; map attributes/roles from verified assertions only with least privilege; sign/validate logout and metadata; use current libraries (test XSW in labs).
- Reject comments/CDATA weirdness in identifiers if library doesn't normalize; reject duplicate IDs/assertions; enforce TLS and signed metadata.

### Detection and monitoring

- Alert on auth anomalies: multiple failed MFA/login attempts, password reset bursts, impossible travel, admin role changes, new admin users, MFA reset/enroll, OAuth app consent/new IdP, token signature/claim validation failures, SAML validation errors, session token reuse after logout, impossible tokens (`alg` unexpected, unknown kid).
- Audit admin actions, notify users of security-sensitive changes (new login, email/MFA change), provide session management UI.
- Regular auth tests: unit/integration tests for skip-step flows, token validation test suites, SAML/OAuth integration tests (XSW test vectors), dependency updates.

---

## 7. Checklist

- [ ] Mapped all login/recovery/MFA/OAuth/SAML/session flows and token types; identified admin roles/endpoints
- [ ] Tested auth logic/MFA skip, partial sessions, alternate login paths, response/status trust, OTP logic, MFA disable/enroll abuse on own accounts
- [ ] Tested password reset: Host poisoning, token leaks/Referer, token reuse/expiry, parameter tampering, email-change races on own accounts
- [ ] Tested JWT: alg none/confusion, kid/jku/x5u/jwk, weak HMAC crack, claim trust, expiry/aud/iss validation; validated only with own/test role tokens
- [ ] Tested OAuth: redirect_uri chains, state/PKCE, unverified email linking, token leaks; SAML: XSW/validation/replay/XXE in labs/own test accounts
- [ ] Tested session fixation, rotation/invalidation on logout/password/MFA/role change, cookie flags/scope, remember-me tampering
- [ ] Demonstrated admin impact with minimal read-only admin endpoint on test account/tenant or lab; did not touch real admin/users
- [ ] Did not brute-force/DoS/lock real accounts; rate-limited own-account tests; stopped when behavior proven
- [ ] Evidence captured: raw requests, redacted tokens, before/after role/token, admin endpoint proof, flow diagram
- [ ] Cleanup: reverted role/email/password/MFA/sessions, deleted test tokens, logged out; report includes root cause, chain steps, validated vs potential, layer-specific remediation

---

## 8. References

- [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md), [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md), [payloads/jwt-oauth.md](../payloads/jwt-oauth.md)
- [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md) (reset link poisoning), [vulns/20-race-conditions.md](../vulns/20-race-conditions.md), [vulns/19-prototype-pollution-client-side.md](../vulns/19-prototype-pollution-client-side.md)
- [chains/05-upload-to-rce.md](05-upload-to-rce.md) (admin → RCE), [chains/02-xss-to-account-takeover.md](02-xss-to-account-takeover.md)
- PortSwigger Web Security Academy authentication labs (MFA bypass, password reset poisoning via Host header, password reset broken logic, JWT alg confusion/none/kid/jwk, OAuth account hijacking via redirect_uri/state, SAML XSW labs).
- OWASP ASVS V2/V3 (Authentication/Session), Authentication Cheat Sheet, Session Management Cheat Sheet, JWT/JSON Web Token Cheat Sheet, OAuth 2.0/OIDC Cheat Sheets, SAML Security Cheat Sheet; NIST 800-63B; CWE-287, CWE-288, CWE-290, CWE-304, CWE-345, CWE-347, CWE-384, CWE-613, CWE-640, CWE-1321.
- PortSwigger Research: JWT attacks, OAuth/OIDC research, SAML XSW write-ups; `jwt_tool` (ticarpi), Burp JWT Editor, SAML Raider, `saml-toolbox`; OWASP WSTG-ATHN/WSTG-IDNT.

**Next chain:** [00 Chain engineering](00-chain-engineering.md) · [Checklist: auth](../checklists/auth.md) · [vulns/14 auth](../vulns/14-auth-session-jwt-oauth-saml.md)
