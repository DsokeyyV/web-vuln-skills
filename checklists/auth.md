# Authentication, Session, and SSO Checklist

> Authorized testing only. Authentication bugs give the highest impact per request, so stay low-volume, avoid locking out real accounts, and never test on production user identities. Use dedicated test accounts and stop once a bypass is proven. Pair with [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) and [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md).

**Engagement:** `$ENGAGEMENT` · **Target:** `$TARGET` · **IdP / SSO:** ____________ · **Test accounts:** ____________

## 0. Scope & Test Accounts

- [ ] Auth endpoints in scope (login, register, reset, MFA, token, SSO callbacks)
- [ ] Identity provider and third-party SSO endpoints confirmed in scope (or excluded)
- [ ] Test accounts created for each role, tenant, and MFA state
- [ ] Account lockout thresholds and rate limits known before testing
- [ ] Low-volume rule acknowledged: no credential spraying, no brute force, no real-user targeting
- [ ] Mail/SMS inboxes controlled by the tester; verification and reset links captured for test accounts

## 1. Registration & Onboarding

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md)

- [ ] Duplicate registration tested (case, whitespace, unicode, email aliases, trailing dot)
- [ ] Email/phone verification enforcement tested (unverified account access before verify)
- [ ] Role, tenant, plan, and permission fields tested for mass assignment on register
- [ ] Invite-only / waitlist / domain-restriction bypass tested (invite code tampering, re-use)
- [ ] Registration response compared against login for auto-login or account-takeover paths
- [ ] OAuth-based registration tested for unverified-email trust and account pre-hijacking
- [ ] Onboarding steps tested for skipping, replay, and premature feature access
- [ ] Username/email normalization differences checked between register, login, and reset

## 2. Account Enumeration

- [ ] Login responses compared for valid/invalid users (message, status, length, timing, headers)
- [ ] Registration tested for "email already exists" enumeration (single probe per test address)
- [ ] Password reset response compared for existing vs non-existing accounts
- [ ] Invite, referral, and team-membership flows checked for user existence leaks
- [ ] MFA state enumerated via responses (does the app reveal whether MFA is enabled?)
- [ ] Lockout behavior compared for existing vs non-existing users
- [ ] Timing differences measured over repeated requests (median, not single sample)
- [ ] Third-party signup / SSO error messages checked for account existence
- [ ] Enumeration impact rated realistically (low unless it enables reset or MFA attacks)

## 3. Password Policy & Brute-Force Safeguards

Manual, low-volume testing only. Never run credential stuffing, password spraying, or high-rate attempts.

- [ ] Minimum length and complexity requirements checked (client-side bypass only with permission)
- [ ] Server-side enforcement confirmed (client-only checks bypassed with one request)
- [ ] Common/breached password rejection checked with one or two test values
- [ ] Account lockout threshold observed at low volume (stop before locking a test account)
- [ ] Rate limiting observed (per-IP, per-account, per-device, global)
- [ ] Rate-limit bypass hypotheses noted (IP-spoof headers, case changes) and tested minimally if allowed
- [ ] CAPTCHA / proof-of-work enforcement checked at the server, not just the client
- [ ] Error messages do not reveal whether the password or username was wrong
- [ ] Password storage not observable directly; note if leaked via errors or API responses

## 4. Login Logic & Response Manipulation

Reference: [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md)

- [ ] Baseline valid/invalid logins captured with status, length, and body hash
- [ ] Response manipulation tested (`200` status override, body field tweaks, redirect manipulation)
- [ ] Type juggling tested (`password[]=`, JSON `true`/`0`/`null`, magic hashes where PHP)
- [ ] SQL/NoSQL/LDAP injection in username/password tested at low volume
- [ ] Empty password, missing password field, and duplicate parameters tested
- [ ] Alternate content types tested (JSON vs form, XML, multipart)
- [ ] Login CSRF tested (attacker logs victim into attacker account)
- [ ] "Remember me" and persistent-login tokens reviewed for weak derivation
- [ ] Login from multiple sessions/devices reviewed for session isolation

## 5. MFA / 2FA

Reference: [vulns/20-race-conditions.md](../vulns/20-race-conditions.md) · [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md)

- [ ] Enrollment tested (MFA enabled without verifying factor; re-enrollment on existing account)
- [ ] Verification tested with invalid, expired, reused, and other-user codes (few attempts only)
- [ ] TOTP implementation reviewed (secret exposure, time-step window, replay)
- [ ] MFA bypass tested (direct endpoint access after step 1, forced browsing, response manipulation)
- [ ] MFA reset / recovery tested (support flow, email reset, backup code abuse, IDOR on user ID)
- [ ] Backup codes reviewed (strength, single use, storage, regeneration)
- [ ] "Remember this device" cookies tested (forgery, theft, expiry, scope)
- [ ] MFA requirement enforced server-side on all auth paths (API, mobile, OAuth, SSO)
- [ ] Race conditions tested on MFA verification and backup-code use (only where permitted)
- [ ] Phone/SMS fallback reviewed (SIM swap assumptions, code reuse, delivery leaks)
- [ ] Downgrade tested (disable MFA via CSRF, API, or profile update without re-auth)

## 6. Password Reset

Reference: [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md) · [vulns/20-race-conditions.md](../vulns/20-race-conditions.md)

- [ ] Reset token entropy and format assessed (length, randomness, predictability, timestamp)
- [ ] Token expiry checked (short-lived, server-enforced, invalidated after use)
- [ ] Single-use enforcement tested (replay the same token)
- [ ] Token binding checked (user ID, email, session; IP/UA not solely relied upon)
- [ ] Host header poisoning tested in reset links (`Host`, `X-Forwarded-Host`, absolute URLs)
- [ ] Reset token leakage checked (Referer, third-party resources, logs, forwarded email)
- [ ] Delivery channel reviewed (link or OTP in email/SMS; no token in server logs)
- [ ] IDOR tested on reset endpoints (user ID/email parameter tampering)
- [ ] Response manipulation tested on reset completion (forced 200, status fields)
- [ ] Race conditions tested on token redemption (permitted scope; single-packet attempts)
- [ ] Reset flow tested for account takeover via email change or MFA reset chaining
- [ ] Reset link redirects tested for open redirect and token exfiltration

## 7. Email & Phone Verification

- [ ] Verification tokens checked for entropy, expiry, and single use
- [ ] Verification bypass tested (unverified user calling authenticated endpoints, API access)
- [ ] Changing email tested (re-verification required? old email notified? token bound?)
- [ ] Verification token bound to account/email (not reusable across accounts)
- [ ] OTP rate limit and attempt limit checked at low volume
- [ ] OTP reuse, predictability, and race conditions tested only where permitted
- [ ] Email/phone change flows tested for account takeover and MFA reset abuse

## 8. Session Management

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md)

- [ ] Cookie flags reviewed (`Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, `__Host-`/`__Secure-`)
- [ ] Session ID entropy and length assessed (decodable, sequential, timestamp-based)
- [ ] Session rotation tested at login (new session issued; old session invalidated)
- [ ] Session fixation tested (pre-login session ID reused after authentication)
- [ ] Session rotation tested on privilege change and MFA completion
- [ ] Logout tested server-side (cookie replay after logout must fail)
- [ ] Global logout / "logout all devices" tested
- [ ] Concurrent session limits and behavior reviewed
- [ ] Token in URL checked (query strings, fragments, redirects, Referer leakage, cache)
- [ ] Session token leakage via cache tested (shared cache storing authenticated responses)
- [ ] Session timeout checked (idle and absolute, server-enforced)
- [ ] Cross-subdomain cookie scope and session sharing reviewed

## 9. JWT

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [payloads/jwt-oauth.md](../payloads/jwt-oauth.md)

- [ ] Token structure decoded (header, payload, signature) and claims catalogued
- [ ] `alg: none` and case/whitespace variants tested
- [ ] Algorithm confusion tested (RS256 → HS256 with public key as HMAC secret)
- [ ] Weak HMAC secret tested with a small local wordlist only (jwt_tool/hashcat)
- [ ] `kid` injection tested (path traversal, SQLi, key confusion, null/empty)
- [ ] `jku` / `x5u` / `jwk` header injection tested with a key you control (`$ATTACKER`)
- [ ] Claim tampering tested (`role`, `is_admin`, `tenant`, `sub`, `email`, `scope`, `aud`, `iss`)
- [ ] Expiry and `nbf` enforcement tested (expired token replay, clock skew)
- [ ] Token revocation tested (logout, password change, MFA change, role change)
- [ ] Token acceptance across services (audience/issuer enforcement)
- [ ] Refresh token flow reviewed (rotation, reuse detection, binding, storage)
- [ ] Signature stripped / malformed token errors reviewed (no stack traces)

```bash
# Decode and inspect a JWT payload without external tools
cut -d. -f2 <<< "$TOKEN" | tr '_-' '/+' | base64 -d 2>/dev/null
# jwt_tool quick checks (authorized scope only)
python3 jwt_tool.py "$TOKEN" -T
```

## 10. OAuth / OIDC

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [vulns/05-cors.md](../vulns/05-cors.md)

- [ ] Flows mapped (authorization code, implicit, hybrid, client credentials, device, PKCE)
- [ ] `redirect_uri` validation tested (open redirect, path traversal, subdomain, userinfo tricks)
- [ ] `state` parameter tested (missing, static, not bound to session → login CSRF)
- [ ] PKCE enforced for public clients (missing or downgraded `code_challenge`)
- [ ] Authorization code reuse and code injection tested
- [ ] Scope escalation tested (request extra scopes, consent bypass, token scope mismatch)
- [ ] Account linking tested (link attacker identity to victim, pre-hijack via unverified email)
- [ ] Token leakage checked (Referer, fragment, logs, redirects, `postMessage`)
- [ ] ID token validation tested (`iss`, `aud`, `exp`, signature, `alg`, `nonce`, `at_hash`)
- [ ] Access token audience and downstream API validation tested
- [ ] Client secret exposure checked in public clients/JS/mobile apps
- [ ] CORS on token/API endpoints reviewed for cross-origin token theft

## 11. SAML

Reference: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [vulns/07-xxe.md](../vulns/07-xxe.md)

- [ ] SAML response structure captured and decoded (base64 + XML)
- [ ] Signature validation tested (unsigned assertion, removed signature, weak canonicalization)
- [ ] XML Signature Wrapping (XSW) tested with standard variants
- [ ] Signature position tested (signed response vs signed assertion, both)
- [ ] Replay tested (reuse an assertion; check `InResponseTo`, `NotOnOrAfter`, `NotBefore`)
- [ ] `RelayState` tested for open redirect and state tampering
- [ ] XXE tested in SAML XML input (file read, SSRF, OOB) with callback proof
- [ ] Attribute mapping tested (role/email/nameID injection, duplicate attributes)
- [ ] IdP-initiated vs SP-initiated flows tested for state/session binding
- [ ] Certificate handling tested (expired/embedded key, trust store confusion)
- [ ] Audience and recipient validation tested

## 12. Account Linking & SSO

- [ ] Linking requires authentication and verification of the target identity
- [ ] Unlinking tested for lockout or takeover (link victim → attacker, then unlink)
- [ ] Email trust model tested across IdPs (verified vs unverified email claims)
- [ ] Multiple IdPs tested for account collisions (same email, different `sub`)
- [ ] SSO-only accounts tested for password reset or local login bypass
- [ ] Domain-based SSO enrollment tested (can attacker join a domain/tenant?)
- [ ] Just-in-time provisioning tested for role/attribute injection

## 13. Admin & Sensitive Actions

- [ ] Re-authentication / step-up required for email change, password change, MFA change, API keys
- [ ] Step-up enforced server-side and not bypassable by direct API call
- [ ] Sensitive actions tested for CSRF (see next section)
- [ ] Admin impersonation tested for audit and consent controls
- [ ] Password change tested for session invalidation of other sessions
- [ ] Account deletion tested for data access and token invalidation

## 14. CSRF on Auth Endpoints

Reference: [vulns/04-csrf.md](../vulns/04-csrf.md)

- [ ] Login CSRF tested (force victim into attacker's account, then observe data capture)
- [ ] Logout, registration, and email-change CSRF tested
- [ ] MFA enable/disable CSRF tested
- [ ] Password change CSRF tested
- [ ] OAuth consent and account-link CSRF tested
- [ ] SameSite behavior verified in a real browser (Lax vs Strict, top-level GET forms)
- [ ] Token validation checked (per-session, per-request, not only double-submit cookie)

## 15. Host Header in Emails & Links

Reference: [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md)

- [ ] Reset, verification, invite, and notification emails inspected for absolute URLs
- [ ] `Host` and `X-Forwarded-Host` influence on email links tested
- [ ] `X-Forwarded-Server`, `Forwarded`, and `X-Original-URL` tested where proxies are present
- [ ] Open redirect on email links tested with `$ATTACKER` as destination
- [ ] CRLF injection in header-derived email fields tested with callback evidence

## 16. Default Credentials

- [ ] Admin panels and management interfaces checked for documented default credentials (single attempt)
- [ ] Product/vendor default accounts verified against official documentation
- [ ] Default credentials tested on in-scope test/staging hosts only; no spraying or guessing

## 17. Logging & Monitoring Checks

- [ ] Failed and successful logins produce observable audit entries with timestamps
- [ ] Password reset, MFA change, email change, and account deletion logged
- [ ] Account lockout and rate-limit events observable
- [ ] No secrets (passwords, tokens, OTPs) written into client-visible logs or URLs
- [ ] Log injection tested where auth events render in admin dashboards

## 18. Evidence & Cleanup

- [ ] Each finding reproduced with raw requests, two accounts, and timestamps
- [ ] Screenshots used only as supporting evidence, not the sole proof
- [ ] Tokens, cookies, and reset links redacted in the report
- [ ] Root cause stated (missing check, weak token, misconfiguration, logic flaw)
- [ ] Impact demonstrated vs potential clearly separated; chain labeled validated vs hypothetical
- [ ] CVSS 3.1 scored; `PR`/`UI` weights justified by the attack path
- [ ] Remediation gives primary fix plus defense in depth (rate limits, monitoring, token hardening)
- [ ] Test accounts, MFA enrollments, tokens, and linked IdP identities removed
- [ ] Changed password/email on test accounts reverted or accounts deleted; cleanup log delivered

**Related:** [checklists/web-app.md](web-app.md) · [checklists/api.md](api.md) · [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [vulns/04-csrf.md](../vulns/04-csrf.md) · [vulns/05-cors.md](../vulns/05-cors.md) · [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md) · [vulns/20-race-conditions.md](../vulns/20-race-conditions.md) · [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md)
