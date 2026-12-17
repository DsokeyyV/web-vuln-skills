# 03 — Auth Logic, Session, MFA, and Reset Bypass Patterns

> **Level:** Intermediate → Advanced · **Use with:** [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md) · [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md) · [payloads/jwt-oauth.md](../payloads/jwt-oauth.md) · [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md) · [checklists/auth.md](../checklists/auth.md)

---

## TL;DR

Auth bypass is usually a **logic/state problem**, not a crypto break. This card is a fast lookup of bypass patterns for: password reset, OTP/MFA, login state skipping, session/cookie tampering, JWT claims, OAuth/OIDC, SAML, and account enumeration. Every pattern needs **proof on your own accounts/lab**; impact requires the token/session actually being accepted by protected endpoints as another identity or role.

> **Safety:** Use your own accounts/test tenants/lab apps. Never target real admin/user accounts, brute-force real OTPs, or change roles/data outside explicit scope. Reset flows send emails — don't spam. If you accidentally access real user data, stop and report.

---

## 1. Where to look first

| Auth flow | High-value checkpoints |
|---|---|
| Login | Alternate endpoints (API/mobile/legacy), response trust, state skip, MFA bypass, rate limit, user enumeration |
| Registration | Duplicate email/username, unverified account takeover, invite/verification code, role/plan mass assignment, auto-login before verification |
| Password reset | Link host poisoning (`Host`/`X-Forwarded-Host`), token leak/reuse/expiry/binding, flow parameter tampering, IDOR on reset requests, response race, unverified email claim |
| Email/phone verification | Code reuse, code in response, verify-for-other-email, race during email change, token not bound to session |
| MFA/OTP | Skip/enroll/disable logic, re-auth requirement, backup codes, remember-device cookie, replay/race, rate limits, factor swap |
| OAuth/OIDC | redirect_uri, state, PKCE, unverified email linking, token leakage, SSO domain restrictions |
| SAML | XSW, partial signature validation, comment/CDATA tricks, replay, audience/recipient/issuer checks, XXE |
| Sessions | Rotation on login/logout, invalidation on password/MFA/role change, fixation, cookie flags/scope, concurrent sessions, remember-me |
| JWT | alg none/confusion, kid/jku/x5u/jwk, weak HMAC, claim trust (`role`, `sub`, `email`, `aud`, `iss`, `exp`), token type confusion (access vs refresh vs ID) |
| Admin/roles | Server-side enforcement vs UI-only, impersonation, role assignment endpoints, GraphQL/REST admin mutations |

---

## 2. Password reset bypass patterns

### 2.1 Link host poisoning

```http
POST /password/forgot HTTP/1.1
Host: $TARGET
X-Forwarded-Host: $COLLAB
Content-Type: application/x-www-form-urlencoded

email=your-test-account@example.com
```

Check email: link to `https://$COLLAB/reset?token=...` → token leaks to attacker. Also try `Forwarded: host=$COLLAB`, `X-Forwarded-Server`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Proto: http`, duplicate `Host`, absolute-form request target. Details: [vulns/18-host-header-open-redirect-crlf.md](../vulns/18-host-header-open-redirect-crlf.md).

**Reset link hijack via open redirect:** reset email link uses an allowlisted redirect endpoint with `?next=...` attacker controls → token forwarded to attacker or leaked via Referer.

### 2.2 Token weaknesses

- **Token in response/JS/HTML:** `POST /forgot` response may include token or masked token → reset any account if you know email. Check response JSON/headers/HTML comments/JS.
- **Token reuse:** use a token twice, reset the password twice, or keep using the token after a password change or after requesting another token. Check whether new-token issuance invalidates previous tokens; test on your own account.
- **No expiry / long expiry:** old reset token still works days/weeks later.
- **Token bound to nothing / weak binding:** token only proves knowledge, not user (`reset?token=X&email=victim@example.com` allows changing which email is reset). Test swapping `email`/`userId` params in reset confirmation request while using your own valid token.
- **Predictable token:** sequential IDs, timestamps, short numeric codes, base64 of email/time, MD5 of known values. Compare tokens for several own accounts/requests; test patterns (token reset code length/entropy).
- **Token leaks:** `Referer` header to third-party scripts/images on reset page (token in query → analytics/CDN logs), browser history, cache ([17](../vulns/17-cache-poisoning-deception.md)), server logs, reset email forwarded/CC.
- **Token in fragment/JS:** SPA reset page reads token from fragment/query and calls API; check for DOM XSS or token exfil via third-party scripts.
- **Reset code brute force / not rate-limited:** numeric OTP for reset without limit; prove with small N and report (don't brute real accounts).
- **Reset race:** parallel completions with same token → two password changes/sessions ([20](../vulns/20-race-conditions.md)).
- **Reset token in email as HTML injection / header injection:** user-controlled name/email in reset email → HTML injection/phishing or CRLF email headers ([18](../vulns/18-host-header-open-redirect-crlf.md)).

### 2.3 Flow/parameter tampering

- Reset step 1 returns hidden `reset_token`/`user_id`; step 2 accepts `user_id`/`email` from client → change to victim/test account and set password using own token.
- Step skipping: call step 2/3 directly with only `email` or `userId`, no token (`POST /reset {"email":"victim","password":"new"}`) — broken logic.
- HTTP method/content-type variations: endpoint checks token in GET/UI path but API `PUT /user/{id}` accepts password without token.
- Verification code vs password reset confusion: code issued for signup/email verify accepted by reset endpoint or vice versa (token purpose not bound).
- Email change without verification → change victim/test account's email via IDOR/mass assignment/reset token → reset → ATO ([chains/07-idor-to-takeover.md](../chains/07-idor-to-takeover.md)).
- Unverified email registration takeover (pre-account takeover): register `victim@example.com` without verifying; victim later registers/resets; app merges/unverified account becomes tied to victim's verified email or vice versa. Test with your own two mailboxes/lab.
- Case, whitespace, and Unicode-normalization variations in email (`victim@example.com `, uppercase, homoglyphs) that might bypass duplicate checks or match another account. Test only with your own accounts.

---

## 3. MFA / OTP bypass patterns

### 3.1 State machine skipping

```text
Step 1: POST /login (correct password) → 200 {"mfa_required":true, "pre_auth_token":"..."}
Step 2: POST /mfa/verify {"code":"..."} → session cookie

Try:
- Use pre_auth_token/cookie on protected endpoints directly: GET /api/me, /dashboard
- Change response JSON to {"mfa_required":false} and follow the redirect; this is only a client-side bypass if the server also accepts the resulting state. Confirm by calling an authenticated endpoint.
- Access /mfa/setup, /account, /admin with pre-auth cookie
- Call step 2 with no code / empty code / code=000000 / omit mfa param
- Omit MFA step by repeating login with remember=1/trusted_device=true or alternate login endpoint
- Alternate login path: test whether MFA applies on every route — OAuth/social, magic link, API token, basic auth, legacy endpoint, mobile endpoint
```

### 3.2 OTP/code logic

- **Response/status manipulation:** intercept failed verify, change `{"verified":false}`→`true`/`401`→`200`; if client sets cookie/localStorage flag and app trusts client-only checks, bypass; verify server actually accepts session.
- **Code in response/debug:** check response headers/JSON (`otp`, `debug_code`, `X-Otp`), cookies, logs; SMS/email code in API response is account takeover.
- **Reuse:** same OTP valid multiple times (within window/after success); old OTP valid after requesting new code; code valid across sessions/accounts.
- **Not bound to account/session:** request OTP for your own account, use it with victim/test account email/username (`POST /mfa/verify {"email":"B","code":"<your valid code>"}`). Test with your own two accounts.
- **Brute force/rate limit:** missing lockout, per-IP-only limits (rotate source IP only within authorized scope; never abuse), unlimited resend, error-message differences (code length/timing). 4–6 digit codes are brute-forceable when no effective limit exists. Prove with a small number of guesses on your own account and report feasibility.
- **Race:** parallel verify attempts increase attempts beyond limit; same code accepted twice ([20](../vulns/20-race-conditions.md)).
- **Backup/recovery codes:** predictable, unlimited reuse, leaked in response/API, codes for other users, disable MFA via backup code without marking used; check `/api/mfa/backup-codes` GET.
- **Remember-device cookie:** decode it and test tampering (`base64(user_id)`, unsigned JSON, `trusted=1`), reuse after MFA change/logout, and whether it is bound to the device/user/password version. Test on your own account; if you can craft a trusted cookie for your own account, that is an MFA bypass.
- **TOTP secret exposure:** `/api/mfa/setup` or `/api/users/<id>` returns the TOTP secret/QR for your account; check for IDOR/BOLA using your own two accounts only; look for secrets in HTML/JS/logs. If another user's secret leaks (test with your own B account), an attacker can generate valid codes.
- **MFA disable/enroll:**
  - `POST /api/mfa/disable` without password/re-auth/OTP → session-only; CSRF if no token/SameSite (form POST from attacker site while victim logged in) → disable MFA ([vulns/04-csrf.md](../vulns/04-csrf.md)).
  - **Enroll new factor** without verifying old factor/password → attacker with hijacked session adds their own TOTP/WebAuthn/passkey → persistent ATO.
  - **Factor change during login/pre-auth:** test whether a pre-auth state permits enrolling MFA or changing email (partial-session permission bug).
  - **MFA type downgrade:** test whether a user with WebAuthn can be forced to SMS/email via `method=sms`; SMS/email interception or leaks in responses then become relevant.
- **TOTP replay:** same TOTP code accepted twice within window if server doesn't track last-used counter; test own account.
- **WebAuthn/passkey:** origin/RP ID validation, challenge reuse, user verification not required, credential ID enumeration, registration without auth; lab/advanced.

---

## 4. Login/session bypass patterns

- **Response manipulation / forced browsing:** front-end-only redirect after login; try direct URLs (`/admin`, `/dashboard`) after failed login or with pre-auth cookie.
- **SQL/NoSQL injection in login** → auth bypass as first user/admin ([01](../vulns/01-sql-injection.md), [02](../vulns/02-nosql-ldap-xpath.md)); test with own/lab instances, don't bypass real admin accounts without permission.
- **Default/hardcoded credentials:** vendor defaults, demo accounts, backdoor accounts, credentials in JS/source/config ([21](../vulns/21-information-disclosure-secrets-misconfig.md)); test only authorized/lab.
- **User enumeration:** response differences (message, status, timing, lockout behavior) on login/register/forgot password/OTP request; check `email` vs `username`, case-insensitivity, trims, Unicode normalization. Enables credential stuffing/phishing; rate limits matter. Proof: compare responses for known own account vs non-existent (timing stats); don't enumerate real users at scale.
- **Session fixation:** set session cookie/URL param before login; after login same ID authenticated → attacker who knows ID hijacks. Test: attacker gets session ID (`GET /`), sends victim link with `;jsessionid=...` or crafts cookie if accepted, victim logs in (use your own second browser/session), attacker uses ID.
- **Session rotation failures:** login doesn't rotate session ID (fixation), logout doesn't invalidate server-side session (old cookie works), password change doesn't invalidate other sessions, role change/removal doesn't invalidate, MFA change doesn't invalidate.
- **Concurrent sessions/remember-me:** remember-me token not revoked on logout/password change; refresh token unlimited lifetime; family rotation missing → token replay after rotation.
- **Cookie parsing:** duplicate cookies (path-scoped), `Domain` scope, `__Host-`/`__Secure-` prefixes missing, cookie tossing from subdomain, `SameSite=None` without Secure, cookie value base64/JSON tampering (`admin=false`), signed cookie with weak/known secret (Flask SECRET_KEY leak, Laravel APP_KEY, Java serialized remember-me).
- **Session ID entropy:** short/sequential/predictable IDs, time-based, MD5 of username; sample many own sessions and analyze.
- **Guest/anonymous sessions:** merge-cart/convert-guest flows that keep privileges; "login as" / impersonation endpoints; switch-account features.
- **IP/device trust:** `X-Forwarded-For: 127.0.0.1` bypass for admin/localhost-only endpoints (only if proxy misconfig); `X-Forwarded-User`, `X-Remote-User`, `X-Authenticated-User`, `X-Original-URL` headers trusted by app; test with own account/lab.

---

## 5. JWT bypass patterns (quick reference)

Full payloads: [payloads/jwt-oauth.md](../payloads/jwt-oauth.md). Mechanics: [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md).

| Bypass | How | Test signal |
|---|---|---|
| `alg: none` | Header `{"alg":"none"}` or `None`/`NONE`/`nOnE`; empty signature (with/without trailing dot) | Server accepts modified payload without valid signature |
| Algorithm confusion RS256→HS256 | Sign HS256 using server's RSA public key (JWKS/TLS cert) as HMAC secret | Token accepted; need public key PEM exact bytes |
| `jwk` header injection | Embed attacker RSA public key in header `jwk`; sign with attacker private key | Server trusts embedded key |
| `jku`/`x5u` injection | Point to attacker JWKS URL (with matching `kid`); serve key | Server fetches attacker URL (callback) and accepts token |
| `kid` injection | `kid=../../../../dev/null` (+ sign HMAC with empty key), SQLi in `kid` lookup, command injection, path to known file | Server picks attacker-influenced key |
| Weak HMAC secret | Crack offline (`hashcat -m 16500`, jwt_tool wordlists) then forge | Secret in wordlist; can sign arbitrary claims |
| Claim tampering (with key/leak) | Change `sub`/`role`/`isAdmin`/`email`/`tenant`; re-sign | Server trusts claim for authz/identity |
| Expired/not-yet-valid accepted | Use expired token, `exp` far future, remove `exp` | Server doesn't validate time |
| `aud`/`iss` not validated | Token from another service/env/audience accepted | Cross-service token reuse |
| Signature not verified / partial | Remove signature; alter payload; flip signature bytes; accept malformed base64 | Token accepted |
| Token type confusion | Use refresh token as access token, ID token as access, access token from another client/scope | Endpoint accepts wrong token type/scope |
| JWT in localStorage + XSS | Steal via XSS ([chains/02](../chains/02-xss-to-account-takeover.md)) | Persistent access/refresh token theft |
| `zip`/`crit`/header confusion | Nested JWT (JWE), `crit` headers, duplicate keys in JSON header/payload (parser differentials) | Different parsers pick different values (advanced/research) |

**Decoder/encoder helper:**

```bash
# Decode header/payload
cut -d. -f1 <<< "$JWT" | tr '_-' '/+' | base64 -d 2>/dev/null; echo
cut -d. -f2 <<< "$JWT" | tr '_-' '/+' | base64 -d 2>/dev/null | jq .
# jwt_tool quick checks (authorized lab/own token only)
# python3 jwt_tool.py "$JWT" -T          # tamper mode (interactive)
# python3 jwt_tool.py "$JWT" -C -d wordlist.txt   # crack HMAC secret
```

---

## 6. OAuth / OIDC bypass patterns

- **redirect_uri:**
  - `redirect_uri=https://app.example/callback/../attacker`? (normalization), path traversal on callback, wildcard subdomain.
  - `redirect_uri=https://app.example/callback?next=https://$ATTACKER` — open redirect on registered callback path ([vulns/18](../vulns/18-host-header-open-redirect-crlf.md)).
  - Append path/query/hash (`https://app.example/callback/evil`, `@`, `%2f`, `%23`, `%2e%2e`), extra params (`redirect_uri=good&redirect_uri=evil`), different port/scheme.
  - Subdomain takeover on allowlisted callback domain → steal codes.
  - Registered `localhost`/custom-scheme redirects on mobile (code interception via malicious app/deep link) — scope-specific.
  - Implicit/hybrid `response_type=token id_token` → tokens in fragment leak via Referer/JS/XSS.
  - Missing PKCE or `code_challenge_method=plain`, `code_verifier` not bound, verifier in JS.
  - `state` missing/unvalidated → login CSRF / account confusion; `nonce` missing → ID token replay.
  - Token endpoint accepts redirect_uri mismatch/client secret in public clients.
- **Account linking / email trust:**
  - `email_verified=false` accepted → register IdP account with victim's email (own test IdP/mail) → login to victim's local account.
  - Linking by email without confirmation: attacker pre-registers `victim@example.com` locally (unverified), victim logs in via Google with same email → app links victim's Google to attacker's local account (attacker knows password) or vice versa. Test with your own two test accounts.
  - `hd`/domain restriction missing: any Google account accepted for company SSO.
  - OAuth app consent/redirect to attacker's OAuth app.
- **Token leakage:** fragment in `Referer` (third-party images on callback page), postMessage `*`, logs, browser history; access token in query; refresh token in JS.
- **OIDC specifics:** validate `iss`/`aud`/`azp`/`nonce`/`at_hash`; mix-up attacks (IdP confusion); dynamic client registration; `request_uri` SSRF/open redirect.

---

## 7. SAML bypass patterns

- **XML Signature Wrapping (XSW):** move signed assertion/response to another location while injecting a forged assertion with attacker identity/role; application validates signature of one element but uses another. Variants XSW1–XSW8 (signature in extension, duplicate assertions, evil assertion before signed one, etc.). Tool: SAML Raider/Burp, `samltool`.
- **Signature bypass:** remove `<Signature>`; signature on Response only while assertion unsigned (or vice versa) and parser uses assertion; signature refers to different ID (`Reference URI` changed); canonicalization quirks; comment injection in NameID (`admin@example.com<!-- -->evil@example.com` where signature validator strips comments but app uses raw text); CDATA; whitespace/attribute normalization.
- **XXE in SAML:** external entity in NameID/AttributeValue → file read/SSRF ([07](../vulns/07-xxe.md)); test in lab with callback.
- **Replay:** resend SAMLResponse (valid within NotOnOrAfter) — missing InResponseTo/one-time use tracking.
- **Audience/recipient/issuer:** change `Audience`/`Recipient`/`Destination`/`Issuer`; use token from staging/another SP on production.
- **Attribute/role injection:** add `role=admin`/groups attribute to assertion (with XSW or weak signature) → admin mapping.
- **ACS URL / RelayState:** open redirect/SSRF via RelayState; ACS endpoint accepts unsolicited (IdP-initiated) assertions from any IdP; self-signed IdP cert/metadata accepted.
- **Certificate confusion:** app accepts metadata URL or cert from request/user config → set own IdP; expired/revoked cert still accepted.

---

## 8. Rate limit & lockout considerations

- **Per-IP vs per-account vs per-device vs per-endpoint:** test from own account; `X-Forwarded-For` variations only if proxy trusts them (authorized scope); IPv6 rotation not for abuse.
- **Counters reset by:** time windows, successful login, password reset, cookie clearing, changing case/whitespace of username, adding null bytes, alternate endpoints, GraphQL aliases/batching, JSON vs form.
- **Race conditions:** parallel requests before counter increments ([20](../vulns/20-race-conditions.md)); test small N.
- **Lockout as DoS:** report if attacker can lock arbitrary accounts (account lockout abuse); impact may be medium; don't actually lock real accounts.
- Never brute-force real accounts/OTPs; prove mechanism with few requests on own account and report feasibility/rate math.

---

## 9. Quick triage matrix: is it a finding?

| Observation | Finding? | Needs proof |
|---|---|---|
| Login response `{"success":false}` can be edited to `true` but server doesn't accept session | Usually no | Server accepting session/protected endpoint |
| MFA page skippable in UI but API rejects pre-auth token | No | Pre-auth token accepted by protected API |
| Reset token in response of forgot endpoint | Yes (Critical/High) | Use token to reset own test account |
| Reset link uses Host header | Yes (High/Critical) | Email/link shows attacker host with valid token |
| User enumeration (different message) | Usually Low/Medium | Concrete impact (no rate limit, enables spray/reset); plain email enumeration often informational |
| Session ID not rotated on login | Yes (Medium/Low depending) | Demonstrate fixation with attacker-planted cookie/ID |
| Logout doesn't invalidate session | Yes (Medium) | Replay old cookie after logout |
| JWT `alg:none` accepted | Yes (Critical) | Forged token accesses protected/admin endpoint |
| Weak JWT secret cracked | Yes (Critical) | Cracked secret + forged token accepted (lab/own account) |
| OAuth state missing | Often Low/Medium | Demonstrate login CSRF/account confusion with own accounts |
| OAuth unverified email linking | Yes (High/Critical) | Take over own test account via unverified IdP email |
| SAML XSW | Yes (Critical) | Injected admin assertion accepted on lab/test account |
| Rate limit missing on login | Low/Medium | Feasible brute force with realistic guesses; don't actually brute real accounts |
| MFA missing on alternate login path | Yes (High/Critical) | Login as own account without MFA via that path |
| Remember-me cookie unsigned/tamperable | Yes (High) | Craft cookie for own account and access without password/MFA |

---

## 10. Tooling and labs

- **Burp Suite:** Repeater (manual tampering), Intruder (only small, safe tests), **Autorize** (authorization), **JWT Editor** (JWT attacks), **SAML Raider** (SAML), **Param Miner** (reset link headers/Host).
- **jwt_tool** (ticarpi) — decode, tamper, crack (`-C`), test alg none/confusion/kid/jku; **hashcat** `-m 16500` (JWT HMAC) / john; **jwt-secrets** wordlists.
- **SAML:** SAML Raider Burp extension, `saml-toolbox`, `samltool.com`; local IdP/SP lab (Keycloak, SimpleSAMLphp, Shibboleth).
- **OAuth labs:** OAuth 2.0 playground (oauth.com), OAuthTools, PortSwigger OAuth labs, local Keycloak/Auth0 dev tenants with your own test users.
- **Labs:** PortSwigger Web Security Academy Authentication labs, JWT labs, OAuth labs, SAML labs; DVWA/WebGoat/Juice Shop auth challenges; HackTheBox/TryHackMe auth rooms.

---

## 11. Remediation quick reference

| Area | Fix |
|---|---|
| Reset links | Server-side canonical origin (`APP_URL`), never Host/forwarded headers; high-entropy single-use hashed tokens bound to user+purpose, short TTL, invalidate on use/password change; no token in responses/Referer; `Referrer-Policy: no-referrer` on reset pages; atomic verify |
| Reset/email-change logic | Bind token to exact user+email; verify new email before switch; atomic state changes; no partial-session full access |
| MFA | Server-side state machine; scoped short-lived pre-auth token not accepted on protected routes; rate limit + lockout on OTP attempts atomically; single-use OTP; bind OTP to account+session+purpose; require current password/WebAuthn to change/disable MFA; notify; invalidate sessions on factor change; backup codes hashed/single-use |
| Sessions | Rotate ID on login/privilege change; server-side invalidation on logout/password/MFA/role change; `__Host-` cookies, HttpOnly/Secure/SameSite; short expiry + idle timeout; signed/encrypted device cookies bound to password/user version; session management UI |
| JWT | Algorithm allowlist per token type, reject `none`; server-controlled key lookup; ignore/allowlist `jku`/`x5u`/`jwk`; sanitize `kid`; strong secrets/asymmetric keys + rotation; validate iss/aud/exp/nbf/sub/token_use; roles from authoritative store; bind tokens to session/audience; revocation for high-value |
| OAuth/OIDC | Exact redirect_uri match; PKCE S256 mandatory; state+nonce single-use bound to session; email_verified + local verification; link by issuer+sub with authenticated confirmation; validate token signature/claims; code flow only; no tokens in URL |
| SAML | Strict XML signature validation per profile over exact assertion/response, trusted IdP metadata allowlist, no XSW; disable DTD/XXE; validate issuer/audience/recipient/destination/InResponseTo/timestamps; replay cache; attribute/role mapping from verified assertion; patched libraries |
| Enumeration/rate limits | Uniform responses/timing for login/register/reset, rate limits per account/action at multiple layers, CAPTCHA/progressive delay, alert on bursts, don't lock out indefinitely (DoS) |
| Monitoring | Alerts for OTP brute force, reset bursts, new admin/role changes, MFA changes, token validation failures, unexpected IdP/OAuth consents, session reuse; notify user on security events |

---

## 12. Checklist

- [ ] Mapped all login/reset/MFA/OAuth/SAML/session flows and alternate endpoints
- [ ] Tested reset Host poisoning, token leak/reuse/binding/tampering, pre-account takeover on own accounts
- [ ] Tested MFA skip, partial sessions, OTP reuse/binding/rate limit/race, backup codes, remember-device, disable/enroll flows
- [ ] Tested session fixation, rotation/invalidation, logout replay, cookie tampering/scope
- [ ] Tested JWT headers/claims/signature validation with own tokens/lab; OAuth/SAML patterns in labs/own test accounts
- [ ] Tested user enumeration and rate limits safely on own accounts
- [ ] Each claimed finding has proof that a protected endpoint accepted the bypassed identity/role
- [ ] No real admin/user accounts targeted; no brute force/DoS/lockout of others; cleanup/reverts done
- [ ] Report maps each flaw to root cause and layered fix

---

## 13. References

- [vulns/14-auth-session-jwt-oauth-saml.md](../vulns/14-auth-session-jwt-oauth-saml.md), [payloads/jwt-oauth.md](../payloads/jwt-oauth.md), [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md), [checklists/auth.md](../checklists/auth.md)
- PortSwigger Web Security Academy authentication/JWT/OAuth/SAML labs; OWASP Authentication/Session Management/JWT/OAuth/SAML Cheat Sheets; OWASP ASVS V2/V3; CWE-287/288/290/304/345/347/362/384/613/640.
- `jwt_tool`, Burp JWT Editor/SAML Raider/Autorize docs; NIST 800-63B.
