# 14 — Authentication, Sessions, JWT, OAuth, and SAML

> **Level:** Zero → Research · **Impact:** Account takeover → tenant/admin compromise → SSO-wide breach · **CWE-287 / CWE-345 / CWE-347 / CWE-384 / CWE-640 / CWE-522** · **OWASP A07:2021 (Identification and Authentication Failures)**

---

## TL;DR

Authentication answers **"who are you?"** and sessions/tokens carry that answer across requests. Bugs fall into five buckets: (1) **login logic** — default creds, weak lockout, user enumeration, SQL/NoSQL injection, response manipulation; (2) **account recovery** — reset-token leaks, Host-header poisoning, weak tokens, OTP flaws; (3) **MFA** — bypasses, response/state bugs, step skipping; (4) **session/token handling** — fixation, missing revocation, predictable tokens, JWT verification flaws (`alg:none`, key confusion, weak secrets, `kid`/`jku` injection); (5) **federated login** — OAuth/OIDC (state, redirect_uri, PKCE, account linking) and SAML (signature wrapping, XML parsing, assertion validation). Minimal proof: log in as your own second test account or bypass a factor on an account you own. Fix: vetted identity libraries, server-side session state, exact redirect allowlists, strict token validation, and re-auth for sensitive changes.

---

## 1. First principles

### 1.1 The identity pipeline

```text
credentials / IdP assertion
        │
   ┌────▼─────┐   verify + bind to principal
   │  LOGIN   │──────────────────────────────┐
   └────┬─────┘                              │
        │ issue session cookie / token       │
   ┌────▼─────┐   every request             │
   │  SESSION │  cookie / JWT / opaque token│
   └────┬─────┘                              │
        │ authorize(action, object)          │
   ┌────▼─────┐                              │
   │  ACCESS  │◄─────────────────────────────┘
   └──────────┘
```

Each transition is a trust boundary:

- **Login** must verify credentials without leaking whether an account exists, resist guessing, and resist injection.
- **Recovery/MFA** must bind the recovery factor and second factor to the same user, session, and attempt; tokens/OTPs must be unpredictable, single-use, short-lived, and delivered to the right channel.
- **Session** must be created fresh after login (no fixation), stored server-side (or integrity-protected), expire, revoke, and be unguessable.
- **Federation** must verify the assertion/token cryptographically, check issuer/audience/expiry/nonce/state, and bind the external identity to the correct local account.
- **Authorization** is separate ([13](13-access-control-idor.md)) — authentication bugs often give you a valid session for the wrong principal.

### 1.2 Why auth bugs persist

- Custom auth instead of proven libraries; copy-pasted flows without state/nonce/redirect checks.
- Client-side trust: hiding admin options, decoding role from a client-controlled JWT payload, trusting `X-User` headers from a proxy.
- Multi-step flows where each step is checked in isolation (email verified at step 1, MFA at step 2, but the "current user" can change between steps).
- Token verification implemented with "decode" instead of "verify"; key selection controlled by attacker; algorithm confusion.
- Complex account-linking/recovery rules with edge cases (case/unicode email normalization, unverified IdP emails, aliases, subaddressing).
- Mobile/legacy API versions that lag behind web auth hardening.

### 1.3 Scope note

Authentication testing involves accounts and state. Use only accounts you own/control in scope. For password resets, MFA, and OAuth/SAML, use your own test users and mailboxes; never target real users or brute-force production. See `AGENTS.md` safety tiers.

---

## 2. Where it lives

| Surface | Examples | Typical flaws |
|---|---|---|
| Login | `/login`, `/api/auth/login`, mobile endpoints | User enumeration, weak lockout, response manipulation, SQLi/NoSQLi, default creds |
| Registration | `/register`, invite acceptance | Duplicate email normalization, role/org mass assignment, auto-login flaws |
| Password reset | `/forgot`, `/reset?token=` | Host header poisoning, token leak via Referer, weak/brute-force token, token not bound, user enumeration, reset of other account |
| MFA/OTP | TOTP, SMS, email codes, backup codes | Step skipping, response manipulation, code reuse, unlimited attempts, predictable codes, OTP leak, disabling without re-auth |
| Email/phone verification | `/verify`, change-email flows | Verify your email but victim's account? Same token for all? No binding to session |
| Sessions | Cookies, opaque tokens, JWT | Fixation, no rotation, no logout revocation, long expiry, weak signing, client-side storage XSS |
| JWT | `Authorization: Bearer eyJ...` | `alg:none`, HS/RS confusion, weak secret, `kid`/`jku`/`x5u` injection, claim trust (`role`, `sub`, `email`), no expiry check |
| OAuth/OIDC client | `/oauth/callback`, `/login/oauth` | Missing/weak `state`, redirect_uri bypass, mixing codes, no PKCE for public clients, unverified email linking, implicit flow, token leakage |
| OAuth/OIDC provider | `/authorize`, `/token`, `/userinfo` | Open redirect, scope escalation, consent bypass, token leakage via fragment/Referer |
| SAML SP | `/saml/acs`, `/sso` | XSW, signature not verified, comment truncation, missing audience/recipient/expiry checks, XXE, self-signed cert trust |
| API keys / PATs | tokens pages, integrations | Leaked in JS/logs, no scoping/rotation, long-lived, cross-tenant |

---

## 3. Detection ladder

### Level 0 — Map the auth surface

- Enumerate all auth endpoints and hosts (`api.`, `auth.`, `sso.`, `login.`, mobile API versions).
- Capture full request/response flows in Burp: register → verify → login → MFA → reset → change email/password → OAuth/SAML.
- Record cookie attributes (`Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`, expiry), token storage (localStorage vs cookie), and whether session changes after login/MFA/reset.
- Check for multiple login methods (password, magic link, OAuth, SAML, API keys, JWT) — the weakest path wins.

### Level 1 — Basic login and enumeration checks

- **User enumeration:** compare login errors, timing, status codes, response bodies for valid vs invalid usernames. Try forgot-password, registration, invite, and username checks too.
- **Default creds:** only on labs/authorized test instances; never spray production.
- **Lockout/rate limit:** test a few invalid attempts on your own account; check lockout threshold, IP vs account based, unlock mechanisms. Don't cause denial of service.
- **Response manipulation:** if login returns JSON `{"success":false}` or HTTP 401, try client-side bypass only as a diagnostic (e.g., `success:true`) — if the server actually sets a session, that's a finding; if only the client UI changes, it's not.
- **Injection:** test username/password fields for SQLi/NoSQLi ([01](01-sql-injection.md), [02](02-nosql-ldap-xpath.md)) with harmless probes; a successful login as your own test account via `' OR 1=1--` is strong proof.

### Level 2 — Recovery, OTP, and MFA flows

- **Reset token properties:** length, charset, expiry, single-use, binding to user/email, invalidated on new request/password change/login.
- **Host header poisoning:** trigger a reset for your account while sending `Host`, `X-Forwarded-Host`, `Forwarded` values pointing to `$COLLAB`/`$ATTACKER`; inspect the email link. If it points to attacker host with the token → account takeover chain ([18](18-host-header-open-redirect-crlf.md)).
- **Token leakage:** check Referer to third-party resources on reset pages, JS bundles, API responses, logs.
- **Response manipulation / token in response:** reset endpoints that return the token or a masked code to the client.
- **MFA step skipping:** after password step, try calling post-login endpoints directly, changing `mfa_required`/`verified` in response/state, or using a token issued before MFA.
- **OTP flaws:** reuse of code, unlimited attempts, code tied to session? Request OTP for your number/email then try it on another session/account you own. Test expiry, resend behavior (does new code invalidate old?), and whether completing an OTP for one purpose (login) validates another (reset/changing email).
- **Change email/password:** does it require current password? Does the confirmation link bind to the requesting user? Can you confirm a new email that belongs to the victim account (pre-account takeover)?

### Level 3 — Sessions and tokens

- **Session fixation:** set a pre-auth session cookie, log in as yourself, see whether the session ID changes. If not, check whether an attacker-chosen session ID is accepted.
- **Rotation/revocation:** after logout or password change, is the old session/JWT still valid? After email change/reset, are other sessions revoked?
- **Session cookie parsing:** does the cookie hold a serialized object/JWT? Check for client-side identity (`user_id`, `role`) in the cookie; test tampering.
- **JWT inspection:** decode header/payload (`base64url` JSON), record `alg`, `kid`, `jku`, `x5u`, claims (`sub`, `role`, `admin`, `exp`, `aud`, `iss`). Test:
  - Remove signature / `alg: none` (some libraries accept empty signature).
  - Change payload (`role`, `sub`, `email`) and re-sign if you know/guess secret or find confusion.
  - Algorithm confusion RS256 → HS256 using the server's public key as HMAC secret (lab/version-specific).
  - `kid` injection (path traversal to known file, SQLi in `kid`, command injection, directory traversal).
  - `jku`/`x5u` pointing to attacker JWKS (if server fetches without allowlist).
  - Weak secret offline cracking (`hashcat -m 16500`), only for tokens you obtained in scope.
  - Claim validation: expired token accepted? `nbf` ignored? `aud`/`iss` not checked? Cross-service token reuse?
- **Opaque token properties:** predictability, length, expiry, one-token-per-session, idle timeout.

### Level 4 — OAuth / OIDC

- Capture `/authorize` and `/callback` requests. Identify flow (`response_type=code`, implicit, hybrid, PKCE `code_challenge`).
- **State:** is `state` present? Validated? Bound to session/browser? Can you reuse state from your session in another? Missing/weak state → login CSRF / account linking.
- **redirect_uri:** exact match or weak? Test path traversal, subdomains, open redirect, `#`/`?` tricks, scheme confusion, localhost ports, `javascript:`/`data:` (usually blocked). Only redirect to domains you control/authorized.
- **Code handling:** can a code issued for client A be used at client B? Is a code reusable? Is PKCE enforced? Try `code_challenge` downgrade/omission on public clients.
- **Account linking:** log in with attacker OAuth identity; can you link to victim? Does the app trust `email` from IdP without `email_verified`? Pre-account takeover: register victim email unverified, then victim logs in via OAuth and gets merged into your account, or vice versa.
- **Token leakage:** tokens in URL fragment/query/logs/Referer; implicit flow; postMessage `targetOrigin: "*"` sending tokens; open redirect on callback.
- **Mix-up:** multiple IdPs, dynamic issuer, `iss` parameter not validated.

### Level 5 — SAML

Test only SPs in scope; SAML assertions are base64 XML in `SAMLResponse`.

- Decode and inspect assertion: `Issuer`, `Subject/NameID`, `Audience`, `Recipient`, `Conditions/NotBefore/NotOnOrAfter`, `AuthnStatement`, `AttributeStatement`, signature location (Response vs Assertion), certificate.
- **Signature validation:** remove signature; change NameID/attributes and re-sign with self-signed cert? Test whether SP verifies signature against the configured IdP cert or trusts embedded cert.
- **XML Signature Wrapping (XSW):** move signed assertion/response so the application validates one signed element but consumes another (multiple variants; tool `SAMLRaider`/`saml-raider` in Burp helps).
- **Comment truncation (CVE-2017-11427 style):** `admin@example.com<!-- -->.evil.com` parsed differently by signature canonicalization vs DOM.
- **XXE:** SAML XML parsed with unsafe parser → file read/SSRF ([07](07-xxe.md)).
- **Missing checks:** Audience/Recipient not validated (assertion replay to another SP), expired assertions accepted, replay allowed (same assertion twice), `NameID` format confusion, unsigned AuthnStatement.
- **Certificate trust:** self-signed cert accepted, embedded `<ds:KeyInfo>` trusted instead of configured cert.
- **SAML response as GET vs POST:** ACS accepts unsolicited responses (IdP-initiated) with no request ID correlation; check replay and audience.

---

## 4. Exploitation ladder

### 4.1 Minimal proofs on your own accounts

Examples of clean proofs:

- **Enumeration:** valid email vs invalid email return different error bodies (only on your own test emails).
- **Weak reset token:** two reset tokens for your own accounts have predictable structure or token from account A works for account B (both yours).
- **Host poisoning:** reset email to your own account contains a link to `$COLLAB` with a valid token (you requested it; you own the mailbox).
- **MFA skip:** after password step, a direct request to `/api/me` with the pre-MFA session returns the authenticated profile (your account).
- **JWT tamper:** modify `sub` to your second test account's ID with `alg:none` or weak secret, access that account's profile/API.
- **OAuth state/linking:** link/unlink your own two test identities in a way that grants access to the other test account.
- **SAML signature stripping:** modify NameID to your second test user and log in as that user on a lab SP.

### 4.2 Account takeover patterns

| Path | Steps | Notes |
|---|---|---|
| **Reset token leak** | Trigger reset → leak token via Host poisoning / Referer / response / logs → reset victim password | Use own second account to prove cross-account impact |
| **Reset token not bound** | Request reset for account A → use token/code on account B | Test token binding to user ID/email/session |
| **OTP reuse / cross-purpose** | OTP from login works for reset or vice versa; OTP for one account works for another | Check single-use, purpose, binding |
| **Pre-account takeover** | Register victim's email unverified → victim later signs up via OAuth → account merge gives attacker access | Also via change-email without verification or duplicate accounts case/unicode |
| **OAuth missing state** | Initiate OAuth login with your IdP account → capture callback URL → make victim visit → victim linked to your IdP identity | Or link your IdP to victim via CSRF |
| **OAuth redirect_uri** | Redirect code to attacker-controlled URL (open redirect/subdomain) → exchange for token | Check exact matching and path traversal |
| **JWT `alg:none`** | Change payload → clear signature → server accepts | Depends on library/config |
| **JWT weak secret** | Crack HS256 secret → forge `sub`/`role` | Offline, on your own token |
| **JWT key confusion** | Use public key as HMAC secret (RS256→HS256) | Check library/version in lab |
| **Session fixation** | Force victim to pre-auth session ID, victim logs in, attacker reuses ID | Verify rotation after login |
| **MFA bypass** | Skip step, manipulate flow state, use pre-MFA token, reuse OTP, backup-code issues | Test with own account |
| **SAML XSW / stripping** | Swap NameID in consumed assertion vs signed assertion | Use SAMLRaider variants in lab |

### 4.3 JWT workflow (detailed)

```bash
# 1. Decode header & payload
python3 - <<'PY'
import base64, json
tok = "eyJ..."
h, p, s = tok.split('.')
for name, part in (("header", h), ("payload", p)):
    part += "=" * (-len(part) % 4)
    print(name, json.dumps(json.loads(base64.urlsafe_b64decode(part)), indent=2))
PY

# 2. alg:none test (own test token, lab/authorized)
# Build token with header {"alg":"none","typ":"JWT"} and empty signature: header.payload.
# Test with and without trailing dot; try "None", "NONE", "nOnE" variants if blocked.

# 3. Weak secret offline (authorized tokens only)
hashcat -m 16500 jwt.txt "$WORDLIST"        # HS256
john --wordlist="$WORDLIST" --format=HMAC-SHA256 jwt.txt
```

Checklist of JWT claims to test (one at a time, with a known baseline):

- `sub` / `user_id`: swap to another test user ID.
- `role` / `admin` / `is_admin` / `permissions`: escalate your own test role if signed/tampered.
- `email`: change to another test account.
- `exp` / `nbf` / `iat`: expired/future tokens accepted?
- `iss` / `aud`: token from another service/audience accepted?
- `jku` / `x5u` / `kid`: key URL/path injection. `kid` path traversal to a known file (e.g., `/dev/null`, `/etc/hostname`) may let you sign with an empty/known key in weak implementations.
- Nested JWTs (`cty: JWT`) or encrypted tokens (JWE) misconfigurations.

### 4.4 OAuth/OIDC deep checks

**Authorization code flow (client):**

1. Start login, capture `/authorize?...&state=S&redirect_uri=R`.
2. Try omitting `state`, using empty state, reusing a state from another session, or using your own state with a victim's code (login CSRF).
3. `redirect_uri` variations (only to hosts you own/in scope):
   - `https://app.example/callback/../evil`? exact matching usually blocks.
   - `https://app.example/callback?next=https://$ATTACKER` if client redirects to `next`.
   - `https://app.example.$ATTACKER/callback` (prefix/suffix bypass).
   - `https://app.example@$ATTACKER/callback` (userinfo parsing).
   - Open redirect on an allowlisted callback path (`/callback/redirect?url=`).
   - `http://` vs `https://`, extra port, trailing dot, backslash.
4. After code is issued, test code reuse, wrong client, missing PKCE verifier, code injection.
5. Account linking: login with IdP account whose email matches a victim test account (create both yourself). Check `email_verified`, domain restrictions, and whether linking requires re-auth/password.

**Implicit/hybrid:** check token in fragment/query, Referer leakage, `response_mode`, open redirect in `post_logout_redirect_uri`, `redirect_uri` with fragment tricks.

**OIDC specifics:** `nonce` validation, `id_token` signature/issuer/audience/expiry, `at_hash`/`c_hash`, userinfo subject matching (`sub` consistency), dynamic registration/mix-up.

**Provider side (if testing an IdP):** `client_id`/`redirect_uri` validation, consent scopes, token endpoint client auth, PKCE enforcement, refresh token rotation, device code flow (user_code brute force? rate limits), token revocation.

### 4.5 SAML deep checks

Decode with `base64 -d | xmllint --format -` (or SAMLRaider). Test in a lab or with explicit permission:

- **Strip signature:** remove `<ds:Signature>`; if SP accepts → critical.
- **XSW variants:** signed Response containing a benign Assertion; attacker adds/modifies a second Assertion with NameID=target (your second test user) that the SP consumes. Signature wrapping variants 1–8. SAMLRaider automates via Burp.
- **Signature algorithm confusion:** `alg`/digest method downgrade or `none`; check whether SP validates against embedded cert or configured cert.
- **Comment injection:** `<NameID>user@example.com<!-- -->@evil.com</NameID>` or `admin<!---->@example.com` (canonicalization vs parsing difference) — test on your own IdP/SP accounts.
- **Conditions/Audience/Recipient:** modify or remove; replay to another SP in scope; replay same assertion after logout.
- **XXE:** insert DOCTYPE/entity in SAML XML ([07](07-xxe.md)).
- **KeyInfo abuse:** add `<ds:KeyInfo><ds:X509Data>...attacker cert...</...>` and re-sign with your key; if SP trusts it → bypass.

---

## 5. Payloads and contexts

Copy-ready JWT/OAuth/SAML card: [payloads/jwt-oauth.md](../payloads/jwt-oauth.md).

### 5.1 JWT variants (use only on your own tokens)

```text
alg:none  →  eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.<payload>.
alg:NONE / None / nOnE (case variants)
HS256 with public key as secret (RS256→HS256 confusion)
{"kid":"../../../../dev/null"}         # empty key
{"kid":"/etc/hostname"}                # known content as HMAC secret in flawed code
{"jku":"https://$ATTACKER/jwks.json"}  # if allowlist missing
{"x5u":"https://$ATTACKER/cert.pem"}
```

### 5.2 Auth logic starters

```http
POST /api/login HTTP/1.1
Content-Type: application/json

{"email":"victim@example.com","password":"x"}
```

- Compare with nonexistent email; inspect status, body, timing, headers, cookies.
- Try `Content-Type: application/x-www-form-urlencoded` / XML on the same endpoint (different binder/validation).
- Try duplicate params (`email=a&email=b`), array JSON (`"email":["a","b"]`), null, unicode normalization, case/whitespace variants (email aliases).
- Try `X-Forwarded-For: 127.0.0.1`, `X-Real-IP`, `X-Originating-IP` when testing rate limits/lockout (only if proxy trust is suspected).

### 5.3 MFA / OTP probes

```http
GET /api/me HTTP/1.1                 # after password step, before MFA step
Authorization: Bearer $PRE_MFA_TOKEN
```
```http
POST /api/mfa/verify HTTP/1.1
{"code":"000000","email":"your-test@example.com"}
```
- Try skipping `/mfa/verify`, call protected endpoints directly with the pre-MFA token/session.
- Try `mfa_required=false` / `verified=true` in any client-side state or API request that persists.
- Try reusing a code, using an expired code, requesting a new code then using the old one, and trying more than the stated limit (stop early; don't brute force).

### 5.4 OAuth probes

```text
/authorize?...&redirect_uri=https://app.example/callback/../callback
/authorize?...&redirect_uri=https://app.example/callback?next=https://$ATTACKER
/authorize?...&redirect_uri=https://app.example.$ATTACKER/callback
/authorize?...&redirect_uri=https://app.example@$ATTACKER/callback
/authorize?...&redirect_uri=https://$ATTACKER/callback
/authorize?...   (missing state)
/authorize?...   (state=attacker-controlled-known-value)
```

### 5.5 SAML structure

```xml
<samlp:Response ...>
  <saml:Issuer>https://idp.example</saml:Issuer>
  <saml:Assertion ID="_abc">
    <saml:Subject><saml:NameID>user@example.com</saml:NameID></saml:Subject>
    ...
  </saml:Assertion>
</samlp:Response>
```

Use SAMLRaider to decode, edit, re-encode (`SAMLResponse` is base64 of the XML; URL-encoded in POST bodies), and apply XSW variants.

---

## 6. Bypass matrix

| Defense | What it blocks | Bypass idea | Example |
|---|---|---|---|
| User enumeration prevention (generic message) | Message-based enumeration | Timing, status, reset email delivery differences, registration conflicts, username availability check | Compare response times/length statistically |
| Rate limiting on login | Password spraying | Account-based vs IP-based; IPv6 rotation? (don't evade controls out of scope); distributed low-and-slow (authorized only); test lockout bypass via alternative endpoints/API versions | Mobile API lacks lockout |
| Lockout | Brute force | Lockout only on web endpoint; API v1 lacks it; unlock after short time | Test `/api/v1/login` |
| CSRF token on login | Login CSRF | Missing on API, mobile, or OAuth flows | `POST /login` without token |
| Reset token bound to user | Cross-account reset | Token not bound to session/email; request token for your account and use with victim email field | Change `email` parameter during reset |
| Reset token single-use | Replay | Race condition, or token remains valid after password change | [20](20-race-conditions.md) |
| MFA enforced | Login without second factor | Pre-MFA token reused; step skipped; remember-device cookie tampering; backup code brute force (no lockout); OTP code reuse; disabling MFA without password | Call `/api/me` with pre-MFA token |
| MFA code rate limit | OTP brute force | Limit per session/IP only; new session resets limit; code not invalidated after failures? | Authorized labs only |
| JWT signature verified | Tampering | `alg:none`, HS/RS confusion, weak secret, `kid` injection, `jku`/`x5u`, accepting token from another service | See §4.3 |
| JWT strong secret | Offline cracking | Not crackable; pivot to `kid`/`jku`, claim validation flaws, or token leakage | — |
| Session rotation after login | Fixation | Rotation only on password login, not OAuth/SSO; or pre-auth token still valid after login | Compare session IDs across flows |
| Logout revokes session | Token reuse | JWT stateless — still valid until expiry; password change doesn't revoke; mobile refresh token still valid | Replay old token |
| OAuth exact redirect_uri | Code theft | Open redirect on allowlisted domain, path traversal/parsing inconsistencies, subdomain takeover, `response_mode` tricks | Use own domain/lab |
| OAuth state validated | Login CSRF | State not bound to user-agent/session; login CSRF via missing state on one flow (e.g., link flow) | Compare login vs link flows |
| OAuth PKCE | Code interception | PKCE downgrade/omission if server doesn't enforce; public client with weak verifier | Test `/authorize` without challenge, `/token` without verifier |
| IdP email verified | Pre-account takeover | App trusts email claim without `email_verified`; unverified local signup with victim email | Create both accounts yourself |
| SAML signature verified | Forgery | XSW, comment truncation, embedded KeyInfo trust, algorithm confusion | SAMLRaider |
| SAML audience/conditions checked | Cross-SP/expired replay | Missing or partial validation; replay within window | Modify Audience/NotOnOrAfter |
| Host header validated for reset links | Reset poisoning | `X-Forwarded-Host`, `Forwarded`, absolute URL in `Host`, duplicate Host headers, proxy trust | See [18](18-host-header-open-redirect-crlf.md) |

---

## 7. Blind, edge, and framework cases

- **Email normalization:** `victim+tag@example.com`, case variations, Unicode dot variants (Gmail dots), IDN/punycode, trailing dots. Inconsistent normalization between register/login/reset/OAuth can cause account confusion or pre-account takeover.
- **Multiple identities:** password + OAuth + SAML + magic link. Check whether linking requires proof of control of both. Test unlinking, changing primary email, and whether deleted/unlinked identities can be re-registered.
- **Remember-me / persistent cookies:** often weaker tokens, long-lived, not rotated on logout/password change. Decode/inspect and test tampering/replay on your account.
- **Impersonation / support tokens:** see [13](13-access-control-idor.md). Check scoping and audit logs.
- **Mobile APIs:** old versions may skip MFA, use weaker JWT validation, or accept tokens from web. Extract endpoints/headers from APK/IPA and test in scope.
- **JWT in cookies vs headers:** cookie JWTs may be `SameSite`, `HttpOnly`; header tokens may be accessible to XSS. Check `alg` per service; shared keys across services create cross-service trust issues.
- **Refresh tokens:** rotation, reuse detection, scope escalation, binding to client, revocation on password change/logout.
- **Magic links:** token in URL (Referer, email scanners consuming link), expiry, single-use, Host header, account takeover if link sent to wrong email.
- **Invite flows:** invite token leak, role escalation on accept, invite to arbitrary org, accepting expired/reused invites.
- **SSO account linking by email:** classic ATO when IdP email not verified or self-registration possible.
- **Clock skew / expiry:** test tokens just expired (1 min, 1 h) and `nbf` in future; check server clock assumptions.
- **Logout vs. server-side session:** logout cookie cleared client-side only; replay old cookie.
- **Password change:** current-password check missing, sessions not revoked, reset token still valid.
- **2FA setup:** enabling MFA without verifying the factor, backup code generation flaws, QR/session leaks.
- **Auth caching:** CDN/cache serving authenticated responses after logout (cache deception, [17](17-cache-poisoning-deception.md)).

---

## 8. Chains

| Primitive | Next link | Final impact |
|---|---|---|
| User enumeration | + weak lockout / credential stuffing (authorized only) | Account compromise |
| Host header poisoning on reset | Email link with token → attacker server | ATO ([18](18-host-header-open-redirect-crlf.md)) |
| Leaked reset token (Referer/log/response) | Reset victim password | ATO |
| MFA skip / response manipulation | Access account without second factor | ATO, especially admin |
| JWT weak secret / `alg:none` | Forge `sub`/`role=admin` | ATO, privilege escalation ([chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md)) |
| Weak JWT claim validation | Cross-tenant/role swap | Tenant data breach |
| OAuth missing state / link CSRF | Link attacker IdP to victim | Persistent ATO |
| OAuth redirect_uri + open redirect | Steal authorization code/token | ATO |
| Pre-account takeover | Register victim email → victim OAuth login merges | ATO |
| SAML XSW / signature stripping | Assertion as another user/admin | SSO-wide compromise |
| Session fixation | Attacker-chosen session becomes victim session | ATO |
| Reset token / session in logs | Log access via LFI/info disclosure | ATO ([chains/04-lfi-to-rce.md](../chains/04-lfi-to-rce.md)) |

Full walkthrough: [chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md). Related: [bypass/03-auth-logic-bypass.md](../bypass/03-auth-logic-bypass.md), [checklists/auth.md](../checklists/auth.md).

---

## 9. Real-world patterns

1. **Password reset poisoning via Host header** remains a recurring critical: reset links are generated from `Host`/`X-Forwarded-Host`, and a victim clicking the link sends the token to the attacker. See [18](18-host-header-open-redirect-crlf.md).
2. **JWT `alg:none` and weak secrets** still appear in smaller apps and APIs; larger orgs usually have moved to standard libraries but legacy/internal services lag.
3. **JWT `kid`/`jku` injection** appears in custom implementations that let the token choose its key; look for `/jwks.json`, key IDs, or `jku` fields.
4. **OAuth redirect_uri bypasses** via open redirects, path traversal, and subdomain trust are common in bug bounty; state/PKCE gaps are frequent in "login with X" implementations.
5. **Pre-account takeover via unverified email** in OAuth/SAML linking is a high-impact class: attacker pre-registers `victim@corp.example` with a password, victim later uses SSO, and the accounts merge.
6. **MFA bypasses** often come from partial session issuance: a pre-MFA token with full API access, a `mfa_verified` cookie, or an alternate login endpoint. Always test the API directly.
7. **SAML XSW/signature issues** persist in enterprise SSO integrations, especially custom SPs and older libraries. Use SAMLRaider in labs and bug bounty programs that explicitly allow SAML testing.
8. **Default/vendor credentials** on admin panels, appliances, and internal tools remain a reliable low-effort finding on authorized engagements.

---

## 10. Tooling

### 10.1 Manual and Burp

- **Burp Suite** (Repeater, Intruder with careful rate limits, **Autorize** for access, **SAML Raider** for SAML).
- **JWT Editor** Burp extension (decode, sign, attack `alg:none`, confusion, `jku`).
- **jwt_tool** — JWT analysis and attack testing (authorized tokens only).
- **hashcat** (`-m 16500` HS256; `-m 16511` etc. per algorithm) / **john** for offline weak-secret checks on your own tokens.
- **SAML Raider** / **SAMLRaider** (Burp) — XSW, cert manipulation, signature stripping in authorized labs.
- **OAST:** Burp Collaborator / interactsh for host-header and callback tests.

### 10.2 Example commands

```bash
# JWT decode / attack checks with jwt_tool (authorized test token)
python3 jwt_tool.py "$JWT" -T          # tamper mode (interactive)
python3 jwt_tool.py "$JWT" -C -d "$WORDLIST"   # crack (lab/own token)
python3 jwt_tool.py "$JWT" -X a        # alg:none test (verify flags in tool help)

# OAuth state/redirect checks (manual curl)
curl -sk -D - -o /dev/null "https://$TARGET/oauth/authorize?client_id=$CLIENT&redirect_uri=https://$ATTACKER/cb&response_type=code&scope=openid&state=test"

# Inspect cookies
curl -sk -D - -o /dev/null "https://$TARGET/login" | grep -i '^set-cookie'
```

### 10.3 Safe-testing notes

- Offline crack only tokens you obtained from accounts you own in scope. Do not crack production user tokens en masse.
- For OAuth redirect tests, use a domain you control (`$ATTACKER`). Do not use real third-party sites.
- For SAML tests, use your own test IdP/SP or a lab (e.g., local Keycloak/SimpleSAMLphp) before testing a live SP with permission.

---

## 11. Remediation

### Primary

1. **Use proven libraries/frameworks.** Don't roll your own auth, session, JWT, OAuth, or SAML validation. Keep them updated; follow framework guidance.
2. **Sessions:** server-side session state or signed/encrypted tokens; rotate session ID on login and privilege change; revoke on logout/password change/MFA change; `Secure`, `HttpOnly`, `SameSite=Lax/Strict`, `__Host-` prefix; idle and absolute timeouts.
3. **Passwords:** strong adaptive hashing (Argon2id/bcrypt/scrypt), breached-password checks, rate limits/lockout with safe UX, MFA (prefer phishing-resistant WebAuthn), no user enumeration (generic responses + consistent timing).
4. **Recovery/MFA:** cryptographically random single-use tokens/OTPs with short TTL, bound to user, purpose, and session; invalidate on use/new request/password change; rate-limit verification; generic responses; never put tokens in URLs where they can leak (or ensure one-time short-lived + Referer-Policy); step-up auth for sensitive changes.
5. **JWT:** explicitly pin allowed algorithm(s) per service; verify signature with configured keys, not token-provided keys; validate `iss`, `aud`, `exp`, `nbf`, `iat`, `sub`; reject `none`; use asymmetric keys with proper key management; keep tokens short-lived; revoke/rotate refresh tokens; use `__Host-` cookies if stored in cookies.
6. **OAuth/OIDC:** exact-match `redirect_uri` allowlist; unpredictable `state` bound to user agent/session; PKCE for public clients (enforced server-side); validate `nonce`, `iss`, `aud`, `exp`, `at_hash`/`c_hash`; don't trust unverified IdP emails for linking; require re-auth for linking; short-lived single-use codes.
7. **SAML:** use a maintained SP library; verify signature against a pinned IdP certificate; validate all assertions (Issuer, Audience, Recipient, Conditions, Subject, InResponseTo where applicable); prevent XSW by validating the exact consumed assertion; disable DTD/external entities; enforce replay protection; don't trust embedded KeyInfo.
8. **Host header:** never use client-supplied `Host`/`X-Forwarded-Host` to build reset/verification links; configure a canonical base URL from server config and validate trusted proxies ([18](18-host-header-open-redirect-crlf.md)).

### Defense in depth

- Central auth service / API gateway with consistent policy across web/mobile/legacy; deprecate old auth flows.
- Step-up re-authentication for email/password/MFA/API key changes.
- Security logging/alerting for auth anomalies, reset requests, MFA failures, token errors, multiple identities.
- Token binding / sender-constrained tokens where feasible; monitor token reuse.
- Regular auth testing in CI and bug bounty; unit tests for negative cases (expired tokens, wrong audience, missing MFA, cross-account reset).
- WAF/rate limiting at edge as supplemental only — not a root fix.

---

## 12. Checklist

- [ ] Mapped all auth surfaces: login, register, reset, MFA, verify, change email/password, sessions, JWT, OAuth, SAML, mobile/legacy APIs
- [ ] Tested enumeration on login/register/forgot/invite (status, body, timing) with own accounts
- [ ] Tested injection (SQLi/NoSQLi) and content-type variants on auth endpoints
- [ ] Checked lockout/rate-limit behavior on own account only (no DoS)
- [ ] Reset flow: token entropy/binding/expiry/single-use, Host header poisoning, Referer/response leak, user enumeration, token works cross-account?
- [ ] MFA: step skip, pre-MFA token, response/state manipulation, OTP reuse/expiry/attempt limit, disable/setup without re-auth
- [ ] Sessions: fixation, rotation, logout/password-change revocation, cookie flags, token entropy, idle/absolute expiry, cache behavior
- [ ] JWT: decode, `alg:none`, HS/RS confusion, weak secret (offline, own token), `kid`/`jku`/`x5u`, claim validation (`exp`, `aud`, `iss`, `role`, `sub`), cross-service reuse
- [ ] OAuth: `state`, `redirect_uri` variants (own domain), PKCE, code reuse/mix-up, account linking/email_verified, token leakage, open redirect
- [ ] SAML: signature stripping/XSW/comment/XXE/audience/conditions/replay/embedded cert (lab/authorized)
- [ ] Email normalization/aliases and multi-identity linking edge cases (pre-account takeover)
- [ ] Minimal proof on own accounts only; no brute force or real-user access
- [ ] Cleanup: removed test accounts/links/tokens, restored MFA/email settings where changed
- [ ] Report: flow diagram, exact requests, root cause, impact, remediation mapped to each finding

---

## 13. Labs and references

- **PortSwigger Web Security Academy** — Authentication labs (username enumeration, 2FA broken logic, password reset broken logic, password reset poisoning via Host header, JWT labs: `alg:none`, flawed signature, weak secret, `jwk`/`jku`/`kid` injection; OAuth labs: missing state, flawed redirect_uri, account hijacking via redirect_uri, SSO account takeover).
- **OWASP** — Authentication Cheat Sheet, Session Management Cheat Sheet, Password Storage Cheat Sheet, JSON Web Token Cheat Sheet, SAML Security Cheat Sheet, OAuth 2.0 Cheat Sheet; WSTG-ATHN, WSTG-SESS.
- **OWASP Juice Shop**, **DVWA**, **WebGoat**, **PortSwigger** labs; **HackTheBox/TryHackMe** auth rooms.
- **PayloadsAllTheThings** — JWT, OAuth, SAML, Password Reset, 2FA bypass; **jwt_tool** docs; **SAML Raider** docs.
- PortSwigger Research: "Hunting JSON Web Tokens", OAuth/OIDC research, SAML XSW (Somorovsky et al.), pre-account takeover write-ups.
- RFC 6749/6750 (OAuth), OpenID Connect Core, RFC 7519 (JWT), SAML 2.0 Core/Bindings/Profiles.

**Next:** [15 API and GraphQL](15-api-graphql.md) · [Payload card: JWT/OAuth](../payloads/jwt-oauth.md) · [Bypass: auth logic](../bypass/03-auth-logic-bypass.md) · [Chains: auth bypass → admin](../chains/08-auth-bypass-to-admin.md) · [Checklist: auth](../checklists/auth.md)
