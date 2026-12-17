# 20 — Race Conditions and TOCTOU

> **Level:** Intermediate → Research · **Impact:** Limit overrun → double spend → duplicate privilege/ownership → bypass checks → data corruption · **CWE-362 / CWE-367 / CWE-841** · **OWASP A04:2021 (Insecure Design) / API6 (Unrestricted Access to Sensitive Business Flows)**

---

## TL;DR

A **race condition** occurs when an application performs a security- or business-critical action through a **check-then-use** sequence that isn't atomic, and an attacker can cause multiple requests to interleave inside the window. Examples: redeem a coupon many times, withdraw more than your balance, claim an invite/username/email before it's marked used, bypass an MFA attempt limit, verify an email for the wrong account, create duplicate admin/role records, or exploit a temporary file before deletion. Modern **single-packet attack** techniques (HTTP/2 multiplexing, last-byte sync) make race windows reliable even at millisecond scale. Minimal proof: perform two simultaneous harmless actions that should only succeed once (e.g., two coupon redemptions on your own account) and show the doubled effect. Fix: atomic DB operations (`UPDATE ... WHERE balance >= ?`, unique constraints, `SELECT ... FOR UPDATE`, transactions with proper isolation), idempotency keys, distributed locks, and quota enforcement at the data layer — not check-then-act in app code.

> **Safety:** Race testing can create duplicate records, break invariants, or cause financial/state side effects. Use your own test accounts, smallest possible concurrency, stop as soon as you see the double effect, and revert/cleanup. Never target other users' accounts, real money, or high-volume production endpoints. Coordinate with the program when financial or resource limits are involved.

---

## 1. First principles

### 1.1 TOCTOU / check-then-use

```text
Thread A:  if (user.balance >= 100)        ← check (reads balance=100)
Thread B:  if (user.balance >= 100)        ← check (reads balance=100, before A writes)
Thread A:     balance = balance - 100; save  ← use (balance=0)
Thread B:     balance = balance - 100; save  ← use (balance=0, or -100)
```

Both requests saw enough balance and both succeeded → double spend. The window is between **check** and **use**. Any flow with a limit, uniqueness requirement, or state transition can be vulnerable:

- Coupon/voucher one-time use, gift cards, referral bonuses.
- Withdrawal/transfer/refund, order checkout, stock reservation.
- Vote/like once, submit-once forms, quiz/answer submission.
- Username/email uniqueness, invite acceptance, team membership, role assignment.
- OTP/MFA attempt limits, password-reset token single-use, login lockout counters.
- Account/email verification, "first user gets admin" setup, subscription trial activation.
- File upload temp files, "file exists" checks, extraction/rename, cache/session writes.

### 1.2 Why it happens

- Application-level checks (`SELECT` then `UPDATE`) without DB constraints/locking/atomic updates.
- Non-atomic read-modify-write in code (`balance = user.balance - amount; user.save()`).
- ORM patterns that load → mutate → save without optimistic locking.
- Counters stored in memory/cache (`GET`, increment, `SET`) across multiple workers.
- Multi-step flows with state stored in client-side fields/cookies (step 1 vs step 2).
- External side effects (sending email, creating Stripe charge, file write) that happen after the check; duplicate requests trigger both.
- Retry/resubmit behavior: users double-click, mobile retries, message queues deliver duplicates.
- Microservice architectures with multiple instances: two requests hit different workers, each with its own cache/non-atomic DB operation.

### 1.3 Race window types

| Type | Window | Example |
|---|---|---|
| **Single-endpoint race** | Between check and DB write within one request | Coupon redeem, withdraw, vote, MFA attempts |
| **Multi-endpoint race** | State changed by request A while request B is between steps | Verify email A while reset/B runs; delete 2FA then login |
| **Partial-construction race** | Object exists before fully initialized | Register user then immediately use session before MFA/verification; file upload temp path before validation |
| **Sub-state / limit race** | Quota checked early, consumed late | Daily limits, trial activations, invite slots, password-reset counter |
| **Connection-pool / rate-limit race** | Limits per connection/IP/worker, exhausted in parallel | Rate limits, semaphores, non-atomic counters |
| **Time-of-check in front-end** | Client checks + server doesn't | Hidden field, JS-only disabled button (not a race, but same trust lesson) |

### 1.4 Why timing matters and how attackers win races

Network jitter makes ordinary parallel requests unreliable. Modern techniques align requests so they arrive at the server **within the same processing window**:

- **HTTP/1.1 last-byte synchronization:** open N connections, send all but the last byte of each request, then send the final byte on all connections at once (e.g., Turbo Intruder `gate`). Simple and effective for servers that process quickly after last byte.
- **HTTP/2 single-packet attack:** send N requests over one HTTP/2 connection, withholding the final DATA frame byte or HEADERS frame so they all arrive together in a single TCP packet. This removes network jitter and makes 20–30 requests arrive nearly simultaneously (research by James Kettle, "Smashing the State Machine", 2023). Requires server/client support; HTTP/2 is common.
- **HTTP/3** has similar multiplexing possibilities; tooling evolving.
- **Many small requests vs few:** start with 2–5 concurrent requests to prove double-effect; scale only if needed and safe.
- **Connection warm-up:** pre-open connections/authenticate, align with server time, avoid rate-limiting per connection.

Tools: **Burp Repeater** now supports sending a group of tabs in parallel (single-packet attack for HTTP/2); **Turbo Intruder** (Burp extension) supports race scripts (`race.py`), HTTP/2 single-packet, last-byte sync; **Burp HTTP/2** in Repeater; custom scripts with `h2`/`aiohttp`+raw sockets; **race-the-web** tools.

---

## 2. Where it lives

| Surface | Race idea | Proof on own account |
|---|---|---|
| Coupon/voucher/gift card | Redeem same code N times concurrently | Same coupon applied twice → discount doubled/order total wrong |
| Wallet/balance/credits | Withdraw/transfer/convert more than balance | Two withdrawals both succeed beyond balance → negative balance |
| Checkout/orders | Place order for limited stock/price | Stock oversold, duplicate order confirmations, price race |
| Refunds/payments | Refund same transaction multiple times | Multiple credits/refunds for one payment |
| Votes/likes/reviews | One vote per user | Duplicate vote count or multiple accepted submissions |
| Invites/registration | One-time invite/username/email | Invite used twice, duplicate account, second user joins with same invite |
| Email/account verification | Token single-use / email binding | Verify same token twice; verify email for account A while changing to B |
| Password reset tokens | Single-use / expiry | Use token twice → two password changes / second valid session |
| MFA/OTP | Attempt limit, code single-use, resend invalidates | Reuse OTP twice; exceed attempt limit; old code still valid after new code requested |
| Role/team membership | "Only one admin"/seat limits | Two owners/admins, extra seats beyond plan, duplicate membership |
| Trial/plan activation | One trial per account/card | Activate trial multiple times / upgrade without payment |
| File upload / temp files | Validation vs storage, temp file naming | Access temp file before validation/deletion; upload race overwrite |
| Session/auth state | Login/logout/reset/2FA changes | Old session valid during/after change; session created before MFA completion used in parallel |
| Rate limits | Per-connection/worker counters | Parallel requests exceed stated limit (authorized only; avoid abuse) |
| Registration "first user admin" | Setup race | Two first-admin creations? (lab/own instance only) |
| Inventory/booking | Seat/room limited capacity | Double booking by same/own accounts |

---

## 3. Detection ladder

### Level 0 — Find candidate flows

Look for anything that says **"only once", "limit", "unique", "per user", "per day", "single-use", "one per account", "balance", "quota", "first"**:

- UI copy ("Coupon applied", "Only 1 per customer", "Code expires in 10 minutes", "3 attempts left").
- Endpoints with counters/limits in responses (`attempts_remaining`, `stock`, `credits`, `trial_used`, `invite_used`).
- Multi-step flows: verify email → set password → MFA; add card → trial; invite → accept; upload → validate → publish.
- Business logic that checks state in JS or API before submitting.

### Level 1 — Confirm the invariant with a single request

Establish baseline: one request succeeds, second sequential request fails (e.g., "coupon already used", "insufficient balance", "username taken", "code expired"). Record statuses/bodies and side effects.

### Level 2 — Simple parallel test (safe, low concurrency)

Use Burp Repeater with **Send group in parallel** (HTTP/2 single-packet where possible) or write a quick script. Start with **2 requests**, using your own test account and minimal-impact action (e.g., apply a coupon to a test cart, vote once, redeem a test invite).

- Group 2–5 identical requests; send in parallel (single-packet if HTTP/2).
- Inspect all responses: if more than the allowed count succeeds (e.g., two "success" responses for a one-time coupon) and the side effect is doubled in the app state, race confirmed.
- Compare with sequential baseline.

**HTTP/1.1 last-byte sync idea:** open N connections, send requests without final byte (e.g., final `\r\n` of body or a trailing header byte), then send final byte in a tight loop across sockets. Turbo Intruder automates.

**HTTP/2 single-packet idea:** on one H2 connection, send all requests' HEADERS + DATA except final byte of each, then final byte of all streams in one packet (Turbo Intruder `race-single-packet-attack.py` or Burp parallel send). The server receives all requests almost simultaneously.

### Level 3 — Tune and measure

- Try small concurrency (2, 5, 10, 20) only within safe limits; watch for rate limits and stop if service slows.
- Warm up connections and authentication; use HTTP/2 if supported (check ALPN).
- Time requests relative to server behavior; retry a few times (races are probabilistic). Negative controls: sequential sends should not double; single request should not; random failure shouldn't be confused with 5xx errors.
- Check for side effects in DB/app state, not just HTTP 200s: order total, balance, votes count, number of members, email receipts, logs.

### Level 4 — Multi-endpoint and partial-construction races

- **Multi-endpoint:** send request A (e.g., change email/verify) and request B (e.g., use verification/session) together or in a tight sequence; look for states that shouldn't co-exist ("email verified for old address" while changing to new, 2FA removed while login in progress).
- **Partial construction:** register a user and immediately use the session/token before verification/MFA step completes; race between "account created" and "email verified/MFA enrolled" state checks.
- **File upload race:** upload a file that passes validation only after write (or temp file accessible before validation). Race requests to access the temp file / replace it between check and move. Use own lab/accounts; avoid overwriting others' files.
- **Reset token double-use:** send two password-reset completions with the same token in parallel; both may succeed (or one resets password, another creates a parallel session).
- **OTP attempt limit:** send many verify attempts in parallel; if the counter increments after verification, you may get more attempts than allowed. **Do not brute-force OTPs on real accounts**; use a lab/own account and small numbers to prove the limit bypass, then stop.

---

## 4. Exploitation ladder

### 4.1 Minimal proof: coupon / one-time action

1. Set up your own test account/cart with one valid coupon/one-time action.
2. Baseline sequential: first redeem succeeds; second sequential fails.
3. Fresh setup (new test cart/coupon or reset state), send 2–5 parallel redeem requests.
4. Observe: multiple successes and double discount/credit in cart/account.
5. Revert/cleanup (remove test order/coupon state if possible). Report with raw parallel requests and state evidence.

### 4.2 Financial/logic races (authorized programs only, small scale)

- **Balance/withdraw/transfer:** with a test account holding a small test balance/credits, send two parallel withdraw/transfer requests of the full balance. If both succeed → negative balance or double payout. Stop; do not repeat on real money. Many programs have special rules for financial races; ask first.
- **Refund/charge:** duplicated refund requests to a sandbox payment processor; avoid real charges.
- **Order/stock:** two parallel orders for last item / limited stock on your own account; show stock oversell or double reservation.
- **Trial abuse:** parallel activation requests to start multiple trials/subscriptions; don't actually consume paid resources beyond test scope.

### 4.3 Auth and account races

- **MFA/OTP reuse:** parallel verify with same valid OTP → two sessions or OTP accepted twice; or attempt-limit counter bypass with parallel wrong attempts (small N, own account).
- **Reset token double-use:** two parallel reset completions with same token → both succeed; check if two valid sessions or two password changes result.
- **Email verification race:** start email change to `$ATTACKER` (your own second mailbox), verify old/new in parallel; check if both emails end up verified or verification for old address applies to new one (pre-account takeover patterns).
- **2FA disable while logging in:** send login requests in parallel with a request to disable 2FA/re-auth; check if login completes without second factor (complex; lab/own account).
- **Session fixation/rotation race:** parallel requests during login/logout/password change; old session may remain valid or new session established without MFA.

### 4.4 Duplicate records and privilege

- **Duplicate team/admin/owner:** parallel accept invite / join team / claim owner; check for multiple memberships or roles.
- **Duplicate registration/email:** parallel registration with same email/username may bypass uniqueness checks if DB lacks unique constraints; check for two accounts and which one owns the email.
- **Vote/submission:** parallel votes/submissions → multiple counted.
- **Invite/referral abuse:** same invite/referral code accepted multiple times → extra credits/accounts.

### 4.5 Partial construction / upload

- Register account, immediately fire authenticated requests before verification/MFA setup finishes; some apps create a full session before the "complete onboarding" step.
- Upload file to an endpoint that validates after writing: race a request to access the file at its temporary/public URL before validation completes; or overwrite temp file path with malicious/symlink content (lab only; do not overwrite others' data).
- Race between "upload accepted" and "antivirus/quarantine scan" to access a file served publicly before scanning completes (only if in scope; don't distribute malware; use harmless marker file/script in lab).

### 4.6 Rate limit and business limit overrun

- Parallel requests exceeding a stated per-user limit (e.g., 5 OTP sends, 3 coupon attempts, 10 API calls/sec) — prove with a few requests, not mass abuse. Rate limits by IP/connection may differ from per-account; report only if impact is meaningful (e.g., bypassing OTP attempt limits, bonus abuse).
- Use this to chain into brute-force/redeem abuse; report carefully and do not actually brute-force real accounts.

---

## 5. Payloads and contexts

### 5.1 Burp Repeater parallel send

1. Create a tab for the request; duplicate it 2–20 times in a **group**.
2. Right-click the group → **Send group in parallel** (or "Send group in parallel (single-packet attack)" depending on Burp version/protocol).
3. Use HTTP/2 if the server supports it (single-packet attack works best); for HTTP/1.1 Burp uses last-byte sync where available.
4. Inspect all responses and app state.

### 5.2 Turbo Intruder race template (Python in Burp)

```python
# Turbo Intruder script: last-byte sync race on HTTP/1.1 / HTTP/2 (lab/authorized)
# Adjust: target request, concurrency, gate.
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)   # HTTP/2 if supported
    # Single-packet attack: use gate + last-byte sync via engine
    for i in range(5):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)
```

Turbo Intruder ships with a `race.py` template and `race-single-packet-attack.py` (HTTP/2). Read the comments in the extension's template list; use the built-in templates rather than pasting outdated code.

### 5.3 Python aiohttp parallel script (simple, no single-packet; useful for basic races)

```python
import asyncio, aiohttp

URL = "https://$TARGET/api/redeem"
COOKIE = {"session": "$TOKEN"}
BODY = {"code": "TEST-7F3A"}

async def one(session, i):
    async with session.post(URL, json=BODY, cookies=COOKIE) as r:
        print(i, r.status, (await r.text())[:200])

async def main():
    async with aiohttp.ClientSession() as s:
        await asyncio.gather(*[one(s, i) for i in range(5)])

asyncio.run(main())
```

This may not hit tight windows reliably; for real proof use Burp parallel send/Turbo Intruder single-packet. Still useful for slow windows (external calls, email sending, multi-step).

### 5.4 Multi-endpoint race sequence

Use Burp Repeater group with requests to different endpoints; send in parallel; or Turbo Intruder with two request templates queued on the same gate. Example scenarios:

```text
A: POST /api/email/change  {"email":"attacker@example.com"}
B: POST /api/email/verify  {"token":"<token for new email>"}
(plus possibly C: GET /api/me to observe state)
```

### 5.5 OTP/MFA reuse proof (own account)

```http
POST /api/mfa/verify HTTP/1.1
Host: $TARGET
Authorization: Bearer $PRE_MFA_TOKEN
Content-Type: application/json

{"code":"$VALID_OTP"}
```

Send two identical requests in parallel (single-packet). If both return success / create two authenticated sessions or the second should have failed as "already used", that's the finding. Do not brute force OTP values.

### 5.6 Without tooling: curl

```bash
# Two parallel curl calls (rough, no tight sync)
curl -s -X POST "https://$TARGET/api/redeem" -H "Cookie: session=$TOKEN" \
  -H 'Content-Type: application/json' -d '{"code":"TEST-7F3A"}' &
curl -s -X POST "https://$TARGET/api/redeem" -H "Cookie: session=$TOKEN" \
  -H 'Content-Type: application/json' -d '{"code":"TEST-7F3A"}' &
wait
```

Use only as a quick smoke test; for reliable proof use Burp/Turbo Intruder.

---

## 6. Bypass / hardening matrix

| Defense | What it blocks | Race bypass idea | Notes |
|---|---|---|---|
| App-level `if` check then save | Duplicate requests | Interleave requests inside window via parallel/single-packet | Classic TOCTOU |
| DB unique constraint on coupon/username | Duplicate rows | Still race if side effect happens before insert (email sent, credit granted); or use N requests where one succeeds + errors leak | Constraints are good; check side-effect ordering |
| `SELECT ... FOR UPDATE` / transaction | Concurrent writes | Check transaction actually locks right rows and isolation level; lock on wrong row/no-op; autocommit | Code review/black-box behavior |
| Optimistic locking (`version` column) | Concurrent updates | Application may retry silently/mis-handle conflicts; duplicate external side effects | Test retry paths |
| Rate limiter (in-memory/Redis INCR) | Burst requests | Limiter may be per-connection, per-worker, or applied after auth/business logic; parallel requests may all pass check-before-increment | Test small parallel bursts |
| Idempotency key | Duplicate payment/order | Missing/weak key validation; key generated per-request client-side; idempotency only on create, not side effects | Test reuse/skip |
| Client-side disabled button / JS check | Double click | Replay request in parallel | Not a server control |
| Lockout counter after N failures | OTP brute force | Parallel attempts before counter increments → N×limit attempts; still need guesses | Don't brute-force real accounts |
| Single-use token flag | Token reuse | Parallel use before flag set; cache not invalidated | Test 2 requests |
| Email verification checks | Unverified use | Partial-construction race: session created before verification completes | Test immediate authenticated requests |
| Queue/async processing | Immediate double spend | Multiple queued jobs consume same resource; worker concurrency | Check job idempotency |
| CDN/edge cache lock | Cache stampede | Not usually security; cache key/bypass | N/A |

---

## 7. Edge cases and research notes

- **Race window variability:** Cloud/autoscaled backends, DB latency, external API calls (payment, email) widen windows; fast in-memory checks narrow them. Measure with timing and retries.
- **Database isolation levels:** MySQL/Postgres default isolation, `READ COMMITTED` vs `REPEATABLE READ` affect whether double-spend is possible; black-box behavior may differ by deployment/DB.
- **Microservices:** two instances with separate caches may not share state; non-atomic counters in one service; requests routed to different instances may widen window. Test against same host/load balancer behavior.
- **Single-packet attack scope:** HTTP/2 multiplexing lets 20–30 requests hit at once; HTTP/1.1 last-byte sync works but network timing still matters. HTTP/3/QUIC evolution may add new techniques.
- **Multi-endpoint races** are harder to reproduce reliably; often need many trials and careful timing. Use small N, own accounts, and stop on first proof.
- **Partial construction** can be very powerful: e.g., a user object created before `email_verified=false` default is set, or a session issued before MFA check; test sequential requests at max speed too, not just parallel.
- **Second-order races:** state changed by a background job (e.g., payment webhook, email verification worker) racing with user action. Consider async processing delays.
- **Denial-of-service risk:** high concurrency can exhaust DB locks/threads. Never use large N or target shared production resources; use lab/own instance for tuning.
- **Evidence:** capture each parallel request/response with timestamps, the resulting state (balance, vote count, members), and the sequential baseline. Screenshots help but raw requests + state wins.
- **Reporting severity:** double spend/financial loss, privilege duplication, auth bypass, or OTP limit bypass are high/critical; duplicate harmless actions may be low. Show real business impact with minimal safe proof.

---

## 8. Chains

| Primitive | Next link | Impact |
|---|---|---|
| Coupon/referral race | Credits/cash-out/order discount | Financial loss |
| Withdraw/transfer race | Negative balance / double payout | Direct financial loss |
| OTP attempt-limit race | More guesses per code | Account takeover (if code weak/short; don't brute-force real users) |
| Reset token double-use | Two password resets / sessions | ATO/confusion |
| Duplicate invite/membership | Extra seats/roles/tenants | Privilege escalation, plan abuse |
| Email verification race | Account/email mismatch | Pre-account takeover ([14](14-auth-session-jwt-oauth-saml.md)) |
| Partial construction (pre-MFA session) | Auth bypass | ATO ([chains/08-auth-bypass-to-admin.md](../chains/08-auth-bypass-to-admin.md)) |
| Upload validation race | Serve unscanned/malicious file (lab) | XSS/RCE chain ([chains/05-upload-to-rce.md](../chains/05-upload-to-rce.md)) |
| Rate-limit bypass | Brute force/spam/enumeration | Combined with weak auth |
| Refund/order race | Double refund + order fulfillment | Financial/fulfillment abuse |

Related: [13 Access control/IDOR](13-access-control-idor.md), [14 Auth/JWT/OAuth/SAML](14-auth-session-jwt-oauth-saml.md), [15 API/GraphQL](15-api-graphql.md), [11 File upload](11-file-upload.md).

---

## 9. Real-world patterns

1. **Coupon/gift-card/referral abuse** is the most common bug bounty race: apply once-per-account codes multiple times in parallel, accumulate credits, or bypass trial limits. Easy to prove on own account.
2. **Financial double-spend** (withdraw/transfer/refund) is high-impact but sensitive; programs often require coordination and test accounts. Stop at the first successful duplicate and don't repeat.
3. **MFA/OTP attempt limit bypass** via parallel requests is a classic auth race; combine with short codes/weak entropy only in authorized tests and don't brute-force real users.
4. **Single-use token races** (reset/verify/invite) often grant two valid outcomes: two sessions, two password changes, or verification of two different emails. Check state after parallel use.
5. **HTTP/2 single-packet attacks** revived the field: with all requests arriving in the same TCP packet, windows of a few milliseconds become reliably exploitable. Burp Suite added built-in parallel send; Turbo Intruder remains the power tool.
6. **Partial-construction races** (account created → verification/MFA completed later) bypass onboarding checks when requests fire before the state transition finishes; often requires speed rather than concurrency.
7. **Microservice/async architectures** increase windows: payment webhooks, email workers, queue consumers, and multi-instance deployments often lack idempotency, making duplicate side effects more likely.
8. **Defenders:** atomic SQL (`UPDATE ... SET credits = credits - ? WHERE id = ? AND credits >= ?`), unique constraints, transactions with row locks, idempotency keys, and serializable/atomic state machines. Test them: a good fix makes the race impossible even at high concurrency.

---

## 10. Tooling

- **Burp Suite Repeater** — parallel send in groups (single-packet for HTTP/2 where supported); **Turbo Intruder** — race templates, last-byte sync, single-packet attack, high concurrency in labs.
- **HTTP/2 clients** — `h2`, `httpx` with HTTP/2, custom scripts for experiments; `curl --http2` for protocol checks.
- **Python `asyncio`/`aiohttp`** — simple parallel requests for wide windows; not single-packet.
- **race-the-web** and other race harnesses (research/verify safety); **Burp Collaborator** for side effects (emails/webhooks).
- **Lab targets:** PortSwigger Web Security Academy race condition labs; custom vulnerable apps (Flask/Express + SQLite/Postgres); Juice Shop/DVWA logic challenges; HackTheBox/TryHackMe rooms.
- **Timing/measurement:** browser devtools Network waterfall, Burp Logger++ timestamps, server response headers (`Date`, `Server-Timing`) to understand alignment.

### Safe testing workflow

1. Read program rules for race conditions, financial flows, and allowed concurrency.
2. Use test accounts and low-value resources.
3. Start with 2–5 parallel requests; increase only in labs.
4. Verify via state, not just HTTP codes; capture timestamps.
5. Stop at first proof of duplicate effect; cleanup/revert; report with reproduction steps.

---

## 11. Remediation

### Primary: make critical operations atomic

1. **Database-level atomicity:**
   - `UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?` and check affected rows = 1 (single statement).
   - Unique constraints on one-time tokens/coupons/usernames/emails, `INSERT ... ON CONFLICT DO NOTHING`/`RETURNING`, or conditional updates (`UPDATE coupons SET used=1 WHERE code=? AND used=0` → check row count).
   - Transactions with appropriate isolation and row locks (`SELECT ... FOR UPDATE`) for multi-step invariants; verify the ORM actually emits them.
   - Optimistic concurrency (`version` column) with proper retry/rejection and side-effect ordering (only after successful commit).
2. **Idempotency keys** for payments/orders/transfers/refunds: server-generated or client-supplied keys stored and enforced atomically; side effects (emails, charges, credits) executed once after the state change commits, or de-duplicated by event ID.
3. **Move checks into the data layer**, not app code: quotas, usage counters, "one per user" rules, attempt limits via atomic increments (`INCR` with limits in Redis Lua/transactions) and reject when exceeded. Beware read-then-write counters.
4. **State machine enforcement:** single-use tokens marked used atomically before granting access; verification/MFA states transition atomically; don't grant full sessions before onboarding/MFA steps complete. Use short-lived, scoped pre-auth tokens.
5. **Serialise per-resource operations** where atomic SQL isn't possible: distributed locks (with fencing tokens/timeouts), queue consumers with concurrency=1 and idempotent handlers, single-writer design.

### Defense in depth

- Rate limits per account/object/action at multiple layers; lockout counters updated atomically.
- Unique constraints and foreign keys even if app logic "checks" first.
- Idempotent webhooks/queue handlers (dedupe by event ID); payment provider idempotency keys.
- Monitor for race anomalies: balances below zero, duplicate coupon uses, multiple active trial records, unusual parallel request bursts.
- Test concurrency in CI/load tests for critical flows: fire parallel requests and assert exactly-one success.
- Avoid client-side-only enforcement; assume retries and double submits.
- Incident response: make financial/invariant repairs reversible and auditable.

---

## 12. Checklist

- [ ] Identified candidate flows: coupons, balances/withdrawals/refunds, orders/stock, votes, invites, verification/reset tokens, MFA limits, role/seat limits, trials, rate limits, uploads
- [ ] Baseline sequential: first succeeds, second properly rejected; recorded
- [ ] Parallel test with low concurrency (2–5) on own account using Burp parallel send / Turbo Intruder single-packet / HTTP/2
- [ ] Confirmed side effect in app state (not just multiple 200s); negative controls (sequential, single request) clean
- [ ] Tuned only within safe limits; stopped at first proof; no DoS or real-user impact
- [ ] Tested multi-endpoint/partial-construction races where relevant (verify/email/MFA, reset token double-use, upload temp)
- [ ] Tested OTP/token single-use and attempt-limit counter behavior with small N (no brute force)
- [ ] Cleanup: reverted test state, removed duplicate records where possible, no lingering side effects
- [ ] Report includes parallel request timing, responses, state evidence, sequential baseline, impact, and atomic-fix recommendation
- [ ] If financial/real-money involvement: coordinated with program and stopped at safe proof

---

## 13. Labs and references

- **PortSwigger Web Security Academy** — Race condition labs (limit overrun, single-endpoint, multi-endpoint, partial-construction, time-sensitive, HTTP/2 single-packet).
- **PortSwigger Research (James Kettle):**
  - "Smashing the State Machine: The True Potential of Web Race Conditions" (2023) — single-packet attack, HTTP/2 races, partial construction, multi-endpoint races.
  - "HTTP/2: The Sequel is Always Worse" / "Browser-Powered Desync" (adjacent timing/desync research).
- **Turbo Intruder** documentation/templates (PortSwigger); Burp Repeater parallel send documentation.
- **OWASP** Race Condition guidance, WSTG-BUSL (business logic), API6:2023 Unrestricted Access to Sensitive Business Flows, CWE-362/CWE-367/CWE-841.
- **Labs:** PortSwigger race labs; custom Flask/Express + Postgres/Redis test apps for double-spend/token reuse; HackTheBox/TryHackMe web/business-logic rooms; bug bounty write-ups on coupon/withdraw/OTP races.

**Next:** [21 Information disclosure, secrets, misconfiguration](21-information-disclosure-secrets-misconfig.md) · [14 Auth/JWT/OAuth/SAML](14-auth-session-jwt-oauth-saml.md) · [15 API/GraphQL](15-api-graphql.md) · [Chains: IDOR → takeover](../chains/07-idor-to-takeover.md) · [Checklist: web app](../checklists/web-app.md)
