# FitTrack Fitness API
## Security Assessment & Hardening — Final Presentation

**JPR Solutions · Cybersecurity Internship Project**
A 12-week API security lifecycle: assess → report → harden → deploy.
*Confidential — synthetic lab data.*

---

## Slide 1 — The problem

Fitness APIs hold unusually sensitive data:

- credentials, MFA secrets, payment cards
- home addresses, phone numbers, **health metrics and GPS routes**

If this API leaks, the harm is **financial and physical**. Our job: find out how
it could leak, prove it, fix it, and ship it safely.

---

## Slide 2 — Scope & rules of engagement

- **Target:** the FitTrack REST API (auth, profiles, workouts, gym classes,
  workout plans, admin, password reset).
- **Environment:** a dedicated lab bound to `127.0.0.1`, synthetic data only.
- **Attacker model:** one low-privilege **free member** account.
- **Out of scope:** volume DoS, the mobile client, the payment processor,
  physical security.
- Authorised, self-owned target — tested responsibly.

---

## Slide 3 — How we tested

Methodology: **OWASP API Top 10 + OWASP WSTG + NIST SP 800-115.**

```
Map  ─▶  Manual (Burp)  ─▶  Automate (Python)  ─▶  Validate  ─▶  Re-test
```

- Reconnaissance and data-flow mapping (Week 7)
- Manual exploitation from a low-privilege account (Weeks 7–8)
- Custom Python automation to scale the checks (Week 9)
- Every finding reproduced as evidence, then re-tested after the fix

---

## Slide 4 — Findings at a glance

**15 findings — 3 Critical, 7 High, 5 Medium.**

| Severity | Count | Example |
|----------|-------|---------|
| Critical | 3 | secrets exposed to any client; admin takeover via mass assignment; predictable reset codes |
| High | 7 | BOLA/BFLA on resources; rate-limit bypass; plaintext secrets at rest |
| Medium | 5 | verbose errors; paywall bypass; weak transport headers |

The pattern was consistent: **authenticate, but never authorise or constrain.**

---

## Slide 5 — The headline attack chain

Full compromise in **three requests**, no tools:

1. `GET /leaderboard` → every user's password, MFA secret, card number.
2. `PUT /users/me {"role":"admin"}` → become administrator (mass assignment).
3. `GET /admin/users` → dump the entire user base.

**Twist:** password-reset codes are issued `100001, 100002, …` — request one for
your own account and you know the **next victim's** code.

---

## Slide 6 — Theme 1: broken authorization

*Authenticate ≠ authorise.* A free member could, by object id:

- read a **private** gym class → roster, a coach's phone, a staff **door code**
- read **premium** and other members' **draft** workout plans
- **delete** anyone's workout; **edit** a coach's class roster

`GET /classes/<id>` was `SELECT * … WHERE id=?` → straight to JSON, no ownership
check. (FT-004…FT-007, FT-012)

---

## Slide 7 — Theme 2: too much data

- **Excessive exposure:** endpoints returned whole DB rows; the client was
  "trusted" to hide the secrets. (FT-001)
- **Mass assignment:** request JSON bound onto every column, so `role`,
  `is_admin`, `subscription_tier`, `points` were client-settable. (FT-002, 011)
- **Plaintext at rest:** passwords, MFA seeds, full card numbers in the clear.
  (FT-010)

---

## Slide 8 — Theme 3: no limits

- **Rate-limit bypass:** the login limiter keyed on the client-controlled
  `X-Forwarded-For` header — rotate it and brute force runs unthrottled.
  `429` after 5 tries from one IP, **never** when the header rotates. (FT-008)
- **Unthrottled, predictable reset:** no limit on reset or verify; codes
  sequential at ~10.7 bits. (FT-003, FT-009)

---

## Slide 9 — Theme 4: misconfiguration

- Verbose errors returned the **stack trace, SQL and schema**. (FT-013)
- Session tokens accepted in the **URL** (leak via logs/Referer). (FT-014)
- Missing **HSTS / nosniff / CSP / no-store**; wildcard **CORS**;
  `X-Powered-By` banner. (FT-015)

Header audit result: **v1 FAIL → v2 PASS.**

---

## Slide 10 — Root causes (five rules)

The whole report reduces to five principles:

1. **Authenticate, then authorise** — every object and function.
2. **Return only what the caller needs** — field allow-lists.
3. **Never trust client input for privileged fields** — strict validation.
4. **Constrain sensitive actions** — real rate limits + lockout.
5. **Protect data at rest and in transit** — hash, encrypt, TLS, headers.

---

## Slide 11 — The fix: hardened build

Refactored into focused modules with:

- **JWT** auth (signed, expiring, header-only, algorithm-pinned)
- explicit **object/function authorization**
- allow-list **input validation** + response **field allow-lists**
- **rate limiting + per-account lockout** (keyed on a *trusted* IP)
- **CSPRNG**, hashed, single-use, non-enumerating password reset
- secure headers, scoped CORS, generic errors, structured logging
- secrets hashed / PII encrypted / cards tokenised at rest

---

## Slide 12 — Re-test results

A regression suite replays every FT-xxx attack against the hardened API:

> **30 / 30 controls verified** — every attack blocked, every legitimate flow
> still works.

Same request that owned the old build is now `400 / 401 / 402 / 403 / 404 / 429`.
The suite runs in CI as a permanent gate.

---

## Slide 13 — Secure deployment

- Containerised (**Docker**), non-root, healthchecked.
- **gunicorn** (production WSGI) behind **nginx** (TLS, edge rate limit,
  security headers). App port never published.
- **Redis**-backed shared rate limiting across workers.
- Secrets from the environment / a secrets manager — nothing committed.
- Validated: the hardening suite passes **30/30** against the gunicorn-served
  build.

---

## Slide 14 — Lessons learned

- The most dangerous bug wasn't exotic — it was **missing authorization**,
  everywhere.
- A control that *looks* present (the `429` limiter) can be **worthless** if it
  trusts client input.
- **Automation paid off:** the Week 9 scripts turned a manual re-test into a
  one-command regression gate.
- Fix the **pattern**, not just the instance — the five rules fixed all 15.

---

## Slide 15 — Future scope

- **SAST/DAST in CI/CD** for continuous API security.
- **OAuth2 / OIDC** for third-party auth, with resilience testing.
- Mobile-client penetration testing (the other half of the attack surface).
- Token **revocation / refresh rotation**; secrets rotation via KMS.

---

## Slide 16 — Thank you · Q&A

- Full report: `week-10/docs/pentest-report.md` (+ PDF)
- Hardened code & controls: `week-11/`
- Deployment & this deck: `week-12/`

References: OWASP API Security Top 10, OWASP WSTG, NIST SP 800-115, CVSS v3.1.

*Questions?*
