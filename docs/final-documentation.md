# FitTrack API Security Project — Final Documentation

The capstone document for the 12-week **Fitness API Security Assessment &
Hardening Framework**. It ties the weekly repositories together, states what was
delivered, and records how to run everything and what was learned.

---

## 1. Project goal

> A fully documented API penetration test report, a collection of custom Python
> security scripts, and a hardened, securely configured Flask API deployed with
> basic cloud infrastructure — demonstrating a comprehensive understanding of
> the API security lifecycle.

All three outcomes were delivered.

## 2. The lifecycle, week by week

| Week | Phase | Repository | Key output |
|------|-------|------------|------------|
| 7 | Excessive data exposure & mass assignment | `week-7` | data-exposure + mass-assignment findings, hardened `v2` |
| 8 | Broken resource management & rate limiting | `week-8` | BOLA/BFLA, rate-limit bypass PoC, token-randomness analysis |
| 9 | Custom scripting for automation | `week-9` | `fittrack_sec` toolkit (API automation, header audit, IDOR scanner) |
| 10 | Comprehensive pentest report | `week-10` | 15-finding report (MD + PDF), register, presentation outline |
| 11 | API hardening & secure development | `week-11` | hardened modular API, controls summary, 30/30 verification |
| 12 | Deployment, docs & presentation | `week-12` | Docker/Compose/nginx stack, final validation, this deck & docs |

Each repository is self-contained and runnable on its own.

## 3. What this repository (Week 12) contains

```
.
├── app/                      # the hardened API (from Week 11)
│   ├── config.py db.py auth.py security.py fitness_api.py
│   ├── gunicorn.conf.py      # production WSGI config
│   └── requirements.txt
├── Dockerfile                # non-root, healthchecked production image
├── docker-compose.yml        # nginx (TLS) + api (gunicorn) + redis
├── deploy/nginx/             # reverse-proxy config + cert helper
├── tests/test_hardening.py   # the regression suite (final validation)
├── tools/md2pdf.py           # Markdown -> PDF renderer
├── docs/
│   ├── deployment.md             # how to deploy (Compose + cloud)
│   ├── presentation.md / .pdf    # the final presentation (17 slides)
│   └── final-documentation.md    # this file
├── evidence/                 # final validation output (30/30)
└── README.md
```

## 4. How to run the whole thing

**Hardened API (local):**
```bash
cd app && pip install -r requirements.txt
PORT=5001 python fitness_api.py           # dev server
# or, production WSGI:
gunicorn -c gunicorn.conf.py fitness_api:app
```

**Full deployed stack (Docker Compose):** see
[`docs/deployment.md`](deployment.md) — `docker compose up --build` →
`https://localhost/`.

**Verify the controls (final validation scan):**
```bash
TARGET=http://127.0.0.1:8000 python tests/test_hardening.py   # -> 30/30
```

## 5. Final results

- **15 vulnerabilities** found (3 Critical, 7 High, 5 Medium), all documented
  with CVSS scores, reproduction steps and remediation (Week 10 report).
- **Every finding remediated** in the hardened build and proven by a **30/30**
  automated regression suite (Weeks 11–12).
- Hardened API **containerised and served under gunicorn behind nginx/TLS**, with
  the final scan passing against the production-served build
  ([`evidence/final-validation.txt`](../evidence/final-validation.txt)).

## 6. Lessons learned

- **Authorization is the hard part.** Authentication was present; the damage came
  from never checking whether *this* caller may touch *this* object or call *this*
  function. Most Critical/High findings were variants of that one gap.
- **A control that trusts client input is not a control.** The login limiter
  returned `429` and looked fine, yet a single rotating header defeated it.
  Controls must key on something the attacker cannot set.
- **Automation turns testing into a gate.** The Week 9 scripts and the Week 11
  suite made re-testing a one-command, repeatable check — the difference between
  a point-in-time audit and continuous assurance.
- **Fix the pattern, not the instance.** Five principles (authorise; minimise;
  validate; constrain; protect) remediated all 15 findings and now guide new code.
- **Defence in depth works.** Secure headers, rate limits and TLS are enforced at
  both the app and the nginx edge, so a gap in one layer is covered by another.

## 7. Future scope

- Integrate **SAST/DAST** into a CI/CD pipeline for continuous API security.
- Extend testing to the **mobile client** (the other half of the attack surface).
- Add **OAuth2 / OIDC** and test its resilience; add token revocation/refresh
  rotation and KMS-backed key rotation.
- Replace the demo SQLite with a **managed database** and formal migrations.

---

*Educational project. All testing used synthetic data against self-owned local
targets; no production systems or real personal data were involved.*
