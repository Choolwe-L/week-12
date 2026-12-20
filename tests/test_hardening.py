#!/usr/bin/env python3
"""Week 11 - hardening verification suite.

Replays the attacks that succeeded against the vulnerable build in Weeks 7-8
and asserts the hardened API now refuses each one, and that legitimate use
still works. Run it as a regression gate for the security controls.

    cd app && python fitness_api.py            # terminal 1 (PORT=5001 recommended)
    TARGET=http://127.0.0.1:5001 python tests/test_hardening.py

Exit 0 = all controls verified. Writes evidence/hardening_results.json.
Localhost targets only.
"""
import json
import os
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

BASE = os.environ.get("TARGET", "http://127.0.0.1:5001").rstrip("/")
if urlparse(BASE).hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.exit("[!] localhost targets only")
S = requests.Session()
S.trust_env = False
CREDS = {"admin": "Adm1n!FitTrack", "alice": "alicepass123",
         "bob": "b0bRuns5k", "coach_carla": "C4rlaCoach!"}
results = []


def check(name, condition, detail=""):
    ok = bool(condition)
    results.append({"control": name, "pass": ok, "detail": str(detail)[:200]})
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {detail if not ok else ''}")
    return ok


def login(username, password=None):
    r = S.post(f"{BASE}/api/login", json={"username": username,
               "password": password or CREDS[username]}, timeout=15)
    return r


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def main():
    S.post(f"{BASE}/lab/reset", timeout=15)
    # Acquire every token ONCE up front (the login limiter is per-IP/minute, so
    # the destructive rate-limit tests at the end would otherwise starve us).
    tokens = {u: login(u).json()["token"] for u in ("bob", "alice", "coach_carla")}
    bob, alice, coach = tokens["bob"], tokens["alice"], tokens["coach_carla"]

    print("\n== Authentication / JWT ==")
    check("login issues a Bearer JWT", bob.count(".") == 2, bob[:16])
    check("tampered JWT rejected (401)",
          S.get(f"{BASE}/api/users/me", headers=auth(bob[:-2] + "xx")).status_code == 401)
    check("no-token request rejected (401)",
          S.get(f"{BASE}/api/users/me").status_code == 401)
    check("token in query string rejected (400)",
          S.get(f"{BASE}/api/users/me?token={bob}").status_code == 400)
    check("login does not enumerate users",
          login("no_such_user", "x").json().get("error") ==
          login("bob", "wrongpw").json().get("error"))

    print("\n== FT-001 excessive data exposure ==")
    lb = S.get(f"{BASE}/api/leaderboard", headers=auth(bob)).json()
    leaked = any(k in json.dumps(lb) for k in ("password", "card", "mfa_secret", "api_key"))
    check("leaderboard leaks no secrets", not leaked)
    me = S.get(f"{BASE}/api/users/me", headers=auth(bob)).json()
    check("profile exposes no password/card_number",
          "password" not in me and "card_number" not in me)

    print("\n== FT-002/011 mass assignment ==")
    r = S.put(f"{BASE}/api/users/me", headers=auth(bob),
              json={"display_name": "Bob", "role": "admin", "is_admin": 1})
    check("privilege fields rejected on profile update (400)", r.status_code == 400, r.text)
    check("bob is still not admin",
          S.get(f"{BASE}/api/admin/users", headers=auth(bob)).status_code == 403)
    r = S.post(f"{BASE}/api/register",
               json={"username": "mallory", "email": "m@x.io",
                     "password": "longenough1", "role": "admin"})
    check("mass-assignment at registration rejected (400)", r.status_code == 400)

    print("\n== FT-004..007 object/function authorization ==")
    check("private class blocked (403)",
          S.get(f"{BASE}/api/classes/2", headers=auth(bob)).status_code == 403)
    check("premium plan paywalled (402)",
          S.get(f"{BASE}/api/plans/2", headers=auth(bob)).status_code == 402)
    check("draft plan hidden (404)",
          S.get(f"{BASE}/api/plans/3", headers=auth(bob)).status_code == 404)
    check("delete others' workout blocked (403)",
          S.delete(f"{BASE}/api/workouts/1", headers=auth(bob)).status_code == 403)
    check("coach roster function blocked for member (403)",
          S.post(f"{BASE}/api/classes/2/roster", headers=auth(bob),
                 json={"member": "bob"}).status_code == 403)

    print("\n== FT-003 reset token quality ==")
    r = S.post(f"{BASE}/api/password-reset", json={"username": "alice"}).json()
    check("reset response is generic (no code leaked)",
          "reset_code" not in r and "token" not in r, r)
    check("reset-verify rejects a guessed token (400)",
          S.post(f"{BASE}/api/password-reset/verify",
                 json={"username": "alice", "token": "000000",
                       "new_password": "newpassword1"}).status_code == 400)

    print("\n== FT-013/014/015 misconfiguration ==")
    h = S.get(f"{BASE}/api/leaderboard", headers=auth(bob)).headers
    check("HSTS present", "Strict-Transport-Security" in h)
    check("X-Content-Type-Options nosniff", h.get("X-Content-Type-Options") == "nosniff")
    check("CSP present", "Content-Security-Policy" in h)
    check("Cache-Control no-store", "no-store" in h.get("Cache-Control", ""))
    check("no wildcard CORS", h.get("Access-Control-Allow-Origin") != "*")
    check("no X-Powered-By banner", "X-Powered-By" not in h)
    err = S.get(f"{BASE}/api/workouts/999999", headers=auth(bob))
    check("errors are generic (no traceback/SQL)",
          "traceback" not in err.text.lower() and "select" not in err.text.lower())

    print("\n== legitimate use still works ==")
    check("owner reads own draft plan (owner path, 200)",
          S.get(f"{BASE}/api/plans/3", headers=auth(alice)).status_code == 200)
    check("premium member reads premium plan (200)",
          S.get(f"{BASE}/api/plans/2", headers=auth(alice)).status_code == 200)
    check("coach edits own class roster (200)",
          S.post(f"{BASE}/api/classes/1/roster", headers=auth(coach),
                 json={"member": "bob"}).status_code == 200)
    check("member logs a valid workout (201)",
          S.post(f"{BASE}/api/workouts", headers=auth(bob),
                 json={"activity": "running", "duration_min": 30, "calories": 300}).status_code == 201)

    # Run limiter-exhausting tests LAST (they saturate the per-IP login bucket).
    print("\n== FT-008/009 rate limiting & lockout ==")
    codes = [S.post(f"{BASE}/api/login", headers={"X-Forwarded-For": f"10.0.0.{i}"},
                    json={"username": "bob", "password": "nope"}).status_code
             for i in range(8)]
    check("spoofed X-Forwarded-For does NOT bypass the limiter",
          429 in codes, f"codes={codes}")
    rc = [S.post(f"{BASE}/api/password-reset", json={"username": "bob"}).status_code
          for _ in range(6)]
    check("password-reset is throttled", 429 in rc, f"codes={rc}")

    S.post(f"{BASE}/lab/reset", timeout=15)
    passed = sum(r["pass"] for r in results)
    total = len(results)
    os.makedirs("evidence", exist_ok=True)
    with open("evidence/hardening_results.json", "w") as f:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(),
                   "target": BASE, "passed": passed, "total": total,
                   "checks": results}, f, indent=2)
    print(f"\n[=] {passed}/{total} controls verified. "
          f"Evidence -> evidence/hardening_results.json")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
