# Week 12 evidence

Final validation of the deployed, hardened API.

| File | Shows |
|------|-------|
| `final-validation.txt` | security headers on a live response, Server-banner note, and the full 30/30 hardening suite run against the gunicorn-served API |
| `final-validation-results.json` | machine-readable result of the 30 control checks |
| `hardening_results.json` | latest suite result (same checks) |
| `gunicorn-serving.log` | gunicorn boot/serving log (production WSGI) |

The hardening suite replays the Week 7-8 attacks (FT-001..FT-015) and asserts the
hardened API refuses each one. All data is synthetic.
