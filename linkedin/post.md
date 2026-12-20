# LinkedIn post — Week 12

![Week 12 card](week-12-card.png)

📍 **Week 12 — Deployment, Final Documentation & Presentation**

12 weeks, one fitness API, taken from "owned in three requests" to production-ready. 🚀

The final week shipped the hardened API as a real deployment:

🐳 **Containerised** (Docker, non-root, healthchecked)
🔀 **nginx** (TLS termination, edge rate limiting, security headers) → **gunicorn** (production WSGI) → Flask — with **Redis** for shared rate-limit state. The app port is never published; nginx is the only ingress.
🔑 Secrets from the environment / a secrets manager — nothing hard-coded
✅ **Final validation: 30/30 controls pass** against the gunicorn-served build
🎤 A 17-slide final presentation + capstone documentation tying all 12 weeks together

Biggest lesson of the whole project: **authorization is the hard part.** Authentication was never the gap — the damage came from never checking whether *this* caller may touch *this* object. Defence in depth, at both the app and the edge, closes it.

Grateful for a project that walked the full API security lifecycle: assess → report → harden → deploy. 🙏

#CyberSecurity #APISecurity #Docker #DevSecOps #CloudSecurity #OWASP #Nginx #SecureDeployment

---

## Explainer video
`FitTrack-12-week-explainer.mp4` — an ~80-second plain-language motion graphic
walking through the whole project, Week 1 to 12 (target → foundations →
findings → automation → report → hardening → secure deployment → result).
