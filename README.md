# Fitness API Security Assessment & Hardening Framework

**Internship project · JPR Solutions · Cybersecurity · Fitness & Wellness**

A 12-week project that takes a Flask-based Fitness API through a full API
security lifecycle: reconnaissance, manual and automated penetration testing,
reporting, and hardening with secure cloud deployment.

> **This repository covers Week 12 of 12** — deployment, final documentation and
> the project presentation. It is the capstone of the project.

---

## Week 12 — Deployment, Final Documentation & Presentation · *Advanced*

### The problem
Deploy the hardened API, finalise all documentation, and present the end-to-end
cybersecurity project.

### What was built this week
- **Containerised** the hardened API (`Dockerfile`, non-root, healthchecked).
- A full **deployment stack** (`docker-compose.yml`): **nginx** (TLS termination,
  edge rate limiting, security headers) → **gunicorn** (production WSGI) →
  Flask app, with **Redis** for shared rate-limit state. The app container is
  never published; nginx is the only ingress.
- A **final validation scan**: the hardening regression suite run against the
  **gunicorn-served** build → **30/30 controls verified**.
- The **final presentation** (17 slides, Markdown + PDF).
- **Final documentation**: deployment guide and a project capstone tying all 12
  weeks together.

### Deliverables (Week 12)
| Deliverable | Where |
|-------------|-------|
| Deployed, hardened API (reproducible via a URL) | [`Dockerfile`](Dockerfile) · [`docker-compose.yml`](docker-compose.yml) · [`deploy/`](deploy) → `https://localhost/` |
| Final validation against the deployed build | [`evidence/final-validation.txt`](evidence/final-validation.txt) (30/30) |
| Final project presentation materials | [`docs/presentation.md`](docs/presentation.md) · [`docs/FitTrack-Final-Presentation.pdf`](docs/FitTrack-Final-Presentation.pdf) |
| Complete, organised project repository & docs | this repo · [`docs/final-documentation.md`](docs/final-documentation.md) · [`docs/deployment.md`](docs/deployment.md) |

---

## Repository layout

```
.
├── app/                      # hardened API (Week 11) + gunicorn.conf.py
├── Dockerfile                # non-root, healthchecked production image
├── docker-compose.yml        # nginx (TLS) + api (gunicorn) + redis
├── .dockerignore / .env.example
├── deploy/nginx/             # reverse-proxy config + self-signed cert helper
├── tests/test_hardening.py   # final validation / regression suite
├── tools/md2pdf.py           # Markdown -> PDF renderer
├── docs/
│   ├── deployment.md
│   ├── presentation.md + FitTrack-Final-Presentation.pdf
│   └── final-documentation.md
├── evidence/                 # final validation output (30/30)
└── README.md
```

## Quick start

### Option A — the full deployed stack (Docker Compose)
```bash
cp .env.example .env
python -c "import secrets;print('FITTRACK_JWT_SECRET='+secrets.token_hex(32))" >> .env
python -c "from cryptography.fernet import Fernet;print('FITTRACK_DATA_KEY='+Fernet.generate_key().decode())" >> .env
./deploy/nginx/generate-certs.sh          # self-signed cert (local only)
docker compose up --build -d
curl -k https://localhost/health          # {"status":"ok"}
```
Full instructions, cloud deployment (AWS/DigitalOcean/Heroku) and the config
reference are in [`docs/deployment.md`](docs/deployment.md).

### Option B — production WSGI without Docker
```bash
cd app && pip install -r requirements.txt
gunicorn -c gunicorn.conf.py fitness_api:app      # http://127.0.0.1:8000
```

### Final validation
```bash
TARGET=http://127.0.0.1:8000 python tests/test_hardening.py   # -> 30/30 controls verified
```

## Project summary

| Phase | Weeks | Outcome |
|-------|-------|---------|
| Assessment | 7–9 | 15 findings; custom Python tooling |
| Reporting | 10 | professional report (MD + PDF), 3 Critical / 7 High / 5 Medium |
| Hardening | 11 | modular secure build; 30/30 controls verified |
| Deployment | 12 | Docker/nginx/gunicorn/Redis stack; final validation; presentation |

See [`docs/final-documentation.md`](docs/final-documentation.md) for the capstone
write-up and lessons learned.

## What was validated here
The hardened API was served by **gunicorn** (production WSGI) and the full
hardening suite passed **30/30** against it
([`evidence/final-validation.txt`](evidence/final-validation.txt)). The Docker,
Compose and nginx configuration builds the complete TLS-fronted stack on any
Docker host, exposing the API at a URL (`https://localhost/` locally).

---

*Educational security project. All testing used synthetic data against
self-owned local targets; no production systems or real personal data were
involved.*
