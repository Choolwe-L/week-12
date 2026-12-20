# Deployment guide — hardened FitTrack API

This guide deploys the hardened API from Week 11 as a containerised service
behind a TLS-terminating reverse proxy, locally with Docker Compose or on a
cloud host.

## Architecture

```
            HTTPS (443)                   HTTP (internal)
 client ───────────────▶  nginx  ───────────────▶  gunicorn ─▶ Flask app
                         (TLS,            X-Forwarded-For      (hardened API)
                          edge rate-        (single hop)            │
                          limit, headers)                          ▼
                                             Redis  ◀── shared rate-limit store
```

- **nginx** terminates TLS, applies edge rate limiting and security headers, and
  forwards the real client IP. It is the **only** ingress.
- **gunicorn** runs the Flask app as a production WSGI server (the Flask dev
  server is never exposed). The app container port is **not published** to the
  host.
- **Redis** backs Flask-Limiter so limits hold across workers/instances.

## A. Local deployment with Docker Compose

Prerequisites: Docker + Docker Compose.

```bash
# 1. Secrets (never commit the real .env)
cp .env.example .env
python -c "import secrets;print('FITTRACK_JWT_SECRET='+secrets.token_hex(32))" >> .env
python -c "from cryptography.fernet import Fernet;print('FITTRACK_DATA_KEY='+Fernet.generate_key().decode())" >> .env
# (remove the placeholder lines from .env so the generated ones are used)

# 2. Local TLS certificate (self-signed, dev only)
./deploy/nginx/generate-certs.sh

# 3. Build and run
docker compose up --build -d

# 4. Verify (self-signed cert -> -k)
curl -k https://localhost/health
#   {"status":"ok"}
```

The API is now reachable at **https://localhost/** (HTTP on `:80` redirects to
HTTPS). Logs: `docker compose logs -f api`. Stop: `docker compose down`.

### Run the final validation against the deployed stack
```bash
TARGET=https://localhost python tests/test_hardening.py   # add verify=False note below
```
> The test client verifies TLS; for the self-signed local cert either trust
> `deploy/nginx/certs/fullchain.pem` or test the app port directly. Against a
> real CA-issued certificate no change is needed.

## B. Cloud deployment

The same image runs on any Docker host. General steps (provider-specific docs
linked at the bottom):

### AWS EC2 / DigitalOcean Droplet (Docker Compose)
1. Provision a small Linux VM; open inbound `80` and `443` only.
2. Install Docker + Compose; clone this repo.
3. Point a DNS `A` record at the VM and obtain a real certificate
   (e.g. Let's Encrypt via `certbot`, or an ACM/managed cert in front of a load
   balancer); place the cert/key where `deploy/nginx/nginx.conf` expects them.
4. Create `.env` with strong secrets **from your secrets manager** (AWS Secrets
   Manager / SSM Parameter Store / Doppler), not a file on disk where possible.
5. `docker compose up --build -d`.
6. Run the final validation scan from a workstation against the public URL.

### Heroku (container registry)
1. `heroku create fittrack-api && heroku stack:set container`.
2. Add Redis: `heroku addons:create heroku-redis:mini`.
3. Set config vars: `heroku config:set FITTRACK_JWT_SECRET=... FITTRACK_DATA_KEY=... FITTRACK_RATELIMIT_STORAGE=$REDIS_URL FITTRACK_TRUST_PROXY=true FITTRACK_TRUSTED_PROXIES='*'`.
4. Heroku terminates TLS and sets `X-Forwarded-For` at its router, so nginx is
   optional there; bind gunicorn to `$PORT`.
5. `heroku container:push web && heroku container:release web`.

## Configuration reference

| Variable | Purpose | Production value |
|----------|---------|------------------|
| `FITTRACK_JWT_SECRET` | JWT signing key | 32+ random bytes from a secrets manager |
| `FITTRACK_DATA_KEY` | Fernet key for PII at rest | generated once, stored in KMS |
| `FITTRACK_RATELIMIT_STORAGE` | Flask-Limiter store | `redis://host:6379/0` |
| `FITTRACK_TRUST_PROXY` | honour `X-Forwarded-For` | `true` (behind a proxy) |
| `FITTRACK_TRUSTED_PROXIES` | which hop to trust | the proxy's IP, or `*` if the app port is unpublished |
| `FITTRACK_CORS_ORIGINS` | CORS allow-list | your real front-end origin(s) |
| `GUNICORN_WORKERS` | worker processes | `2 × CPU + 1` |

## Security notes for production
- **Never** ship the self-signed cert or the placeholder secrets. Use a real CA
  and a secrets manager.
- Keep the app container **unpublished**; expose only nginx `443` (+ `80`
  redirect).
- Use a **managed database** (not the demo SQLite that re-seeds on boot) with
  migrations and backups.
- Forward logs to a central store; alert on repeated `401/403/429` and lockouts.
- Add **SAST/DAST** to CI (see `docs/final-documentation.md`).

## What was validated here
The hardened app was served under **gunicorn** (production WSGI) and the full
hardening suite passed **30/30** against it — see
[`evidence/final-validation.txt`](../evidence/final-validation.txt). The Docker,
Compose and nginx configs in this repo build the full TLS-fronted stack on any
Docker host.

## Provider docs
- Docker — https://docs.docker.com/get-started/
- AWS EC2 — https://docs.aws.amazon.com/ec2/
- Heroku (Python/containers) — https://devcenter.heroku.com/articles/deploying-python
- Let's Encrypt / certbot — https://certbot.eff.org/
