"""Configuration for the hardened FitTrack API (Week 11).

All secrets and tunables come from the environment with safe local defaults.
In production these are supplied by a secrets manager / orchestration layer
(Week 12), never committed. The lab rebuilds its database on each start, so an
ephemeral key is acceptable here.
"""
import os

from cryptography.fernet import Fernet


def _bool(name, default):
    return os.environ.get(name, str(default)).lower() in ("1", "true", "yes", "on")


class Config:
    # --- cryptographic material (env in production) ----------------------- #
    # JWT signing key. A random per-process key is fine for the lab because the
    # token store does not need to survive a restart.
    JWT_SECRET = os.environ.get("FITTRACK_JWT_SECRET", os.urandom(32).hex())
    JWT_ALG = "HS256"
    JWT_ISSUER = "fittrack-api"
    JWT_AUDIENCE = "fittrack-clients"
    ACCESS_TOKEN_TTL = int(os.environ.get("FITTRACK_ACCESS_TTL", 1800))      # 30 min
    RESET_TOKEN_TTL = int(os.environ.get("FITTRACK_RESET_TTL", 900))        # 15 min

    # Field-encryption key for PII at rest (Fernet / AES-128-CBC + HMAC).
    DATA_KEY = os.environ.get("FITTRACK_DATA_KEY") or Fernet.generate_key().decode()

    # --- rate limits (Flask-Limiter syntax) ------------------------------- #
    # In production use a shared store (Redis); the in-memory store is per-process.
    RATELIMIT_STORAGE_URI = os.environ.get("FITTRACK_RATELIMIT_STORAGE", "memory://")
    DEFAULT_LIMITS = ["200 per minute", "2000 per hour"]
    LOGIN_LIMIT = os.environ.get("FITTRACK_LOGIN_LIMIT", "5 per minute")
    REGISTER_LIMIT = os.environ.get("FITTRACK_REGISTER_LIMIT", "3 per minute")
    RESET_LIMIT = os.environ.get("FITTRACK_RESET_LIMIT", "3 per minute")
    RESET_VERIFY_LIMIT = os.environ.get("FITTRACK_RESET_VERIFY_LIMIT", "5 per minute")

    # --- account lockout -------------------------------------------------- #
    MAX_FAILED_LOGINS = int(os.environ.get("FITTRACK_MAX_FAILED_LOGINS", 5))
    LOCKOUT_SECONDS = int(os.environ.get("FITTRACK_LOCKOUT_SECONDS", 300))

    # --- transport -------------------------------------------------------- #
    # Honour X-Forwarded-For only when TRUST_PROXY is set AND the request comes
    # from the known proxy (Week 12 puts a reverse proxy in front).
    TRUST_PROXY = _bool("FITTRACK_TRUST_PROXY", False)
    TRUSTED_PROXIES = set(filter(None, os.environ.get(
        "FITTRACK_TRUSTED_PROXIES", "127.0.0.1").split(",")))
    CORS_ALLOWED_ORIGINS = set(filter(None, os.environ.get(
        "FITTRACK_CORS_ORIGINS", "https://app.fittrack.example").split(",")))

    BIND_HOST = os.environ.get("HOST", "127.0.0.1")
    BIND_PORT = int(os.environ.get("PORT", 5000))
