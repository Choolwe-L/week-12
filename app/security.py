"""Cross-cutting security controls for the hardened FitTrack API (Week 11).

  * input validation      - strict allow-list schema validation (type + range),
                            rejecting unknown fields (anti mass-assignment) and
                            bad values (anti injection/overflow);
  * output encoding        - all responses are JSON via `jsonify` (contextual
                            encoding); no HTML is rendered, so reflected values
                            cannot break out;
  * secure headers         - HSTS, nosniff, CSP, Referrer-Policy, no-store,
                            scoped CORS; drops framework banners;
  * error handling         - generic bodies with a correlation id; details are
                            logged server-side, never returned;
  * client identity        - real peer IP resolution that only trusts
                            X-Forwarded-For from a configured proxy.
"""
import logging
import re
import uuid

from flask import g, jsonify, request
from werkzeug.exceptions import HTTPException

from config import Config

log = logging.getLogger("fittrack.security")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$")
ACTIVITIES = {"running", "cycling", "yoga", "strength", "rowing", "swimming"}


def bad_request(msg="invalid input", **extra):
    return jsonify({"error": msg, **extra}), 400


def validate(data, schema, *, require_all=False):
    """Validate `data` against `schema` = {field: (types, predicate)}.

    * rejects non-objects and any field not in the schema (blocks mass
      assignment);
    * rejects values of the wrong type (bools are never accepted for ints) or
      failing the predicate (range / format);
    * with require_all, every schema field must be present.
    Returns (clean_dict, None) or (None, error_response).
    """
    if not isinstance(data, dict):
        return None, bad_request("JSON object expected")
    unexpected = sorted(set(data) - set(schema))
    if unexpected:
        log.warning("rejected unexpected fields on %s: %s", request.path, unexpected)
        return None, bad_request("unexpected fields", fields=unexpected)
    if require_all:
        missing = sorted(set(schema) - set(data))
        if missing:
            return None, bad_request("missing required fields", fields=missing)
    for field, (types, check) in schema.items():
        if field in data:
            v = data[field]
            if isinstance(v, bool) or not isinstance(v, types) or not check(v):
                return None, bad_request(f"invalid value for '{field}'")
    return data, None


# Request schemas (the only client-writable fields per endpoint).
PROFILE_SCHEMA = {
    "display_name": (str, lambda v: 1 <= len(v) <= 40),
    "weight_kg": ((int, float), lambda v: 20 <= v <= 400),
    "resting_hr": (int, lambda v: 25 <= v <= 220),
}
REGISTER_SCHEMA = {
    "username": (str, lambda v: bool(USERNAME_RE.match(v))),
    "email": (str, lambda v: bool(EMAIL_RE.match(v))),
    "password": (str, lambda v: 10 <= len(v) <= 128),
}
WORKOUT_SCHEMA = {
    "activity": (str, lambda v: v in ACTIVITIES),
    "duration_min": (int, lambda v: 1 <= v <= 600),
    "calories": (int, lambda v: 0 <= v <= 5000),
    "notes": (str, lambda v: len(v) <= 200),
}
ROSTER_SCHEMA = {"member": (str, lambda v: bool(USERNAME_RE.match(v)))}


def client_ip() -> str:
    """Resolve the real client IP. X-Forwarded-For is trusted only when
    TRUST_PROXY is on and the direct peer is a configured trusted proxy -
    otherwise the header is attacker-controlled (cf. Week 8 FT-008)."""
    peer = request.remote_addr or "0.0.0.0"
    # Trust X-Forwarded-For only when TRUST_PROXY is on AND the direct peer is a
    # configured trusted proxy. "*" trusts the single reverse-proxy hop when the
    # app port is not published and nginx is the only ingress (see deploy/).
    if Config.TRUST_PROXY and ("*" in Config.TRUSTED_PROXIES
                               or peer in Config.TRUSTED_PROXIES):
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
    return peer


def register_security(app, limiter):
    """Attach error handlers and response-header hardening to the app."""

    @app.errorhandler(Exception)
    def handle_error(e):
        if isinstance(e, HTTPException):
            # Preserve status, but return a generic body (no stack/SQL/paths).
            return jsonify({"error": e.name.lower().replace(" ", "_")}), e.code
        incident = uuid.uuid4().hex[:12]
        log.exception("unhandled error incident=%s path=%s", incident, request.path)
        return jsonify({"error": "internal error", "incident": incident}), 500

    @app.after_request
    def secure_headers(resp):
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        resp.headers.pop("Server", None)
        origin = request.headers.get("Origin")
        if origin in Config.CORS_ALLOWED_ORIGINS:          # scoped CORS allow-list
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
            resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE"
        return resp

    @app.before_request
    def access_log():
        g.request_id = uuid.uuid4().hex[:12]
        log.info("req=%s %s %s from=%s", g.request_id, request.method,
                 request.path, client_ip())
