"""Authentication & authorization for the hardened FitTrack API (Week 11).

Replaces the Week 7-10 in-memory token dictionary with signed, expiring
**JWT** access tokens (HS256), and provides decorators that enforce proper
token validation, role checks and object-ownership checks.

Security properties:
  * tokens are signed (tamper-evident) and carry `exp`, `iat`, `iss`, `aud`,
    `sub`, `role`, `jti`; every claim is verified on each request;
  * credentials are accepted ONLY from the `Authorization: Bearer` header,
    never the query string;
  * authorization is explicit: `@require_auth`, `@require_role(...)`, and
    `owner_or_role(...)` for object-level checks.
"""
import logging
import time
import uuid
from functools import wraps

import jwt
from flask import g, jsonify, request

from config import Config

log = logging.getLogger("fittrack.auth")


def issue_access_token(user_id: int, role: str) -> str:
    now = int(time.time())
    payload = {
        "iss": Config.JWT_ISSUER,
        "aud": Config.JWT_AUDIENCE,
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "nbf": now,
        "exp": now + Config.ACCESS_TOKEN_TTL,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, Config.JWT_SECRET, algorithm=Config.JWT_ALG)


def _decode(token: str) -> dict:
    # Pin the algorithm (prevents 'alg:none' and algorithm-confusion) and verify
    # issuer, audience and expiry.
    return jwt.decode(
        token, Config.JWT_SECRET, algorithms=[Config.JWT_ALG],
        issuer=Config.JWT_ISSUER, audience=Config.JWT_AUDIENCE,
        options={"require": ["exp", "iat", "sub", "aud", "iss"]})


def _unauthorized(msg="unauthorized"):
    resp = jsonify({"error": msg})
    resp.headers["WWW-Authenticate"] = "Bearer"
    return resp, 401


def require_auth(fn):
    """Verify the bearer JWT and populate g.user_id / g.role."""
    @wraps(fn)
    def wrapper(*a, **kw):
        if "token" in request.args:
            return jsonify({"error": "credentials must be sent in the "
                                     "Authorization header"}), 400
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return _unauthorized("missing bearer token")
        token = header[len("Bearer "):].strip()
        try:
            claims = _decode(token)
        except jwt.ExpiredSignatureError:
            return _unauthorized("token expired")
        except jwt.InvalidTokenError as e:
            log.warning("rejected token: %s", e)
            return _unauthorized("invalid token")
        g.user_id = int(claims["sub"])
        g.role = claims.get("role", "member")
        g.jti = claims.get("jti")
        return fn(*a, **kw)
    return wrapper


def require_role(*roles):
    """Function-level authorization: caller's role must be in `roles`."""
    def deco(fn):
        @wraps(fn)
        @require_auth
        def wrapper(*a, **kw):
            if g.role not in roles:
                log.warning("role check failed: uid=%s role=%s needs %s path=%s",
                            g.user_id, g.role, roles, request.path)
                return jsonify({"error": "forbidden"}), 403
            return fn(*a, **kw)
        return wrapper
    return deco


def owner_or_role(owner_id: int, *roles) -> bool:
    """Object-level authorization helper: True if the caller owns the object or
    holds one of the elevated roles."""
    return g.user_id == owner_id or g.role in roles
