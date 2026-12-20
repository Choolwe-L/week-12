"""FitTrack API - hardened production build (Week 11).

A single, secured API that remediates every finding from the Weeks 7-10
assessment. There is no vulnerable version here: this is the refactored,
hardened application.

Controls (see docs/security-controls.md):
  * JWT auth (signed, expiring) + explicit object/function authorization
  * strict input validation / allow-lists (anti mass-assignment & injection)
  * response field allow-lists (anti excessive data exposure)
  * rate limiting + account lockout on sensitive endpoints
  * strong, hashed, single-use password-reset tokens (no enumeration)
  * secure response headers, scoped CORS, generic errors, structured logging
  * secrets hashed / PII encrypted / cards tokenised at rest

Binds to 127.0.0.1 by default. Production deployment (TLS, reverse proxy,
gunicorn, container) is Week 12.
"""
import logging
import secrets
import sys
import time

from flask import Flask, g, jsonify, request
from flask_limiter import Limiter
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

import db
from auth import issue_access_token, require_auth, require_role, owner_or_role
from config import Config
from security import (bad_request, client_ip, register_security, validate,
                     PROFILE_SCHEMA, REGISTER_SCHEMA, WORKOUT_SCHEMA, ROSTER_SCHEMA)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("fittrack")


def create_app():
    app = Flask(__name__)
    app.json.sort_keys = False
    db.init_db()

    limiter = Limiter(key_func=client_ip, app=app,
                      default_limits=Config.DEFAULT_LIMITS,
                      storage_uri=Config.RATELIMIT_STORAGE_URI)
    register_security(app, limiter)

    # ---- response views (explicit field allow-lists) --------------------- #
    def view_login(u):
        return {"id": u["id"], "username": u["username"],
                "display_name": u["display_name"]}

    def view_self(u):
        return {"id": u["id"], "username": u["username"],
                "display_name": u["display_name"], "email": db.decrypt(u["email_enc"]),
                "role": u["role"], "subscription_tier": u["subscription_tier"],
                "reward_points": u["reward_points"], "is_verified": bool(u["is_verified"]),
                "weight_kg": float(db.decrypt(u["weight_kg_enc"])) if u["weight_kg_enc"] else None,
                "resting_hr": int(db.decrypt(u["resting_hr_enc"])) if u["resting_hr_enc"] else None,
                "card_last4": u["card_last4"]}

    def view_public(u):
        return {"id": u["id"], "username": u["username"],
                "display_name": u["display_name"], "reward_points": u["reward_points"],
                "member_since": (u["created_at"] or "")[:7]}

    def view_workout(w, owner_username, is_owner):
        out = {"id": w["id"], "owner": owner_username, "activity": w["activity"],
               "duration_min": w["duration_min"], "calories": w["calories"],
               "points": w["points"], "verified_by_coach": bool(w["verified_by_coach"]),
               "created_at": w["created_at"]}
        if is_owner:
            out["notes"], out["gps_start"] = w["notes"], w["gps_start"]
        return out

    def view_class_public(c):
        return {"id": c["id"], "title": c["title"], "schedule": c["schedule"],
                "location": c["location"], "capacity": c["capacity"]}

    def view_class_full(c):
        out = view_class_public(c)
        out["roster"] = [x for x in (c["roster"] or "").split(",") if x]
        out["notes"] = c["notes"]
        return out

    def view_plan(p):
        return {"id": p["id"], "owner_id": p["owner_id"], "title": p["title"],
                "is_premium": bool(p["is_premium"]), "body": p["body"]}

    def user(conn, uid):
        return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    def enrolled(c, username):
        return username in [x for x in (c["roster"] or "").split(",") if x]

    # ---- health ---------------------------------------------------------- #
    @app.get("/health")
    @limiter.exempt
    def health():
        return jsonify({"status": "ok"})

    @app.post("/lab/reset")
    @limiter.exempt
    def lab_reset():
        if request.remote_addr not in ("127.0.0.1", "::1"):
            return jsonify({"error": "forbidden"}), 403
        db.init_db()
        return jsonify({"status": "reset"})

    # ---- authentication -------------------------------------------------- #
    @app.post("/api/login")
    @limiter.limit(Config.LOGIN_LIMIT)
    def login():
        data = request.get_json(silent=True) or {}
        username, password = data.get("username"), data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return bad_request()
        conn = db.connect()
        u = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        now = int(time.time())
        # Per-account lockout (independent of the per-IP rate limit).
        if u and u["locked_until"] and u["locked_until"] > now:
            return jsonify({"error": "account temporarily locked"}), 429
        if not u or not check_password_hash(u["password_hash"], password):
            if u:
                failed = u["failed_logins"] + 1
                locked = now + Config.LOCKOUT_SECONDS if failed >= Config.MAX_FAILED_LOGINS else 0
                conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                             (0 if locked else failed, locked, u["id"]))
                conn.commit()
            return jsonify({"error": "invalid username or password"}), 401   # no enumeration
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (u["id"],))
        conn.commit()
        token = issue_access_token(u["id"], u["role"])
        return jsonify({"token": token, "token_type": "Bearer",
                        "expires_in": Config.ACCESS_TOKEN_TTL, "user": view_login(u)})

    @app.post("/api/register")
    @limiter.limit(Config.REGISTER_LIMIT)
    def register():
        data, err = validate(request.get_json(silent=True), REGISTER_SCHEMA, require_all=True)
        if err:
            return err
        conn = db.connect()
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (data["username"],)).fetchone():
            return jsonify({"error": "username unavailable"}), 409
        cur = conn.execute(
            "INSERT INTO users (username, email_enc, password_hash, display_name, role, "
            "is_verified, subscription_tier, reward_points, created_at) "
            "VALUES (?,?,?,?, 'member', 0, 'free', 0, datetime('now'))",
            (data["username"], db.encrypt(data["email"]),
             generate_password_hash(data["password"]), data["username"]))
        conn.commit()
        return jsonify({"message": "registered", "user": view_login(user(conn, cur.lastrowid))}), 201

    @app.post("/api/password-reset")
    @limiter.limit(Config.RESET_LIMIT)
    def password_reset():
        data = request.get_json(silent=True) or {}
        username = data.get("username")
        generic = {"message": "if that account exists, a reset link has been sent"}
        if isinstance(username, str):
            conn = db.connect()
            u = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if u:
                token = secrets.token_urlsafe(32)              # 256-bit CSPRNG
                conn.execute("UPDATE users SET password_reset_sha256 = ?, "
                             "password_reset_expires = ? WHERE id = ?",
                             (db.sha256(token), int(time.time()) + Config.RESET_TOKEN_TTL, u["id"]))
                conn.commit()
                log.info("reset requested uid=%s (token delivered out of band)", u["id"])
        return jsonify(generic)                                 # same answer either way

    @app.post("/api/password-reset/verify")
    @limiter.limit(Config.RESET_VERIFY_LIMIT)
    def password_reset_verify():
        data = request.get_json(silent=True) or {}
        username, token, new_pw = data.get("username"), data.get("token"), data.get("new_password")
        if not all(isinstance(x, str) for x in (username, token, new_pw)) or not (10 <= len(new_pw or "") <= 128):
            return bad_request()
        conn = db.connect()
        u = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        now = int(time.time())
        if (not u or not u["password_reset_sha256"]
                or not u["password_reset_expires"] or u["password_reset_expires"] < now
                or not secrets.compare_digest(u["password_reset_sha256"], db.sha256(token))):
            return jsonify({"error": "invalid or expired token"}), 400
        conn.execute("UPDATE users SET password_hash = ?, password_reset_sha256 = NULL, "
                     "password_reset_expires = NULL, failed_logins = 0, locked_until = 0 WHERE id = ?",
                     (generate_password_hash(new_pw), u["id"]))     # single-use
        conn.commit()
        return jsonify({"message": "password updated"})

    # ---- users ----------------------------------------------------------- #
    @app.get("/api/users/me")
    @require_auth
    def me():
        return jsonify(view_self(user(db.connect(), g.user_id)))

    @app.put("/api/users/me")
    @require_auth
    def update_me():
        data, err = validate(request.get_json(silent=True), PROFILE_SCHEMA)
        if err:
            return err
        conn = db.connect()
        if "display_name" in data:
            conn.execute("UPDATE users SET display_name = ? WHERE id = ?",
                         (data["display_name"], g.user_id))
        if "weight_kg" in data:
            conn.execute("UPDATE users SET weight_kg_enc = ? WHERE id = ?",
                         (db.encrypt(data["weight_kg"]), g.user_id))
        if "resting_hr" in data:
            conn.execute("UPDATE users SET resting_hr_enc = ? WHERE id = ?",
                         (db.encrypt(data["resting_hr"]), g.user_id))
        conn.commit()
        return jsonify({"message": "profile updated", "user": view_self(user(conn, g.user_id))})

    @app.get("/api/users/<int:uid>")
    @require_auth
    def user_public(uid):
        u = user(db.connect(), uid)
        if not u:
            return jsonify({"error": "not found"}), 404
        return jsonify(view_public(u))

    @app.get("/api/leaderboard")
    @require_auth
    def leaderboard():
        rows = db.connect().execute(
            "SELECT username, display_name, reward_points FROM users "
            "ORDER BY reward_points DESC").fetchall()
        return jsonify({"leaderboard": [
            {"rank": i, "username": r["username"], "display_name": r["display_name"],
             "reward_points": r["reward_points"]} for i, r in enumerate(rows, 1)]})

    # ---- workouts -------------------------------------------------------- #
    @app.post("/api/workouts")
    @require_auth
    def create_workout():
        data, err = validate(request.get_json(silent=True), WORKOUT_SCHEMA)
        if err:
            return err
        if not {"activity", "duration_min", "calories"} <= set(data):
            return bad_request("activity, duration_min and calories are required")
        conn = db.connect()
        points = data["duration_min"]
        cur = conn.execute(
            "INSERT INTO workouts (user_id, activity, duration_min, calories, points, "
            "verified_by_coach, notes, created_at) VALUES (?,?,?,?,?,0,?, datetime('now'))",
            (g.user_id, data["activity"], data["duration_min"], data["calories"],
             points, data.get("notes")))
        conn.execute("UPDATE users SET reward_points = reward_points + ? WHERE id = ?",
                     (points, g.user_id))
        conn.commit()
        w = conn.execute("SELECT * FROM workouts WHERE id = ?", (cur.lastrowid,)).fetchone()
        return jsonify({"message": "workout logged",
                        "workout": view_workout(w, user(conn, g.user_id)["username"], True)}), 201

    @app.get("/api/workouts/<int:wid>")
    @require_auth
    def get_workout(wid):
        conn = db.connect()
        w = conn.execute("SELECT * FROM workouts WHERE id = ?", (wid,)).fetchone()
        if not w:
            return jsonify({"error": "not found"}), 404
        return jsonify(view_workout(w, user(conn, w["user_id"])["username"],
                                    w["user_id"] == g.user_id))

    @app.delete("/api/workouts/<int:wid>")
    @require_auth
    def delete_workout(wid):
        conn = db.connect()
        w = conn.execute("SELECT * FROM workouts WHERE id = ?", (wid,)).fetchone()
        if not w:
            return jsonify({"error": "not found"}), 404
        if not owner_or_role(w["user_id"], "admin"):          # object-level authz
            return jsonify({"error": "forbidden"}), 403
        conn.execute("DELETE FROM workouts WHERE id = ?", (wid,))
        conn.commit()
        return jsonify({"message": "deleted"})

    # ---- gym classes ----------------------------------------------------- #
    @app.get("/api/classes/<int:cid>")
    @require_auth
    def gym_class(cid):
        conn = db.connect()
        me_row = user(conn, g.user_id)
        c = conn.execute("SELECT * FROM gym_classes WHERE id = ?", (cid,)).fetchone()
        if not c:
            return jsonify({"error": "not found"}), 404
        staff = owner_or_role(c["coach_id"], "admin")
        if c["is_private"] and not (staff or enrolled(c, me_row["username"])):
            return jsonify({"error": "forbidden"}), 403
        return jsonify(view_class_full(c) if staff else view_class_public(c))

    @app.post("/api/classes/<int:cid>/roster")
    @require_auth
    def class_roster(cid):
        conn = db.connect()
        c = conn.execute("SELECT * FROM gym_classes WHERE id = ?", (cid,)).fetchone()
        if not c:
            return jsonify({"error": "not found"}), 404
        if not owner_or_role(c["coach_id"], "admin"):          # coach/admin only
            return jsonify({"error": "forbidden"}), 403
        data, err = validate(request.get_json(silent=True), ROSTER_SCHEMA, require_all=True)
        if err:
            return err
        roster = [x for x in (c["roster"] or "").split(",") if x]
        if data["member"] not in roster:
            roster.append(data["member"])
        conn.execute("UPDATE gym_classes SET roster = ? WHERE id = ?", (",".join(roster), cid))
        conn.commit()
        return jsonify({"message": "roster updated", "roster": roster})

    # ---- workout plans --------------------------------------------------- #
    @app.get("/api/plans/<int:pid>")
    @require_auth
    def plan(pid):
        conn = db.connect()
        me_row = user(conn, g.user_id)
        p = conn.execute("SELECT * FROM workout_plans WHERE id = ?", (pid,)).fetchone()
        if not p:
            return jsonify({"error": "not found"}), 404
        is_owner = owner_or_role(p["owner_id"], "admin")
        if p["is_draft"] and not is_owner:
            return jsonify({"error": "not found"}), 404       # hide drafts entirely
        if p["is_premium"] and not is_owner and \
                me_row["subscription_tier"] not in ("premium", "enterprise", "coach"):
            return jsonify({"error": "premium subscription required"}), 402
        return jsonify(view_plan(p))

    # ---- privileged ------------------------------------------------------ #
    @app.get("/api/admin/users")
    @require_role("admin")
    def admin_users():
        conn = db.connect()
        return jsonify({"users": [
            {"id": u["id"], "username": u["username"], "role": u["role"],
             "subscription_tier": u["subscription_tier"], "is_verified": bool(u["is_verified"])}
            for u in conn.execute("SELECT * FROM users")]})

    @app.get("/api/premium/plan")
    @require_auth
    def premium_plan():
        me_row = user(db.connect(), g.user_id)
        if me_row["subscription_tier"] not in ("premium", "enterprise", "coach"):
            return jsonify({"error": "premium subscription required"}), 402
        return jsonify({"plan": "12-week marathon build"})

    return app


app = create_app()


class QuietHandler(WSGIRequestHandler):
    def version_string(self):
        return ""        # no banner from the dev server (reverse proxy owns it)


if __name__ == "__main__":
    tls = "adhoc" if "--tls" in sys.argv else None
    print(f"[+] FitTrack hardened API on {Config.BIND_HOST}:{Config.BIND_PORT}"
          + (" (TLS)" if tls else ""))
    app.run(host=Config.BIND_HOST, port=Config.BIND_PORT, debug=False,
            ssl_context=tls, request_handler=QuietHandler)
