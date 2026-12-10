"""Task 3-C: authentication guard + Role-Based Access Control (mitigates Elevation of Privilege).

Roles: Student, Lecturer, Admin. The role is re-read from the database on every
request (the JWT 'role' claim is informational) so demoting a user takes effect at once.
"""
import functools
import time
import jwt
from flask import current_app, g, jsonify, request
from .database import audit, get_db
from .jwt_security import decode_token

ROLES = ("Student", "Lecturer", "Admin")


def _deny(status: int, message: str):
    return jsonify({"error": message}), status


def require_auth(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return _deny(401, "Authentication required")
        try:
            claims = decode_token(current_app.config["JWT_SECRET"], header[7:])
        except (jwt.PyJWTError, ValueError):
            return _deny(401, "Invalid or expired token")
        db = get_db()
        if db.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (claims["jti"],)).fetchone():
            return _deny(401, "Token has been revoked")
        session = db.execute("SELECT * FROM user_sessions WHERE jti=? AND user_id=?",
                             (claims["jti"], claims["sub"])).fetchone()
        now = time.time()
        if session is None or now - float(session["last_activity"]) > current_app.config.get("IDLE_TIMEOUT_SECONDS", 30):
            db.execute("DELETE FROM user_sessions WHERE jti=?", (claims["jti"],))
            db.execute("INSERT OR IGNORE INTO revoked_tokens(jti,exp) VALUES(?,?)", (claims["jti"], int(claims["exp"])))
            db.commit()
            return _deny(401, "Session expired after 30 seconds of inactivity")
        db.execute("UPDATE user_sessions SET last_activity=? WHERE jti=?", (now, claims["jti"]))
        db.commit()
        user = db.execute("SELECT id, username, role, full_name, email, age, phone_number, grandfather_name, address, department, study_year, semester, mfa_enabled FROM users_auth WHERE id = ?",
                          (claims["sub"],)).fetchone()
        if user is None:
            return _deny(401, "Invalid or expired token")
        if user["role"] in ("Admin", "Lecturer") and not user["mfa_enabled"]:
            db.execute("DELETE FROM user_sessions WHERE jti=?", (claims["jti"],))
            db.execute("INSERT OR IGNORE INTO revoked_tokens(jti,exp) VALUES(?,?)",
                       (claims["jti"], int(claims["exp"])))
            db.commit()
            return _deny(403, "TOTP MFA enrollment is required for administrator and lecturer accounts")
        g.user, g.claims = dict(user), claims
        return view(*args, **kwargs)
    return wrapper


def require_role(*allowed):
    """Usage: @require_role("Admin")  (placed under @app.route)."""
    assert all(r in ROLES for r in allowed), "unknown role"

    def decorator(view):
        @require_auth
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if g.user["role"] not in allowed:
                audit(get_db(), "rbac_denied", "denied", g.user["id"], g.user["username"],
                      f"{request.method} {request.path} needs {allowed}")
                return _deny(403, "Forbidden: insufficient privileges")
            return view(*args, **kwargs)
        return wrapper
    return decorator
