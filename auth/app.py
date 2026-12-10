"""Secure University Student Portal - Flask API (Tasks 2 + 3 integrated).

Run (from the repository root):   python -m auth.app
Seed demo data first:             python -m auth.database --seed
"""
import base64
import json
import os
import re
import sqlite3
import threading
import time
from collections import defaultdict, deque

from flask import Flask, g, jsonify, request

from crypto.aes_encryption import decrypt_record, generate_key
from crypto.digital_signature import (generate_keypair, load_private_key, sign_payload,
                                      verify_payload)
from . import database
from .authentication import encrypt_totp_secret, login, register_user
from crypto.password_security import hash_password, validate_password_strength, verify_password
from .database import audit, get_db, utcnow
from .mfa import generate_secret, provisioning_uri, verify_totp
from .rbac import require_auth, require_role
from crypto.aes_encryption import decrypt
import secrets

COURSE_RE = re.compile(r"^[A-Z]{2,4}[0-9]{3}$")
GRADES = {"A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D", "F", "NG"}


class RateLimiter:
    """Tiny in-memory sliding-window limiter (DoS / brute-force mitigation, per IP+route)."""
    def __init__(self):
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key, limit, window):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


def create_app(test_config: dict = None) -> Flask:
    app = Flask(__name__)
    app.config.update(DB_PATH=os.environ.get("DB_PATH", "portal.db"),
                      RATELIMIT_ENABLED=True, LOGIN_LIMIT=(10, 60), IDLE_TIMEOUT_SECONDS=30,
                      MAX_CONTENT_LENGTH=16 * 1024)           # reject oversized bodies
    if test_config:
        app.config.update(test_config)

    production = os.environ.get("PORTAL_ENV") == "production"
    # ---- secrets come from the environment, never from source code
    if "JWT_SECRET" not in app.config:
        app.config["JWT_SECRET"] = os.environ.get("JWT_SECRET") or (
            None if production else secrets.token_urlsafe(48))
    if "DATA_KEY" not in app.config:
        raw = os.environ.get("DATA_KEY_B64")
        app.config["DATA_KEY"] = base64.b64decode(raw) if raw else (
            None if production else generate_key())
    if "SIGNING_KEY" not in app.config:
        pem_path = os.environ.get("SIGNING_KEY_PEM_PATH")
        if pem_path and os.path.exists(pem_path):
            app.config["SIGNING_KEY"] = load_private_key(open(pem_path, "rb").read())
        elif production:
            app.config["SIGNING_KEY"] = None
        else:
            app.config["SIGNING_KEY"] = generate_keypair()[0]
    if None in (app.config["JWT_SECRET"], app.config["DATA_KEY"], app.config["SIGNING_KEY"]):
        raise RuntimeError("Production requires JWT_SECRET, DATA_KEY_B64, SIGNING_KEY_PEM_PATH")

    database.init_db(app.config["DB_PATH"])
    app.teardown_appcontext(database.close_db)
    limiter = RateLimiter()

    @app.before_request
    def throttle():
        if app.config["RATELIMIT_ENABLED"] and request.path in {
                "/api/auth/login", "/api/auth/mfa/enroll/setup", "/api/auth/mfa/enroll/verify"}:
            limit, window = app.config["LOGIN_LIMIT"]
            if not limiter.allow(("authentication", request.remote_addr, request.path), limit, window):
                return jsonify({"error": "Too many authentication attempts"}), 429

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return resp

    def body():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    # ------------------------------------------------------------- authentication
    @app.post("/api/auth/register")
    def register():
        d = body()
        return jsonify_t(register_user(str(d.get("username", "")), str(d.get("password", "")),
                                       str(d.get("full_name", "")), str(d.get("email", "")),
                                       str(d.get("department", "Software Engineering")),
                                       d.get("study_year", 1), d.get("semester", 1),
                                       d.get("age"), str(d.get("phone_number", "")),
                                       str(d.get("grandfather_name", "")), str(d.get("address", ""))))

    @app.post("/api/auth/login")
    def do_login():
        d = body()
        otp = d.get("otp")
        return jsonify_t(login(str(d.get("username", "")), str(d.get("password", "")),
                               str(otp) if otp is not None else None))

    @app.post("/api/auth/logout")
    @require_auth
    def logout():
        get_db().execute("INSERT OR IGNORE INTO revoked_tokens (jti, exp) VALUES (?, ?)",
                         (g.claims["jti"], int(g.claims["exp"])))
        get_db().execute("DELETE FROM user_sessions WHERE jti=?", (g.claims["jti"],))
        get_db().commit()
        return jsonify({"message": "logged out"})

    @app.post("/api/auth/mfa/enroll/setup")
    def mfa_enroll_setup():
        # Pre-authentication setup is limited to Admin/Lecturer accounts and
        # requires their password. No session is issued until MFA is verified.
        d = body()
        username, password = str(d.get("username", "")), str(d.get("password", ""))
        db = get_db()
        row = db.execute("SELECT id,username,role,password_hash,mfa_enabled FROM users_auth WHERE username=?",
                         (username,)).fetchone()
        if row is None or row["role"] not in ("Admin", "Lecturer") or not verify_password(row["password_hash"], password):
            return jsonify({"error": "Invalid account credentials"}), 401
        if row["mfa_enabled"]:
            return jsonify({"error": "MFA is already enabled; enrollment cannot be used to reset an active authenticator"}), 409
        secret = generate_secret()
        db.execute("UPDATE users_auth SET totp_secret_enc=?,mfa_enabled=0,last_totp_step=0 WHERE id=?",
                   (encrypt_totp_secret(secret, row["id"]), row["id"]))
        db.commit()
        audit(db, "mfa_enrollment_started", "success", row["id"], row["username"])
        return jsonify({"otpauth_uri": provisioning_uri(secret, row["username"]),
                        "message": "Scan the QR code with an authenticator app, then verify the six-digit code."})

    @app.post("/api/auth/mfa/enroll/verify")
    def mfa_enroll_verify():
        d = body()
        username, password = str(d.get("username", "")), str(d.get("password", ""))
        db = get_db()
        row = db.execute("SELECT * FROM users_auth WHERE username=?", (username,)).fetchone()
        if row is None or row["role"] not in ("Admin", "Lecturer") or not verify_password(row["password_hash"], password):
            return jsonify({"error": "Invalid account credentials"}), 401
        if not row["totp_secret_enc"]:
            return jsonify({"error": "Start MFA setup first"}), 400
        secret = decrypt(app.config["DATA_KEY"], base64.b64decode(row["totp_secret_enc"]),
                         f"totp:{row['id']}".encode()).decode()
        step = verify_totp(secret, str(d.get("otp", "")), row["last_totp_step"])
        if step is None:
            return jsonify({"error": "Invalid or already-used authenticator code"}), 400
        db.execute("UPDATE users_auth SET mfa_enabled=1,last_totp_step=? WHERE id=?", (step, row["id"]))
        db.commit()
        audit(db, "mfa_enabled", "success", row["id"], row["username"], "mandatory role enrollment")
        return jsonify({"message": "TOTP MFA enabled. Sign in again using your password and authenticator code."})

    @app.post("/api/auth/mfa/setup")
    @require_auth
    def mfa_setup():
        secret = generate_secret()
        db = get_db()
        db.execute("UPDATE users_auth SET totp_secret_enc=?, mfa_enabled=0 WHERE id=?",
                   (encrypt_totp_secret(secret, g.user["id"]), g.user["id"]))
        db.commit()
        return jsonify({"secret": secret, "otpauth_uri": provisioning_uri(secret, g.user["username"]),
                        "next": "POST /api/auth/mfa/verify with a code to enable"})

    @app.post("/api/auth/mfa/verify")
    @require_auth
    def mfa_verify():
        db = get_db()
        row = db.execute("SELECT totp_secret_enc FROM users_auth WHERE id=?", (g.user["id"],)).fetchone()
        if not row["totp_secret_enc"]:
            return jsonify({"error": "call /api/auth/mfa/setup first"}), 400
        secret = decrypt(app.config["DATA_KEY"], base64.b64decode(row["totp_secret_enc"]),
                         f"totp:{g.user['id']}".encode()).decode()
        step = verify_totp(secret, str(body().get("otp", "")))
        if step is None:
            return jsonify({"error": "invalid code"}), 400
        db.execute("UPDATE users_auth SET mfa_enabled=1, last_totp_step=? WHERE id=?",
                   (step, g.user["id"]))
        db.commit()
        audit(db, "mfa_enabled", "success", g.user["id"], g.user["username"])
        return jsonify({"message": "MFA enabled"})

    # ------------------------------------------------------------------- profile
    @app.get("/api/profile")
    @require_auth
    def profile():
        return jsonify(g.user)

    @app.put("/api/profile")
    @require_role("Student")
    def update_profile():
        d, db = body(), get_db()
        allowed = {"full_name", "email", "age", "phone_number", "grandfather_name", "address"}
        if set(d) - (allowed | {"current_password", "new_password"}):
            return jsonify({"error": "academic placement, grades and tuition cannot be edited from the profile"}), 400
        full_name = str(d.get("full_name", g.user["full_name"])).strip()
        if len(full_name.split()) < 2 or len(full_name) > 100 or not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{2,99}", full_name):
            return jsonify({"error": "enter your complete full name (3-100 letters and spaces)"}), 400
        email = str(d.get("email", g.user.get("email") or "")).strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", email) or len(email) > 120:
            return jsonify({"error": "enter a valid email address"}), 400
        try:
            age = int(d.get("age", g.user.get("age")))
        except (TypeError, ValueError):
            return jsonify({"error": "age must be a number between 16 and 100"}), 400
        if not 16 <= age <= 100:
            return jsonify({"error": "age must be between 16 and 100"}), 400
        phone = re.sub(r"[\s()-]", "", str(d.get("phone_number", g.user.get("phone_number") or "")))
        if not re.fullmatch(r"\+?\d{9,15}", phone):
            return jsonify({"error": "phone number must contain 9-15 digits"}), 400
        grandfather = str(d.get("grandfather_name", g.user.get("grandfather_name") or "")).strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{1,39}", grandfather):
            return jsonify({"error": "grandfather name must contain 2-40 letters"}), 400
        address = str(d.get("address", g.user.get("address") or "")).strip()
        if not 4 <= len(address) <= 160:
            return jsonify({"error": "address must be 4-160 characters"}), 400
        updates = [full_name, email, age, phone, grandfather, address]
        if d.get("new_password"):
            current = str(d.get("current_password", ""))
            row = db.execute("SELECT password_hash FROM users_auth WHERE id=?", (g.user["id"],)).fetchone()
            if not verify_password(row["password_hash"], current):
                return jsonify({"error": "current password is incorrect"}), 403
            problems = validate_password_strength(str(d["new_password"]))
            if problems:
                return jsonify({"error": "new password is weak", "requirements": problems}), 400
            db.execute("UPDATE users_auth SET password_hash=? WHERE id=?", (hash_password(str(d["new_password"])), g.user["id"]))
            # Password changes invalidate every other active session for this user.
            db.execute("DELETE FROM user_sessions WHERE user_id=? AND jti<>?", (g.user["id"], g.claims["jti"]))
        db.execute("UPDATE users_auth SET full_name=?,email=?,age=?,phone_number=?,grandfather_name=?,address=? WHERE id=?",
                    (*updates, g.user["id"]))
        db.commit()
        audit(db, "profile_update", "success", g.user["id"], g.user["username"])
        row = db.execute("SELECT id,username,role,full_name,email,age,phone_number,grandfather_name,address,department,study_year,semester,mfa_enabled FROM users_auth WHERE id=?", (g.user["id"],)).fetchone()
        return jsonify(dict(row))

    @app.post("/api/auth/activity")
    @require_auth
    def activity():
        return jsonify({"message": "activity recorded", "idle_timeout_seconds": app.config["IDLE_TIMEOUT_SECONDS"]})

    @app.get("/api/departments")
    @require_auth
    def departments():
        rows = get_db().execute("SELECT DISTINCT department FROM courses ORDER BY department").fetchall()
        return jsonify([r["department"] for r in rows if r["department"]])

    # ------------------------------------- academic record (IDOR-protected, Flow 2)
    @app.get("/api/record/<int:record_id>")
    @require_auth
    def get_record(record_id):
        db = get_db()
        rec = db.execute("SELECT sg.*, c.lecturer_id FROM student_grades sg "
                         "JOIN courses c ON c.code = sg.course_code WHERE sg.id = ?",
                         (record_id,)).fetchone()
        if rec is None:
            return jsonify({"error": "Not found"}), 404
        u = g.user
        # Deliberately insecure branch is available only to the isolated coursework
        # demo app. The normal application never enables this configuration flag.
        if not app.config.get("IDOR_VULNERABLE_DEMO", False):
            allowed = (u["role"] == "Admin"
                       or (u["role"] == "Student" and rec["student_id"] == u["id"])
                       or (u["role"] == "Lecturer" and rec["lecturer_id"] == u["id"]))
            if not allowed:
                audit(db, "idor_blocked", "denied", u["id"], u["username"], f"record {record_id}")
                return jsonify({"error": "Forbidden"}), 403
        return jsonify({"id": rec["id"], "student_id": rec["student_id"],
                        "course_code": rec["course_code"], "grade": rec["grade"]})

    @app.get("/api/grades/me")
    @require_role("Student")
    def my_grades():
        rows = get_db().execute("""SELECT sg.id, sg.course_code, c.title, sg.grade,
            c.department, c.study_year, c.semester, c.credit_hours
            FROM student_grades sg JOIN courses c ON c.code=sg.course_code
            WHERE sg.student_id=? ORDER BY c.study_year,c.semester,c.code""",
            (g.user["id"],)).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/grades/submit")
    @require_role("Lecturer")
    def submit_grade():
        d, db = body(), get_db()
        grade = d.get("grade")
        rec = db.execute("SELECT sg.id, c.lecturer_id FROM student_grades sg "
                         "JOIN courses c ON c.code = sg.course_code WHERE sg.id = ?",
                         (d.get("record_id") if isinstance(d.get("record_id"), int) else -1,)).fetchone()
        if grade not in GRADES:
            return jsonify({"error": "invalid grade"}), 400
        if rec is None or rec["lecturer_id"] != g.user["id"]:
            audit(db, "grade_update", "denied", g.user["id"], g.user["username"], str(d)[:100])
            return jsonify({"error": "Forbidden"}), 403
        db.execute("UPDATE student_grades SET grade=?, updated_by=?, updated_at=? WHERE id=?",
                   (grade, g.user["id"], utcnow(), rec["id"]))
        db.commit()
        audit(db, "grade_update", "success", g.user["id"], g.user["username"], f"record {rec['id']}")
        return jsonify({"message": "grade updated"})

    # ----------------------------------------------- course registration (Flow 3)
    @app.get("/api/courses")
    @require_auth
    def courses():
        db = get_db()
        if g.user["role"] == "Lecturer":
            rows = db.execute("""SELECT code,title,credit_hours,seats,department,study_year,
                semester,tutor_hours,tuition_fee_etb FROM courses WHERE lecturer_id=?
                ORDER BY department,study_year,semester,code""", (g.user["id"],)).fetchall()
        else:
            rows = db.execute("""SELECT code,title,credit_hours,seats,department,study_year,
                semester,tutor_hours,tuition_fee_etb FROM courses
                ORDER BY department,study_year,semester,code""").fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/courses/register")
    @require_role("Student")
    def register_course():
        code = str(body().get("course_code", ""))
        if not COURSE_RE.match(code):
            return jsonify({"error": "invalid course_code"}), 400
        db = get_db()
        course = db.execute("SELECT * FROM courses WHERE code=?", (code,)).fetchone()
        if course is None:
            return jsonify({"error": "unknown course"}), 404
        if (course["department"] != g.user.get("department")
                or course["study_year"] != g.user.get("study_year")
                or course["semester"] != g.user.get("semester")):
            return jsonify({"error": "course is outside your department or current academic period"}), 403
        payload = {"user_id": g.user["id"], "course_code": code,
                   "semester": f"{course['study_year']}-{course['semester']}", "timestamp": utcnow()}
        signature = sign_payload(app.config["SIGNING_KEY"], payload)       # Task 2-D
        try:
            db.execute("INSERT INTO registrations (student_id,course_code,payload,signature,created_at)"
                       " VALUES (?,?,?,?,?)",
                       (g.user["id"], code, json.dumps(payload, sort_keys=True), signature, utcnow()))
            if db.execute("UPDATE courses SET seats = seats - 1 WHERE code=? AND seats > 0",
                          (code,)).rowcount == 0:
                db.rollback()
                return jsonify({"error": "course is full"}), 409
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            return jsonify({"error": "already registered"}), 409
        audit(db, "course_register", "success", g.user["id"], g.user["username"], code)
        return jsonify({"message": "registered", "payload": payload, "signature": signature}), 201

    @app.get("/api/registrations/me")
    @require_role("Student")
    def my_registrations():
        pub = app.config["SIGNING_KEY"].public_key()
        out = []
        for r in get_db().execute("SELECT * FROM registrations WHERE student_id=?", (g.user["id"],)):
            payload = json.loads(r["payload"])
            out.append({"course_code": r["course_code"], "payload": payload,
                        "signature_valid": verify_payload(pub, payload, r["signature"])})
        return jsonify(out)

    # ----------------------------------------------------------------- tuition
    @app.get("/api/tuition")
    @require_role("Student")
    def tuition():
        rows = get_db().execute("SELECT id, enc_record FROM tuition_payments WHERE student_id=?",
                                (g.user["id"],)).fetchall()
        return jsonify([decrypt_record(app.config["DATA_KEY"], r["enc_record"], f"tuition:{r['id']}")
                        for r in rows])

    # --------------------------------------------------------- lecturer / admin
    @app.get("/api/lecturer/courses/<code>/grades")
    @require_role("Lecturer", "Admin")
    def course_grades(code):
        db = get_db()
        c = db.execute("SELECT lecturer_id FROM courses WHERE code=?", (code,)).fetchone()
        if c is None:
            return jsonify({"error": "Not found"}), 404
        if g.user["role"] == "Lecturer" and c["lecturer_id"] != g.user["id"]:
            return jsonify({"error": "Forbidden"}), 403
        rows = db.execute("SELECT id, student_id, grade FROM student_grades WHERE course_code=?", (code,))
        return jsonify([dict(r) for r in rows])

    @app.route("/api/admin/students")
    @require_role("Admin")
    def manage_students():
        rows = get_db().execute("""SELECT id,username,full_name,email,age,phone_number,grandfather_name,address,department,study_year,semester
            FROM users_auth WHERE role='Student' ORDER BY department,study_year,semester,full_name""").fetchall()
        return jsonify({"message": "Admin access granted", "students": [dict(r) for r in rows]})

    @app.get("/api/admin/lecturers")
    @require_role("Admin")
    def manage_lecturers():
        rows = get_db().execute("""SELECT u.id,u.username,u.full_name,u.email,u.department,u.mfa_enabled,
            c.code AS course_code,c.title AS course_title,c.study_year,c.semester
            FROM users_auth u LEFT JOIN courses c ON c.lecturer_id=u.id
            WHERE u.role='Lecturer' ORDER BY u.department,u.full_name,c.study_year,c.semester,c.code""").fetchall()
        lecturers = {}
        for row in rows:
            item = dict(row)
            lecturer = lecturers.setdefault(item["id"], {
                "id": item["id"], "username": item["username"], "full_name": item["full_name"],
                "email": item["email"], "department": item["department"],
                "mfa_enabled": bool(item["mfa_enabled"]), "courses": []})
            if item["course_code"]:
                lecturer["courses"].append({"code": item["course_code"], "title": item["course_title"],
                    "study_year": item["study_year"], "semester": item["semester"]})
        return jsonify({"lecturers": list(lecturers.values())})

    @app.get("/api/admin/audit-logs")
    @require_role("Admin")
    def audit_logs():
        rows = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 100").fetchall()
        return jsonify([dict(r) for r in rows])

    # ------------------------------------------------------------ error handling
    @app.errorhandler(404)
    def nf(_e):
        return jsonify({"error": "Not found"}), 404

    @app.errorhandler(405)
    def na(_e):
        return jsonify({"error": "Method not allowed"}), 405

    @app.errorhandler(413)
    def big(_e):
        return jsonify({"error": "Payload too large"}), 413

    @app.errorhandler(500)
    def err(_e):
        return jsonify({"error": "Internal error"}), 500      # no stack traces to clients

    return app


def jsonify_t(result):
    body_, status = result
    resp = jsonify(body_)
    resp.status_code = status
    return resp


if __name__ == "__main__":
    application = create_app()
    if os.environ.get("USE_TLS") == "1":
        from crypto.tls_config import run_flask_https
        run_flask_https(application, os.environ.get("TLS_CERT", "cert.pem"),
                        os.environ.get("TLS_KEY", "key.pem"))
    else:
        print("WARNING: plain HTTP on 127.0.0.1 - development only. Set USE_TLS=1 for TLS 1.3.")
        application.run(host="127.0.0.1", port=5000)
