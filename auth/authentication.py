"""Task 3-A/B: registration and login.

login() builds directly on Task 2:
  * Argon2id verification  -> crypto/password_security.py
  * TOTP secret protected at rest with AES-256-GCM -> crypto/aes_encryption.py
and then issues a JWT (auth/jwt_security.py).
"""
import re
import time
import sqlite3
from flask import current_app
from crypto.aes_encryption import decrypt, encrypt, encrypt_record
from crypto.password_security import (DUMMY_HASH, hash_password, needs_rehash,
                                      validate_password_strength, verify_password)
from .database import audit, get_db, utcnow
from .jwt_security import create_token
from .mfa import verify_totp
import base64

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MAX_FAILED = 5
LOCK_SECONDS = 15 * 60
INVALID = ({"error": "Invalid credentials"}, 401)


def register_user(username: str, password: str, full_name: str, email: str = "", department: str = "Software Engineering", study_year: int = 1, semester: int = 1, age=None, phone_number: str = "", grandfather_name: str = "", address: str = ""):
    """Register a new Student in Year 1 / Semester 1 and create the first tuition statement."""
    if not USERNAME_RE.match(username or ""):
        return {"error": "username must be 3-32 chars: letters, digits, . _ -"}, 400
    problems = validate_password_strength(password or "")
    if problems:
        return {"error": "weak password", "requirements": problems}, 400
    name_parts = str(full_name or "").strip().split()
    if len(name_parts) < 2 or len(full_name) > 100 or not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{2,99}", str(full_name).strip()):
        return {"error": "enter your complete full name (at least first and father's name; letters only, 3-100 characters)"}, 400
    try:
        age = int(age)
    except (TypeError, ValueError):
        return {"error": "age must be a number between 16 and 100"}, 400
    if not 16 <= age <= 100:
        return {"error": "age must be between 16 and 100"}, 400
    phone = re.sub(r"[\s()-]", "", str(phone_number or ""))
    if not re.fullmatch(r"(?:\+?\d{9,15})", phone):
        return {"error": "phone number must contain 9-15 digits, optionally starting with +"}, 400
    grandfather_name = str(grandfather_name or "").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{1,39}", grandfather_name):
        return {"error": "grandfather name is required and must contain 2-40 letters"}, 400
    address = str(address or "").strip()
    if len(address) < 4 or len(address) > 160:
        return {"error": "address is required (4-160 characters)"}, 400
    email = str(email or "").strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", email) or len(email) > 120:
        return {"error": "enter a valid email address (maximum 120 characters)"}, 400

    db = get_db()
    valid_department = db.execute("SELECT 1 FROM courses WHERE department=? LIMIT 1", (department,)).fetchone()
    if not valid_department:
        return {"error": "select a valid university department"}, 400

    # New students always begin in Year 1 / Semester 1. Ignore any academic
    # period supplied by a client; progression is an administrative action.
    study_year, semester = 1, 1
    first_term = db.execute("""SELECT code, tuition_fee_etb FROM courses
        WHERE department=? AND study_year=? AND semester=? ORDER BY code""",
        (department, study_year, semester)).fetchall()
    if not first_term:
        return {"error": "no Year 1 / Semester 1 courses are configured for this department"}, 400
    total_due = round(sum(float(course["tuition_fee_etb"]) for course in first_term), 2)

    try:
        cursor = db.execute("""INSERT INTO users_auth
            (username,password_hash,role,full_name,email,age,phone_number,grandfather_name,address,department,study_year,semester,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (username, hash_password(password), "Student", full_name.strip(), email, age, phone, grandfather_name, address,
             department, 1, 1, utcnow()))
        student_id = cursor.lastrowid
        payment_id = db.execute(
            "INSERT INTO tuition_payments (student_id,enc_record) VALUES (?, '')", (student_id,)
        ).lastrowid
        statement = {
            "academic_year": "2026/2027", "study_year": 1, "semester": 1,
            "total_due_etb": total_due, "paid_etb": 0.0, "balance_etb": total_due,
            "receipt_no": f"AKS-2026-{payment_id:05d}", "status": "UNPAID",
            "course_count": len(first_term),
        }
        encrypted = encrypt_record(current_app.config["DATA_KEY"], statement, f"tuition:{payment_id}")
        db.execute("UPDATE tuition_payments SET enc_record=? WHERE id=?", (encrypted, payment_id))
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        return {"error": "username already taken"}, 409
    except Exception:
        db.rollback()
        raise

    audit(db, "register", "success", student_id, username,
          f"Year 1 Semester 1 tuition calculated: {total_due:.2f} ETB")
    return {"message": "registered", "study_year": 1, "semester": 1,
            "tuition_due_etb": total_due, "course_count": len(first_term)}, 201


def _register_failure(db, user, reason: str):
    if user is not None:
        fails = user["failed_logins"] + 1
        locked = int(time.time()) + LOCK_SECONDS if fails >= MAX_FAILED else 0
        db.execute("UPDATE users_auth SET failed_logins=?, locked_until=? WHERE id=?",
                   (0 if locked else fails, locked, user["id"]))
        db.commit()
    audit(db, "login", "failed", user["id"] if user else None,
          user["username"] if user else None, reason)
    return INVALID


def login(username: str, password: str, otp: str = None):
    """Return (json_body, http_status)."""
    db = get_db()
    user = db.execute("SELECT * FROM users_auth WHERE username = ?", (username or "",)).fetchone()

    # Always run one Argon2id verification (dummy hash if user unknown): constant-ish time.
    stored = user["password_hash"] if user else DUMMY_HASH
    password_ok = verify_password(stored, password or "") and user is not None

    if user is not None and user["locked_until"] > time.time():
        return _register_failure(db, None, "account locked")   # no counter change
    if not password_ok:
        return _register_failure(db, user, "bad password")

    # Administrative and teaching accounts must enroll in TOTP before any
    # authenticated session can be issued. Students may enable MFA optionally.
    if user["role"] in ("Admin", "Lecturer") and not user["mfa_enabled"]:
        return {"error": "TOTP MFA enrollment is required for this account",
                "mfa_enrollment_required": True, "role": user["role"]}, 403

    if user["mfa_enabled"]:
        if not otp:
            return {"error": "MFA code required", "mfa_required": True}, 401
        key = current_app.config["DATA_KEY"]
        secret = decrypt(key, base64.b64decode(user["totp_secret_enc"]),
                         f"totp:{user['id']}".encode()).decode()
        step = verify_totp(secret, otp, user["last_totp_step"])
        if step is None:
            return _register_failure(db, user, "bad otp")
        db.execute("UPDATE users_auth SET last_totp_step=? WHERE id=?", (step, user["id"]))

    db.execute("UPDATE users_auth SET failed_logins=0, locked_until=0 WHERE id=?", (user["id"],))
    if needs_rehash(user["password_hash"]):
        db.execute("UPDATE users_auth SET password_hash=? WHERE id=?",
                   (hash_password(password), user["id"]))
    db.commit()
    token = create_token(current_app.config["JWT_SECRET"], user["id"], user["role"], minutes=480)
    from .jwt_security import decode_token
    claims = decode_token(current_app.config["JWT_SECRET"], token)
    now = time.time()
    db.execute("DELETE FROM user_sessions WHERE expires_at < ? OR last_activity < ?", (now, now - 30))
    db.execute("INSERT INTO user_sessions(jti,user_id,created_at,last_activity,expires_at) VALUES(?,?,?,?,?)",
               (claims["jti"], user["id"], now, now, float(claims["exp"])))
    db.commit()
    audit(db, "login", "success", user["id"], user["username"])
    return {"access_token": token, "token_type": "Bearer", "expires_in": 28800, "idle_timeout_seconds": 30,
            "role": user["role"]}, 200


def encrypt_totp_secret(secret: str, user_id: int) -> str:
    blob = encrypt(current_app.config["DATA_KEY"], secret.encode(), f"totp:{user_id}".encode())
    return base64.b64encode(blob).decode()
