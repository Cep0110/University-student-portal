import base64
import json
import os
import tempfile
import time
import unittest
import jwt
import pyotp
from urllib.parse import urlparse, parse_qs
from crypto.aes_encryption import generate_key
from auth.app import create_app
from auth.database import seed_demo_data
from auth.jwt_security import create_token, decode_token

PW = {"student01": "Student-Portal-2026!", "student02": "Student-Portal-2026!",
      "lecturer1": "Lecturer-Portal-2026!", "admin1": "Admin-Portal-2026!"}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_key()
        cls.dir = tempfile.mkdtemp()

    def setUp(self):
        path = os.path.join(self.dir, f"{self._testMethodName}.db")
        seed_demo_data(path, self.key)
        self.app = create_app({"DB_PATH": path, "DATA_KEY": self.key, "RATELIMIT_ENABLED": False})
        self.c = self.app.test_client()

    def login(self, user, otp=None):
        body = {"username": user, "password": PW[user]}
        if otp:
            body["otp"] = otp
        response = self.c.post("/api/auth/login", json=body)
        if response.status_code == 403 and response.get_json().get("mfa_enrollment_required"):
            setup = self.c.post("/api/auth/mfa/enroll/setup", json=body)
            self.assertEqual(setup.status_code, 200, setup.get_json())
            secret = parse_qs(urlparse(setup.get_json()["otpauth_uri"]).query)["secret"][0]
            code = pyotp.TOTP(secret).now()
            verified = self.c.post("/api/auth/mfa/enroll/verify", json={**body, "otp": code})
            self.assertEqual(verified.status_code, 200, verified.get_json())
            # The verification code is consumed. Reset the test fixture's replay
            # marker only so helper-created sessions do not wait for a new time step.
            with self.app.app_context():
                from auth.database import get_db
                get_db().execute("UPDATE users_auth SET last_totp_step=0 WHERE username=?", (user,))
                get_db().commit()
            response = self.c.post("/api/auth/login", json={**body, "otp": pyotp.TOTP(secret).now()})
        return response

    def h(self, user):
        return {"Authorization": "Bearer " + self.login(user).get_json()["access_token"]}


class TestLoginAndJWT(Base):
    def test_login_success_returns_jwt(self):
        r = self.login("student01")
        self.assertEqual(r.status_code, 200)
        claims = decode_token(self.app.config["JWT_SECRET"], r.get_json()["access_token"])
        self.assertEqual(claims["role"], "Student")

    def test_bad_password_and_unknown_user_same_response(self):
        a = self.c.post("/api/auth/login", json={"username": "student01", "password": "nope"})
        b = self.c.post("/api/auth/login", json={"username": "ghost", "password": "nope"})
        self.assertEqual((a.status_code, a.get_json()), (b.status_code, b.get_json()))
        self.assertEqual(a.status_code, 401)

    def test_sql_injection_in_login(self):
        r = self.c.post("/api/auth/login", json={"username": "admin1' OR '1'='1' --", "password": "x"})
        self.assertEqual(r.status_code, 401)

    def test_none_algorithm_rejected(self):
        b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        now = int(time.time())
        forged = b64({"alg": "none", "typ": "JWT"}) + "." + b64(
            {"sub": "1", "role": "Admin", "iss": "student-portal", "aud": "student-portal-api",
             "iat": now, "exp": now + 600, "jti": "x"}) + "."
        r = self.c.get("/api/admin/students", headers={"Authorization": "Bearer " + forged})
        self.assertEqual(r.status_code, 401)

    def test_algorithm_switch_rejected(self):
        secret = self.app.config["JWT_SECRET"]
        now = int(time.time())
        t = jwt.encode({"sub": "1", "role": "Admin", "iss": "student-portal", "aud": "student-portal-api",
                        "iat": now, "exp": now + 600, "jti": "y"}, secret, algorithm="HS512")
        r = self.c.get("/api/profile", headers={"Authorization": "Bearer " + t})
        self.assertEqual(r.status_code, 401)

    def test_tampered_signature_rejected(self):
        t = self.login("student01").get_json()["access_token"]
        r = self.c.get("/api/profile", headers={"Authorization": "Bearer " + t[:-3] + "AAA"})
        self.assertEqual(r.status_code, 401)

    def test_expired_token_rejected(self):
        t = create_token(self.app.config["JWT_SECRET"], 3, "Student", minutes=-1)
        self.assertEqual(self.c.get("/api/profile", headers={"Authorization": "Bearer " + t}).status_code, 401)

    def test_missing_token(self):
        self.assertEqual(self.c.get("/api/profile").status_code, 401)

    def test_logout_revokes_token(self):
        h = self.h("student01")
        self.assertEqual(self.c.get("/api/profile", headers=h).status_code, 200)
        self.c.post("/api/auth/logout", headers=h)
        self.assertEqual(self.c.get("/api/profile", headers=h).status_code, 401)

    def test_lockout_after_failed_attempts(self):
        for _ in range(5):
            self.c.post("/api/auth/login", json={"username": "student02", "password": "bad"})
        self.assertEqual(self.login("student02").status_code, 401)

    def test_register_creates_student_only(self):
        r = self.c.post("/api/auth/register", json={"username": "carol", "password": "Carol-Strong-Pass1!",
                                                    "full_name": "Carol Bekele Example", "email": "carol@example.edu", "age": 22, "phone_number": "+251911000001", "grandfather_name": "Abebe", "address": "Addis Ababa, Ethiopia", "role": "Admin"})
        self.assertEqual(r.status_code, 201)
        t = self.c.post("/api/auth/login", json={"username": "carol", "password": "Carol-Strong-Pass1!"})
        self.assertEqual(t.get_json()["role"], "Student")

    def test_new_student_starts_year_one_semester_one_and_gets_calculated_tuition(self):
        r = self.c.post("/api/auth/register", json={
            "username": "freshstudent", "password": "Fresh-Student-Pass1!",
            "full_name": "Fresh Student Example", "email": "fresh@example.edu", "age": 21,
            "phone_number": "+251911223344", "grandfather_name": "Example", "address": "Addis Ababa, Ethiopia",
            "department": "Computer Science", "study_year": 4, "semester": 2
        })
        self.assertEqual(r.status_code, 201)
        data = r.get_json()
        self.assertEqual((data["study_year"], data["semester"]), (1, 1))
        self.assertGreater(data["tuition_due_etb"], 0)
        self.assertGreater(data["course_count"], 0)
        with self.app.app_context():
            from auth.database import get_db
            from crypto.aes_encryption import decrypt_record
            db = get_db()
            student = db.execute("SELECT id,study_year,semester FROM users_auth WHERE username='freshstudent'").fetchone()
            self.assertEqual((student["study_year"], student["semester"]), (1, 1))
            payment = db.execute("SELECT id,enc_record FROM tuition_payments WHERE student_id=?",
                                 (student["id"],)).fetchone()
            statement = decrypt_record(self.key, payment["enc_record"], f"tuition:{payment['id']}")
            self.assertEqual(statement["total_due_etb"], data["tuition_due_etb"])
            self.assertEqual(statement["paid_etb"], 0.0)
            self.assertEqual(statement["status"], "UNPAID")

    def test_password_is_stored_as_argon2id_hash(self):
        self.c.post("/api/auth/register", json={"username":"hashcheck", "password":"Hash-Check-Pass1!",
            "full_name":"Hash Check Student", "email":"hash@example.edu", "age":20,
            "phone_number":"+251911223399", "grandfather_name":"Example", "address":"Addis Ababa"})
        with self.app.app_context():
            from auth.database import get_db
            stored = get_db().execute("SELECT password_hash FROM users_auth WHERE username='hashcheck'").fetchone()[0]
        self.assertTrue(stored.startswith("$argon2id$"))
        self.assertNotEqual(stored, "Hash-Check-Pass1!")

    def test_register_rejects_weak_password(self):
        r = self.c.post("/api/auth/register", json={"username": "dave", "password": "weak", "full_name": "D"})
        self.assertEqual(r.status_code, 400)

    def test_rate_limit(self):
        self.app.config.update(RATELIMIT_ENABLED=True, LOGIN_LIMIT=(3, 60))
        codes = [self.c.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code
                 for _ in range(5)]
        self.assertEqual(codes[-1], 429)

    def test_security_headers(self):
        r = self.c.get("/api/profile")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")


class TestMFA(Base):
    def enable_mfa(self):
        h = self.h("student01")
        secret = self.c.post("/api/auth/mfa/setup", headers=h).get_json()["secret"]
        r = self.c.post("/api/auth/mfa/verify", headers=h, json={"otp": pyotp.TOTP(secret).now()})
        self.assertEqual(r.status_code, 200)
        return secret

    def test_otp_required_after_enable(self):
        self.enable_mfa()
        r = self.login("student01")
        self.assertEqual(r.status_code, 401)
        self.assertTrue(r.get_json()["mfa_required"])

    def test_wrong_otp_rejected(self):
        self.enable_mfa()
        self.assertEqual(self.login("student01", otp="000000").status_code, 401)

    def test_totp_secret_encrypted_at_rest(self):
        secret = self.enable_mfa()
        with self.app.app_context():
            from auth.database import get_db
            raw = get_db().execute("SELECT totp_secret_enc FROM users_auth WHERE username='student01'").fetchone()[0]
        self.assertNotIn(secret, raw)

    def test_replay_of_used_code_rejected(self):
        secret = self.enable_mfa()
        code = pyotp.TOTP(secret).now()
        self.assertEqual(self.login("student01", otp=code).status_code, 401)


class TestRBAC(Base):
    def test_staff_login_requires_mfa_enrollment_before_token(self):
        response = self.c.post("/api/auth/login", json={
            "username": "admin1", "password": PW["admin1"]})
        self.assertEqual(response.status_code, 403)
        self.assertTrue(response.get_json().get("mfa_enrollment_required"))
        self.assertNotIn("access_token", response.get_json())

    def test_active_staff_mfa_cannot_be_reset_by_password_only(self):
        self.login("admin1")
        response = self.c.post("/api/auth/mfa/enroll/setup", json={
            "username": "admin1", "password": PW["admin1"]})
        self.assertEqual(response.status_code, 409)

    def test_admin_can_view_department_lecturer_course_assignments(self):
        response = self.c.get("/api/admin/lecturers", headers=self.h("admin1"))
        self.assertEqual(response.status_code, 200)
        roster = response.get_json()["lecturers"]
        self.assertGreaterEqual(len(roster), 16)
        departments = {item["department"] for item in roster}
        self.assertEqual(len(departments), 8)
        self.assertTrue(all(item["courses"] for item in roster))

    def test_admin_endpoint_roles(self):
        self.assertEqual(self.c.get("/api/admin/students", headers=self.h("admin1")).status_code, 200)
        self.assertEqual(self.c.get("/api/admin/students", headers=self.h("student01")).status_code, 403)
        self.assertEqual(self.c.get("/api/admin/students", headers=self.h("lecturer1")).status_code, 403)
        self.assertEqual(self.c.get("/api/admin/students").status_code, 401)

    def test_student_cannot_submit_grades(self):
        r = self.c.post("/api/grades/submit", headers=self.h("student01"), json={"record_id": 1, "grade": "A+"})
        self.assertEqual(r.status_code, 403)

    def test_lecturer_can_submit_grade_for_own_course(self):
        r = self.c.post("/api/grades/submit", headers=self.h("lecturer1"), json={"record_id": 1, "grade": "A+"})
        self.assertEqual(r.status_code, 200)

    def test_invalid_grade_rejected(self):
        r = self.c.post("/api/grades/submit", headers=self.h("lecturer1"), json={"record_id": 1, "grade": "Z"})
        self.assertEqual(r.status_code, 400)

    def test_denials_are_audited(self):
        self.c.get("/api/admin/students", headers=self.h("student01"))
        logs = self.c.get("/api/admin/audit-logs", headers=self.h("admin1")).get_json()
        self.assertTrue(any(l["action"] == "rbac_denied" for l in logs))


class TestProfileAndSession(Base):
    def test_student_can_edit_personal_details_only(self):
        headers = self.h("student01")
        response = self.c.put("/api/profile", headers=headers, json={
            "full_name":"Mekdes Hana Bekele", "email":"mekdes.updated@example.edu", "age":23,
            "phone_number":"+251911223344", "grandfather_name":"Abebe", "address":"Addis Ababa, Ethiopia"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["study_year"], 1)
        denied = self.c.put("/api/profile", headers=headers, json={"study_year":4, "semester":2})
        self.assertEqual(denied.status_code, 400)

    def test_idle_session_expires_after_30_seconds(self):
        headers = self.h("student01")
        token = headers["Authorization"].split(" ", 1)[1]
        claims = decode_token(self.app.config["JWT_SECRET"], token)
        with self.app.app_context():
            from auth.database import get_db
            get_db().execute("UPDATE user_sessions SET last_activity=? WHERE jti=?", (time.time()-31, claims["jti"]))
            get_db().commit()
        self.assertEqual(self.c.get("/api/profile", headers=headers).status_code, 401)


class TestIDOR(Base):
    def _record_id(self, username):
        with self.app.app_context():
            from auth.database import get_db
            row = get_db().execute("SELECT sg.id FROM student_grades sg JOIN users_auth u ON u.id=sg.student_id WHERE u.username=? ORDER BY sg.id LIMIT 1", (username,)).fetchone()
            return row["id"]

    def test_own_record_200(self):
        own_id = self._record_id("student01")
        self.assertEqual(self.c.get(f"/api/record/{own_id}", headers=self.h("student01")).status_code, 200)

    def test_other_students_record_403(self):
        other_id = self._record_id("student02")
        self.assertEqual(self.c.get(f"/api/record/{other_id}", headers=self.h("student01")).status_code, 403)
        self.assertEqual(self.c.get(f"/api/record/{self._record_id('student01')}", headers=self.h("student02")).status_code, 403)

    def test_missing_record_404(self):
        with self.app.app_context():
            from auth.database import get_db
            maximum = get_db().execute(
                "SELECT COALESCE(MAX(id), 0) AS maximum FROM student_grades"
            ).fetchone()["maximum"]
            missing_id = maximum + 1
        self.assertEqual(
            self.c.get(f"/api/record/{missing_id}", headers=self.h("student01")).status_code,
            404
        )

    def test_admin_and_course_lecturer_allowed(self):
        self.assertEqual(self.c.get("/api/record/3", headers=self.h("admin1")).status_code, 200)
        self.assertEqual(self.c.get("/api/record/3", headers=self.h("lecturer1")).status_code, 200)


class TestIDORDemonstration(Base):
    def _client(self, vulnerable):
        from auth.idor_demo import build_demo_app
        return build_demo_app(vulnerable=vulnerable).test_client()

    def _student01_headers(self, client):
        response = client.post("/api/auth/login", json={
            "username": "student01", "password": PW["student01"]
        })
        return {"Authorization": "Bearer " + response.get_json()["access_token"]}

    def test_vulnerable_and_secure_modes_use_same_endpoint_path(self):
        vulnerable = self._client(True)
        secure = self._client(False)
        vulnerable_headers = self._student01_headers(vulnerable)
        secure_headers = self._student01_headers(secure)

        from auth.idor_demo import build_demo_app as _build
        def ids(client):
            with client.application.app_context():
                from auth.database import get_db
                db = get_db()
                a = db.execute("SELECT id FROM student_grades WHERE student_id=(SELECT id FROM users_auth WHERE username='student01') ORDER BY id LIMIT 1").fetchone()[0]
                b = db.execute("SELECT id FROM student_grades WHERE student_id=(SELECT id FROM users_auth WHERE username='student02') ORDER BY id LIMIT 1").fetchone()[0]
                return a, b
        own_v, other_v = ids(vulnerable); own_s, other_s = ids(secure)
        self.assertEqual(vulnerable.get(f"/api/record/{other_v}", headers=vulnerable_headers).status_code, 200)
        self.assertEqual(secure.get(f"/api/record/{other_s}", headers=secure_headers).status_code, 403)
        self.assertEqual(vulnerable.get(f"/api/record/{own_v}", headers=vulnerable_headers).status_code, 200)
        self.assertEqual(secure.get(f"/api/record/{own_s}", headers=secure_headers).status_code, 200)

    def test_normal_app_does_not_enable_vulnerable_mode(self):
        self.assertFalse(self.app.config.get("IDOR_VULNERABLE_DEMO", False))


class TestRegistrationAndTuition(Base):
    def test_registration_is_signed_and_verifiable(self):
        h = self.h("student01")
        r = self.c.post("/api/courses/register", headers=h, json={"course_code": "DB201"})
        self.assertEqual(r.status_code, 201)
        self.assertIn("signature", r.get_json())
        regs = self.c.get("/api/registrations/me", headers=h).get_json()
        self.assertTrue(all(x["signature_valid"] for x in regs))

    def test_tampered_registration_detected(self):
        h = self.h("student01")
        self.c.post("/api/courses/register", headers=h, json={"course_code": "NET301"})
        with self.app.app_context():
            from auth.database import get_db
            db = get_db()
            db.execute("UPDATE registrations SET payload = replace(payload,'NET301','SEC401')")
            db.commit()
        regs = self.c.get("/api/registrations/me", headers=h).get_json()
        self.assertFalse(regs[0]["signature_valid"])

    def test_duplicate_and_full_course(self):
        h = self.h("student01")
        self.c.post("/api/courses/register", headers=h, json={"course_code": "DB201"})
        self.assertEqual(self.c.post("/api/courses/register", headers=h, json={"course_code": "DB201"}).status_code, 409)
        self.assertEqual(self.c.post("/api/courses/register", headers=self.h("student02"), json={"course_code": "DB201"}).status_code, 403)

    def test_bad_course_code(self):
        r = self.c.post("/api/courses/register", headers=self.h("student01"), json={"course_code": "'; DROP TABLE users_auth;--"})
        self.assertEqual(r.status_code, 400)

    def test_admin_cannot_register_course(self):
        self.assertEqual(self.c.post("/api/courses/register", headers=self.h("admin1"),
                                     json={"course_code": "DB201"}).status_code, 403)

    def test_tuition_decrypts_only_own(self):
        r = self.c.get("/api/tuition", headers=self.h("student01")).get_json()
        self.assertEqual(len(r), 8)
        self.assertEqual(r[0]["status"], "PAID")

    def test_tuition_stored_encrypted(self):
        with self.app.app_context():
            from auth.database import get_db
            raw = get_db().execute("SELECT enc_record FROM tuition_payments").fetchone()[0]
        self.assertNotIn("PAID", raw)


if __name__ == "__main__":
    unittest.main()
