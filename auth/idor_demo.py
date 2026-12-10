"""Task 3-D: controlled IDOR comparison on the SAME GET /api/record/{id} path.

Run from the repository root: python -m auth.idor_demo
Two isolated Flask app instances/databases are created:
  * vulnerable=True  -> authenticated users can fetch another student's record
  * vulnerable=False -> ownership / lecturer-course / admin authorization is enforced

The vulnerable mode is a local teaching fixture only; the normal application
never enables IDOR_VULNERABLE_DEMO.
"""
import os
import tempfile

from crypto.aes_encryption import generate_key
from .app import create_app
from .database import seed_demo_data


def build_demo_app(vulnerable: bool = False):
    directory = tempfile.mkdtemp(prefix="portal-idor-")
    path = os.path.join(directory, "idor.db")
    key = generate_key()
    seed_demo_data(path, key)
    return create_app({
        "DB_PATH": path,
        "DATA_KEY": key,
        "RATELIMIT_ENABLED": False,
        "IDOR_VULNERABLE_DEMO": bool(vulnerable),
    })


def demo() -> None:
    vulnerable_client = build_demo_app(vulnerable=True).test_client()
    secure_client = build_demo_app(vulnerable=False).test_client()

    def authenticate(client):
        response = client.post("/api/auth/login", json={
            "username": "student01", "password": "Student-Portal-2026!"
        })
        return {"Authorization": f"Bearer {response.get_json()['access_token']}"}

    def record_ids(app_client):
        with app_client.application.app_context():
            from .database import get_db
            db = get_db()
            own = db.execute("SELECT id FROM student_grades WHERE student_id=(SELECT id FROM users_auth WHERE username='student01') ORDER BY id LIMIT 1").fetchone()
            other = db.execute("SELECT id FROM student_grades WHERE student_id=(SELECT id FROM users_auth WHERE username='student02') ORDER BY id LIMIT 1").fetchone()
            return own["id"], other["id"]

    vulnerable_headers = authenticate(vulnerable_client)
    secure_headers = authenticate(secure_client)

    print("=== Task 3-D: IDOR comparison on identical endpoint paths ===")
    print("Actor: student01. Target record belongs to student02.\n")
    for label, client, headers in [
        ("VULNERABLE", vulnerable_client, vulnerable_headers),
        ("SECURE", secure_client, secure_headers),
    ]:
        own_id, other_id = record_ids(client)
        own = client.get(f"/api/record/{own_id}", headers=headers)
        other = client.get(f"/api/record/{other_id}", headers=headers)
        print(f"{label:10} GET /api/record/{own_id} (owner's own) -> {own.status_code}")
        print(f"{label:10} GET /api/record/{other_id} (another student's record) -> {other.status_code} "
              f"{'<-- DATA LEAK' if label == 'VULNERABLE' and other.status_code == 200 else '<-- BLOCKED' if other.status_code == 403 else ''}")
        print()


if __name__ == "__main__":
    demo()
