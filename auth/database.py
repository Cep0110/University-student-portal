"""SQLite data layer. ALL queries are parameterised (SQL injection mitigation).

Sensitive columns are encrypted with the Task 2 AES-256-GCM code:
  * tuition_payments.enc_record      (aad = "tuition:<id>")
  * users_auth.totp_secret_enc       (aad = "totp:<user_id>")
Passwords are stored only as Argon2id hashes (Task 2).
"""
import datetime
import sqlite3
from flask import current_app, g, has_request_context, request

SCHEMA = """
CREATE TABLE IF NOT EXISTS users_auth (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('Student','Lecturer','Admin')),
    full_name TEXT NOT NULL,
    email TEXT,
    age INTEGER,
    phone_number TEXT,
    grandfather_name TEXT,
    address TEXT,
    department TEXT,
    study_year INTEGER NOT NULL DEFAULT 1,
    semester INTEGER NOT NULL DEFAULT 1,
    totp_secret_enc TEXT,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    last_totp_step INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS courses (
    code TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    credit_hours INTEGER NOT NULL,
    lecturer_id INTEGER REFERENCES users_auth(id),
    seats INTEGER NOT NULL,
    department TEXT NOT NULL DEFAULT 'Software Engineering',
    study_year INTEGER NOT NULL DEFAULT 1,
    semester INTEGER NOT NULL DEFAULT 1,
    tutor_hours INTEGER NOT NULL DEFAULT 2,
    tuition_fee_etb REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS student_grades (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES users_auth(id),
    course_code TEXT NOT NULL REFERENCES courses(code),
    grade TEXT NOT NULL,
    updated_by INTEGER,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS registrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES users_auth(id),
    course_code TEXT NOT NULL REFERENCES courses(code),
    payload TEXT NOT NULL,
    signature TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (student_id, course_code)
);
CREATE TABLE IF NOT EXISTS tuition_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES users_auth(id),
    enc_record TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    exp INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_sessions (
    jti TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users_auth(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    last_activity REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    ip TEXT,
    detail TEXT
);
"""


def utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path: str) -> None:
    conn = connect(path)
    conn.executescript(SCHEMA)
    migrations = {
        "users_auth": [("department", "TEXT"), ("study_year", "INTEGER NOT NULL DEFAULT 1"),
                       ("semester", "INTEGER NOT NULL DEFAULT 1"), ("age", "INTEGER"),
                       ("phone_number", "TEXT"), ("grandfather_name", "TEXT"), ("address", "TEXT")],
        "courses": [("department", "TEXT NOT NULL DEFAULT 'Software Engineering'"),
                    ("study_year", "INTEGER NOT NULL DEFAULT 1"), ("semester", "INTEGER NOT NULL DEFAULT 1"),
                    ("tutor_hours", "INTEGER NOT NULL DEFAULT 2"), ("tuition_fee_etb", "REAL NOT NULL DEFAULT 0")],
    }
    for table, columns in migrations.items():
        present = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        for column, declaration in columns:
            if column not in present:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
    conn.commit()
    conn.close()


def audit(db, action: str, outcome: str, user_id=None, username=None, detail: str = "") -> None:
    """Append-only audit trail (Repudiation mitigation, supports IDS correlation)."""
    ip = request.remote_addr if has_request_context() else None
    db.execute("INSERT INTO audit_log (ts,user_id,username,action,outcome,ip,detail) "
               "VALUES (?,?,?,?,?,?,?)",
               (utcnow(), user_id, username, action, outcome, ip, detail[:200]))
    db.commit()


# ----------------------------------------------------------------- demo seed data
def seed_demo_data(path: str, data_key: bytes) -> None:
    """DEMO ONLY: fictional multi-department university data."""
    from crypto.aes_encryption import encrypt_record
    from crypto.password_security import hash_password
    import json
    init_db(path)
    conn = connect(path)
    # Remove obsolete legacy demo identities from databases created by older
    # project versions. Their old grade/payment rows are removed first to keep
    # foreign-key integrity; the compatibility course fixtures remain intact.
    for old in conn.execute("SELECT id FROM users_auth WHERE username IN ('alice','bob')").fetchall():
        old_id = old["id"]
        conn.execute("DELETE FROM student_grades WHERE student_id=?", (old_id,))
        conn.execute("DELETE FROM registrations WHERE student_id=?", (old_id,))
        conn.execute("DELETE FROM tuition_payments WHERE student_id=?", (old_id,))
        conn.execute("DELETE FROM user_sessions WHERE user_id=?", (old_id,))
        conn.execute("DELETE FROM users_auth WHERE id=?", (old_id,))
    departments = ["Software Engineering", "Computer Science", "Electrical Engineering",
        "Civil Engineering", "Mechanical Engineering", "Architecture",
        "Information Technology", "Chemical Engineering"]
    users = [("admin1","Admin-Portal-2026!","Admin","Registrar Admin",None,1,1),
             ("lecturer1","Lecturer-Portal-2026!","Lecturer","Dr. Hana Tesfaye",None,1,1),
             ("student01","Student-Portal-2026!","Student","Mekdes Hana Bekele","student01@aksumora.edu",1,1),
             ("student02","Student-Portal-2026!","Student","Dawit Samuel Tadesse","student02@aksumora.edu",1,1)]
    first_names = ["Mekdes","Dawit","Hana","Samuel","Liya","Nahom","Selam","Yonatan",
        "Rahel","Biruk","Mimi","Abel","Saron","Elias","Martha","Kaleb","Tigist","Henok",
        "Meron","Robel","Birtukan","Fikadu","Eden","Yared","Amanuel","Bethlehem","Chaltu","Daniel",
        "Eyerusalem","Frehiwot","Getachew","Hirut","Ismael","Jemal","Kalkidan","Lensa","Mulu",
        "Nardos","Omer","Rahelina","Sami","Tsion","Umut","Winta","Yohannes","Zelalem"]
    last_names = ["Bekele","Tadesse","Alemu","Kebede","Tesfaye","Worku","Fikru","Abebe"]
    for i in range(62):
        username=f"student{i+1:02d}"
        users.append((username,"Student-Portal-2026!","Student",
            f"{first_names[i % len(first_names)]} {last_names[(i*3)%len(last_names)]} {['Abebe','Kassa','Lemma','Mekonnen','Negash','Solomon','Yilma','Zewdie'][i%8]}",
            f"{username}@aksumora.edu",((i//8)//2)+1,((i//8)%2)+1))
    for u,pw,role,name,email,year,sem in users:
        conn.execute("""INSERT OR IGNORE INTO users_auth
            (username,password_hash,role,full_name,email,study_year,semester,created_at)
            VALUES (?,?,?,?,?,?,?,?)""",(u,hash_password(pw),role,name,email,year,sem,utcnow()))
    seeded_students = conn.execute("SELECT id,username FROM users_auth WHERE role='Student' ORDER BY username").fetchall()
    grandfathers = ["Abebe","Kassa","Lemma","Mekonnen","Negash","Solomon","Yilma","Zewdie"]
    for idx, student in enumerate(seeded_students):
        number = int(student["username"].replace("student", ""))
        conn.execute("UPDATE users_auth SET age=?,phone_number=?,grandfather_name=?,address=? WHERE id=?",
            (18 + (number % 13), f"2519{number:08d}", grandfathers[(number-1) % len(grandfathers)],
             "Addis Ababa, Ethiopia", student["id"]))
    lecturer_id=conn.execute("SELECT id FROM users_auth WHERE username='lecturer1'").fetchone()["id"]
    conn.execute("UPDATE users_auth SET department='Software Engineering' WHERE id=?", (lecturer_id,))
    templates={
        "Software Engineering":[("SWE","Programming Fundamentals"),("SWE","Problem Solving"),("SWE","Object-Oriented Programming"),("SWE","Engineering Mathematics"),("SWE","Data Structures"),("SWE","Computer Organization"),("SWE","Software Requirements"),("SWE","Probability and Statistics"),("SWE","Web Application Development"),("SWE","Operating Systems"),("SWE","Software Testing"),("SWE","Database Engineering"),("SWE","Enterprise Security Architecture"),("SWE","Distributed Systems"),("SWE","Software Project Management"),("SWE","Cloud Native Development")],
        "Computer Science":[("CSC","Discrete Mathematics"),("CSC","Computer Programming"),("CSC","Algorithms"),("CSC","Digital Logic"),("CSC","Operating Systems"),("CSC","Computer Architecture"),("CSC","Artificial Intelligence"),("CSC","Database Systems"),("CSC","Machine Learning"),("CSC","Computer Networks"),("CSC","Theory of Computation"),("CSC","Compiler Design"),("CSC","Data Mining"),("CSC","Distributed Computing"),("CSC","Computer Vision"),("CSC","Research Methods")],
        "Electrical Engineering":[("EEE","Circuit Analysis"),("EEE","Engineering Mathematics"),("EEE","Digital Logic"),("EEE","Electrical Measurements"),("EEE","Electromagnetics"),("EEE","Signals and Systems"),("EEE","Electrical Machines"),("EEE","Electronics"),("EEE","Power Systems"),("EEE","Control Engineering"),("EEE","Power Electronics"),("EEE","Communication Systems"),("EEE","Renewable Energy Systems"),("EEE","High Voltage Engineering"),("EEE","Embedded Systems"),("EEE","Engineering Project")],
        "Civil Engineering":[("CVE","Engineering Drawing"),("CVE","Applied Mathematics"),("CVE","Structural Analysis"),("CVE","Surveying"),("CVE","Soil Mechanics"),("CVE","Hydraulics"),("CVE","Transportation Engineering"),("CVE","Construction Materials"),("CVE","Reinforced Concrete Design"),("CVE","Water Supply Engineering"),("CVE","Foundation Engineering"),("CVE","Construction Management"),("CVE","Highway Engineering"),("CVE","Environmental Engineering"),("CVE","Steel Structures"),("CVE","Civil Engineering Project")],
        "Mechanical Engineering":[("MEE","Engineering Mechanics"),("MEE","Workshop Technology"),("MEE","Thermodynamics"),("MEE","Manufacturing Processes"),("MEE","Fluid Mechanics"),("MEE","Machine Elements"),("MEE","Heat Transfer"),("MEE","Materials Science"),("MEE","Mechanical Design"),("MEE","Production Engineering"),("MEE","Refrigeration Systems"),("MEE","Vibration Analysis"),("MEE","Automotive Engineering"),("MEE","Mechatronics"),("MEE","Energy Systems"),("MEE","Mechanical Project")],
        "Architecture":[("ARC","Architectural Design I"),("ARC","Building Materials"),("ARC","Architectural Design II"),("ARC","History of Architecture"),("ARC","Building Construction"),("ARC","Environmental Design"),("ARC","Urban Design"),("ARC","Architectural Structures"),("ARC","Housing Design"),("ARC","Landscape Architecture"),("ARC","Building Services"),("ARC","Interior Architecture"),("ARC","Urban Planning"),("ARC","Sustainable Architecture"),("ARC","Professional Practice"),("ARC","Design Thesis")],
        "Information Technology":[("ITE","Computer Fundamentals"),("ITE","Programming Concepts"),("ITE","Computer Networks"),("ITE","Database Systems"),("ITE","Web Development"),("ITE","Systems Administration"),("ITE","Cloud Computing"),("ITE","Cybersecurity Fundamentals"),("ITE","Mobile Application Development"),("ITE","Network Security"),("ITE","IT Service Management"),("ITE","Data Analytics"),("ITE","Enterprise Architecture"),("ITE","Digital Forensics"),("ITE","IT Project Management"),("ITE","Applied Research Project")],
        "Chemical Engineering":[("CHE","Chemical Process Principles"),("CHE","General Chemistry"),("CHE","Organic Chemistry"),("CHE","Material and Energy Balance"),("CHE","Heat Transfer"),("CHE","Mass Transfer"),("CHE","Process Control"),("CHE","Chemical Reaction Engineering"),("CHE","Separation Processes"),("CHE","Plant Design"),("CHE","Process Equipment"),("CHE","Industrial Safety"),("CHE","Biochemical Engineering"),("CHE","Process Simulation"),("CHE","Environmental Process Engineering"),("CHE","Chemical Engineering Project")]}
    lecturer_names = {
        "Software Engineering": [("lect_swe02", "Mr. Nahom Tadesse")],
        "Computer Science": [("lect_csc01", "Dr. Rahel Alemu"), ("lect_csc02", "Mr. Biruk Kebede")],
        "Electrical Engineering": [("lect_eee01", "Dr. Liya Tesfaye"), ("lect_eee02", "Mr. Yonatan Worku")],
        "Civil Engineering": [("lect_cve01", "Dr. Martha Abebe"), ("lect_cve02", "Mr. Kaleb Fikru")],
        "Mechanical Engineering": [("lect_mee01", "Dr. Tigist Kebede"), ("lect_mee02", "Mr. Robel Alemu")],
        "Architecture": [("lect_arc01", "Dr. Eden Mekonnen"), ("lect_arc02", "Ms. Saron Getachew")],
        "Information Technology": [("lect_ite01", "Dr. Meron Solomon"), ("lect_ite02", "Mr. Elias Yared")],
        "Chemical Engineering": [("lect_che01", "Dr. Bethlehem Worku"), ("lect_che02", "Mr. Amanuel Kassa")],
    }
    lecturer_ids = {}
    for dept, entries in lecturer_names.items():
        lecturer_ids[dept] = [lecturer_id] if dept == "Software Engineering" else []
        for username, full_name in entries:
            conn.execute("""INSERT OR IGNORE INTO users_auth
                (username,password_hash,role,full_name,email,department,study_year,semester,created_at)
                VALUES (?,?,?,?,?,?,1,1,?)""",
                (username, hash_password("Lecturer-Portal-2026!"), "Lecturer", full_name,
                 f"{username}@aksumora.edu", dept, utcnow()))
            lecturer_ids[dept].append(conn.execute("SELECT id FROM users_auth WHERE username=?",
                                                   (username,)).fetchone()["id"])
    for dept,items in templates.items():
        for idx,(prefix,title) in enumerate(items):
            year,sem=idx//4+1,(idx%4)//2+1
            course_no=(idx%2)+1
            code=f"{prefix}{year}{sem}{course_no}"
            credits,tutor=[3,4,3,5,3,4,4,3,3,4,3,5,3,4,4,3][idx],[2,3,2,4,2,3,3,2,2,3,2,4,2,3,3,2][idx]
            assigned_lecturer=lecturer_ids[dept][idx % 2]
            conn.execute("""INSERT OR IGNORE INTO courses
                (code,title,credit_hours,lecturer_id,seats,department,study_year,semester,tutor_hours,tuition_fee_etb)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",(code,title,credits,assigned_lecturer,45,dept,year,sem,tutor,credits*850.0))
            # Keep assignments correct when an existing demo database is reseeded.
            conn.execute("UPDATE courses SET lecturer_id=? WHERE code=?", (assigned_lecturer, code))
    # Keep three original coursework test courses as Software Engineering Year 1 / Semester 1.
    for code,title,credits,seats in [
        ("SEC401","Enterprise Security Architecture (legacy demo)",5,40),
        ("NET301","Computer Networks (legacy demo)",4,40),
        ("DB201","Database Systems (legacy demo)",4,1),
    ]:
        conn.execute("""INSERT OR IGNORE INTO courses
            (code,title,credit_hours,lecturer_id,seats,department,study_year,semester,tutor_hours,tuition_fee_etb)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (code,title,credits,lecturer_id,seats,"Software Engineering",1,1,2,credits*850.0))
    # Ensure legacy demo courses are assigned realistic catalogue metadata.
    conn.execute("""UPDATE courses SET department='Software Engineering',study_year=1,semester=1,
        tutor_hours=2,tuition_fee_etb=credit_hours*850.0 WHERE tuition_fee_etb=0""")
    students=conn.execute("SELECT id,username FROM users_auth WHERE role='Student' ORDER BY id").fetchall()
    for i,student in enumerate(students):
        n=int(student["username"].replace("student",""))-1
        term=n//8
        dept,year,sem=departments[n%8],term//2+1,term%2+1
        full_name = f"{first_names[n % len(first_names)]} {last_names[(n*3) % len(last_names)]} {grandfathers[n % len(grandfathers)]}"
        conn.execute("UPDATE users_auth SET full_name=?,department=?,study_year=?,semester=? WHERE id=?",
                     (full_name,dept,year,sem,student["id"]))
        # Fictional academic history covers every year/semester for realistic filtering.
        all_courses=conn.execute("""SELECT code,study_year,semester,tuition_fee_etb FROM courses
            WHERE department=? ORDER BY study_year,semester,code""",(dept,)).fetchall()
        for course in all_courses:
            if not conn.execute("SELECT 1 FROM student_grades WHERE student_id=? AND course_code=?",
                                (student["id"],course["code"])).fetchone():
                conn.execute("INSERT INTO student_grades (student_id,course_code,grade) VALUES (?,?,?)",
                    (student["id"],course["code"],["A","B+","A-","B","B-","A","C+","B+"][i%8]))
        existing_payments=conn.execute("SELECT COUNT(*) n FROM tuition_payments WHERE student_id=?",
                                       (student["id"],)).fetchone()["n"]
        if existing_payments == 0:
            terms={}
            for course in all_courses:
                term=(course["study_year"],course["semester"])
                terms[term]=terms.get(term,0.0)+float(course["tuition_fee_etb"])
            for (term_year,term_sem),total in terms.items():
                payment_id=conn.execute("INSERT INTO tuition_payments (student_id,enc_record) VALUES (?, '')",
                                        (student["id"],)).lastrowid
                paid=round(total*(0.75 if (i+term_year+term_sem)%4==0 else 1.0),2)
                record={"academic_year":f"{2026+term_year-1}/{2027+term_year-1}",
                    "study_year":term_year,"semester":term_sem,"total_due_etb":round(total,2),
                    "paid_etb":paid,"balance_etb":round(total-paid,2),
                    "receipt_no":f"AST-2026-{payment_id:05d}",
                    "status":"PAID" if paid>=total else "PARTIAL"}
                conn.execute("UPDATE tuition_payments SET enc_record=? WHERE id=?",
                    (encrypt_record(data_key,record,f"tuition:{payment_id}"),payment_id))
    conn.commit()
    conn.close()


if __name__ == "__main__":
    import argparse
    import base64
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", action="store_true", help="create demo users/records (DEMO ONLY)")
    args = ap.parse_args()
    db_path = os.environ.get("DB_PATH", "portal.db")
    if args.seed:
        raw = os.environ.get("DATA_KEY_B64")
        if not raw:
            sys.exit("Set DATA_KEY_B64 first (see .env.example) so seeded data matches the app key")
        init_db(db_path)
        seed_demo_data(db_path, base64.b64decode(raw))
        print("Seeded demo data into", db_path)
