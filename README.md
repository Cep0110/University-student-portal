# Aksumora University Student Portal - Enterprise Security Architecture Mini Project

One system, built layer by layer (Option B: Aksumora University Student Portal). Stack: React + Vite frontend, Python + Flask API, SQLite, AES-256-GCM, TLS 1.3, Argon2id, ECDSA P-256, JWT, TOTP (PyOTP), Cisco ASA / ModSecurity / Snort, GitHub Actions.

| Task | Folder | What is there |
|------|--------|---------------|
| 1 Architecture | `architecture/` | Five Whys, scope, SWOT, DFD + context diagram, STRIDE, security requirements |
| Frontend | `frontend/` | React + Vite student, lecturer and administrator interfaces |
| 2 Cryptography | `crypto/` | `aes_encryption.py`, `tls_config.py`, `password_security.py`, `digital_signature.py` (each has a runnable demo) |
| 3 Access control | `auth/` | Flask app, Argon2id login, JWT, MFA, RBAC, IDOR demo, SQLite layer |
| 4 Network / DevSecOps | `network/`, `.github/workflows/` | topology, ASA/UFW/iptables rules, ModSecurity, Snort, nginx TLS, CI pipeline |
| Report | `Final_Report.pdf` (source: `report/build_report.py`) | integrated report |

## Quick start

### 1. Backend (Windows PowerShell)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Create/load persistent demo secrets once for this local project.
.\scripts\load_dev_env.ps1
py -m auth.database --seed
py -m auth.app
```

### 2. Frontend (a second terminal)
```powershell
cd frontend
npm install
npm run dev
```
Open **http://127.0.0.1:5173**. Vite proxies `/api` requests to Flask at `http://127.0.0.1:5000`, so the local development setup does not require permissive CORS.

The fictional demo dataset contains **8 departments**, **62 student accounts**, and **128 core department courses** (16 per department across Years 1–4 and Semesters 1–2), plus three legacy courses retained for coursework security demonstrations. Each course includes credit hours, weekly tutor hours and tuition in ETB. Student grade history and encrypted semester tuition statements are seeded across the academic periods. The administrator student list is grouped by department, year and semester. Student dashboards show their assigned year and semester, and the personal profile editor protects academic placement, grades and tuition as read-only records. The student portal filters courses, grades and tuition by study year and semester, and displays each semester's total due, amount paid and outstanding balance.

Demo accounts are seeded in `auth/database.py` for classroom demonstration only. Change or remove them before any real deployment.

| Role | Username | Demo password |
|---|---|---|
| Administrator | `admin1` | `Admin-Portal-2026!` |
| Lecturer (Software Engineering) | `lecturer1` | `Lecturer-Portal-2026!` |
| Lecturer (additional staff) | `lect_swe02`, `lect_csc01-02`, `lect_eee01-02`, `lect_cve01-02`, `lect_mee01-02`, `lect_arc01-02`, `lect_ite01-02`, `lect_che01-02` | `Lecturer-Portal-2026!` |
| Student | `student01` through `student62` | `Student-Portal-2026!` |





## Team
| Member | Name | ID | Responsibility |
|---|---|---|---|
| 1 | Yaiyneabeba Fuje | cep0110/14 |Identity, access control and API security (Task 3) |
| 2 | Kalkidan Getnet | cep0065/14 |Architecture and cryptography (Tasks 1-2) |
| 3 | Bontu Feyisa | cep0023/14 | Network perimeter and DevSecOps (Task 4) |

**Submitted to:** Dr. Girma Neshir  
**Course:** Computer System Security (SWEG5105)  
**Submission date:** December 11, 2026

