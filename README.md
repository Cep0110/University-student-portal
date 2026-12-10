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

All records and identities are fictional. Do not use these credentials in a production environment. On first sign-in, every Admin and Lecturer account is required to enroll in TOTP MFA: enter the account username and password, select **Set up required TOTP MFA**, scan the displayed QR code in an authenticator app, and verify the six-digit code. The account cannot access the portal until enrollment is verified. Subsequent staff logins require a fresh TOTP code. The admin dashboard includes a department-grouped lecturer directory and each lecturer's course assignments. Each of the eight departments has two teaching accounts; each core course is assigned to one of those lecturers. Public registration always creates a Student account. It requires complete personal details (full name, email, age, phone, grandfather name and address); the server validates each value and assigns Year 1 / Semester 1. Students may edit personal details and change their password, but cannot edit academic placement, grades or tuition. Passwords are stored as Argon2id hashes. JWT sessions are ended after 30 seconds without activity, with an eight-hour absolute token lifetime. Staff accounts must be provisioned by an administrator.

### Linux/macOS alternative and security demonstrations
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run the Task 2 demonstrations
python crypto/aes_encryption.py
python crypto/password_security.py
python crypto/digital_signature.py
python crypto/tls_config.py

# Run tests after dependencies are installed
python -m unittest discover -s tests -t . -v
```

Import `tests/postman_collection.json` into Postman and run the collection (seed first; keep the same `DATA_KEY_B64` in the shell running the app).

## Security notes
* Secrets come from environment variables (see `.env.example`); never commit `.env`, `*.pem` or `*.db`.
* Demo passwords exist only in the seed script for lab use. Set `PORTAL_ENV=production` to make the app refuse to start without real keys.
* The React demonstration keeps the short-lived bearer token in `sessionStorage` for this coursework. For a production deployment, prefer a backend-for-frontend or secure `HttpOnly`, `Secure`, `SameSite` cookie design with CSRF protection; do not treat browser storage as a production token vault.
* The SQLite file is accessed only by the Flask process and is not exposed as a database network service. The Packet Tracer Data Zone host represents a restricted encrypted-backup repository, not a remote SQLite listener. The SQLite database file is local to the Flask process.
* The IDOR lab is run with `python -m auth.idor_demo`. It launches two isolated Flask apps with separate temporary databases; both expose the identical `GET /api/record/{id}` path. The vulnerable lab instance omits the ownership check and returns another student's record to student01 (200); the secure instance enforces Student ownership / Lecturer course scope / Admin privilege and returns 403. The normal `auth.app` startup never enables the vulnerable-demo flag.

The supplied Cisco Packet Tracer project is included at `network/topology.pkt`. Open it in Packet Tracer and verify the ASA ACL/NAT demonstration against `network/firewall_rules.txt` and `network/packet_tracer_guide.md`.

## Regenerating artefacts
`python architecture/generate_diagrams.py` (diagrams), `python screenshots/make_screenshots.py` (terminal-style captures), `python report/build_report.py` (PDF).

## Team
| Member | Name | ID | Responsibility |
|---|---|---|---|
| 1 | Yaiyneabeba Fuje | cep0110/14 | Architecture and cryptography (Tasks 1-2) |
| 2 | Kalkidan Getnet | cep0065/14 | Identity, access control and API security (Task 3) |
| 3 | Bontu Feyisa | cep0023/14 | Network perimeter and DevSecOps (Task 4) |

**Submitted to:** Dr. Girma Neshir  
**Course:** Computer System Security (SWEG5105)  
**Submission date:** December 04, 2026

### Task 4 - local SAST and DAST pipeline (Windows self-hosted runner)

The workflow `.github/workflows/security.yml` runs on a Windows self-hosted GitHub Actions runner so it can reach SonarQube Community Edition at `http://localhost:9000` and the local Docker engine. The SAST stage uses SonarQube to analyze the Flask backend (`auth/`), cryptographic code (`crypto/`) and React frontend (`frontend/src/`) for vulnerabilities, code smells, maintainability issues and security hotspots. The DAST stage starts the Flask API and React application and uses OWASP ZAP baseline scanning to spider the running portal and passively inspect its HTTP responses, security headers, authentication surface and configuration. Unit tests, Bandit, pip-audit and tracked-secret checks run as additional pipeline gates.

**One-time setup on the Windows computer:**

1. Start SonarQube Server and confirm `http://localhost:9000` opens and reports status `UP`.
2. In SonarQube, create a project with key `aksumora-university-student-portal` (or use the same key in `sonar-project.properties`). Generate a project analysis token.
3. In the GitHub repository, open **Settings → Secrets and variables → Actions → New repository secret**. Add the token as `SONAR_TOKEN`.
4. Install Docker Desktop and confirm `docker version` works in the same Windows account that will run the runner. Keep Docker Desktop running.
5. Add a GitHub Actions self-hosted runner under **Settings → Actions → Runners → New self-hosted runner**. Download/configure it on this computer, install it as a service if desired, and ensure its labels include `self-hosted`, `Windows`, and `X64`.
6. Keep the runner computer awake and connected while a workflow runs. Start SonarQube and Docker Desktop before the run.
7. Push to `main` or use **Actions → security-pipeline → Run workflow**. Download the `security-scan-reports` artifact to inspect the ZAP HTML/JSON reports and Sonar task metadata. The SonarQube dashboard is available at `http://localhost:9000` on the runner computer.

The workflow uses ZAP's baseline scan, which performs spidering and passive checks; it does not launch intrusive active attacks or prove resistance to SQL injection and XSS payloads. For deeper SQL injection and XSS validation, run an authorized ZAP active scan against an isolated test deployment with synthetic data, never the live university portal. Review authentication weaknesses, TLS configuration and missing security headers in the scan output. The scan report is evidence of what the scanner observed at that run, not proof that the application is vulnerability-free. The first run may fail until the runner, Docker, SonarQube token, and local service prerequisites are configured.


## Aksumora University academic model

The portal uses a fictional university identity and a multi-department academic catalogue:

1. Software Engineering
2. Computer Science
3. Electrical Engineering
4. Civil Engineering
5. Mechanical Engineering
6. Architecture
7. Information Technology
8. Chemical Engineering

Every department has its own eight-course catalogue covering four study years and two semesters. A course stores its code, title, credit hours, weekly tutor hours, tuition fee (ETB), academic year and semester. Student profiles carry department, current study year and semester. The student interface defaults to the student's current academic period; filters can be changed to review historical academic records and semester tuition statements. Course registration is restricted by the API to the student's department and current year/semester.

Tuition statements are encrypted using the existing AES-256-GCM data-layer helper. Each statement stores the academic year, study year, semester, calculated total tuition, amount paid, remaining balance, receipt number and payment status. The sample figures are fictional demonstration data and do not represent a real university fee schedule or real payments.


## Report formatting

The regenerated report uses A4 paper, Times-compatible Liberation Serif at 12 pt with 1.5 line spacing for body text, 40 mm left margin, 25 mm top/right/bottom margins, single-spaced captions/code/table text, and bottom-centred page numbering. The current PDF is 20 pages including appendices, within the 30-page main-report ceiling.


### New student registration and tuition

Public student registration assigns every new student to **Year 1, Semester 1** automatically; the registration form does not allow students to choose an academic year or semester. The system calculates the first-semester tuition by summing the configured tuition fees for all Year 1 / Semester 1 courses in the selected department. It creates an encrypted tuition statement with the full amount due, zero paid, and the full amount outstanding. Students can see this statement in the Tuition Account after signing in. TOTP MFA is supported through `POST /api/auth/mfa/setup` and `POST /api/auth/mfa/verify`; the setup response provides an `otpauth://` URI and secret to add to an authenticator app. Once verified and enabled, the six-digit authenticator code is required at login. TOTP secrets are encrypted at rest and accepted codes cannot be replayed.


## Student TOTP MFA setup

After signing in, open the student dashboard and select **Enable TOTP MFA** in the Account Security panel. Scan the displayed QR code with Google Authenticator, Microsoft Authenticator, or another RFC 6238-compatible app. Enter the current six-digit code and select **Verify and activate MFA**. Future sign-ins require both the password and a fresh authenticator code. Keep the manual setup key private; never share it.
