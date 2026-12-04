# Task 1 - Data Flow Diagram and STRIDE Threat Model

![DFD](dfd.png)

## Trust boundaries
* **TB1** Internet -> **DMZ** (React static web client, TLS 1.3 termination, WAF, IDS)
* **TB2** DMZ -> **Application Zone** (Flask API, JWT/RBAC)
* **TB3** Application Zone -> **Data Zone** (SQLite file and encrypted backup repository; no SQL listener)

## Three critical data flows
| Flow | Path | Endpoint |
|------|------|----------|
| F1 User Login | Student -> Proxy/WAF -> P1 Auth API -> D1 `users_auth` -> result | `POST /api/auth/login` |
| F2 View Academic Record | Student -> Proxy/WAF -> P2 Record API -> authorisation check -> D2 `student_grades` | `GET /api/record/{id}` |
| F3 Course Registration | Student -> Proxy/WAF -> P3 Registration API -> validation -> D3 `registrations` | `POST /api/courses/register` |

## Data stores (what we protect)
D1 `users_auth` (credentials) - D2 `student_grades` - D3 `courses` + `registrations` - D4 `tuition_payments` - D5 `audit_log`

## STRIDE - one threat per category

| STRIDE | Flow | Specific threat | Mitigation (Task) | Code |
|--------|------|-----------------|-------------------|------|
| **S**poofing | F1 | Attacker logs in as a student using a stolen/guessed/stuffed password | Argon2id hashing, 12-char password policy, account lockout, TOTP MFA, short-lived signed JWT (T2, T3) | `crypto/password_security.py`, `auth/mfa.py`, `auth/jwt_security.py` |
| **T**ampering | F2/F3 | Attacker alters a grade or registration in transit or in the database | TLS 1.3 in transit; AES-256-GCM authentication tags at rest; parameterised SQL; only the owning lecturer may change a grade (T2, T3) | `crypto/tls_config.py`, `crypto/aes_encryption.py`, `auth/app.py` |
| **R**epudiation | F3 | Student denies having registered for a course | ECDSA P-256 signature over the registration payload + append-only audit log (T2, T3) | `crypto/digital_signature.py`, `auth/database.py:audit` |
| **I**nformation disclosure | F2 | Attacker reads another student's grades (IDOR) or steals the database file | Ownership check on every record, RBAC, AES-256-GCM for tuition/TOTP secrets, TLS (T2, T3) | `auth/app.py:get_record`, `crypto/aes_encryption.py` |
| **D**enial of service | F1 | Flood of login requests during registration week | Login rate limit, request size cap, WAF throttling, firewall default-deny, IDS alerts (T3, T4) | `auth/app.py`, `network/modsecurity.conf`, `network/firewall_rules.txt` |
| **E**levation of privilege | F2/F1 | Student calls `/api/admin/*`, forges a JWT (`alg: none`) or self-registers as Admin | `@require_role`, server-side role lookup, pinned `algorithms=["HS256"]`, role never accepted from client (T3) | `auth/rbac.py`, `auth/jwt_security.py` |
