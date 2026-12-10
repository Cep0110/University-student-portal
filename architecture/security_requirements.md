# Task 1 - Security Requirements (derived from STRIDE)

| ID | Requirement | Goal | Verified by |
|----|-------------|------|-------------|
| SR-01 | Passwords stored only as Argon2id hashes with unique salts; minimum 12 characters | G1 | `tests/test_crypto.py::TestPasswords` |
| SR-02 | Sensitive fields (tuition records, TOTP secrets) encrypted with AES-256-GCM; tampering detected | G1, G2 | `TestAES`, `test_tuition_stored_encrypted` |
| SR-03 | All client traffic uses TLS 1.3 | G1, G2 | `tls_config.demo()` |
| SR-04 | Course registrations carry an ECDSA P-256 signature that is verified on read | G2 | `test_tampered_registration_detected` |
| SR-05 | Sessions use JWT (HS256 pinned, 30-second idle timeout, eight-hour absolute expiry, `none` rejected, revocable on logout) | G1 | `TestLoginAndJWT` |
| SR-06 | Second factor (TOTP) available; codes cannot be replayed | G1 | `TestMFA` |
| SR-07 | Every protected endpoint enforces role AND ownership | G1, G2 | `TestRBAC`, `TestIDOR` |
| SR-08 | Login is rate limited and accounts lock after 5 failures | G3 | `test_rate_limit`, `test_lockout_after_failed_attempts` |
| SR-09 | Security-relevant events are written to an append-only audit log | G2 | `test_denials_are_audited` |
| SR-10 | Network is split into DMZ / Application / Data zones; Internet may reach only the DMZ on 443 | G1, G3 | `network/firewall_rules.txt` |
| SR-11 | WAF filters SQLi/XSS/malformed requests; IDS monitors DMZ-to-App traffic | G1, G3 | `network/modsecurity.conf`, `network/snort.rules` |
| SR-12 | Every commit is tested and scanned (SAST + dependency audit) | G1-G3 | `.github/workflows/security.yml` |

| SR-13 | Registration validates full name, email, age, phone, grandfather name and address; student profile edits are restricted to personal data and password | G1, G2 | `TestProfileAndSession`, registration validation tests |
