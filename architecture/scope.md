# Task 1 - Scope Statement

| IN SCOPE | OUT OF SCOPE |
|----------|--------------|
| Student registration and secure login (Argon2id, JWT, MFA) | Real banking infrastructure and real payment processing (payments are **simulated records**) |
| Student profile management | University-wide ERP integration |
| Viewing academic grades | Physical student ID card production |
| Course registration (digitally signed) | Real bank transactions / external banking operations |
| Viewing tuition payment records (AES-256-GCM protected) | University campus network hardware deployment |
| Role-based access: Student, Lecturer, Admin | Native mobile application (future work) |
| Audit logging | Native mobile application (future work) |
| Network zoning design, firewall/WAF/IDS rules, CI pipeline | External penetration testing before production deployment |

**Assumptions:** the coursework implementation uses a React web frontend, Flask REST API and SQLite database. SQLite is an embedded database file accessed only by the Flask process; it is not exposed as a network database service. TLS certificates are self-signed in the lab and CA-issued in production. Real payment processing remains out of scope; tuition records are simulated and in scope.
