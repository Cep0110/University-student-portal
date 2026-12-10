# Task 1 - Scope Statement

The project plans and builds a prototype University Student Portal using React, Python Flask and SQLite, together with supporting security and network configurations.

| In Scope | Out of Scope |
|---|---|
| Student accounts and authentication | Real card payments or banking integration |
| Multi-factor authentication (MFA) | University-wide ERP/SIS integration |
| Student profile management | Physical student identification systems |
| Academic grade viewing and lecturer grade entry | Campus LAN hardware deployment |
| Course registration | Native mobile applications |
| Simulated tuition records | Production HSM/KMS deployment |
| Administrative and audit views | Real financial transactions |
| React, Flask, SQLite, and security/network design | Production infrastructure deployment |

## Assumptions and constraints

- SQLite is a file accessed directly by Flask, not a networked database server.
- TLS terminates at the DMZ reverse proxy.
- Development uses self-signed certificates; production requires certificates issued by a trusted Certificate Authority.
- Tuition values are simulated records and do not represent actual payments.
- D1–D5 are logical SQLite data stores on the Flask host. The Data Zone is used for encrypted backups and audit collection; no SQL service is exposed to the network.
