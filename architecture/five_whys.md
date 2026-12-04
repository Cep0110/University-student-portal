# Task 1 - Business Goal, Five Whys and Security Goals

**Business goal:** provide a secure online platform where students access academic services (registration, grades, course enrolment, tuition records) without visiting administrative offices.

**Problem statement:** *Why does the university need a **secure** student portal?*

| Why | Answer |
|-----|--------|
| 1 | Students need online access to academic services. |
| 2 | Manual, paper-based processes consume time and create delays and errors. |
| 3 | Student records must therefore be centralised and managed digitally. |
| 4 | Centralised records contain highly sensitive data (PII, grades, tuition payments). |
| 5 | Unauthorised access or modification would damage student privacy, academic integrity and the university's reputation. |

**Root cause:** a single compromised portal exposes every student's identity, grades and payment data at once.

## Three security goals derived from the analysis

| # | Goal | Meaning for the portal | Protects asset |
|---|------|------------------------|----------------|
| G1 | **Confidentiality** | Only the owner (and authorised staff) can read personal data, grades and tuition records. | PII, grades, tuition |
| G2 | **Integrity** | Grades, registrations and payment records cannot be altered without authorisation, and tampering is detectable. | Grades, registrations, tuition |
| G3 | **Availability** | Students and staff can use the portal during registration periods; it resists floods and brute force. | Course registrations, login |

Goals G1-G3 drive the STRIDE mitigations (`stride.md`), the cryptography of Task 2, the access control of Task 3 and the network design of Task 4.
