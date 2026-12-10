# Task 1 - SWOT Analysis

The SWOT analysis considers internal strengths and weaknesses and external opportunities and threats for the University Student Portal prototype.

| Strengths – Internal | Weaknesses – Internal |
|---|---|
| Centralised academic services. | Small team of three people and limited development time. |
| Compact Flask application codebase. | SQLite supports only one concurrent write operation at a time. |
| Modern cryptographic mechanisms selected. | Operational secrets are stored on the application host. |
| Defined three-person review structure. | No password reset process is currently implemented. |

| Opportunities – External | Threats – External |
|---|---|
| Reuse the API for future mobile applications. | Credential stuffing and phishing attacks. |
| Integrate with existing university systems in the future. | Injection attacks and exposure of academic records. |
| Reduce administrative workload and improve the student experience. | Insider misuse of user accounts. |
| Expand secure academic services. | DDoS attacks during course registration periods. |
| Adopt stronger security technologies. | Evolving cybersecurity threats. |

The analysis identifies database scaling, secret management and account recovery as issues to address before production deployment.
