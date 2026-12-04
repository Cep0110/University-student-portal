"""Generates context_diagram.png, dfd.png (architecture/) and topology.png (network/).
Run from the repo root:  python architecture/generate_diagrams.py   (needs matplotlib)"""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, Ellipse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_ARCH, OUT_NET = HERE, os.path.join(os.path.dirname(HERE), "network")
NAVY, BLUE, GREEN, ORANGE, RED, GREY = "#1f2d3d", "#2563eb", "#16a34a", "#ea580c", "#dc2626", "#64748b"


def canvas(w, h, title):
    fig, ax = plt.subplots(figsize=(w * 2, h * 2))
    ax.set_xlim(0, w * 2); ax.set_ylim(0, h * 2); ax.axis("off")
    ax.text(w, h * 2 - 0.35, title, ha="center", va="center", fontsize=15, fontweight="bold", color=NAVY)
    return fig, ax


def box(ax, x, y, w, h, text, fc="#ffffff", ec=NAVY, fs=9, bold=False, lw=1.5, tc=NAVY):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12", fc=fc, ec=ec, lw=lw))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight="bold" if bold else "normal", color=tc, linespacing=1.3)


def zone(ax, x, y, w, h, label, fc):
    ax.add_patch(Rectangle((x, y), w, h, fc=fc, ec="none", alpha=0.55, zorder=0))
    ax.text(x + w / 2, y + h - 0.25, label, ha="center", va="center", fontsize=10.5, fontweight="bold", color=NAVY)


def arrow(ax, p, q, color=NAVY, label=None, lw=2, style="-|>", ls="-", off=(0, 0.12), fs=8):
    ax.annotate("", xy=q, xytext=p, arrowprops=dict(arrowstyle=style, color=color, lw=lw, ls=ls, shrinkA=0, shrinkB=0))
    if label:
        ax.text((p[0] + q[0]) / 2 + off[0], (p[1] + q[1]) / 2 + off[1], label, ha="center", va="bottom", fontsize=fs, color=color, fontweight="bold", bbox=dict(fc="white", ec="none", pad=0.6, alpha=0.85))


def save(fig, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fig.savefig(path, dpi=170, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("wrote", os.path.relpath(path, os.path.dirname(HERE)))


def context():
    fig, ax = canvas(7, 4.6, "Level-0 Context Diagram - Secure University Student Portal")
    ax.add_patch(Ellipse((7, 4.6), 5.2, 3.0, fc="#dbeafe", ec=BLUE, lw=2.5))
    ax.text(7, 4.6, "Secure University\nStudent Portal\n(React + Flask API + SQLite)", ha="center", va="center", fontsize=12, fontweight="bold", color=NAVY)
    box(ax, 0.4, 6.7, 2.6, 1.0, "Student", "#fef9c3", fs=11, bold=True)
    box(ax, 0.4, 3.9, 2.6, 1.0, "Lecturer", "#fef9c3", fs=11, bold=True)
    box(ax, 0.4, 1.1, 2.6, 1.0, "Administrator", "#fef9c3", fs=11, bold=True)
    box(ax, 11.0, 6.7, 2.7, 1.0, "Simulated tuition\nrecords (IN SCOPE;\nno real payments)", "#f1f5f9", ec=GREY, fs=8.5)
    box(ax, 11.0, 3.9, 2.7, 1.0, "GitHub / CI\n(DevSecOps pipeline)", "#f1f5f9", fs=9)
    box(ax, 11.0, 1.1, 2.7, 1.0, "Authenticator app\n(TOTP, RFC 6238)", "#f1f5f9", fs=9)
    arrow(ax, (3.0, 7.2), (4.8, 5.6), BLUE, "register, login,\nview grades, enrol")
    arrow(ax, (3.0, 4.4), (4.4, 4.5), GREEN, "view / submit\ncourse grades")
    arrow(ax, (3.0, 1.6), (4.9, 3.5), ORANGE, "manage users,\naudit logs")
    arrow(ax, (11.0, 7.2), (9.2, 5.6), GREY, "payment status", ls="--")
    arrow(ax, (11.0, 4.4), (9.6, 4.5), GREY, "build / test /\nscan", ls="--")
    arrow(ax, (11.0, 1.6), (9.0, 3.5), GREY, "6-digit code", ls="--")
    save(fig, os.path.join(OUT_ARCH, "context_diagram.png"))


def dfd():
    fig, ax = canvas(8.4, 5.4, "Data Flow Diagram with Trust Boundaries (3 critical flows)")
    ax.set_xlim(0, 16.8)
    zone(ax, 0.1, 0.3, 2.9, 9.4, "INTERNET\n(untrusted)", "#fee2e2")
    zone(ax, 3.2, 0.3, 2.9, 9.4, "DMZ", "#fef3c7")
    zone(ax, 6.3, 0.3, 4.6, 9.4, "APPLICATION ZONE", "#dbeafe")
    zone(ax, 11.1, 0.3, 5.6, 9.4, "DATA ZONE", "#dcfce7")
    for x, t in [(3.1, "TB1"), (6.2, "TB2"), (11.0, "TB3")]:
        ax.plot([x, x], [0.3, 9.7], ls="--", color=RED, lw=2)
        ax.text(x, 0.12, t, ha="center", fontsize=9, color=RED, fontweight="bold")
    box(ax, 0.35, 6.8, 2.4, 0.85, "Student", "#fef9c3", bold=True, fs=10)
    box(ax, 0.35, 5.2, 2.4, 0.85, "Lecturer", "#fef9c3", bold=True, fs=10)
    box(ax, 0.35, 3.6, 2.4, 0.85, "Administrator", "#fef9c3", bold=True, fs=10)
    box(ax, 3.4, 5.4, 2.5, 1.25, "React SPA\n(static web client)", "#ffffff", fs=9, bold=True)
    box(ax, 3.4, 3.5, 2.5, 1.25, "Nginx reverse proxy\nTLS 1.3 + WAF", "#ffffff", fs=9, bold=True)
    box(ax, 3.4, 1.4, 2.5, 1.1, "Snort IDS/IPS\nsensor", "#ffffff", fs=9)
    box(ax, 6.6, 7.2, 4.0, 1.1, "P1  Authentication API\nArgon2id + MFA(TOTP) + JWT", "#ffffff", fs=9, bold=True)
    box(ax, 6.6, 5.2, 4.0, 1.1, "P2  Academic Record API\nGET /api/record/{id}", "#ffffff", fs=9, bold=True)
    box(ax, 6.6, 3.2, 4.0, 1.1, "P3  Course Registration API\nPOST /api/courses/register (ECDSA)", "#ffffff", fs=9, bold=True)
    box(ax, 6.6, 1.2, 4.0, 1.1, "JWT verify  +  RBAC  +\nownership (IDOR) check", "#ede9fe", fs=9)
    box(ax, 11.4, 7.3, 5.0, 0.95, "D1  users_auth\n(Argon2id hashes, AES-encrypted TOTP secret)", "#ffffff", fs=8.5)
    box(ax, 11.4, 5.9, 5.0, 0.95, "D2  student_grades", "#ffffff", fs=9)
    box(ax, 11.4, 4.5, 5.0, 0.95, "D3  courses + registrations\n(signed payloads)", "#ffffff", fs=8.5)
    box(ax, 11.4, 3.1, 5.0, 0.95, "D4  tuition_payments\n(AES-256-GCM encrypted)", "#ffffff", fs=8.5)
    box(ax, 11.4, 1.7, 5.0, 0.95, "D5  audit_log (append-only)", "#ffffff", fs=9)
    arrow(ax, (2.75, 7.2), (3.4, 6.1), NAVY, "HTTPS", lw=2.0)
    arrow(ax, (2.75, 5.6), (3.4, 5.9), NAVY, "HTTPS", lw=2.0)
    arrow(ax, (2.75, 4.0), (3.4, 4.1), NAVY, "HTTPS", lw=2.0)
    arrow(ax, (4.65, 5.4), (4.65, 4.75), BLUE, "API request", lw=1.8)
    arrow(ax, (5.9, 4.1), (6.6, 7.7), BLUE, lw=2.2)
    arrow(ax, (5.9, 4.0), (6.6, 5.75), GREEN, lw=2.2)
    arrow(ax, (5.9, 3.9), (6.6, 3.75), ORANGE, lw=2.2)
    arrow(ax, (4.65, 3.5), (4.65, 2.5), GREY, "traffic mirror", ls="--", lw=1.4)
    arrow(ax, (10.6, 7.75), (11.4, 7.78), BLUE, "F1", lw=2.2)
    arrow(ax, (10.6, 5.75), (11.4, 6.38), GREEN, "F2", lw=2.2)
    arrow(ax, (10.6, 3.75), (11.4, 4.98), ORANGE, "F3", lw=2.2)
    arrow(ax, (10.6, 1.75), (11.4, 2.17), GREY, "log", lw=1.4, ls="--")
    arrow(ax, (8.6, 3.2), (8.6, 2.3), GREY, "", lw=1.4, ls="--")
    arrow(ax, (8.6, 5.2), (8.6, 4.3), GREY, "", lw=1.4, ls="--")
    ax.text(0.25, 2.3, "F1 User Login (blue)\nF2 View Academic Record (green)\nF3 Course Registration (orange)", fontsize=8, va="top", color=NAVY, bbox=dict(fc="white", ec=NAVY, pad=4))
    save(fig, os.path.join(OUT_ARCH, "dfd.png"))


def topology():
    fig, ax = canvas(8.4, 5.2, "Network Topology - Zones, Firewall and Rules (Task 4)")
    ax.set_xlim(0, 16.8)
    zone(ax, 0.1, 0.4, 3.3, 9.2, "INTERNET /\nCAMPUS (untrusted)", "#fee2e2")
    zone(ax, 6.9, 6.1, 4.6, 3.5, "DMZ  10.10.10.0/24", "#fef3c7")
    zone(ax, 6.9, 3.2, 4.6, 2.7, "APPLICATION ZONE  10.10.20.0/24", "#dbeafe")
    zone(ax, 6.9, 0.4, 4.6, 2.6, "DATA ZONE  10.10.30.0/24", "#dcfce7")
    box(ax, 0.4, 6.6, 2.7, 1.0, "Student laptop\n(HTTPS client)", "#fef9c3", fs=9)
    box(ax, 0.4, 4.6, 2.7, 1.0, "Admin / Lecturer\nlaptop", "#fef9c3", fs=9)
    box(ax, 0.4, 2.2, 2.7, 1.0, "Attacker laptop\n(external)", "#fecaca", ec=RED, fs=9)
    box(ax, 3.7, 4.5, 1.4, 1.4, "Edge\nrouter", "#ffffff", fs=9, bold=True)
    box(ax, 5.2, 4.3, 1.5, 1.8, "Cisco ASA\nfirewall\n4 zones\nstatic NAT", "#ede9fe", ec="#6d28d9", fs=8.5, bold=True, lw=2.5)
    box(ax, 7.1, 7.3, 4.2, 1.2, "Nginx reverse proxy + ModSecurity WAF\n10.10.10.10  (NAT 203.0.113.10)  :443", "#ffffff", fs=8.5, bold=True)
    box(ax, 7.1, 6.3, 3.3, 0.75, "Snort IDS/IPS sensor  10.10.10.20", "#ffffff", fs=8.5)
    box(ax, 7.1, 4.25, 4.2, 0.9, "Flask / Gunicorn API\n10.10.20.10  :5000", "#ffffff", fs=9, bold=True)
    box(ax, 7.1, 3.35, 4.2, 0.65, "SQLite database file (local protected volume)", "#ffffff", fs=8.2, bold=True)
    box(ax, 7.1, 1.6, 4.2, 1.0, "Encrypted backup repository\n(SFTP only; no SQL listener)", "#ffffff", fs=8.5, bold=True)
    box(ax, 7.1, 0.6, 4.2, 0.7, "Encrypted off-host backups (SFTP)", "#ffffff", fs=8.5)
    box(ax, 13.0, 6.7, 3.5, 1.4, "GitHub Actions\nDevSecOps pipeline\n(test, SAST, dep. scan)", "#f1f5f9", fs=9)
    box(ax, 13.0, 4.0, 3.5, 1.2, "Management host\n(SSH 22 from admin net only)", "#f1f5f9", fs=9)
    for y in (7.1, 5.1, 2.7):
        arrow(ax, (3.1, y), (3.7, 5.2 if y > 3 else 4.8), GREY, lw=1.6, style="-")
    arrow(ax, (5.1, 5.2), (5.2, 5.2), GREY, lw=2, style="-")
    arrow(ax, (6.7, 5.8), (7.1, 7.7), GREEN, "443 PERMIT\n(to DMZ only)", lw=2.4, off=(-0.5, 0.4), fs=8)
    arrow(ax, (10.9, 7.3), (10.9, 5.15), GREEN, "5000 PERMIT\n(proxy->API only)", lw=2.4, off=(-1.4, -0.5), fs=8)
    arrow(ax, (9.2, 4.25), (9.2, 4.0), BLUE, "local file", lw=1.6, off=(0.7, 0.0), fs=7.5)
    arrow(ax, (10.9, 3.35), (10.9, 2.6), GREEN, "SFTP backup only", lw=2.0, off=(1.0, 0.0), fs=8)
    ax.text(5.9, 3.3, "DENY: Internet->SQLite file\nDENY: student net->backup storage\nDENY: default (any any, logged)", fontsize=8.5, color=RED, fontweight="bold", ha="center", va="top", bbox=dict(fc="white", ec=RED, pad=4))
    arrow(ax, (13.0, 7.4), (11.3, 4.8), GREY, "deploy", ls="--", lw=1.4)
    arrow(ax, (13.0, 4.6), (11.3, 4.6), GREY, "SSH (restricted)", ls="--", lw=1.4, off=(0, 0.15))
    save(fig, os.path.join(OUT_NET, "topology.png"))


if __name__ == "__main__":
    context(); dfd(); topology()
