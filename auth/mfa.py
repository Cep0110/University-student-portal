"""Task 3-B: Multi-factor authentication with TOTP (RFC 6238) using pyotp.

Second factor = something the student HAS (authenticator app). Codes last 30 s; we
accept +-1 step for clock drift and remember the last accepted step so a captured
code cannot be replayed.
"""
import hmac
import time
import pyotp

STEP_SECONDS = 30


def generate_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Aksumora University")


def verify_totp(secret: str, code: str, last_used_step: int = 0, now: float = None):
    """Return the matched time-step (int) if valid and not replayed, else None."""
    if not (isinstance(code, str) and code.isdigit() and len(code) == 6):
        return None
    now = time.time() if now is None else now
    totp = pyotp.TOTP(secret)
    current = int(now // STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            return step if step > last_used_step else None
    return None
