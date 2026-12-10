"""Task 2-C: Authentication hashing with Argon2id (mitigates Spoofing).

DFD link (Task 1): Flow 1 "User Login" -> `users_auth` credential store.
Argon2id is memory-hard (resists GPU/ASIC cracking) and mixes data-independent and
data-dependent passes (resists side channels). Parameters follow OWASP guidance
(m>=19 MiB, t>=2); we use m=64 MiB, t=3, p=4. A unique random salt is generated
and embedded in the encoded hash automatically.
"""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

# Verified against when the username does not exist, so unknown users and wrong
# passwords take the same time (prevents user enumeration through timing).
DUMMY_HASH = _ph.hash("dummy-password-for-timing-equalisation")


def validate_password_strength(password: str) -> list:
    """Return a list of policy violations (empty list = acceptable)."""
    problems = []
    if len(password) < 12:
        problems.append("at least 12 characters")
    if password.lower() == password or password.upper() == password:
        problems.append("mixed upper and lower case")
    if not any(c.isdigit() for c in password):
        problems.append("at least one digit")
    return problems


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """True only for a correct password; never raises for bad input."""
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    return _ph.check_needs_rehash(stored_hash)


def demo() -> None:
    print("=== Task 2-C: Argon2id demonstration ===")
    pw = "Str0ng-Portal-Passw0rd"
    h = hash_password(pw)
    print("1. Hash stored in users_auth:", h)
    print("2. Correct password verifies :", verify_password(h, pw))
    print("3. Wrong password verifies   :", verify_password(h, "wrong-password-123"))
    print("4. Same password, new hash   :", hash_password(pw) != h, "(unique salt)")
    print("5. Weak password check       :", validate_password_strength("abc"))


if __name__ == "__main__":
    demo()
