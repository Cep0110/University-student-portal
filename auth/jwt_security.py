"""Task 3-A: JWT issuing and *secure* verification.

Security rule: always pass an explicit algorithm allow-list to jwt.decode.
  jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
Why this avoids the "none" attack: an attacker edits the header to {"alg":"none"} and
drops the signature hoping the server trusts the header. Because we (1) pin
algorithms=["HS256"], and (2) also reject any header whose alg differs BEFORE decoding,
an unsigned or algorithm-switched token (none / RS256 key-confusion) is refused.
"""
import datetime
import uuid
import jwt

ALGORITHM = "HS256"
ISSUER = "student-portal"
AUDIENCE = "student-portal-api"
MIN_SECRET_LEN = 32


def _check_secret(secret: str) -> None:
    if not secret or len(secret) < MIN_SECRET_LEN:
        raise ValueError("JWT secret must be at least 32 characters")


def create_token(secret: str, user_id: int, role: str, minutes: int = 15) -> str:
    _check_secret(secret)
    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {"sub": str(user_id), "role": role, "iss": ISSUER, "aud": AUDIENCE,
              "iat": now, "exp": now + datetime.timedelta(minutes=minutes),
              "jti": uuid.uuid4().hex}
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def decode_token(secret: str, token: str) -> dict:
    """Return verified claims or raise jwt.PyJWTError."""
    _check_secret(secret)
    header = jwt.get_unverified_header(token)
    if header.get("alg") != ALGORITHM:           # explicit rejection of "none" & others
        raise jwt.InvalidAlgorithmError("unexpected signing algorithm")
    return jwt.decode(token, secret, algorithms=[ALGORITHM],
                      issuer=ISSUER, audience=AUDIENCE,
                      options={"require": ["exp", "iat", "sub", "iss", "aud", "jti"]})
