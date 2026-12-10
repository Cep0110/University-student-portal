"""Task 2-D: ECDSA P-256 digital signatures (mitigates Repudiation / transaction tampering).

DFD link (Task 1): Flow 3 "Course Registration" -> POST /api/courses/register.
The portal signs a canonical form of the registration payload and stores payload +
signature. Verifying later proves the stored registration was not altered and gives
auditors evidence of who/what/when was approved.
"""
import base64
import json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_keypair():
    private = ec.generate_private_key(ec.SECP256R1())
    return private, private.public_key()


def private_key_to_pem(private) -> bytes:
    return private.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())


def load_private_key(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


def public_key_to_pem(public) -> bytes:
    return public.public_bytes(serialization.Encoding.PEM,
                               serialization.PublicFormat.SubjectPublicKeyInfo)


def canonical(payload: dict) -> bytes:
    """Deterministic JSON so signer and verifier hash identical bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign_payload(private, payload: dict) -> str:
    sig = private.sign(canonical(payload), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode()


def verify_payload(public, payload: dict, signature_b64: str) -> bool:
    try:
        public.verify(base64.b64decode(signature_b64), canonical(payload),
                      ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def demo() -> None:
    print("=== Task 2-D: ECDSA P-256 demonstration ===")
    private, public = generate_keypair()
    payload = {"user_id": 3, "course_code": "SEC401", "semester": "2026-S1",
               "timestamp": "2026-11-29T10:15:00Z"}
    sig = sign_payload(private, payload)
    print("1. Payload       :", payload)
    print("2. Signature     :", sig[:48] + "...")
    print("3. Verify (orig) :", verify_payload(public, payload, sig))
    forged = dict(payload, course_code="SEC999")
    print("4. Verify (forged course_code): ", verify_payload(public, forged, sig))
    other_priv, _ = generate_keypair()
    print("5. Verify (signed by attacker key):",
          verify_payload(public, payload, sign_payload(other_priv, payload)))


if __name__ == "__main__":
    demo()
