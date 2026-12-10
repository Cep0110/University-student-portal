"""Task 2-A: Data at rest encryption with AES-256-GCM.

DFD link (Task 1): Data Zone -> `tuition_payments` and `student_records` stores
(Information Disclosure threat). Every sensitive field is encrypted before it is
written to SQLite and decrypted only inside the Application Zone.

Why GCM and not CBC?
  * CBC gives confidentiality only. A flipped ciphertext bit silently changes the
    plaintext (malleability) and CBC is exposed to padding-oracle attacks.
  * GCM is *authenticated* encryption (AEAD): a 128-bit tag covers ciphertext AND
    associated data, so any modification is detected and decryption fails.
  * GCM needs no padding and is parallelisable. Rule: never reuse a (key, nonce) pair
    -> we use a fresh random 96-bit nonce per message.
"""
import base64
import json
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12  # 96-bit nonce recommended for GCM


def generate_key() -> bytes:
    """Return a new random 256-bit key."""
    return AESGCM.generate_key(bit_length=256)


def load_key_from_env(var: str = "DATA_KEY_B64") -> bytes:
    """Load the 32-byte key from the environment (never hard-code keys)."""
    raw = os.environ.get(var)
    if not raw:
        raise RuntimeError(f"{var} is not set")
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    return key


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Return nonce || ciphertext||tag. `aad` binds the ciphertext to its row/context."""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Raise cryptography.exceptions.InvalidTag if blob/aad were modified or key is wrong."""
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, aad)


def encrypt_record(key: bytes, record: dict, record_id: str) -> str:
    """Encrypt a dict record; the row id is bound as associated data (anti row-swapping)."""
    blob = encrypt(key, json.dumps(record, sort_keys=True).encode(), record_id.encode())
    return base64.b64encode(blob).decode()


def decrypt_record(key: bytes, token: str, record_id: str) -> dict:
    return json.loads(decrypt(key, base64.b64decode(token), record_id.encode()))


def demo() -> None:
    print("=== Task 2-A: AES-256-GCM demonstration ===")
    key = generate_key()
    print("1. Key created: 256 bits (%d bytes)" % len(key))

    record = {"student_id": "UGR/1234/15", "full_name": "Abebe Kebede",
              "tuition_paid_etb": 18500, "receipt_no": "RCPT-2026-00871"}
    print("2. Plain record :", record)

    token = encrypt_record(key, record, record_id="tuition:871")
    print("3. Ciphertext   :", token[:64] + "...")
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_output")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, "tuition_871.enc")
    with open(out, "w") as fh:
        fh.write(token)
    print("   saved to      : crypto/demo_output/tuition_871.enc")

    print("4. Decrypted    :", decrypt_record(key, token, "tuition:871"))

    raw = bytearray(base64.b64decode(token))
    raw[20] ^= 0x01  # flip one bit
    tampered = base64.b64encode(bytes(raw)).decode()
    try:
        decrypt_record(key, tampered, "tuition:871")
        print("5. Tampered ciphertext accepted  <-- BUG")
    except InvalidTag:
        print("5. Tampered ciphertext REJECTED (InvalidTag) -> integrity protected")

    try:
        decrypt_record(key, token, "tuition:999")
        print("6. Row-swap accepted  <-- BUG")
    except InvalidTag:
        print("6. Ciphertext moved to another row REJECTED (AAD mismatch)")


if __name__ == "__main__":
    demo()
