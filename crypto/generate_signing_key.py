"""Generate a persistent ECDSA P-256 private key for the coursework portal.

Run from the repository root:
    python crypto/generate_signing_key.py
The output file is ignored by Git because private keys must never be committed.
"""
from pathlib import Path
from digital_signature import generate_keypair, private_key_to_pem

OUTPUT = Path("signing_key.pem")

if OUTPUT.exists():
    raise SystemExit(f"{OUTPUT} already exists; refusing to overwrite an existing private key")

private_key, _public_key = generate_keypair()
OUTPUT.write_bytes(private_key_to_pem(private_key))
try:
    OUTPUT.chmod(0o600)
except OSError:
    pass
print(f"Created {OUTPUT}. Keep it private and back it up securely.")
