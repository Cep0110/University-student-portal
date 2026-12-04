import base64
import os
import ssl
import tempfile
import unittest
from cryptography.exceptions import InvalidTag
from crypto import aes_encryption as aes
from crypto import digital_signature as ds
from crypto import password_security as ps
from crypto import tls_config


class TestAES(unittest.TestCase):
    def setUp(self):
        self.key = aes.generate_key()

    def test_roundtrip(self):
        rec = {"amount": 100}
        self.assertEqual(aes.decrypt_record(self.key, aes.encrypt_record(self.key, rec, "t:1"), "t:1"), rec)

    def test_key_is_256_bit(self):
        self.assertEqual(len(self.key), 32)

    def test_tampered_ciphertext_rejected(self):
        raw = bytearray(base64.b64decode(aes.encrypt_record(self.key, {"a": 1}, "t:1")))
        raw[-1] ^= 1
        with self.assertRaises(InvalidTag):
            aes.decrypt_record(self.key, base64.b64encode(bytes(raw)).decode(), "t:1")

    def test_wrong_aad_rejected(self):
        tok = aes.encrypt_record(self.key, {"a": 1}, "t:1")
        with self.assertRaises(InvalidTag):
            aes.decrypt_record(self.key, tok, "t:2")

    def test_wrong_key_rejected(self):
        tok = aes.encrypt_record(self.key, {"a": 1}, "t:1")
        with self.assertRaises(InvalidTag):
            aes.decrypt_record(aes.generate_key(), tok, "t:1")

    def test_nonce_is_unique(self):
        self.assertNotEqual(aes.encrypt(self.key, b"x"), aes.encrypt(self.key, b"x"))


class TestPasswords(unittest.TestCase):
    def test_verify(self):
        h = ps.hash_password("Correct-Horse-Battery-9")
        self.assertTrue(h.startswith("$argon2id$"))
        self.assertTrue(ps.verify_password(h, "Correct-Horse-Battery-9"))
        self.assertFalse(ps.verify_password(h, "wrong"))
        self.assertFalse(ps.verify_password("not-a-hash", "x"))

    def test_salted(self):
        self.assertNotEqual(ps.hash_password("Same-Password-123"), ps.hash_password("Same-Password-123"))

    def test_policy(self):
        self.assertTrue(ps.validate_password_strength("short"))
        self.assertEqual(ps.validate_password_strength("Long-Enough-Pass-1"), [])


class TestSignatures(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = ds.generate_keypair()
        self.payload = {"user_id": 1, "course_code": "SEC401"}

    def test_valid(self):
        self.assertTrue(ds.verify_payload(self.pub, self.payload, ds.sign_payload(self.priv, self.payload)))

    def test_key_order_irrelevant(self):
        sig = ds.sign_payload(self.priv, self.payload)
        self.assertTrue(ds.verify_payload(self.pub, {"course_code": "SEC401", "user_id": 1}, sig))

    def test_tampered_payload(self):
        sig = ds.sign_payload(self.priv, self.payload)
        self.assertFalse(ds.verify_payload(self.pub, dict(self.payload, course_code="X"), sig))

    def test_wrong_signer(self):
        other, _ = ds.generate_keypair()
        self.assertFalse(ds.verify_payload(self.pub, self.payload, ds.sign_payload(other, self.payload)))

    def test_pem_roundtrip(self):
        again = ds.load_private_key(ds.private_key_to_pem(self.priv))
        self.assertTrue(ds.verify_payload(self.pub, self.payload, ds.sign_payload(again, self.payload)))


class TestTLS(unittest.TestCase):
    def test_context_minimum_is_tls13(self):
        d = tempfile.mkdtemp()
        c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        tls_config.generate_self_signed_cert(c, k)
        ctx = tls_config.make_server_context(c, k)
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)


if __name__ == "__main__":
    unittest.main()
