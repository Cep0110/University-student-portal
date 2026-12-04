"""Task 2-B: Data in transit protection with TLS 1.3 (mitigates Tampering / eavesdropping).

DFD link (Task 1): trust boundary Internet -> DMZ, endpoint POST /api/auth/login.
Provides (1) a server SSLContext that refuses anything below TLS 1.3, (2) a helper that
creates a self-signed *development* certificate, and (3) a self-contained demo.
Production: use a CA-issued certificate (e.g. Let's Encrypt) terminated on the DMZ
reverse proxy; the nginx equivalent is in network/nginx_tls.conf.
"""
import datetime
import os
import socket
import ssl
import threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def generate_self_signed_cert(cert_path: str, key_path: str, cn: str = "localhost") -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def make_server_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3   # <- the security control
    ctx.load_cert_chain(cert_path, key_path)
    return ctx


def run_flask_https(app, cert_path="cert.pem", key_path="key.pem", port=8443):
    """Serve a Flask app over TLS 1.3 (development server only)."""
    if not (os.path.exists(cert_path) and os.path.exists(key_path)):
        generate_self_signed_cert(cert_path, key_path)
    app.run(host="127.0.0.1", port=port, ssl_context=make_server_context(cert_path, key_path))


def demo() -> None:
    import tempfile
    print("=== Task 2-B: TLS 1.3 demonstration ===")
    d = tempfile.mkdtemp()
    cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    generate_self_signed_cert(cert, key)
    server_ctx = make_server_context(cert, key)

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        for _ in range(2):
            conn, _ = srv.accept()
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1024)
                    tls.sendall(b"HTTP/1.1 200 OK\r\n\r\nsecure")
            except ssl.SSLError:
                pass
    threading.Thread(target=serve, daemon=True).start()

    def client(max_version):
        ctx = ssl.create_default_context(cafile=cert)
        ctx.maximum_version = max_version
        with socket.create_connection(("127.0.0.1", port)) as s:
            with ctx.wrap_socket(s, server_hostname="localhost") as tls:
                tls.sendall(b"POST /api/auth/login HTTP/1.1\r\n\r\n")
                tls.recv(100)
                return tls.version(), tls.cipher()[0]

    ver, cipher = client(ssl.TLSVersion.TLSv1_3)
    print("1. Modern client negotiated :", ver, "|", cipher)
    try:
        client(ssl.TLSVersion.TLSv1_2)
        print("2. TLS 1.2-only client accepted  <-- BUG")
    except ssl.SSLError as e:
        print("2. TLS 1.2-only client REJECTED :", type(e).__name__)
    srv.close()


if __name__ == "__main__":
    demo()
