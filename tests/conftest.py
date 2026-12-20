"""Shared fixtures: fresh app imports, an in-memory test CA, a local CRL server.

Each test module imports app/main.py freshly (module-level config is read from
the environment at import time), with TRUST_DIR / INTERMEDIATE_DIR pointed at
per-test temp directories.
"""

import datetime
import http.server
import importlib.util
import os
import pathlib
import socket
import threading
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

APP_PATH = pathlib.Path(__file__).resolve().parents[1] / "app" / "main.py"

_MANAGED_ENV = (
    "TRUST_DIR",
    "INTERMEDIATE_DIR",
    "REQUIRED_GROUP",
    "GROUP_SEPARATOR",
    "PROXY_SHARED_SECRET",
)


@pytest.fixture(autouse=True)
def _isolate_env():
    saved = {k: os.environ.get(k) for k in _MANAGED_ENV}
    yield
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


@pytest.fixture
def load_app(tmp_path):
    """Factory: load a fresh copy of app/main.py with the given env overrides.

    Creates (and exports) empty trust/intermediate dirs unless the caller
    supplies their own.
    """

    def _load(**env):
        env.setdefault("TRUST_DIR", str(tmp_path / "anchors"))
        env.setdefault("INTERMEDIATE_DIR", str(tmp_path / "intermediates"))
        os.makedirs(env["TRUST_DIR"], exist_ok=True)
        os.makedirs(env["INTERMEDIATE_DIR"], exist_ok=True)
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        name = f"validator_app_{uuid.uuid4().hex}"
        spec = importlib.util.spec_from_file_location(name, APP_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    return _load


# --------------------------------------------------------------------------
# In-memory test CA
# --------------------------------------------------------------------------

NOW = datetime.datetime.now(datetime.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca_extensions(builder, public_key, issuer_key):
    return (
        builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_key.public_key()
            ),
            critical=False,
        )
    )


class TestPKI:
    """Root -> intermediate -> leaf chain with optional CRL URLs."""

    __test__ = False  # not a pytest collection target

    def __init__(self, crl_base_url=None):
        self.crl_base_url = crl_base_url
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.int_key = ec.generate_private_key(ec.SECP256R1())
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())

        root_builder = (
            x509.CertificateBuilder()
            .subject_name(_name("Test Root CA"))
            .issuer_name(_name("Test Root CA"))
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - datetime.timedelta(days=2))
            .not_valid_after(NOW + datetime.timedelta(days=365))
        )
        root_builder = _ca_extensions(
            root_builder, self.root_key.public_key(), self.root_key
        )
        self.root = root_builder.sign(self.root_key, hashes.SHA256())

        int_builder = (
            x509.CertificateBuilder()
            .subject_name(_name("Test Intermediate CA"))
            .issuer_name(self.root.subject)
            .public_key(self.int_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - datetime.timedelta(days=2))
            .not_valid_after(NOW + datetime.timedelta(days=365))
        )
        int_builder = _ca_extensions(
            int_builder, self.int_key.public_key(), self.root_key
        )
        if crl_base_url:
            int_builder = int_builder.add_extension(
                self._cdp(f"{crl_base_url}/root.crl"), critical=False
            )
        self.intermediate = int_builder.sign(self.root_key, hashes.SHA256())

    @staticmethod
    def _cdp(url):
        return x509.CRLDistributionPoints(
            [
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(url)],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]
        )

    def make_leaf(self, cn="Test PIV Cardholder", expired=False, with_cdp=True):
        not_before = NOW - datetime.timedelta(days=2)
        not_after = (
            NOW - datetime.timedelta(days=1)
            if expired
            else NOW + datetime.timedelta(days=30)
        )
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(self.intermediate.subject)
            .public_key(self.leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(
                    self.leaf_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.int_key.public_key()
                ),
                critical=False,
            )
        )
        if self.crl_base_url and with_cdp:
            builder = builder.add_extension(
                self._cdp(f"{self.crl_base_url}/intermediate.crl"), critical=False
            )
        return builder.sign(self.int_key, hashes.SHA256())

    def make_crl(self, issuer_cert, issuer_key, revoked_serials=()):
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer_cert.subject)
            .last_update(NOW - datetime.timedelta(hours=1))
            .next_update(NOW + datetime.timedelta(days=7))
            .add_extension(x509.CRLNumber(1), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    issuer_key.public_key()
                ),
                critical=False,
            )
        )
        for serial in revoked_serials:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(NOW - datetime.timedelta(hours=1))
                .build()
            )
        return builder.sign(issuer_key, hashes.SHA256())

    def install(self, module):
        """Write root/intermediate PEMs into the loaded app's trust dirs."""
        pem = serialization.Encoding.PEM
        anchors = pathlib.Path(module.TRUST_DIR)
        inters = pathlib.Path(module.INTERMEDIATE_DIR)
        anchors.mkdir(parents=True, exist_ok=True)
        inters.mkdir(parents=True, exist_ok=True)
        (anchors / "root.pem").write_bytes(self.root.public_bytes(pem))
        (inters / "intermediate.pem").write_bytes(
            self.intermediate.public_bytes(pem)
        )


def cert_header(cert):
    """URL-escape a PEM the way nginx's $ssl_client_escaped_cert does."""
    import urllib.parse

    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return urllib.parse.quote(pem, safe="")


# --------------------------------------------------------------------------
# Local CRL distribution point
# --------------------------------------------------------------------------


class _CRLHandler(http.server.BaseHTTPRequestHandler):
    files = {}

    def do_GET(self):  # noqa: N802 (stdlib API name)
        body = self.files.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/pkix-crl")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep test output quiet
        pass


@pytest.fixture
def crl_server():
    """Serve DER CRLs at http://127.0.0.1:<port>/<name>.crl during a test."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    handler = type("Handler", (_CRLHandler,), {"files": {}})
    server = http.server.HTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    class Handle:
        base_url = f"http://127.0.0.1:{port}"

        @staticmethod
        def serve(path, crl):
            handler.files[path] = crl.public_bytes(serialization.Encoding.DER)

    yield Handle
    server.shutdown()
    thread.join(timeout=5)
