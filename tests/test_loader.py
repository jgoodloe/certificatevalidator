"""Trust-store loader: PEM, DER, multi-PEM, junk files, empty/missing dirs."""

import pathlib

from cryptography.hazmat.primitives import serialization

from conftest import TestPKI


def test_loads_pem_and_der_any_filename(load_app, tmp_path):
    module = load_app()
    pki = TestPKI()
    trust = pathlib.Path(module.TRUST_DIR)
    (trust / "no-extension").write_bytes(
        pki.root.public_bytes(serialization.Encoding.PEM)
    )
    (trust / "cert.der").write_bytes(
        pki.intermediate.public_bytes(serialization.Encoding.DER)
    )
    certs = module._load_certs_from_dir(module.TRUST_DIR)
    assert len(certs) == 2


def test_loads_multiple_pems_from_one_file(load_app):
    module = load_app()
    pki = TestPKI()
    bundle = pki.root.public_bytes(
        serialization.Encoding.PEM
    ) + pki.intermediate.public_bytes(serialization.Encoding.PEM)
    pathlib.Path(module.TRUST_DIR, "bundle.pem").write_bytes(bundle)
    assert len(module._load_certs_from_dir(module.TRUST_DIR)) == 2


def test_skips_junk_files(load_app):
    module = load_app()
    pki = TestPKI()
    trust = pathlib.Path(module.TRUST_DIR)
    (trust / "root.pem").write_bytes(
        pki.root.public_bytes(serialization.Encoding.PEM)
    )
    (trust / "notes.txt").write_bytes(b"this is not a certificate")
    (trust / "empty.pem").write_bytes(b"")
    certs = module._load_certs_from_dir(module.TRUST_DIR)
    assert len(certs) == 1


def test_empty_dir_returns_empty_list(load_app):
    module = load_app()
    assert module._load_certs_from_dir(module.TRUST_DIR) == []


def test_missing_dir_returns_empty_list(load_app):
    module = load_app()
    assert module._load_certs_from_dir("/nonexistent/path") == []


def test_healthz_reports_anchor_count(load_app):
    from fastapi.testclient import TestClient

    module = load_app()
    pki = TestPKI()
    pki.install(module)
    client = TestClient(module.app)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["anchors_loaded"] == 1
    assert body["version"] == module.__version__
