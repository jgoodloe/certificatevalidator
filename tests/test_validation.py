"""Validation engine (_validate / /debug) against an in-memory test PKI.

The app validates with revocation_mode="hard-fail", so the happy path needs
reachable revocation data: the CRL tests stand up a loopback HTTP server as
the distribution point. The failure paths need no network at all.
"""

from fastapi.testclient import TestClient

import asyncio

from conftest import TestPKI, cert_header


def _validate(module, cert):
    return asyncio.run(module._validate(cert))

AUTH = {
    "X-Authentik-Username": "jason",
    "X-Authentik-Groups": "piv-validator",
}


def test_no_anchors_is_error(load_app):
    module = load_app()
    pki = TestPKI()
    result = _validate(module, pki.make_leaf())
    assert result["result"] == "ERROR"
    assert "trust anchors" in result["reason"].lower()


def test_untrusted_chain_rejected(load_app):
    module = load_app()
    trusted = TestPKI()
    trusted.install(module)
    rogue = TestPKI()  # independent root the app does not trust
    result = _validate(module, rogue.make_leaf())
    assert result["result"] in ("INVALID", "ERROR")
    assert result["result"] != "VALID"


def test_expired_leaf_rejected(load_app):
    module = load_app()
    pki = TestPKI()
    pki.install(module)
    result = _validate(module, pki.make_leaf(expired=True))
    assert result["result"] in ("INVALID", "ERROR")
    assert result["result"] != "VALID"


def test_no_declared_revinfo_endpoints_validates(load_app):
    """Documents pyhanko's hard-fail semantics: "hard-fail" means a DECLARED
    revocation source that cannot be fetched fails the chain; a chain that
    declares no CRL/OCSP endpoints at all passes without a revocation check.
    Real FPKI certificates always declare CDP/AIA. If a stricter posture is
    ever wanted, switch the app to a require-revinfo policy and flip this
    assertion.
    """
    module = load_app()
    pki = TestPKI()  # no crl_base_url -> no CDP extensions anywhere
    pki.install(module)
    result = _validate(module, pki.make_leaf())
    assert result["result"] == "VALID"


def test_valid_chain_with_crl(load_app, crl_server):
    module = load_app()
    pki = TestPKI(crl_base_url=crl_server.base_url)
    pki.install(module)
    crl_server.serve("/root.crl", pki.make_crl(pki.root, pki.root_key))
    crl_server.serve(
        "/intermediate.crl", pki.make_crl(pki.intermediate, pki.int_key)
    )
    result = _validate(module, pki.make_leaf())
    assert result["result"] == "VALID", result
    assert result["path_length"] == 3


def test_revoked_leaf_rejected(load_app, crl_server):
    module = load_app()
    pki = TestPKI(crl_base_url=crl_server.base_url)
    pki.install(module)
    leaf = pki.make_leaf()
    crl_server.serve("/root.crl", pki.make_crl(pki.root, pki.root_key))
    crl_server.serve(
        "/intermediate.crl",
        pki.make_crl(pki.intermediate, pki.int_key, [leaf.serial_number]),
    )
    result = _validate(module, leaf)
    assert result["result"] == "INVALID"
    assert "revoked" in result["reason"].lower()


def test_debug_end_to_end_valid(load_app, crl_server):
    """Full request path: escaped PEM header in, VALID verdict out."""
    module = load_app()
    pki = TestPKI(crl_base_url=crl_server.base_url)
    pki.install(module)
    crl_server.serve("/root.crl", pki.make_crl(pki.root, pki.root_key))
    crl_server.serve(
        "/intermediate.crl", pki.make_crl(pki.intermediate, pki.int_key)
    )
    client = TestClient(module.app)
    resp = client.get(
        "/debug",
        headers={**AUTH, "X-Client-Cert": cert_header(pki.make_leaf())},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "validate"
    assert body["validation"]["result"] == "VALID"
    assert body["certificate"]["common_name"] == "Test PIV Cardholder"


def test_debug_corrupt_cert_header_treated_as_none(load_app):
    module = load_app()
    client = TestClient(module.app)
    resp = client.get(
        "/debug", headers={**AUTH, "X-Client-Cert": "not%20a%20certificate"}
    )
    assert resp.status_code == 200
    assert resp.json()["result"] == "NONE"


def test_debug_details_only_skips_validation(load_app):
    module = load_app()  # no anchors installed: validation would error
    client = TestClient(module.app)
    pki = TestPKI()
    resp = client.get(
        "/debug",
        params={"certDetailsOnly": "1"},
        headers={**AUTH, "X-Client-Cert": cert_header(pki.make_leaf())},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "details"
    assert "validation" not in body
    assert body["certificate"]["credential_type"]
