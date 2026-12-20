"""Audit log: one JSON line per validation attempt, log-injection safe."""

import json

from fastapi.testclient import TestClient

from conftest import TestPKI, cert_header


def _audit_lines(capsys):
    out, _ = capsys.readouterr()
    lines = []
    for line in out.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if entry.get("event") == "validation_attempt":
            lines.append(entry)
    return lines


def test_denied_request_audited(load_app, capsys):
    module = load_app()
    client = TestClient(module.app)
    client.get("/debug", headers={"X-Authentik-Username": "mallory"})
    entries = _audit_lines(capsys)
    assert len(entries) == 1
    assert entries[0]["username"] == "mallory"
    assert entries[0]["verdict"] == "FORBIDDEN"


def test_validation_attempt_audited_with_cert_fields(load_app, capsys):
    module = load_app()  # no anchors: verdict is ERROR, still audited
    client = TestClient(module.app)
    pki = TestPKI()
    client.get(
        "/debug",
        headers={
            "X-Authentik-Username": "jason",
            "X-Authentik-Groups": "piv-validator",
            "X-Client-Cert": cert_header(pki.make_leaf()),
        },
    )
    entries = _audit_lines(capsys)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["username"] == "jason"
    assert entry["verdict"] == "ERROR"
    assert "Test PIV Cardholder" in entry["cert_subject"]
    assert entry["cert_serial"]


def test_hostile_header_values_sanitized(load_app, capsys):
    module = load_app()
    client = TestClient(module.app)
    client.get(
        "/debug",
        headers={
            # TestClient allows header values the wire format would reject;
            # the app must sanitize regardless of transport behavior.
            "X-Authentik-Username": "mallory\tFAKE-LOG-LINE",
            "X-Authentik-Groups": "nope",
        },
    )
    out, _ = capsys.readouterr()
    audit_raw = [ln for ln in out.splitlines() if "validation_attempt" in ln]
    assert len(audit_raw) == 1
    assert "\t" not in audit_raw[0]
    entry = json.loads(audit_raw[0])
    assert entry["username"] == "mallory FAKE-LOG-LINE"


def test_clean_strips_crlf(load_app):
    module = load_app()
    assert module._clean("a\r\nb\x00c") == "a  b c"
    assert module._clean(None) is None
    assert module._clean(7) == 7
