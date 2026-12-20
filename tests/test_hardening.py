"""Shared-secret proxy check, security headers, body-size cap."""

from fastapi.testclient import TestClient

AUTH = {
    "X-Authentik-Username": "jason",
    "X-Authentik-Groups": "piv-validator",
}


def test_secret_disabled_by_default(load_app):
    module = load_app(PROXY_SHARED_SECRET=None)
    client = TestClient(module.app)
    assert client.get("/debug", headers=AUTH).status_code == 200


def test_secret_missing_header_rejected(load_app):
    module = load_app(PROXY_SHARED_SECRET="s3cret")
    client = TestClient(module.app)
    resp = client.get("/debug", headers=AUTH)
    assert resp.status_code == 403
    assert "proxy" in resp.json()["reason"].lower()


def test_secret_wrong_value_rejected(load_app):
    module = load_app(PROXY_SHARED_SECRET="s3cret")
    client = TestClient(module.app)
    resp = client.get("/debug", headers={**AUTH, "X-Proxy-Secret": "wrong"})
    assert resp.status_code == 403


def test_secret_correct_value_accepted(load_app):
    module = load_app(PROXY_SHARED_SECRET="s3cret")
    client = TestClient(module.app)
    resp = client.get("/debug", headers={**AUTH, "X-Proxy-Secret": "s3cret"})
    assert resp.status_code == 200


def test_healthz_exempt_from_secret(load_app):
    module = load_app(PROXY_SHARED_SECRET="s3cret")
    client = TestClient(module.app)
    assert client.get("/healthz").status_code == 200


def test_security_headers_present(load_app):
    module = load_app()
    client = TestClient(module.app)
    resp = client.get("/healthz")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
    assert "camera=()" in resp.headers["Permissions-Policy"]


def test_security_headers_on_errors_too(load_app):
    module = load_app()
    client = TestClient(module.app)
    resp = client.get("/debug")  # 403: no identity
    assert resp.status_code == 403
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_oversized_body_rejected(load_app):
    module = load_app()
    client = TestClient(module.app)
    resp = client.get(
        "/debug",
        headers={**AUTH, "Content-Length": str(2 * 1024 * 1024)},
    )
    assert resp.status_code == 413


def test_normal_body_size_accepted(load_app):
    module = load_app()
    client = TestClient(module.app)
    resp = client.get("/debug", headers={**AUTH, "Content-Length": "100"})
    assert resp.status_code == 200
