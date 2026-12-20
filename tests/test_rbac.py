"""RBAC: REQUIRED_GROUP enforcement and GROUP_SEPARATOR handling on /debug."""

from fastapi.testclient import TestClient


def _client(load_app, **env):
    module = load_app(**env)
    return module, TestClient(module.app)


def test_no_identity_header_denied(load_app):
    _, client = _client(load_app)
    resp = client.get("/debug")
    assert resp.status_code == 403
    assert resp.json()["result"] == "FORBIDDEN"


def test_wrong_group_denied(load_app):
    _, client = _client(load_app, REQUIRED_GROUP="piv-validator")
    resp = client.get(
        "/debug",
        headers={
            "X-Authentik-Username": "jason",
            "X-Authentik-Groups": "admins,users",
        },
    )
    assert resp.status_code == 403


def test_correct_group_allowed(load_app):
    _, client = _client(load_app, REQUIRED_GROUP="piv-validator")
    resp = client.get(
        "/debug",
        headers={
            "X-Authentik-Username": "jason",
            "X-Authentik-Groups": "users,piv-validator",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["result"] == "NONE"  # no cert supplied
    assert body["authenticated_user"]["username"] == "jason"


def test_group_separator_respected(load_app):
    _, client = _client(
        load_app, REQUIRED_GROUP="piv-validator", GROUP_SEPARATOR="|"
    )
    resp = client.get(
        "/debug",
        headers={
            "X-Authentik-Username": "jason",
            "X-Authentik-Groups": "users|piv-validator",
        },
    )
    assert resp.status_code == 200

    # With the wrong separator the whole string is one (non-matching) group.
    resp = client.get(
        "/debug",
        headers={
            "X-Authentik-Username": "jason",
            "X-Authentik-Groups": "users,piv-validator",
        },
    )
    assert resp.status_code == 403


def test_group_whitespace_stripped(load_app):
    _, client = _client(load_app, REQUIRED_GROUP="piv-validator")
    resp = client.get(
        "/debug",
        headers={
            "X-Authentik-Username": "jason",
            "X-Authentik-Groups": " users , piv-validator ",
        },
    )
    assert resp.status_code == 200


def test_username_without_group_header_denied(load_app):
    _, client = _client(load_app)
    resp = client.get("/debug", headers={"X-Authentik-Username": "jason"})
    assert resp.status_code == 403
