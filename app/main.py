"""
PIV / PIV-I / CAC certificate validator.

Receives the client certificate that the mutual-TLS nginx front-end captured
during the handshake, passed through as the URL-escaped X-Client-Cert header
(nginx $ssl_client_escaped_cert). Two modes:

  - details  : parse and display certificate fields (no trust/revocation)
  - validate : build a path to an FPKI trust anchor AND check revocation
               (OCSP first, CRL fallback) via pyhanko-certvalidator

The routing (which CAs the browser was offered) is decided at the nginx layer
by the piv vs piv-any vhost. This app only sees whatever cert the user picked.
"""

import json
import logging
import os
import re
import secrets
import sys
import urllib.parse
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

# pyhanko-certvalidator works on asn1crypto certificate objects, so certs
# parsed with `cryptography` are converted (via DER) before validation.
from asn1crypto import x509 as asn1_x509

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, NameOID

# pyhanko-certvalidator does path building + OCSP + CRL in one library.
from pyhanko_certvalidator import CertificateValidator, ValidationContext
from pyhanko_certvalidator.errors import PathValidationError, RevokedError

# Single source of truth for the release version. release-cut.yml bumps it,
# release-tag.yml tags v<this>, and release.yml refuses a mismatched tag.
__version__ = "1.0.0"

app = FastAPI(title="PIV Certificate Validator", version=__version__)

TRUST_DIR = os.environ.get("TRUST_DIR", "/trust/anchors")
INTERMEDIATE_DIR = os.environ.get("INTERMEDIATE_DIR", "/trust/intermediates")

# RBAC: the group a user must be in (per authentik) to use the validator.
# Enforced app-side as defence-in-depth on top of authentik's group binding.
REQUIRED_GROUP = os.environ.get("REQUIRED_GROUP", "piv-validator")
# authentik forwards groups as a separator-joined string; default is comma.
GROUP_SEPARATOR = os.environ.get("GROUP_SEPARATOR", ",")

# Federal PIV policy OIDs, for labelling in the details view.
PIV_POLICY_OIDS = {
    "2.16.840.1.101.3.2.1.3.6": "id-fpki-common-policy",
    "2.16.840.1.101.3.2.1.3.7": "id-fpki-common-hardware",
    "2.16.840.1.101.3.2.1.3.13": "id-fpki-common-authentication",
    "2.16.840.1.101.3.2.1.3.16": "id-fpki-common-high",
    "2.16.840.1.101.3.2.1.3.18": "id-fpki-common-piv-contentSigning",
    "2.16.840.1.101.3.2.1.3.40": "id-fpki-common-derived-pivAuth",
    "2.16.840.1.101.3.2.1.3.41": "id-fpki-common-derived-pivAuth-hw",
    "2.16.840.1.101.3.2.1.3.45": "id-fpki-common-pivAuth-2",
}

# PIV NACI / FASC-N and UUID live in the SAN as otherName; PIV auth EKU:
PIV_AUTH_EKU = "2.16.840.1.101.3.6.6"

# Optional defence-in-depth against header forgery: when set, every request
# except /healthz must carry a matching X-Proxy-Secret header, which only the
# mTLS-terminating proxy is configured to send. Empty/unset disables the check.
PROXY_SHARED_SECRET = os.environ.get("PROXY_SHARED_SECRET", "")

# Certificates arrive via headers; no legitimate request needs a body.
MAX_BODY_BYTES = 1 * 1024 * 1024

# Control characters (CR/LF included) are stripped from header-derived values
# before they reach logs or responses (log injection, CWE-117).
_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    # The app serves JSON only, so the CSP can deny everything outright.
    (
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    ),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)

# One JSON line per validation attempt, to stdout (docker logs). The handler
# is rebound on every import so a reloaded module writes to the current
# sys.stdout (the logger object itself is a process-wide singleton).
_audit_logger = logging.getLogger("audit")
for _stale in list(_audit_logger.handlers):
    _audit_logger.removeHandler(_stale)
_audit_handler = logging.StreamHandler(sys.stdout)
_audit_handler.setFormatter(logging.Formatter("%(message)s"))
_audit_logger.addHandler(_audit_handler)
_audit_logger.setLevel(logging.INFO)
_audit_logger.propagate = False


def _clean(value):
    """Strip control characters from untrusted strings bound for logs/output."""
    if isinstance(value, str):
        return _CTRL_CHARS.sub(" ", value)
    return value


def _audit(username, verdict, reason, cert_details=None):
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": "validation_attempt",
        "username": _clean(username),
        "verdict": _clean(verdict),
        "reason": _clean(reason),
        "cert_subject": None,
        "cert_issuer": None,
        "cert_serial": None,
    }
    if cert_details:
        entry["cert_subject"] = _clean(cert_details.get("subject"))
        entry["cert_issuer"] = _clean(cert_details.get("issuer"))
        entry["cert_serial"] = _clean(cert_details.get("serial_number"))
    _audit_logger.info(json.dumps(entry))


@app.middleware("http")
async def _hardening(request: Request, call_next):
    if PROXY_SHARED_SECRET and request.url.path != "/healthz":
        supplied = request.headers.get("x-proxy-secret", "")
        if not secrets.compare_digest(
            supplied.encode("utf-8", "replace"), PROXY_SHARED_SECRET.encode("utf-8")
        ):
            return JSONResponse(
                status_code=403,
                content={
                    "result": "FORBIDDEN",
                    "reason": "Request did not come through the trusted proxy.",
                },
            )

    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        if int(content_length) > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"result": "ERROR", "reason": "Request body too large."},
            )

    response = await call_next(request)
    for header, value in _SECURITY_HEADERS:
        response.headers.setdefault(header, value)
    return response


def _load_certs_from_dir(path):
    certs = []
    if not os.path.isdir(path):
        return certs
    for fn in os.listdir(path):
        full = os.path.join(path, fn)
        try:
            with open(full, "rb") as fh:
                data = fh.read()
            # Accept PEM (possibly multiple) or DER.
            if b"-----BEGIN CERTIFICATE-----" in data:
                for c in x509.load_pem_x509_certificates(data):
                    certs.append(c)
            else:
                certs.append(x509.load_der_x509_certificate(data))
        except Exception:
            continue
    return certs


def _check_rbac(request: Request):
    """Return (allowed, identity) based on the authentik-forwarded groups.

    The group header is set by the authentik outpost at the nginx auth_request
    hop and copied onto the upstream request. Because this container is only
    reachable through the controlled NPM Stream -> mtls-nginx path, the header
    cannot be forged by a direct client. If that assumption ever breaks, this
    check is worthless -- so keep the container off any public interface.
    """
    username = _clean(request.headers.get("x-authentik-username"))
    email = _clean(request.headers.get("x-authentik-email"))
    raw_groups = _clean(request.headers.get("x-authentik-groups", ""))
    groups = [g.strip() for g in raw_groups.split(GROUP_SEPARATOR) if g.strip()]

    identity = {"username": username, "email": email, "groups": groups}

    # No identity header at all -> the request did not pass through the
    # authenticated hop. Deny.
    if not username:
        return False, identity

    allowed = REQUIRED_GROUP in groups
    return allowed, identity


def _read_client_cert(request: Request):
    """Pull the escaped PEM out of the nginx-set header and parse it."""
    raw = request.headers.get("x-client-cert")
    verify = request.headers.get("x-client-verify", "NONE")
    if not raw or raw == "-":
        return None, verify
    pem = urllib.parse.unquote(raw)
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
        return cert, verify
    except Exception:
        return None, verify


def _to_asn1(cert: x509.Certificate) -> asn1_x509.Certificate:
    """Convert a `cryptography` certificate to asn1crypto for pyhanko."""
    return asn1_x509.Certificate.load(
        cert.public_bytes(serialization.Encoding.DER)
    )


def _fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def _extract_details(cert: x509.Certificate) -> dict:
    d = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": format(cert.serial_number, "x").upper(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "sha256_fingerprint": _fingerprint(cert),
        "policies": [],
        "extended_key_usage": [],
        "san": [],
        "is_expired": datetime.now(timezone.utc) > cert.not_valid_after_utc,
    }

    try:
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        d["common_name"] = cn[0].value if cn else None
    except Exception:
        d["common_name"] = None

    try:
        pol = cert.extensions.get_extension_for_oid(
            ExtensionOID.CERTIFICATE_POLICIES
        ).value
        for p in pol:
            oid = p.policy_identifier.dotted_string
            d["policies"].append(
                {"oid": oid, "name": PIV_POLICY_OIDS.get(oid, "unknown")}
            )
    except x509.ExtensionNotFound:
        pass

    try:
        eku = cert.extensions.get_extension_for_oid(
            ExtensionOID.EXTENDED_KEY_USAGE
        ).value
        for e in eku:
            d["extended_key_usage"].append(
                {
                    "oid": e.dotted_string,
                    "piv_auth": e.dotted_string == PIV_AUTH_EKU,
                }
            )
    except x509.ExtensionNotFound:
        pass

    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        for name in san:
            d["san"].append(f"{type(name).__name__}: {name.value!r}")
    except x509.ExtensionNotFound:
        pass

    # Heuristic credential-type flag for display.
    policy_names = {p["name"] for p in d["policies"]}
    has_piv_eku = any(e["piv_auth"] for e in d["extended_key_usage"])
    if has_piv_eku or any("piv" in n for n in policy_names):
        d["credential_type"] = "PIV / PIV-I / Derived PIV (heuristic)"
    else:
        d["credential_type"] = "Non-PIV client certificate"

    return d


async def _validate(cert: x509.Certificate) -> dict:
    """Path-build to an FPKI anchor and check revocation (OCSP, then CRL)."""
    anchors = _load_certs_from_dir(TRUST_DIR)
    if not anchors:
        return {
            "result": "ERROR",
            "reason": "No trust anchors loaded. Populate TRUST_DIR with FPKI "
            "(or NIST test) root certificates.",
        }

    intermediates = _load_certs_from_dir(INTERMEDIATE_DIR)

    asn1_anchors = [_to_asn1(c) for c in anchors]
    asn1_intermediates = [_to_asn1(c) for c in intermediates]

    vc = ValidationContext(
        trust_roots=asn1_anchors,
        other_certs=asn1_intermediates,
        allow_fetching=True,          # fetch AIA/CRL over the network
        revocation_mode="hard-fail",  # a cert with no reachable revocation info fails
    )

    validator = CertificateValidator(
        _to_asn1(cert),
        intermediate_certs=asn1_intermediates,
        validation_context=vc,
    )

    try:
        path = await validator.async_validate_usage(key_usage=set())
        chain = [c.subject.human_friendly for c in path]
        return {
            "result": "VALID",
            "reason": "Chain built to a trusted FPKI anchor and no certificate "
            "in the path is revoked.",
            "path_length": len(path),
            "chain": chain,
        }
    except RevokedError as e:
        return {"result": "INVALID", "reason": f"Certificate revoked: {e}"}
    except PathValidationError as e:
        return {"result": "INVALID", "reason": f"Path validation failed: {e}"}
    except Exception as e:
        return {"result": "ERROR", "reason": f"{type(e).__name__}: {e}"}


@app.get("/debug")
async def debug(request: Request, certDetailsOnly: str | None = None):
    # RBAC gate: must be an authenticated member of REQUIRED_GROUP to do
    # ANYTHING here -- details view included. This is the "RBAC gates the
    # validator entirely" posture.
    allowed, identity = _check_rbac(request)
    if not allowed:
        _audit(identity["username"], "FORBIDDEN", "RBAC denied")
        return JSONResponse(
            status_code=403,
            content={
                "result": "FORBIDDEN",
                "reason": (
                    f"Access requires membership in the '{REQUIRED_GROUP}' "
                    "group. If you just logged in, return to the landing page "
                    "and start from there."
                ),
                "identity": {
                    "username": identity["username"],
                    "groups": identity["groups"],
                },
            },
        )

    cert, verify = _read_client_cert(request)

    details_only = certDetailsOnly is not None

    who = {"username": identity["username"], "email": identity["email"]}

    if cert is None:
        _audit(identity["username"], "NONE", "No certificate provided")
        payload = {
            "result": "NONE",
            "reason": "No certificate provided by the browser.",
            "nginx_verify": verify,
            "authenticated_user": who,
        }
        return _render(payload, details_only)

    details = _extract_details(cert)

    if details_only:
        _audit(identity["username"], "DETAILS", "Details view", details)
        payload = {
            "mode": "details",
            "certificate": details,
            "nginx_verify": verify,
            "authenticated_user": who,
        }
    else:
        result = await _validate(cert)
        _audit(
            identity["username"],
            result.get("result", "ERROR"),
            result.get("reason", ""),
            details,
        )
        payload = {
            "mode": "validate",
            "certificate": details,
            "validation": result,
            "nginx_verify": verify,
            "authenticated_user": who,
        }

    return _render(payload, details_only)


def _render(payload: dict, details_only: bool):
    # Content negotiation: JSON for API callers, HTML otherwise.
    return JSONResponse(payload)


@app.get("/healthz")
async def healthz():
    return {
        "ok": True,
        "version": __version__,
        "anchors_loaded": len(_load_certs_from_dir(TRUST_DIR)),
    }
