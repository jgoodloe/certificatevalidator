"""Static build-contract checks: the image stays hardened and reproducible."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "app" / "Dockerfile").read_text()
REQUIREMENTS = (ROOT / "app" / "requirements.txt").read_text()


def test_base_image_is_pinned_python_slim():
    m = re.search(r"^FROM\s+(\S+)", DOCKERFILE, re.MULTILINE)
    assert m, "Dockerfile has no FROM line"
    image = m.group(1)
    assert image.startswith("python:3.12-slim"), image


def test_pip_install_requires_hashes():
    assert "--require-hashes" in DOCKERFILE


def test_runs_as_non_root():
    assert re.search(r"^USER\s+10001\b", DOCKERFILE, re.MULTILINE)


def test_has_healthcheck():
    assert re.search(r"^HEALTHCHECK\b", DOCKERFILE, re.MULTILINE)


def test_requirements_fully_pinned_and_hashed():
    has_hashes = False
    for line in REQUIREMENTS.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        body = stripped.rstrip("\\").strip()
        if body.startswith("--hash="):
            has_hashes = True
            continue
        # A requirement line: exact pin, optionally followed by hash args.
        requirement = body.split("--hash=")[0].strip().rstrip("\\").strip()
        if "--hash=" in body:
            has_hashes = True
        assert "==" in requirement, f"unpinned requirement line: {stripped!r}"
    assert has_hashes, "requirements.txt carries no --hash entries"
