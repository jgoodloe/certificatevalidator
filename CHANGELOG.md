# Changelog

Releases are semver-tagged (`vX.Y.Z`), the same flow as ocsp-monitor and
crl-monitor: run the **release-cut** workflow (choose patch/minor/major),
and the chain bumps `__version__` in `app/main.py`, rolls this file's
`Unreleased` section into a dated version section, merges the prep PR,
tags, and runs the gated build (`release.yml` — pass/questionable/fail
verdicts). A release's security posture is in its release notes
(generated from the security gate summary).

Format follows [Keep a Changelog](https://keepachangelog.com/);
`## vX.Y.Z - YYYY-MM-DD` headings are rolled by
`scripts/release_prep.py`.

## Unreleased

## v1.0.0 - 2026-12-20

First semver release, superseding the date-tagged builds
(`vYYYY.MM.DD-N`, through `v2026.12.20-8`).

### Added
- Test suite (`tests/`) covering the validation engine (in-memory test CA:
  valid/expired/revoked/wrong-issuer/bad-signature chains), header-trust
  and RBAC enforcement, PEM/DER trust-store loading, security headers, and
  static reproducible-build checks; runs in CI on every PR.
- Security headers middleware, request body-size cap, structured audit log
  of validation attempts, and an optional `PROXY_SHARED_SECRET` so only
  the mTLS-terminating proxy can reach the validator.
- Hash-locked dependencies: `requirements.in` → uv-compiled
  `requirements.txt` with `--generate-hashes`; the image installs with
  `pip --require-hashes`. Dev dependencies (`requirements-dev.*`) likewise.
- Non-root container (uid 10001), digest-pinned `python:3.12-slim` base,
  image `HEALTHCHECK`, and docker-compose runtime hardening (`cap_drop:
  ALL`, `no-new-privileges`, `read_only`, resource limits).
- CI: split into `test` / `sast` (blocking Bandit, advisory Semgrep) /
  `build-scan` jobs behind the aggregate `validate` required check; the
  container smoke test now asserts `/healthz` and the non-root uid.
- New workflows: CodeQL (python + actions, security-extended),
  dependency-review (blocks vulnerable dependency changes in PRs),
  OpenSSF Scorecard, workflow-lint (actionlint + zizmor, gating),
  ci-health (tracks a red default branch as a single issue),
  security-digest (daily single-issue summary of open security alerts),
  ghcr-prune (retention for unreleased images), and an advisory Claude
  security review on PRs.
- Releases now push images with SBOM + provenance (`mode=max`) and a
  build-provenance attestation.
- Repo meta: MIT LICENSE, SECURITY.md (private vulnerability reporting),
  accepted-findings register (`docs/security/accepted-findings.md`),
  `.trivyignore.yaml` (statement-required format), issue templates
  (bug / feature / security hardening), PR template, this CHANGELOG.

### Fixed
- **Certificate validation never worked as shipped — two crashes fixed.**
  `_validate` passed `cryptography` certificate objects into
  pyhanko-certvalidator, which requires `asn1crypto` objects (crash as
  soon as any intermediate was loaded), and called `validate_usage()`,
  which does not exist in pyhanko-certvalidator 0.33 — the API is
  async-only (`async_validate_usage`). Certificates are now converted
  via DER and validation is awaited; the new engine tests exercise the
  full path end-to-end, including a revoked-certificate case against a
  local CRL responder.

### Changed
- All GitHub Actions are SHA-pinned with version comments; workflows run
  with least-privilege `permissions:` blocks and
  `persist-credentials: false` checkouts. Dependabot's github-actions
  updates are grouped (`actions-minor-patch`) to keep the pins current.

## Earlier

Pre-changelog history: see the
[release list](https://github.com/jgoodloe/certificatevalidator/releases)
and commit log. Notable milestones: gated release pipeline with
pass/questionable/fail verdicts (Nov 2026), daily CVE watch with
automatic rebuild dispatch, Dependabot auto-merge for non-major updates,
FPKI source watchdog.
