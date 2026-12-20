# Accepted security findings

A register of scanner/SAST findings that were reviewed and consciously
accepted instead of fixed. Every suppression anywhere in the repo
(`# nosec <ID>`, `.trivyignore.yaml` entry, `--ignore-vuln`) must have an
entry here and a mirrored GitHub issue labeled `accepted-risk`.

**Review cadence:** every release. Remove entries (and their
suppressions) as soon as the upstream fix or refactor lands.

## What blocks what

| Tool | Where it runs | Blocking? |
|---|---|---|
| Bandit (`--severity-level medium --confidence-level medium`) | ci.yml `sast` | **Yes** |
| Semgrep (`p/python`, `p/secrets`) | ci.yml `sast` | No (advisory) |
| pip-audit | ci.yml / release.yml / cve-watch.yml | **Yes** (via security gate verdict) |
| Trivy (HIGH/CRITICAL) | ci.yml / release.yml / cve-watch.yml | **Yes** (via security gate verdict) |
| CodeQL (security-extended) | codeql.yml | No (Security tab) |
| dependency-review (fail-on-severity high) | dependency-review.yml | **Yes** (PRs) |
| zizmor | workflow-lint.yml | **Yes** (PRs touching .github/) |
| Claude security review | security-review.yml | No (advisory) |

**Suppression style:** at the call site, never by loosening a tool's
threshold. Bandit: `# nosec <RULE-ID>` with a trailing reason comment.
Semgrep: `# nosemgrep` placed before `# nosec` when both apply.
Trivy: an entry in `.trivyignore.yaml` with a `statement:`.

## Register

### SEC-ACCEPT-001: CVE-2025-47273 in pip's vendored pkg_resources

- **Tool / rule:** Trivy / CVE-2025-47273 (setuptools 70.3.0, HIGH, fix 78.1.1)
- **Location:** `pip/_vendor/pkg_resources` inside the validator image
  (pip ≥ 25 declares `setuptools==70.3.0` in its `vendor.txt`)
- **Classification:** accepted risk (not exploitable here)
- **Rationale:** the finding is pip's vendored copy, not an installed
  setuptools — the Dockerfile installs real `setuptools>=78.1.1` in the
  same layer. The vendored copy is never imported by the app, and the
  CVE (path traversal in `PackageIndex.download`) requires
  easy_install/package_index usage. Same acceptance as crl-monitor's
  register entry for this CVE.
- **Handling:** `.trivyignore.yaml` entry, applied in ci.yml,
  release.yml and cve-watch.yml.
- **Revisit trigger:** a pip release whose `vendor.txt` bumps
  pkg_resources/setuptools to ≥ 78.1.1 — then remove the entry.
- **Mirrored issue:** #27 (label: accepted-risk)

<!-- Template:

### SEC-ACCEPT-001: <short title>

- **Tool / rule:** Bandit B000 / CVE-YYYY-NNNNN
- **Location:** app/main.py:123
- **Classification:** false positive | accepted risk | mitigated elsewhere
- **Rationale:** why this is safe here.
- **Handling:** `# nosec B000` at the call site / .trivyignore.yaml entry
- **Revisit trigger:** what change would make us re-evaluate.
- **Mirrored issue:** #NN (label: accepted-risk)
-->
