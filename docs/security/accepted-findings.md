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

_No accepted findings yet._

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
