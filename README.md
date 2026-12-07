# SecLab-DevSecOps

[![CI](https://github.com/hatim-2007/seclab-devsecops/actions/workflows/seclab-devsecops.yml/badge.svg)](https://github.com/hatim-2007/seclab-devsecops/actions/workflows/seclab-devsecops.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Compliance: OWASP + Saudi NCA ECC](https://img.shields.io/badge/Compliance-OWASP%20%2B%20NCA%20ECC-0ea5e9.svg)](#compliance-mapping-owasp--saudi-nca-ecc)

**SecLab-DevSecOps** is an open-source, **strictly defensive** DevSecOps CLI and reusable GitHub Action built for modern Python, **FastAPI**, **Model Context Protocol (MCP)**, and **RAG / Agentic AI** repositories.

It unifies **SAST** (`Semgrep` + `Bandit`), **custom AI/MCP/RAG defensive rules**, **SCA** (`pip-audit`), and **Secrets detection with automatic redaction**, automatically mapping every finding to **OWASP Top 10**, **OWASP LLM & Agentic AI**, and **Saudi National Cybersecurity Authority Essential Cybersecurity Controls (NCA ECC)** — complete with developer-ready defensive remediation and interactive HTML + Markdown reports.

---

## Architecture

```mermaid
flowchart LR
    Repo["Target Local Repository"] --> CLI["seclab-devsecops CLI"]
    CLI --> Excl["Path Exclusion Filter\n(tests/, dist/, build/, _vendor/, .venv/)"]
    Excl --> S1["Semgrep + Custom AI/MCP/RAG Rules\n(rules/*.yml)"]
    Excl --> S2["Bandit Python SAST"]
    Excl --> S3["pip-audit Dependency SCA"]
    Excl --> S4["Secrets Scanner\n(Automatic Redaction)"]
    S1 & S2 & S3 & S4 --> Norm["Normalized Finding Engine"]
    Norm --> Comp["Compliance Mapper\nOWASP Top 10 + OWASP LLM/Agentic\n+ Saudi NCA ECC"]
    Comp --> MD["seclab-report.md\n(PR / Step Summary)"]
    Comp --> HTML["seclab-report.html\n(Interactive Dashboard)"]
    Comp --> JSON["seclab-report.json\n(CI/CD Automation)"]
```

---

## Key Capabilities

- **SAST with Smart Exclusions:** Runs `Semgrep` and `Bandit` while automatically excluding `tests/`, `dist/`, `build/`, `_vendor/`, `.venv/`, and `node_modules/` to keep signal high and noise low.
- **Custom AI / MCP / RAG Defensive Rules (`rules/`):** Tested Semgrep YAML rules tailored for FastAPI, MCP servers, and RAG pipelines — detecting missing authentication dependencies, SSRF in URL ingestion, path traversal in document loaders, unsafe `@mcp.tool` shell execution, wildcard CORS with credentials, `0.0.0.0` bindings, disabled TLS verification, and unsafe deserialization.
- **SCA & Redacted Secrets Scanning:** Audits Python `requirements*.txt` manifests via `pip-audit` and scans source files for leaked API keys, tokens, and private keys — **always redacting matched values** (`demo****...****55`) before writing to stdout, Markdown, HTML, or JSON.
- **Compliance Mapping (OWASP + Saudi NCA ECC):** Every finding is enriched with its corresponding OWASP Top 10 (2021), OWASP Top 10 for LLM Applications (2025) / Agentic AI control, CWE ID, Saudi NCA ECC control reference, and defensive code-level remediation (zero offensive payloads).
- **Executive & Developer Reports:** Outputs both a GitHub-ready **Markdown report** and a standalone, zero-dependency **interactive HTML dashboard** with live search, severity filters, scanner filters, and XSS-safe rendering.
- **Cross-Platform Ready:** Uses native `semgrep` on Linux/macOS/GitHub Actions and automatically falls back to an embedded YAML rule evaluator on native Windows hosts where the Semgrep binary is unavailable.

---

## Installation

```bash
git clone https://github.com/hatim-2007/seclab-devsecops.git
cd seclab-devsecops

python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

# Core install (Bandit, pip-audit, Secrets, YAML rules)
pip install -e ".[dev]"

# On Linux/macOS CI, include native Semgrep CLI:
pip install -e ".[dev,semgrep]"
```

---

## Quick Start (CLI)

```bash
# Install in editable mode
pip install -e .

# Scan any local repository and generate Markdown + interactive HTML + JSON reports
seclab-devsecops scan ./examples/vulnerable_sample_app --output-dir ./seclab-reports --json

# Enforce a CI/CD quality gate (exit code 2 if HIGH or CRITICAL findings exist)
seclab-devsecops scan ./src --fail-on HIGH

# List bundled AI/MCP/FastAPI Semgrep defensive rules
seclab-devsecops rules
```

### Sample CLI Output (`examples/vulnerable_sample_app`)

```text
================================================================
SecLab-DevSecOps v1.0.0 — Scan Complete
Target   : examples/vulnerable_sample_app
Findings : 31 (CRITICAL=0, HIGH=23, MEDIUM=6, LOW=2, INFO=0)
  - Semgrep / AI-MCP Rules: [fallback] 9 finding(s) — evaluated 9 bundled AI/MCP/FastAPI YAML rules.
  - Bandit (SAST): [completed] 7 finding(s) — Excluded 11 non-production paths.
  - pip-audit (SCA): [completed] 14 finding(s) — Audited 1 dependency manifest(s).
  - Secrets Scanner: [completed] 1 finding(s) — Scanned 3 files with automatic value redaction.
Markdown : seclab-reports/demo/seclab-report.md
HTML     : seclab-reports/demo/seclab-report.html
================================================================
```

### CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-o`, `--output-dir` | `seclab-reports` | Output directory for `seclab-report.md`, `seclab-report.html`, and optional `seclab-report.json` |
| `--rules-dir` | `rules/` | Path to custom Semgrep YAML rules directory |
| `--exclude` | `""` | Additional comma-separated directories to exclude |
| `--fail-on` | `NONE` | Fail with exit code `2` if any finding is `>= CRITICAL \| HIGH \| MEDIUM \| LOW` |
| `--skip-semgrep` | `false` | Skip Semgrep / AI-MCP rules |
| `--skip-bandit` | `false` | Skip Bandit SAST |
| `--skip-pip-audit` | `false` | Skip `pip-audit` SCA |
| `--skip-secrets` | `false` | Skip Secrets scanner |
| `--json` | `false` | Also emit `seclab-report.json` |

---

## GitHub Action Usage (CI/CD)

Drop `SecLab-DevSecOps` directly into any repository workflow using the included `action.yml`:

```yaml
name: Defensive Security Gate

on: [push, pull_request]

jobs:
  seclab-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run SecLab-DevSecOps
        uses: hatim-2007/seclab-devsecops@main
        with:
          target: "."
          output-dir: "seclab-reports"
          fail-on: "HIGH"

      - name: Upload Security Reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: seclab-devsecops-reports
          path: seclab-reports/
```

---

## Compliance Mapping (OWASP + Saudi NCA ECC)

| Finding Category | OWASP Top 10 (2021) | OWASP LLM / Agentic (2025) | Saudi NCA ECC | Defensive Focus |
| :--- | :--- | :--- | :--- | :--- |
| **Auth / Access Control** | `A01:2021` / `A07:2021` | `LLM06:2025` / `ASI03` | `ECC 2-2-3` & `ECC 2-4-3` | Enforce `Depends()` authN/authZ on FastAPI & MCP routes |
| **SSRF** | `A10:2021` | `LLM06:2025` / `ASI02` | `ECC 2-4-3` & `ECC 2-5-3` | Allowlist HTTPS hosts & block private/link-local IPs |
| **Path Traversal** | `A01:2021` | `LLM06:2025` / `LLM08:2025` | `ECC 2-4-3` & `ECC 2-15-3` | Canonicalize with `Path.resolve()` + `is_relative_to()` |
| **Insecure Server / CORS** | `A05:2021` | `ASI05` | `ECC 2-5-3` & `ECC 2-11-3` | Bind local MCP to `127.0.0.1`; avoid wildcard CORS + creds |
| **Unsafe Deserialization / RCE** | `A08:2021` / `A03:2021` | `LLM05:2025` / `ASI05` | `ECC 2-4-3` & `ECC 2-15-3` | Replace `pickle`/`shell=True` with JSON & safe arg lists |
| **RAG / Prompt Eval** | `A03:2021` | `LLM01:2025` / `LLM08:2025` | `ECC 2-4-3` & `ECC 2-15-3` | Isolate untrusted RAG context; never pass LLM output to `eval` |
| **Secrets Exposure** | `A02:2021` / `A07:2021` | `LLM02:2025` | `ECC 2-8-3` & `ECC 2-2-3` | Redact, rotate, and load secrets from vault/env vars |
| **Vulnerable Dependencies** | `A06:2021` | `LLM03:2025` | `ECC 2-10-3` & `ECC 2-15-3` | Upgrade to patched versions & automate CI SCA |
| **Weak Cryptography / TLS** | `A02:2021` | `LLM02:2025` | `ECC 2-8-3` | Enforce TLS verification (`verify=True`) & modern hashes |

---

## Report Preview

Running `seclab-devsecops scan examples/vulnerable_sample_app` produces:

1. **`seclab-report.md`** — Executive severity counts, scanner status, compliance-mapped findings table, redacted snippets, and defensive remediation callouts.
2. **`seclab-report.html`** — Standalone dark-mode dashboard with:
   - **KPI Cards:** Total, Critical, High, Medium, Low, Info counts
   - **Interactive Filters:** Real-time keyword search (rule ID, file, CWE, OWASP, NCA ECC), scanner dropdown, and severity toggle buttons
   - **Compliance & Remediation Columns:** Side-by-side OWASP + Saudi NCA ECC mapping and actionable secure-coding fixes

---

## Testing & Verification

```bash
pytest
```

The test suite verifies compliance mapping coverage, secret redaction guarantees (asserting raw values never appear in findings or reports), scanner JSON parsing, path exclusion logic, HTML XSS escaping, and an end-to-end CLI scan against `examples/vulnerable_sample_app/`.

---

## Author & License

Created by **Hatim** ([@hatim-2007](https://github.com/hatim-2007)) — released under the [MIT License](LICENSE).
