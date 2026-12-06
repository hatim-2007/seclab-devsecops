"""Bandit SAST scanner wrapper with automatic exclusion of test/build directories."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from seclab_devsecops.compliance import get_compliance, resolve_category
from seclab_devsecops.models import Finding, ScannerStatus, Severity
from seclab_devsecops.scanners.base import DEFAULT_EXCLUDES, to_relative_posix


def parse_bandit_json(raw_json: str, target: Path) -> list[Finding]:
    """Parse Bandit JSON output into normalized Finding objects."""
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: list[Finding] = []
    for item in data.get("results", []):
        rule_id = item.get("test_id", "BANDIT")
        category = resolve_category(rule_id)
        compliance = get_compliance(rule_id, category)
        findings.append(
            Finding(
                scanner="bandit",
                rule_id=rule_id,
                title=f"{rule_id}: {item.get('test_name', 'Security Issue')}",
                severity=Severity.from_str(item.get("issue_severity")),
                file_path=to_relative_posix(item.get("filename", ""), target),
                line=int(item.get("line_number", 0) or 0),
                description=item.get("issue_text", "").strip(),
                code_snippet=item.get("code", "").strip(),
                category=category,
                compliance=compliance,
                metadata={
                    "confidence": item.get("issue_confidence", ""),
                    "more_info": item.get("more_info", ""),
                },
            )
        )
    return findings


def run_bandit(
    target: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
) -> tuple[list[Finding], ScannerStatus]:
    """Execute Bandit against the target directory."""
    exclude_csv = ",".join(excludes)
    cmd = [
        sys.executable,
        "-m",
        "bandit",
        "-r",
        str(target),
        "-f",
        "json",
        "-q",
        "-x",
        exclude_csv,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except FileNotFoundError:
        return [], ScannerStatus(
            name="Bandit (SAST)",
            status="skipped",
            findings_count=0,
            message="Bandit is not installed in the active Python environment.",
        )
    except subprocess.TimeoutExpired:
        return [], ScannerStatus(
            name="Bandit (SAST)",
            status="error",
            findings_count=0,
            message="Bandit scan timed out after 120 seconds.",
        )

    # Bandit returns 0 (no issues) or 1 (issues found); >1 indicates an error.
    if proc.returncode not in (0, 1) and not proc.stdout.strip():
        err_msg = (proc.stderr or "Bandit execution failed.").strip().splitlines()[-1]
        return [], ScannerStatus(
            name="Bandit (SAST)",
            status="error",
            findings_count=0,
            message=err_msg,
        )

    try:
        findings = parse_bandit_json(proc.stdout, target)
    except json.JSONDecodeError as exc:
        return [], ScannerStatus(
            name="Bandit (SAST)",
            status="error",
            findings_count=0,
            message=f"Failed to parse Bandit JSON output: {exc}",
        )

    return findings, ScannerStatus(
        name="Bandit (SAST)",
        status="completed",
        findings_count=len(findings),
        message=f"Excluded {len(excludes)} non-production paths.",
    )
