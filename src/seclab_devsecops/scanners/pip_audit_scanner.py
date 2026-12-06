"""pip-audit SCA scanner wrapper for Python dependency vulnerability auditing."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from seclab_devsecops.compliance import get_compliance
from seclab_devsecops.models import Finding, ScannerStatus, Severity
from seclab_devsecops.scanners.base import (
    DEFAULT_EXCLUDES,
    iter_scannable_files,
    to_relative_posix,
)


def find_requirement_files(
    target: Path, excludes: tuple[str, ...] = DEFAULT_EXCLUDES
) -> list[Path]:
    """Locate requirements*.txt files inside target, respecting exclusions."""
    found: list[Path] = []
    for file_path in iter_scannable_files(
        target, excludes=excludes, extensions=frozenset({".txt"})
    ):
        name = file_path.name.lower()
        if name == "requirements.txt" or (
            name.startswith("requirements") and name.endswith(".txt")
        ):
            found.append(file_path)
    return sorted(found)


def parse_pip_audit_json(raw_json: str, rel_req_file: str) -> list[Finding]:
    """Parse pip-audit JSON output into normalized Finding objects."""
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    dependencies = data.get("dependencies", []) if isinstance(data, dict) else data
    compliance = get_compliance("PIP-AUDIT", "vulnerable_dependency")
    findings: list[Finding] = []

    for dep in dependencies:
        pkg_name = dep.get("name", "unknown")
        pkg_version = dep.get("version", "unknown")
        for vuln in dep.get("vulns", []):
            vuln_id = vuln.get("id", "PYSEC-UNKNOWN")
            fix_versions = vuln.get("fix_versions") or []
            fix_text = (
                f"Upgrade {pkg_name} to {', '.join(fix_versions)}."
                if fix_versions
                else f"Check upstream advisories for a patched version of {pkg_name}."
            )
            desc = (vuln.get("description") or "").strip()
            short_desc = desc[:280] + ("..." if len(desc) > 280 else "")
            findings.append(
                Finding(
                    scanner="pip-audit",
                    rule_id=vuln_id,
                    title=f"Vulnerable dependency: {pkg_name}=={pkg_version} ({vuln_id})",
                    severity=Severity.HIGH,
                    file_path=rel_req_file,
                    line=0,
                    description=f"{short_desc} {fix_text}".strip(),
                    code_snippet=f"{pkg_name}=={pkg_version}",
                    category="vulnerable_dependency",
                    compliance=compliance,
                    metadata={
                        "package": pkg_name,
                        "version": pkg_version,
                        "fix_versions": fix_versions,
                        "aliases": vuln.get("aliases", []),
                    },
                )
            )
    return findings


def run_pip_audit(
    target: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
) -> tuple[list[Finding], ScannerStatus]:
    """Run pip-audit against discovered requirements files in target."""
    req_files = find_requirement_files(target, excludes=excludes)
    if not req_files:
        return [], ScannerStatus(
            name="pip-audit (SCA)",
            status="skipped",
            findings_count=0,
            message="No requirements*.txt manifests found in target.",
        )

    all_findings: list[Finding] = []
    errors: list[str] = []

    for req_file in req_files:
        rel_path = to_relative_posix(req_file, target)
        cmd = [
            sys.executable,
            "-m",
            "pip_audit",
            "-r",
            str(req_file),
            "-f",
            "json",
            "--progress-spinner",
            "off",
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
                name="pip-audit (SCA)",
                status="skipped",
                findings_count=0,
                message="pip-audit is not installed in the active Python environment.",
            )
        except subprocess.TimeoutExpired:
            errors.append(f"{rel_path}: timed out")
            continue

        # pip-audit returns 0 (clean) or 1 (vulns found)
        if proc.stdout.strip().startswith("{") or proc.stdout.strip().startswith("["):
            try:
                all_findings.extend(parse_pip_audit_json(proc.stdout, rel_path))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel_path}: invalid JSON ({exc})")
        elif proc.returncode != 0:
            err_line = (proc.stderr or "pip-audit failed").strip().splitlines()[-1]
            errors.append(f"{rel_path}: {err_line}")

    if errors and not all_findings:
        return [], ScannerStatus(
            name="pip-audit (SCA)",
            status="error",
            findings_count=0,
            message="; ".join(errors),
        )

    msg = f"Audited {len(req_files)} dependency manifest(s)."
    if errors:
        msg += f" Partial warnings: {'; '.join(errors)}"

    return all_findings, ScannerStatus(
        name="pip-audit (SCA)",
        status="completed",
        findings_count=len(all_findings),
        message=msg,
    )
