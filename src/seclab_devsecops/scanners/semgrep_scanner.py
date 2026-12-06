"""Semgrep SAST & AI/MCP/RAG defensive rules scanner.

Runs the native `semgrep` CLI when installed (Linux/macOS/CI). If `semgrep`
is unavailable on the host (e.g., native Windows), evaluates the bundled YAML
rules' defensive fallback patterns so AI/MCP/RAG findings remain operational
cross-platform.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

from seclab_devsecops.compliance import get_compliance, resolve_category
from seclab_devsecops.models import Finding, ScannerStatus, Severity
from seclab_devsecops.scanners.base import (
    DEFAULT_EXCLUDES,
    iter_scannable_files,
    to_relative_posix,
)


def default_rules_dir() -> Path:
    """Resolve the bundled `rules/` directory."""
    # Editable / repo layout: <repo>/src/seclab_devsecops/scanners/semgrep_scanner.py
    repo_rules = Path(__file__).resolve().parents[3] / "rules"
    if repo_rules.is_dir():
        return repo_rules
    cwd_rules = Path.cwd() / "rules"
    return cwd_rules


def load_yaml_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Load and validate Semgrep YAML rules from rules_dir."""
    rules: list[dict[str, Any]] = []
    if not rules_dir.is_dir():
        return rules
    for yml_file in sorted(rules_dir.glob("*.yml")) + sorted(rules_dir.glob("*.yaml")):
        with yml_file.open("r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        for rule in doc.get("rules", []):
            if isinstance(rule, dict) and "id" in rule:
                rules.append(rule)
    return rules


def parse_semgrep_json(raw_json: str, target: Path) -> list[Finding]:
    """Parse Semgrep JSON output into normalized Finding objects."""
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: list[Finding] = []
    for result in data.get("results", []):
        rule_id = result.get("check_id", "semgrep-rule")
        extra = result.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        category = resolve_category(rule_id, meta.get("category"))
        compliance = get_compliance(rule_id, category)
        start = result.get("start", {}) or {}
        findings.append(
            Finding(
                scanner="semgrep",
                rule_id=rule_id,
                title=meta.get("title") or rule_id.split(".")[-1].replace("-", " ").title(),
                severity=Severity.from_str(extra.get("severity")),
                file_path=to_relative_posix(result.get("path", ""), target),
                line=int(start.get("line", 0) or 0),
                description=(extra.get("message") or "").strip(),
                code_snippet=(extra.get("lines") or "").strip(),
                category=category,
                compliance=compliance,
                metadata={
                    "engine": "semgrep",
                    "technology": meta.get("technology", []),
                },
            )
        )
    return findings


def _run_fallback_yaml_rules(
    target: Path,
    rules_dir: Path,
    excludes: tuple[str, ...],
) -> tuple[list[Finding], ScannerStatus]:
    """Cross-platform fallback evaluator using `metadata.seclab_fallback_regex`."""
    rules = load_yaml_rules(rules_dir)
    if not rules:
        return [], ScannerStatus(
            name="Semgrep / AI-MCP Rules",
            status="skipped",
            findings_count=0,
            message=f"Semgrep CLI not found and no YAML rules found in {rules_dir}.",
        )

    compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
    for rule in rules:
        meta = rule.get("metadata", {}) or {}
        pattern_str = meta.get("seclab_fallback_regex")
        if not pattern_str:
            continue
        compiled.append((rule, re.compile(pattern_str, re.MULTILINE)))

    findings: list[Finding] = []
    py_exts = frozenset({".py"})
    for file_path in iter_scannable_files(target, excludes=excludes, extensions=py_exts):
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel_path = to_relative_posix(file_path, target)
        lines = content.splitlines()

        for rule, regex in compiled:
            meta = rule.get("metadata", {}) or {}
            rule_id = rule["id"]
            category = resolve_category(rule_id, meta.get("category"))
            compliance = get_compliance(rule_id, category)
            for match in regex.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                snippet = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
                findings.append(
                    Finding(
                        scanner="semgrep-rules",
                        rule_id=rule_id,
                        title=meta.get("title") or rule_id,
                        severity=Severity.from_str(rule.get("severity")),
                        file_path=rel_path,
                        line=line_no,
                        description=(rule.get("message") or "").strip(),
                        code_snippet=snippet,
                        category=category,
                        compliance=compliance,
                        metadata={
                            "engine": "yaml-fallback",
                            "technology": meta.get("technology", []),
                        },
                    )
                )

    return findings, ScannerStatus(
        name="Semgrep / AI-MCP Rules",
        status="fallback",
        findings_count=len(findings),
        message=(
            f"Semgrep CLI unavailable on this host; evaluated {len(compiled)} bundled "
            f"AI/MCP/FastAPI YAML rules via cross-platform fallback engine."
        ),
    )


def run_semgrep(
    target: Path,
    rules_dir: Path | None = None,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
) -> tuple[list[Finding], ScannerStatus]:
    """Run Semgrep with custom AI/MCP/FastAPI YAML rules, or fallback if CLI is absent."""
    active_rules_dir = rules_dir or default_rules_dir()
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return _run_fallback_yaml_rules(target, active_rules_dir, excludes)

    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        str(active_rules_dir),
        "--json",
        "--quiet",
        "--metrics=off",
    ]
    for exc in excludes:
        cmd.extend(["--exclude", exc])
    cmd.append(str(target))

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], ScannerStatus(
            name="Semgrep / AI-MCP Rules",
            status="error",
            findings_count=0,
            message="Semgrep scan timed out after 180 seconds.",
        )

    if not proc.stdout.strip():
        return _run_fallback_yaml_rules(target, active_rules_dir, excludes)

    try:
        parsed_raw = json.loads(proc.stdout)
        findings = parse_semgrep_json(proc.stdout, target)
    except json.JSONDecodeError:
        return _run_fallback_yaml_rules(target, active_rules_dir, excludes)

    semgrep_errors = parsed_raw.get("errors", []) if isinstance(parsed_raw, dict) else []
    if semgrep_errors and not findings:
        first_err = semgrep_errors[0].get("message", "Semgrep reported rule errors.")
        return [], ScannerStatus(
            name="Semgrep / AI-MCP Rules",
            status="error",
            findings_count=0,
            message=f"Semgrep error: {first_err}",
        )

    return findings, ScannerStatus(
        name="Semgrep / AI-MCP Rules",
        status="completed",
        findings_count=len(findings),
        message=f"Executed native Semgrep with rules from {active_rules_dir.name}/.",
    )
