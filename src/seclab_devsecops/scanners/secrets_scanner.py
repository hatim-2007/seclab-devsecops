"""Lightweight secrets scanner with strict redaction.

Never emits raw secret values in findings, logs, or generated reports.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from seclab_devsecops.compliance import get_compliance
from seclab_devsecops.models import Finding, ScannerStatus, Severity
from seclab_devsecops.scanners.base import (
    DEFAULT_EXCLUDES,
    TEXT_EXTENSIONS,
    iter_scannable_files,
    to_relative_posix,
)


@dataclass(frozen=True)
class SecretPattern:
    rule_id: str
    title: str
    severity: Severity
    regex: re.Pattern[str]
    description: str


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule_id="SECLAB-SECRET-001",
        title="Private Key Material Detected",
        severity=Severity.CRITICAL,
        regex=re.compile(
            r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY-----"
        ),
        description="PEM-encoded private key material was detected in source code.",
    ),
    SecretPattern(
        rule_id="SECLAB-SECRET-002",
        title="OpenAI API Key Detected",
        severity=Severity.CRITICAL,
        regex=re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        description="Hardcoded OpenAI API key pattern detected in source file.",
    ),
    SecretPattern(
        rule_id="SECLAB-SECRET-003",
        title="Anthropic API Key Detected",
        severity=Severity.CRITICAL,
        regex=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        description="Hardcoded Anthropic API key pattern detected in source file.",
    ),
    SecretPattern(
        rule_id="SECLAB-SECRET-004",
        title="GitHub Personal Access Token Detected",
        severity=Severity.CRITICAL,
        regex=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        description="Hardcoded GitHub token detected in source file.",
    ),
    SecretPattern(
        rule_id="SECLAB-SECRET-005",
        title="AWS Access Key ID Detected",
        severity=Severity.HIGH,
        regex=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        description="Hardcoded AWS Access Key ID detected in source file.",
    ),
    SecretPattern(
        rule_id="SECLAB-SECRET-006",
        title="Slack Token Detected",
        severity=Severity.HIGH,
        regex=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        description="Hardcoded Slack API token detected in source file.",
    ),
    SecretPattern(
        rule_id="SECLAB-SECRET-007",
        title="Hardcoded Generic API Key / Bearer Token",
        severity=Severity.HIGH,
        regex=re.compile(
            r"""(?i)\b[A-Za-z0-9_]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token)\b\s*[:=]\s*["']([A-Za-z0-9_\-\.]{16,})["']"""
        ),
        description="Hardcoded secret credential assigned directly in source code.",
    ),
)

# Strings clearly marked as safe placeholders are ignored to reduce noise.
SAFE_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "your_api_key",
    "your-api-key",
    "change_me",
    "changeme",
    "placeholder",
    "<redacted>",
    "[redacted]",
    "xxxxxxxx",
)


def redact_secret(value: str) -> str:
    """Redact a secret string while preserving only minimal non-sensitive context."""
    cleaned = value.strip()
    if "PRIVATE KEY" in cleaned:
        return "[REDACTED_PRIVATE_KEY]"
    if len(cleaned) <= 8:
        return "[REDACTED]"
    return f"{cleaned[:4]}****...****{cleaned[-2:]}"


def redact_line(line: str, match: re.Match[str]) -> str:
    """Replace the matched secret value in a source line with a redacted placeholder."""
    target = match.group(1) if match.lastindex else match.group(0)
    redacted = redact_secret(target)
    return line.replace(target, redacted).strip()


def _is_safe_placeholder(matched_value: str) -> bool:
    lowered = matched_value.lower()
    return any(marker in lowered for marker in SAFE_PLACEHOLDER_MARKERS)


def run_secrets_scan(
    target: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
) -> tuple[list[Finding], ScannerStatus]:
    """Scan target repository for leaked secrets and redact all matched values."""
    findings: list[Finding] = []
    scanned_files = 0
    compliance = get_compliance("SECLAB-SECRET", "secrets_exposure")

    for file_path in iter_scannable_files(
        target, excludes=excludes, extensions=TEXT_EXTENSIONS
    ):
        scanned_files += 1
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        rel_path = to_relative_posix(file_path, target)
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            for pattern in SECRET_PATTERNS:
                match = pattern.regex.search(raw_line)
                if not match:
                    continue
                secret_val = match.group(1) if match.lastindex else match.group(0)
                if _is_safe_placeholder(secret_val):
                    continue

                safe_snippet = redact_line(raw_line, match)
                findings.append(
                    Finding(
                        scanner="secrets",
                        rule_id=pattern.rule_id,
                        title=pattern.title,
                        severity=pattern.severity,
                        file_path=rel_path,
                        line=line_no,
                        description=pattern.description,
                        code_snippet=safe_snippet,
                        category="secrets_exposure",
                        compliance=compliance,
                        metadata={"redacted": True},
                    )
                )
                break  # Avoid duplicate alerts on the same line

    status = ScannerStatus(
        name="Secrets Scanner",
        status="completed",
        findings_count=len(findings),
        message=f"Scanned {scanned_files} files with automatic value redaction.",
    )
    return findings, status
