"""Core data models for SecLab-DevSecOps findings, compliance, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @classmethod
    def from_str(cls, value: str | None) -> "Severity":
        if not value:
            return cls.INFO
        normalized = value.strip().upper()
        mapping = {
            "CRITICAL": cls.CRITICAL,
            "ERROR": cls.HIGH,
            "HIGH": cls.HIGH,
            "WARNING": cls.MEDIUM,
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "LOW": cls.LOW,
            "INFO": cls.INFO,
            "INFORMATIONAL": cls.INFO,
        }
        return mapping.get(normalized, cls.INFO)

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return order[self]


@dataclass(frozen=True)
class ComplianceMapping:
    """Compliance controls and defensive remediation for a finding category."""

    category: str
    owasp_top10: str
    owasp_llm_agentic: str
    nca_ecc: str
    cwe: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "category": self.category,
            "owasp_top10": self.owasp_top10,
            "owasp_llm_agentic": self.owasp_llm_agentic,
            "nca_ecc": self.nca_ecc,
            "cwe": self.cwe,
            "remediation": self.remediation,
        }


@dataclass
class Finding:
    """Normalized security finding across all scanners."""

    scanner: str
    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line: int = 0
    description: str = ""
    code_snippet: str = ""
    category: str = "general"
    compliance: ComplianceMapping | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line": self.line,
            "description": self.description,
            "code_snippet": self.code_snippet,
            "category": self.category,
            "compliance": self.compliance.to_dict() if self.compliance else None,
            "metadata": self.metadata,
        }


@dataclass
class ScannerStatus:
    """Execution status of an individual scanner."""

    name: str
    status: str  # "completed", "fallback", "skipped", "error"
    findings_count: int = 0
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "findings_count": self.findings_count,
            "message": self.message,
        }


@dataclass
class ScanReport:
    """Aggregated security scan report."""

    target_path: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    tool_version: str = "1.0.0"
    findings: list[Finding] = field(default_factory=list)
    scanner_statuses: list[ScannerStatus] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)

    def sort_findings(self) -> None:
        self.findings.sort(
            key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id)
        )

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_path": self.target_path,
            "generated_at": self.generated_at,
            "tool_version": self.tool_version,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "excluded_paths": self.excluded_paths,
            "scanner_statuses": [s.to_dict() for s in self.scanner_statuses],
            "findings": [f.to_dict() for f in self.findings],
        }
