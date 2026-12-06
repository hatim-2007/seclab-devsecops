"""Tests for Markdown and interactive HTML report generation."""

from pathlib import Path

from seclab_devsecops.compliance import get_compliance
from seclab_devsecops.models import Finding, ScanReport, ScannerStatus, Severity
from seclab_devsecops.reporters import render_html, render_markdown


def test_markdown_and_html_reports_include_compliance_and_escape_html():
    report = ScanReport(
        target_path="examples/vulnerable_sample_app",
        excluded_paths=["tests", "dist", "build", "_vendor"],
        scanner_statuses=[
            ScannerStatus(
                name="Semgrep / AI-MCP Rules",
                status="completed",
                findings_count=1,
                message="OK",
            )
        ],
        findings=[
            Finding(
                scanner="semgrep",
                rule_id="seclab.ai.ssrf-unvalidated-url-fetch",
                title="Potential SSRF <script>alert(1)</script>",
                severity=Severity.HIGH,
                file_path="app.py",
                line=55,
                description="Outbound fetch uses unvalidated URL.",
                code_snippet="requests.get(source_url)",
                category="ssrf",
                compliance=get_compliance("seclab.ai.ssrf-unvalidated-url-fetch"),
            )
        ],
    )

    md = render_markdown(report)
    assert "OWASP Top 10" in md
    assert "Saudi NCA ECC" in md
    assert "ECC 2-4-3" in md
    assert "Defensive Remediation" in md

    html_out = render_html(report)
    assert "SecLab-DevSecOps Security Report" in html_out
    assert "ECC 2-4-3" in html_out
    # Ensure untrusted title content is HTML-escaped
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
