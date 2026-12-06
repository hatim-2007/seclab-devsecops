"""Markdown report generator for SecLab-DevSecOps."""

from __future__ import annotations

from pathlib import Path

from seclab_devsecops.models import ScanReport, Severity


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _severity_badge(sev: Severity) -> str:
    icons = {
        Severity.CRITICAL: "🔴 CRITICAL",
        Severity.HIGH: "🟠 HIGH",
        Severity.MEDIUM: "🟡 MEDIUM",
        Severity.LOW: "🔵 LOW",
        Severity.INFO: "⚪ INFO",
    }
    return icons.get(sev, sev.value)


def render_markdown(report: ScanReport) -> str:
    """Render a ScanReport into a clean GitHub-flavored Markdown document."""
    counts = report.severity_counts
    lines: list[str] = [
        "# SecLab-DevSecOps Defensive Security Report",
        "",
        f"- **Target:** `{report.target_path}`",
        f"- **Generated At:** `{report.generated_at}`",
        f"- **Tool Version:** `seclab-devsecops v{report.tool_version}`",
        f"- **Total Findings:** `{len(report.findings)}`",
        f"- **Excluded Paths:** `{', '.join(report.excluded_paths)}`",
        "",
        "## Executive Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| 🔴 CRITICAL | {counts['CRITICAL']} |",
        f"| 🟠 HIGH | {counts['HIGH']} |",
        f"| 🟡 MEDIUM | {counts['MEDIUM']} |",
        f"| 🔵 LOW | {counts['LOW']} |",
        f"| ⚪ INFO | {counts['INFO']} |",
        f"| **TOTAL** | **{len(report.findings)}** |",
        "",
        "## Scanner Execution Status",
        "",
        "| Scanner | Status | Findings | Details |",
        "| :--- | :--- | ---: | :--- |",
    ]

    for status in report.scanner_statuses:
        lines.append(
            f"| {_escape_md_cell(status.name)} | `{status.status}` | "
            f"{status.findings_count} | {_escape_md_cell(status.message)} |"
        )

    lines.extend(["", "## Findings Overview (OWASP & Saudi NCA ECC Mapped)", ""])

    if not report.findings:
        lines.append(
            "✅ **No security findings detected across the enabled defensive scanners.**"
        )
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "| # | Severity | Scanner | Rule ID | Location | OWASP Top 10 / LLM-Agentic | Saudi NCA ECC |",
            "| ---: | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    for idx, finding in enumerate(report.findings, start=1):
        loc = f"`{finding.file_path}:{finding.line}`" if finding.line else f"`{finding.file_path}`"
        comp = finding.compliance
        owasp_col = (
            f"{comp.owasp_top10} / {comp.owasp_llm_agentic}" if comp else "N/A"
        )
        nca_col = comp.nca_ecc if comp else "N/A"
        lines.append(
            f"| {idx} | {_severity_badge(finding.severity)} | `{finding.scanner}` | "
            f"`{_escape_md_cell(finding.rule_id)}` | {loc} | "
            f"{_escape_md_cell(owasp_col)} | {_escape_md_cell(nca_col)} |"
        )

    lines.extend(["", "## Detailed Findings & Defensive Remediation", ""])

    for idx, finding in enumerate(report.findings, start=1):
        loc = f"{finding.file_path}:{finding.line}" if finding.line else finding.file_path
        comp = finding.compliance
        lines.extend(
            [
                f"### {idx}. [{finding.severity.value}] {finding.title}",
                "",
                f"- **Rule ID:** `{finding.rule_id}` (`{finding.scanner}`)",
                f"- **Location:** `{loc}`",
                f"- **Category:** `{finding.category}`",
            ]
        )
        if comp:
            lines.extend(
                [
                    f"- **OWASP Top 10:** {comp.owasp_top10}",
                    f"- **OWASP LLM & Agentic:** {comp.owasp_llm_agentic}",
                    f"- **Saudi NCA ECC:** {comp.nca_ecc}",
                    f"- **CWE:** `{comp.cwe}`",
                ]
            )
        if finding.description:
            lines.append(f"- **Description:** {finding.description}")
        if finding.code_snippet:
            lines.extend(
                [
                    "",
                    "```text",
                    finding.code_snippet,
                    "```",
                ]
            )
        if comp and comp.remediation:
            lines.extend(
                [
                    "",
                    f"> **Defensive Remediation:** {comp.remediation}",
                ]
            )
        lines.append("")

    return "\n".join(lines)


def write_markdown_report(report: ScanReport, output_path: Path) -> Path:
    """Write the Markdown report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown(report), encoding="utf-8")
    return output_path
