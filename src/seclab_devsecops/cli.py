"""Command-line interface for SecLab-DevSecOps."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from seclab_devsecops import __version__
from seclab_devsecops.models import ScanReport, Severity
from seclab_devsecops.reporters import write_html_report, write_markdown_report
from seclab_devsecops.scanners import (
    DEFAULT_EXCLUDES,
    run_bandit,
    run_pip_audit,
    run_secrets_scan,
    run_semgrep,
)
from seclab_devsecops.scanners.semgrep_scanner import (
    default_rules_dir,
    load_yaml_rules,
)


def run_scan(
    target: Path,
    rules_dir: Path | None = None,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    skip_semgrep: bool = False,
    skip_bandit: bool = False,
    skip_pip_audit: bool = False,
    skip_secrets: bool = False,
) -> ScanReport:
    """Execute enabled defensive scanners and assemble a normalized ScanReport."""
    resolved_target = target.resolve()
    report = ScanReport(
        target_path=str(resolved_target),
        tool_version=__version__,
        excluded_paths=list(excludes),
    )

    if not skip_semgrep:
        findings, status = run_semgrep(
            resolved_target, rules_dir=rules_dir, excludes=excludes
        )
        report.findings.extend(findings)
        report.scanner_statuses.append(status)

    if not skip_bandit:
        findings, status = run_bandit(resolved_target, excludes=excludes)
        report.findings.extend(findings)
        report.scanner_statuses.append(status)

    if not skip_pip_audit:
        findings, status = run_pip_audit(resolved_target, excludes=excludes)
        report.findings.extend(findings)
        report.scanner_statuses.append(status)

    if not skip_secrets:
        findings, status = run_secrets_scan(resolved_target, excludes=excludes)
        report.findings.extend(findings)
        report.scanner_statuses.append(status)

    report.sort_findings()
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seclab-devsecops",
        description=(
            "SecLab-DevSecOps: Open-source defensive SAST (Semgrep & Bandit), "
            "AI/MCP/RAG rules, SCA (pip-audit), Secrets redaction, and OWASP + "
            "Saudi NCA ECC compliance reporting."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_cmd = subparsers.add_parser(
        "scan", help="Scan a local repository and generate Markdown/HTML reports."
    )
    scan_cmd.add_argument(
        "target",
        type=Path,
        help="Path to the local repository or directory to scan.",
    )
    scan_cmd.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("seclab-reports"),
        help="Directory where Markdown, HTML, and optional JSON reports are written.",
    )
    scan_cmd.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Custom Semgrep YAML rules directory (defaults to bundled rules/).",
    )
    scan_cmd.add_argument(
        "--exclude",
        type=str,
        default="",
        help="Comma-separated additional directory names to exclude.",
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=["NONE", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="NONE",
        help="Return exit code 2 if any finding meets or exceeds this severity.",
    )
    scan_cmd.add_argument("--skip-semgrep", action="store_true", help="Skip Semgrep / AI-MCP rules.")
    scan_cmd.add_argument("--skip-bandit", action="store_true", help="Skip Bandit SAST.")
    scan_cmd.add_argument("--skip-pip-audit", action="store_true", help="Skip pip-audit SCA.")
    scan_cmd.add_argument("--skip-secrets", action="store_true", help="Skip Secrets scanner.")
    scan_cmd.add_argument(
        "--json",
        dest="emit_json",
        action="store_true",
        help="Also write a machine-readable report.json in output-dir.",
    )

    rules_cmd = subparsers.add_parser(
        "rules", help="List bundled defensive AI/MCP/FastAPI Semgrep YAML rules."
    )
    rules_cmd.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Path to YAML rules directory.",
    )

    subparsers.add_parser("version", help="Print the installed SecLab-DevSecOps version.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"seclab-devsecops {__version__}")
        return 0

    if args.command == "rules":
        rdir = args.rules_dir or default_rules_dir()
        rules = load_yaml_rules(rdir)
        print(f"Loaded {len(rules)} defensive rules from {rdir}:")
        for r in rules:
            meta = r.get("metadata", {}) or {}
            print(
                f"  - [{r.get('severity', 'INFO')}] {r['id']} "
                f"({meta.get('category', 'general')})"
            )
        return 0

    if args.command == "scan":
        target: Path = args.target
        if not target.exists():
            print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
            return 1

        extra_excludes = tuple(
            e.strip() for e in args.exclude.split(",") if e.strip()
        )
        excludes = DEFAULT_EXCLUDES + extra_excludes

        report = run_scan(
            target=target,
            rules_dir=args.rules_dir,
            excludes=excludes,
            skip_semgrep=args.skip_semgrep,
            skip_bandit=args.skip_bandit,
            skip_pip_audit=args.skip_pip_audit,
            skip_secrets=args.skip_secrets,
        )

        out_dir: Path = args.output_dir
        md_path = write_markdown_report(report, out_dir / "seclab-report.md")
        html_path = write_html_report(report, out_dir / "seclab-report.html")
        if args.emit_json:
            (out_dir / "seclab-report.json").write_text(
                json.dumps(report.to_dict(), indent=2), encoding="utf-8"
            )

        counts = report.severity_counts
        print("=" * 64)
        print(f"SecLab-DevSecOps v{__version__} — Scan Complete")
        print(f"Target   : {report.target_path}")
        print(
            f"Findings : {len(report.findings)} "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}, INFO={counts['INFO']})"
        )
        for st in report.scanner_statuses:
            print(f"  - {st.name}: [{st.status}] {st.findings_count} finding(s) — {st.message}")
        print(f"Markdown : {md_path.resolve()}")
        print(f"HTML     : {html_path.resolve()}")
        print("=" * 64)

        if args.fail_on != "NONE":
            threshold = Severity.from_str(args.fail_on)
            if report.has_findings_at_or_above(threshold):
                print(
                    f"[POLICY GATE] Findings at or above {threshold.value} detected.",
                    file=sys.stderr,
                )
                return 2
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
