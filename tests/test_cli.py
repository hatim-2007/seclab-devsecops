"""End-to-end CLI tests against the safe vulnerable_sample_app fixture."""

from pathlib import Path

from seclab_devsecops.cli import main


def test_cli_version(capsys):
    rc = main(["version"])
    assert rc == 0
    assert "seclab-devsecops" in capsys.readouterr().out


def test_cli_rules_lists_bundled_rules(capsys):
    rc = main(["rules"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "seclab.fastapi.missing-auth-sensitive-route" in out
    assert "seclab.ai.ssrf-unvalidated-url-fetch" in out


def test_cli_scan_on_sample_app_generates_reports(tmp_path: Path):
    sample_dir = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_sample_app"
    out_dir = tmp_path / "reports"

    rc = main(
        [
            "scan",
            str(sample_dir),
            "--output-dir",
            str(out_dir),
            "--skip-pip-audit",
            "--fail-on",
            "NONE",
            "--json",
        ]
    )
    assert rc == 0
    md_file = out_dir / "seclab-report.md"
    html_file = out_dir / "seclab-report.html"
    json_file = out_dir / "seclab-report.json"

    assert md_file.is_file()
    assert html_file.is_file()
    assert json_file.is_file()

    md_text = md_file.read_text(encoding="utf-8")
    html_text = html_file.read_text(encoding="utf-8")

    # Verify findings were detected and mapped
    assert "NCA ECC" in md_text
    assert "OWASP" in md_text
    assert "seclab.ai.ssrf-unvalidated-url-fetch" in md_text
    assert "SECLAB-SECRET-007" in md_text

    # Verify raw synthetic secret is strictly redacted from both reports
    raw_dummy = "demo_synthetic_rag_api_key_9988776655"
    assert raw_dummy not in md_text
    assert raw_dummy not in html_text
