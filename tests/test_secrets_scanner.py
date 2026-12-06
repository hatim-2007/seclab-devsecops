"""Tests for lightweight secrets detection and strict value redaction."""

from pathlib import Path

from seclab_devsecops.scanners.secrets_scanner import redact_secret, run_secrets_scan


def test_redact_secret_masks_middle_characters():
    raw = "demo_secret_token_value_1234567890"
    redacted = redact_secret(raw)
    assert redacted != raw
    assert "12345678" not in redacted
    assert "****" in redacted


def test_secrets_scanner_detects_and_redacts_without_leaking_raw_value(tmp_path: Path):
    # Dynamically assembled synthetic tokens so static push-protection is never triggered
    fake_openai = "sk-" + "proj-" + "SyntheticTestKeyValue1234567890"
    fake_github = "ghp_" + "SyntheticTokenValue1234567890abcd"
    fake_generic = "demo_synthetic_secret_9876543210"

    sample = tmp_path / "config.py"
    sample.write_text(
        f'OPENAI_KEY = "{fake_openai}"\n'
        f'GH_TOKEN = "{fake_github}"\n'
        f'api_key = "{fake_generic}"\n'
        'SAFE_PLACEHOLDER = "your_api_key_here"\n',
        encoding="utf-8",
    )

    findings, status = run_secrets_scan(tmp_path)
    assert status.status == "completed"
    assert len(findings) == 3

    for f in findings:
        assert f.scanner == "secrets"
        assert f.category == "secrets_exposure"
        assert f.compliance is not None
        assert "ECC 2-8-3" in f.compliance.nca_ecc
        assert fake_openai not in f.code_snippet
        assert fake_github not in f.code_snippet
        assert fake_generic not in f.code_snippet
        assert "****" in f.code_snippet


def test_secrets_scanner_respects_excluded_directories(tmp_path: Path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "fixture.py").write_text(
        'api_key = "demo_excluded_secret_1234567890"\n', encoding="utf-8"
    )

    findings, _ = run_secrets_scan(tmp_path)
    assert findings == []
