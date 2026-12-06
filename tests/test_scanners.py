"""Tests for SAST/SCA scanner parsers, YAML rules, and directory exclusions."""

import json
from pathlib import Path

from seclab_devsecops.scanners.bandit_scanner import parse_bandit_json
from seclab_devsecops.scanners.base import DEFAULT_EXCLUDES, is_excluded
from seclab_devsecops.scanners.pip_audit_scanner import parse_pip_audit_json
from seclab_devsecops.scanners.semgrep_scanner import (
    default_rules_dir,
    load_yaml_rules,
    parse_semgrep_json,
)


def test_default_excludes_cover_tests_dist_build_vendor(tmp_path: Path):
    for folder in ("tests", "dist", "build", "_vendor"):
        assert folder in DEFAULT_EXCLUDES
        candidate = tmp_path / folder / "sample.py"
        assert is_excluded(candidate, tmp_path)


def test_bundled_yaml_rules_are_valid_and_complete():
    rules = load_yaml_rules(default_rules_dir())
    assert len(rules) >= 8
    rule_ids = {r["id"] for r in rules}
    assert "seclab.fastapi.missing-auth-sensitive-route" in rule_ids
    assert "seclab.ai.ssrf-unvalidated-url-fetch" in rule_ids
    assert "seclab.rag.path-traversal-document-loader" in rule_ids
    assert "seclab.fastapi.insecure-cors-wildcard-credentials" in rule_ids


def test_parse_bandit_json(tmp_path: Path):
    payload = {
        "results": [
            {
                "test_id": "B301",
                "test_name": "blacklist",
                "issue_severity": "MEDIUM",
                "issue_confidence": "HIGH",
                "filename": str(tmp_path / "app.py"),
                "line_number": 42,
                "issue_text": "Pickle library appears to be in use.",
                "code": "pickle.loads(data)",
            }
        ]
    }
    findings = parse_bandit_json(json.dumps(payload), tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "B301"
    assert findings[0].category == "deserialization_rce"
    assert findings[0].file_path == "app.py"


def test_parse_semgrep_json(tmp_path: Path):
    payload = {
        "results": [
            {
                "check_id": "seclab.ai.ssrf-unvalidated-url-fetch",
                "path": str(tmp_path / "rag.py"),
                "start": {"line": 15},
                "extra": {
                    "severity": "ERROR",
                    "message": "Potential SSRF.",
                    "lines": "requests.get(source_url)",
                    "metadata": {"category": "ssrf", "title": "Potential SSRF"},
                },
            }
        ]
    }
    findings = parse_semgrep_json(json.dumps(payload), tmp_path)
    assert len(findings) == 1
    assert findings[0].severity.value == "HIGH"
    assert findings[0].category == "ssrf"


def test_parse_pip_audit_json():
    payload = {
        "dependencies": [
            {
                "name": "example-pkg",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "GHSA-xxxx-yyyy-zzzz",
                        "description": "Sample vulnerability description.",
                        "fix_versions": ["1.0.1"],
                    }
                ],
            }
        ]
    }
    findings = parse_pip_audit_json(json.dumps(payload), "requirements.txt")
    assert len(findings) == 1
    assert findings[0].scanner == "pip-audit"
    assert findings[0].category == "vulnerable_dependency"
    assert "1.0.1" in findings[0].description
