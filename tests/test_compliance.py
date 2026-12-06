"""Tests for OWASP Top 10, OWASP LLM/Agentic, and Saudi NCA ECC compliance mapping."""

from seclab_devsecops.compliance import COMPLIANCE_CATALOG, get_compliance, resolve_category


def test_all_categories_have_owasp_and_nca_ecc():
    for key, mapping in COMPLIANCE_CATALOG.items():
        assert mapping.category == key
        assert mapping.owasp_top10
        assert mapping.owasp_llm_agentic
        assert "NCA ECC" in mapping.nca_ecc
        assert mapping.cwe.startswith("CWE-")
        assert len(mapping.remediation) > 30


def test_rule_id_resolution_for_ai_mcp_and_bandit():
    assert resolve_category("seclab.fastapi.missing-auth-sensitive-route") == "auth_bypass"
    assert resolve_category("seclab.ai.ssrf-unvalidated-url-fetch") == "ssrf"
    assert resolve_category("seclab.rag.path-traversal-document-loader") == "path_traversal"
    assert resolve_category("B301") == "deserialization_rce"
    assert resolve_category("B104") == "insecure_server_config"
    assert resolve_category("PYSEC-2024-001") == "vulnerable_dependency"


def test_get_compliance_returns_defensive_mapping():
    comp = get_compliance("seclab.ai.ssrf-unvalidated-url-fetch")
    assert "A10:2021" in comp.owasp_top10
    assert "ECC 2-4-3" in comp.nca_ecc
    assert "allowlist" in comp.remediation.lower()
