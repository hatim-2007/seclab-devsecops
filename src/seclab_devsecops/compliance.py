"""Compliance mapping engine for OWASP Top 10, OWASP LLM/Agentic, and Saudi NCA ECC.

All remediation guidance is strictly defensive and focused on secure engineering fixes.
"""

from __future__ import annotations

from seclab_devsecops.models import ComplianceMapping

COMPLIANCE_CATALOG: dict[str, ComplianceMapping] = {
    "auth_bypass": ComplianceMapping(
        category="auth_bypass",
        owasp_top10="A01:2021 Broken Access Control / A07:2021 Identification and Authentication Failures",
        owasp_llm_agentic="LLM06:2025 Excessive Agency / ASI03 Identity & Privilege Abuse",
        nca_ecc="NCA ECC 2-2-3 (Identity and Access Management) & ECC 2-4-3 (Web Application Security)",
        cwe="CWE-306 / CWE-862",
        remediation=(
            "Enforce explicit authentication and authorization dependencies (e.g., FastAPI Depends() "
            "with verified OAuth2/JWT or API-key middleware) on every sensitive route and MCP tool handler. "
            "Apply least-privilege RBAC and reject unauthenticated requests by default."
        ),
    ),
    "ssrf": ComplianceMapping(
        category="ssrf",
        owasp_top10="A10:2021 Server-Side Request Forgery (SSRF)",
        owasp_llm_agentic="LLM06:2025 Excessive Agency / ASI02 Tool Misuse",
        nca_ecc="NCA ECC 2-4-3 (Web Application Security) & ECC 2-5-3 (Network Security Management)",
        cwe="CWE-918",
        remediation=(
            "Validate and allowlist outbound URL schemes (https only) and hostnames before making HTTP "
            "requests. Resolve DNS and block loopback, link-local (169.254.0.0/16), and RFC 1918 private "
            "IP ranges, and disable automatic redirects or re-validate redirect targets."
        ),
    ),
    "path_traversal": ComplianceMapping(
        category="path_traversal",
        owasp_top10="A01:2021 Broken Access Control",
        owasp_llm_agentic="LLM06:2025 Excessive Agency / LLM08:2025 Vector & RAG Data Access",
        nca_ecc="NCA ECC 2-4-3 (Web Application Security) & ECC 2-15-3 (Secure Software Development)",
        cwe="CWE-22",
        remediation=(
            "Canonicalize file paths using pathlib.Path.resolve() and verify that the resolved path "
            "remains strictly within an intended base directory using Path.is_relative_to(base_dir). "
            "Reject absolute paths, symbolic links escaping the root, and unvalidated user-supplied filenames."
        ),
    ),
    "insecure_server_config": ComplianceMapping(
        category="insecure_server_config",
        owasp_top10="A05:2021 Security Misconfiguration",
        owasp_llm_agentic="ASI05 Insecure Agent & MCP Runtime Configuration",
        nca_ecc="NCA ECC 2-5-3 (Network Security Management) & ECC 2-11-3 (Secure Configuration)",
        cwe="CWE-16 / CWE-942",
        remediation=(
            "Bind local-only services and MCP servers to 127.0.0.1 unless behind a hardened reverse proxy "
            "with TLS and authentication. Disable debug/reload flags in production, and restrict CORS "
            "allow_origins to explicit trusted domains (never combine wildcard '*' with allow_credentials=True)."
        ),
    ),
    "deserialization_rce": ComplianceMapping(
        category="deserialization_rce",
        owasp_top10="A08:2021 Software and Data Integrity Failures / A03:2021 Injection",
        owasp_llm_agentic="LLM05:2025 Improper Output Handling / ASI05 Unexpected Code Execution",
        nca_ecc="NCA ECC 2-4-3 (Web Application Security) & ECC 2-15-3 (Secure Software Development)",
        cwe="CWE-502 / CWE-78 / CWE-94",
        remediation=(
            "Replace unsafe deserializers (pickle, yaml.load without SafeLoader) with safe data formats "
            "such as JSON or yaml.safe_load(). Avoid eval(), exec(), and shell=True in subprocess calls; "
            "pass explicit argument lists and validate all inputs strictly."
        ),
    ),
    "sql_injection": ComplianceMapping(
        category="sql_injection",
        owasp_top10="A03:2021 Injection",
        owasp_llm_agentic="LLM05:2025 Improper Output Handling",
        nca_ecc="NCA ECC 2-4-3 (Web Application Security) & ECC 2-15-3 (Secure Software Development)",
        cwe="CWE-89",
        remediation=(
            "Use parameterized queries or ORM query builders for all database operations. "
            "Never interpolate user input or LLM-generated text directly into SQL strings via f-strings, "
            "format(), or string concatenation."
        ),
    ),
    "rag_prompt_injection": ComplianceMapping(
        category="rag_prompt_injection",
        owasp_top10="A03:2021 Injection",
        owasp_llm_agentic="LLM01:2025 Prompt Injection / LLM08:2025 Vector and Embedding Weaknesses",
        nca_ecc="NCA ECC 2-4-3 (Web Application Security) & ECC 2-15-3 (Secure Software Development)",
        cwe="CWE-74",
        remediation=(
            "Separate system instructions from untrusted retrieved RAG documents using structured message "
            "roles, strict content delimiters, and document provenance filtering. Never pass raw retrieved "
            "text directly into code execution, shell commands, or privileged MCP tool invocations."
        ),
    ),
    "secrets_exposure": ComplianceMapping(
        category="secrets_exposure",
        owasp_top10="A02:2021 Cryptographic Failures / A07:2021 Identification and Authentication Failures",
        owasp_llm_agentic="LLM02:2025 Sensitive Information Disclosure",
        nca_ecc="NCA ECC 2-8-3 (Cryptography & Key Management) & ECC 2-2-3 (IAM Credential Protection)",
        cwe="CWE-798",
        remediation=(
            "Remove hardcoded credentials immediately, rotate any exposed keys/tokens, and load secrets "
            "at runtime from environment variables or a dedicated secrets manager (e.g., Vault, AWS Secrets "
            "Manager, GitHub Actions Secrets). Add secret-scanning pre-commit hooks."
        ),
    ),
    "vulnerable_dependency": ComplianceMapping(
        category="vulnerable_dependency",
        owasp_top10="A06:2021 Vulnerable and Outdated Components",
        owasp_llm_agentic="LLM03:2025 Supply Chain Vulnerabilities",
        nca_ecc="NCA ECC 2-10-3 (Vulnerability Management) & ECC 2-15-3 (Secure Software Development)",
        cwe="CWE-1104",
        remediation=(
            "Upgrade the affected package to a patched version listed in the advisory, regenerate locked "
            "dependency manifests, and enable automated SCA checks in CI/CD."
        ),
    ),
    "weak_crypto": ComplianceMapping(
        category="weak_crypto",
        owasp_top10="A02:2021 Cryptographic Failures",
        owasp_llm_agentic="LLM02:2025 Sensitive Information Disclosure",
        nca_ecc="NCA ECC 2-8-3 (Cryptography)",
        cwe="CWE-327 / CWE-328",
        remediation=(
            "Use modern, vetted cryptographic primitives (SHA-256/SHA-3 for hashing, Argon2id/bcrypt for "
            "passwords, AES-256-GCM for symmetric encryption, and secrets module for tokens). Disable "
            "insecure TLS verification bypasses (verify=False)."
        ),
    ),
    "general": ComplianceMapping(
        category="general",
        owasp_top10="A05:2021 Security Misconfiguration",
        owasp_llm_agentic="LLM06:2025 Excessive Agency",
        nca_ecc="NCA ECC 2-15-3 (Secure Software Development)",
        cwe="CWE-693",
        remediation=(
            "Review the flagged code path, apply input validation and least-privilege controls, and add "
            "automated regression tests to prevent reintroduction."
        ),
    ),
}


BANDIT_CATEGORY_MAP: dict[str, str] = {
    "B102": "deserialization_rce",  # exec_used
    "B104": "insecure_server_config",  # hardcoded_bind_all_interfaces
    "B105": "secrets_exposure",  # hardcoded_password_string
    "B106": "secrets_exposure",  # hardcoded_password_funcarg
    "B107": "secrets_exposure",  # hardcoded_password_default
    "B108": "path_traversal",  # hardcoded_tmp_directory
    "B201": "insecure_server_config",  # flask_debug_true
    "B301": "deserialization_rce",  # pickle
    "B302": "deserialization_rce",  # marshal
    "B303": "weak_crypto",  # md5/sha1
    "B307": "deserialization_rce",  # eval
    "B310": "ssrf",  # urllib_urlopen
    "B311": "weak_crypto",  # random
    "B324": "weak_crypto",  # hashlib insecure hash
    "B501": "weak_crypto",  # request_with_no_cert_validation
    "B506": "deserialization_rce",  # yaml_load
    "B602": "deserialization_rce",  # subprocess_popen_with_shell_equals_true
    "B603": "deserialization_rce",  # subprocess_without_shell_equals_true
    "B605": "deserialization_rce",  # start_process_with_a_shell
    "B608": "sql_injection",  # hardcoded_sql_expressions
}


def resolve_category(rule_id: str, hint: str | None = None) -> str:
    """Resolve a normalized compliance category from a rule ID or category hint."""
    if hint and hint in COMPLIANCE_CATALOG:
        return hint

    rid = rule_id.upper()
    if rid in BANDIT_CATEGORY_MAP:
        return BANDIT_CATEGORY_MAP[rid]

    lowered = rule_id.lower()
    if any(k in lowered for k in ("auth", "unauthenticated", "rbac", "mcp-no-auth", "missing-auth")):
        return "auth_bypass"
    if any(k in lowered for k in ("ssrf", "url-fetch", "unvalidated-url")):
        return "ssrf"
    if any(k in lowered for k in ("path-traversal", "traversal", "file-read", "arbitrary-file")):
        return "path_traversal"
    if any(k in lowered for k in ("cors", "bind-all", "0-0-0-0", "debug", "insecure-server", "mcp-host")):
        return "insecure_server_config"
    if any(k in lowered for k in ("pickle", "yaml-load", "deserial", "eval", "exec", "shell-true", "rce", "subprocess")):
        return "deserialization_rce"
    if any(k in lowered for k in ("sql", "sqli")):
        return "sql_injection"
    if any(k in lowered for k in ("rag", "prompt", "llm", "context-inject")):
        return "rag_prompt_injection"
    if any(k in lowered for k in ("secret", "token", "key", "password", "credential")):
        return "secrets_exposure"
    if any(k in lowered for k in ("cve", "ghsa", "pysec", "pip-audit", "dependency")):
        return "vulnerable_dependency"
    if any(k in lowered for k in ("crypto", "md5", "sha1", "tls", "verify-false", "ssl")):
        return "weak_crypto"

    return "general"


def get_compliance(rule_id: str, category_hint: str | None = None) -> ComplianceMapping:
    """Return the ComplianceMapping for a rule or category."""
    category = resolve_category(rule_id, category_hint)
    return COMPLIANCE_CATALOG.get(category, COMPLIANCE_CATALOG["general"])
