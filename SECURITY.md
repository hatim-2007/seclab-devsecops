# Security Policy

## Scope & Defensive Design

**SecLab-DevSecOps** is strictly a **defensive** static security auditing and compliance-mapping tool. It does not generate exploit payloads, perform active network exploitation, or transmit source code or secrets to external services.

All detected secrets are redacted before being written to terminal output, Markdown reports, or HTML reports.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `SecLab-DevSecOps` (for example, an HTML report XSS issue, command injection in scanner wrappers, or secret redaction bypass):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories on `hatim-2007/seclab-devsecops`.
3. Include a clear description of the issue, affected file/function, and suggested defensive remediation.

We aim to acknowledge reports within 72 hours and release a fix promptly.
