"""Interactive standalone HTML report generator for SecLab-DevSecOps.

All dynamic content is strictly HTML-escaped to prevent XSS when viewing reports
generated from untrusted repositories.
"""

from __future__ import annotations

import html
from pathlib import Path

from seclab_devsecops.models import ScanReport


def _esc(value: object) -> str:
    return html.escape(str(value or ""), quote=True)


def render_html(report: ScanReport) -> str:
    """Render a ScanReport into a standalone interactive HTML dashboard."""
    counts = report.severity_counts
    scanners_present = sorted({f.scanner for f in report.findings})

    scanner_rows_html = []
    for st in report.scanner_statuses:
        badge_cls = f"status-{st.status}"
        scanner_rows_html.append(
            f"""
            <tr>
              <td><strong>{_esc(st.name)}</strong></td>
              <td><span class="pill {badge_cls}">{_esc(st.status.upper())}</span></td>
              <td>{_esc(st.findings_count)}</td>
              <td class="muted">{_esc(st.message)}</td>
            </tr>
            """
        )

    finding_rows_html = []
    for idx, f in enumerate(report.findings, start=1):
        sev_lower = f.severity.value.lower()
        loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
        comp = f.compliance
        owasp_t10 = comp.owasp_top10 if comp else "N/A"
        owasp_llm = comp.owasp_llm_agentic if comp else "N/A"
        nca = comp.nca_ecc if comp else "N/A"
        cwe = comp.cwe if comp else "N/A"
        remediation = comp.remediation if comp else "Review and harden affected code."
        snippet_block = (
            f'<pre class="snippet"><code>{_esc(f.code_snippet)}</code></pre>'
            if f.code_snippet
            else ""
        )
        search_blob = " ".join(
            [
                f.rule_id,
                f.title,
                f.scanner,
                f.file_path,
                f.category,
                owasp_t10,
                owasp_llm,
                nca,
                cwe,
            ]
        ).lower()

        finding_rows_html.append(
            f"""
            <tr class="finding-row" data-severity="{_esc(f.severity.value)}" data-scanner="{_esc(f.scanner)}" data-search="{_esc(search_blob)}">
              <td class="idx">{idx}</td>
              <td><span class="sev-badge sev-{sev_lower}">{_esc(f.severity.value)}</span></td>
              <td>
                <div class="finding-title">{_esc(f.title)}</div>
                <div class="finding-meta">
                  <span class="tag">{_esc(f.scanner)}</span>
                  <span class="tag mono">{_esc(f.rule_id)}</span>
                  <span class="tag mono">{_esc(cwe)}</span>
                </div>
                <div class="finding-desc">{_esc(f.description)}</div>
                {snippet_block}
              </td>
              <td class="mono loc">{_esc(loc)}</td>
              <td class="compliance-cell">
                <div><strong>OWASP Top 10:</strong> {_esc(owasp_t10)}</div>
                <div><strong>OWASP LLM/Agentic:</strong> {_esc(owasp_llm)}</div>
                <div><strong>Saudi NCA ECC:</strong> {_esc(nca)}</div>
              </td>
              <td class="remediation-cell">{_esc(remediation)}</td>
            </tr>
            """
        )

    scanner_options = "\n".join(
        f'<option value="{_esc(s)}">{_esc(s)}</option>' for s in scanners_present
    )

    findings_section = (
        f"""
        <div class="table-wrap">
          <table id="findings-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Severity</th>
                <th>Finding &amp; Evidence (Redacted)</th>
                <th>Location</th>
                <th>Compliance Mapping (OWASP + NCA ECC)</th>
                <th>Defensive Remediation</th>
              </tr>
            </thead>
            <tbody>
              {''.join(finding_rows_html)}
            </tbody>
          </table>
        </div>
        """
        if report.findings
        else '<div class="empty-state">No security findings detected across the enabled defensive scanners.</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SecLab-DevSecOps Report — {_esc(report.target_path)}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1f2937;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #3b82f6;
      --info: #64748b;
      --ok: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-width: 1440px;
      margin: 0 auto;
      padding: 28px 24px 64px;
    }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 20px;
      margin-bottom: 24px;
    }}
    h1 {{
      margin: 0 0 6px;
      font-size: 1.75rem;
      letter-spacing: -0.02em;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 0.92rem;
    }}
    .meta-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 10px;
    }}
    .pill {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      color: var(--text);
    }}
    .status-completed {{ border-color: var(--ok); color: #86efac; }}
    .status-fallback {{ border-color: var(--accent); color: #7dd3fc; }}
    .status-skipped {{ border-color: var(--info); color: #cbd5e1; }}
    .status-error {{ border-color: var(--critical); color: #fca5a5; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 14px;
      margin-bottom: 26px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      border-top: 3px solid var(--border);
    }}
    .kpi.critical {{ border-top-color: var(--critical); }}
    .kpi.high {{ border-top-color: var(--high); }}
    .kpi.medium {{ border-top-color: var(--medium); }}
    .kpi.low {{ border-top-color: var(--low); }}
    .kpi.info {{ border-top-color: var(--info); }}
    .kpi.total {{ border-top-color: var(--accent); }}
    .kpi-label {{
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }}
    .kpi-value {{
      font-size: 2rem;
      font-weight: 700;
      margin-top: 4px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
      margin-bottom: 24px;
    }}
    .card h2 {{
      margin: 0 0 14px;
      font-size: 1.1rem;
    }}
    .controls {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      margin-bottom: 16px;
    }}
    .controls input, .controls select {{
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.9rem;
    }}
    .controls input {{ flex: 1 1 260px; }}
    .sev-filters {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .filter-btn {{
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 6px 12px;
      font-size: 0.82rem;
      font-weight: 600;
      cursor: pointer;
    }}
    .filter-btn.active {{
      background: var(--accent);
      color: #0b1120;
      border-color: var(--accent);
    }}
    .table-wrap {{
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    th, td {{
      text-align: left;
      padding: 12px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      background: var(--surface-alt);
    }}
    .sev-badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 700;
      color: #fff;
    }}
    .sev-critical {{ background: var(--critical); }}
    .sev-high {{ background: var(--high); }}
    .sev-medium {{ background: #b45309; }}
    .sev-low {{ background: var(--low); }}
    .sev-info {{ background: var(--info); }}
    .finding-title {{ font-weight: 700; margin-bottom: 6px; }}
    .finding-meta {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }}
    .tag {{
      font-size: 0.75rem;
      padding: 2px 7px;
      border-radius: 5px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      color: #cbd5e1;
    }}
    .finding-desc {{ color: #cbd5e1; margin-bottom: 8px; }}
    .snippet {{
      margin: 6px 0 0;
      padding: 8px 10px;
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow-x: auto;
      font-size: 0.8rem;
      color: #e2e8f0;
    }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    .loc {{ white-space: nowrap; color: #7dd3fc; font-size: 0.82rem; }}
    .compliance-cell {{ min-width: 240px; font-size: 0.82rem; color: #cbd5e1; }}
    .compliance-cell div {{ margin-bottom: 4px; }}
    .remediation-cell {{ min-width: 240px; font-size: 0.83rem; color: #e2e8f0; }}
    .muted {{ color: var(--muted); }}
    .empty-state {{
      padding: 28px;
      text-align: center;
      color: #86efac;
      background: rgba(34, 197, 94, 0.08);
      border: 1px solid rgba(34, 197, 94, 0.3);
      border-radius: 10px;
      font-weight: 600;
    }}
    footer {{
      text-align: center;
      color: var(--muted);
      font-size: 0.82rem;
      margin-top: 28px;
    }}
    @media print {{
      body {{ background: #fff; color: #000; }}
      .controls {{ display: none; }}
      .card, .kpi {{ border-color: #ccc; background: #fff; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>SecLab-DevSecOps Security Report</h1>
        <div class="subtitle">Defensive SAST, AI/MCP/RAG Rules, SCA, Secrets Redaction &amp; OWASP / Saudi NCA ECC Compliance</div>
        <div class="meta-pills">
          <span class="pill mono">Target: {_esc(report.target_path)}</span>
          <span class="pill">Generated: {_esc(report.generated_at)}</span>
          <span class="pill">Version: v{_esc(report.tool_version)}</span>
        </div>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi total"><div class="kpi-label">Total Findings</div><div class="kpi-value">{len(report.findings)}</div></div>
      <div class="kpi critical"><div class="kpi-label">Critical</div><div class="kpi-value">{counts['CRITICAL']}</div></div>
      <div class="kpi high"><div class="kpi-label">High</div><div class="kpi-value">{counts['HIGH']}</div></div>
      <div class="kpi medium"><div class="kpi-label">Medium</div><div class="kpi-value">{counts['MEDIUM']}</div></div>
      <div class="kpi low"><div class="kpi-label">Low</div><div class="kpi-value">{counts['LOW']}</div></div>
      <div class="kpi info"><div class="kpi-label">Info</div><div class="kpi-value">{counts['INFO']}</div></div>
    </section>

    <section class="card">
      <h2>Scanner Execution Summary</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Scanner</th><th>Status</th><th>Findings</th><th>Details</th></tr>
          </thead>
          <tbody>
            {''.join(scanner_rows_html)}
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Findings &amp; Compliance Mapping (<span id="visible-count">{len(report.findings)}</span> / {len(report.findings)})</h2>
      <div class="controls">
        <input id="search-input" type="search" placeholder="Filter by rule, file, OWASP, NCA ECC, CWE..." />
        <select id="scanner-filter">
          <option value="ALL">All Scanners</option>
          {scanner_options}
        </select>
        <div class="sev-filters">
          <button class="filter-btn active" data-sev="ALL">All</button>
          <button class="filter-btn" data-sev="CRITICAL">Critical</button>
          <button class="filter-btn" data-sev="HIGH">High</button>
          <button class="filter-btn" data-sev="MEDIUM">Medium</button>
          <button class="filter-btn" data-sev="LOW">Low</button>
        </div>
      </div>
      {findings_section}
    </section>

    <footer>
      Generated by <strong>SecLab-DevSecOps</strong> — Strictly Defensive Security Auditing &amp; Compliance Mapping (OWASP Top 10 / LLM-Agentic &amp; Saudi NCA ECC).
    </footer>
  </div>

  <script>
    (function () {{
      const rows = Array.from(document.querySelectorAll('.finding-row'));
      const searchInput = document.getElementById('search-input');
      const scannerFilter = document.getElementById('scanner-filter');
      const sevButtons = Array.from(document.querySelectorAll('.filter-btn'));
      const visibleCount = document.getElementById('visible-count');
      let activeSev = 'ALL';

      function applyFilters() {{
        const q = (searchInput.value || '').trim().toLowerCase();
        const sc = scannerFilter.value;
        let shown = 0;
        rows.forEach((row) => {{
          const matchSev = activeSev === 'ALL' || row.dataset.severity === activeSev;
          const matchScanner = sc === 'ALL' || row.dataset.scanner === sc;
          const matchQuery = !q || (row.dataset.search || '').includes(q);
          const visible = matchSev && matchScanner && matchQuery;
          row.style.display = visible ? '' : 'none';
          if (visible) shown += 1;
        }});
        if (visibleCount) visibleCount.textContent = String(shown);
      }}

      sevButtons.forEach((btn) => {{
        btn.addEventListener('click', () => {{
          sevButtons.forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          activeSev = btn.dataset.sev;
          applyFilters();
        }});
      }});

      if (searchInput) searchInput.addEventListener('input', applyFilters);
      if (scannerFilter) scannerFilter.addEventListener('change', applyFilters);
    }})();
  </script>
</body>
</html>
"""


def write_html_report(report: ScanReport, output_path: Path) -> Path:
    """Write the interactive HTML report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html(report), encoding="utf-8")
    return output_path
