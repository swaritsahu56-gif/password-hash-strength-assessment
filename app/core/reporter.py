"""Export batch password-hash audit reports to JSON, Markdown, and standalone HTML."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape

from app.models import BatchAuditResult


def render_json_report(audit: BatchAuditResult) -> str:
    """Serialize batch audit result to pretty-formatted JSON."""
    return audit.model_dump_json(indent=2)


def render_markdown_report(audit: BatchAuditResult) -> str:
    """Render an executive-ready Markdown cybersecurity assessment report."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# HashGuard Password-Hash Strength Assessment Report",
        "",
        f"- **Dataset:** {audit.dataset_name}",
        f"- **Generated:** {generated_at}",
        f"- **Posture Score:** {audit.posture_score}/100 (Grade **{audit.posture_grade}**)",
        f"- **Overall Risk Severity:** {audit.overall_severity.value.upper()}",
        f"- **OWASP Compliance Rate:** {audit.owasp_compliance_rate}% ({audit.owasp_compliant_count}/{audit.total_entries})",
        f"- **Memory-Hard KDF Coverage:** {audit.memory_hard_count}/{audit.total_entries}",
        "",
        "## Executive Summary",
        "",
        audit.executive_summary,
        "",
        "## Algorithm Distribution",
        "",
        "| Algorithm | Count |",
        "| --- | ---: |",
    ]
    for algo, count in audit.algorithm_distribution.items():
        lines.append(f"| {algo} | {count} |")

    lines.extend(["", "## Cross-Entry Security Findings", ""])
    if audit.cross_entry_findings:
        for finding in audit.cross_entry_findings:
            cwe_tag = f" ({finding.cwe})" if finding.cwe else ""
            lines.extend(
                [
                    f"### [{finding.severity.value.upper()}] {finding.title}{cwe_tag}",
                    f"- **Affected Entries:** {finding.affected_count}",
                    f"- **Detail:** {finding.detail}",
                    f"- **Recommendation:** {finding.recommendation}",
                    "",
                ]
            )
    else:
        lines.append("No cross-entry salt reuse or duplicate hash collisions detected.\n")

    lines.extend(
        [
            "## Entry-Level Audit Matrix",
            "",
            "| Identifier | Algorithm | Salted | Score | Severity | Compliance | Primary Action |",
            "| --- | --- | --- | ---: | --- | --- | --- |",
        ]
    )
    for entry in audit.entries:
        ident = (entry.label or "-").replace("|", "\\|")
        salted = "Yes" if entry.parsed.is_salted else "No"
        action = entry.remediation_steps[0].replace("|", "\\|") if entry.remediation_steps else "-"
        lines.append(
            f"| {ident} | {entry.parsed.algorithm_name} | {salted} | "
            f"{entry.strength_score}/100 ({entry.grade}) | {entry.severity.value.upper()} | "
            f"{entry.compliance_status.value} | {action} |"
        )

    return "\n".join(lines) + "\n"


def render_html_report(audit: BatchAuditResult) -> str:
    """Render a self-contained printable HTML cybersecurity audit report."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    algo_rows = "".join(
        f"<tr><td>{escape(algo)}</td><td>{count}</td></tr>"
        for algo, count in audit.algorithm_distribution.items()
    )

    findings_html = ""
    if audit.cross_entry_findings:
        cards = []
        for f in audit.cross_entry_findings:
            cwe = f"<span class='tag'>{escape(f.cwe)}</span>" if f.cwe else ""
            cards.append(
                f"<div class='card sev-{escape(f.severity.value)}'>"
                f"<div class='card-head'><strong>{escape(f.title)}</strong> {cwe}"
                f"<span class='badge'>{escape(f.severity.value.upper())}</span></div>"
                f"<p>{escape(f.detail)}</p>"
                f"<p class='rec'><strong>Remediation:</strong> {escape(f.recommendation)}</p>"
                f"</div>"
            )
        findings_html = "".join(cards)
    else:
        findings_html = "<p class='muted'>No cross-entry salt reuse or duplicate hash collisions detected.</p>"

    entry_rows = []
    for e in audit.entries:
        rec = e.remediation_steps[0] if e.remediation_steps else "-"
        gpu_8m = e.crack_estimates[1].scenario_8_mixed_display if len(e.crack_estimates) > 1 else "-"
        entry_rows.append(
            f"<tr>"
            f"<td>{escape(e.label or '-')}</td>"
            f"<td>{escape(e.parsed.algorithm_name)}</td>"
            f"<td>{'Yes' if e.parsed.is_salted else 'No'}</td>"
            f"<td>{e.strength_score}/100 ({escape(e.grade)})</td>"
            f"<td><span class='badge sev-badge-{escape(e.severity.value)}'>{escape(e.severity.value.upper())}</span></td>"
            f"<td>{escape(gpu_8m)}</td>"
            f"<td>{escape(rec)}</td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>HashGuard Audit Report - {escape(audit.dataset_name)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 1080px; margin: 0 auto; background: #fff; padding: 32px; border-radius: 12px; box-shadow: 0 2px 12px rgba(15, 23, 42, 0.08); }}
    h1 {{ margin: 0 0 6px; font-size: 24px; color: #0f172a; }}
    h2 {{ margin: 28px 0 12px; font-size: 18px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
    .meta {{ color: #475569; font-size: 14px; margin-bottom: 20px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
    .kpi {{ background: #f1f5f9; padding: 14px; border-radius: 8px; }}
    .kpi-label {{ font-size: 12px; color: #475569; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-value {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
    .summary {{ background: #eff6ff; border-left: 4px solid #2563eb; padding: 12px 16px; border-radius: 4px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
    th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; font-weight: 600; }}
    .card {{ border: 1px solid #e2e8f0; border-left-width: 4px; border-radius: 8px; padding: 12px 14px; margin-bottom: 10px; }}
    .sev-critical {{ border-left-color: #dc2626; background: #fef2f2; }}
    .sev-high {{ border-left-color: #ea580c; background: #fff7ed; }}
    .sev-medium {{ border-left-color: #d97706; background: #fffbeb; }}
    .card-head {{ display: flex; gap: 8px; align-items: center; margin-bottom: 6px; }}
    .badge {{ font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 999px; background: #e2e8f0; color: #0f172a; }}
    .sev-badge-critical {{ background: #fee2e2; color: #991b1b; }}
    .sev-badge-high {{ background: #ffedd5; color: #9a3412; }}
    .sev-badge-medium {{ background: #fef3c7; color: #92400e; }}
    .sev-badge-low {{ background: #e0f2fe; color: #075985; }}
    .sev-badge-pass {{ background: #dcfce7; color: #166534; }}
    .tag {{ font-size: 11px; font-family: monospace; background: #e2e8f0; padding: 2px 6px; border-radius: 4px; }}
    .rec {{ margin: 6px 0 0; font-size: 13px; }}
    .muted {{ color: #64748b; }}
    @media print {{ body {{ background: #fff; padding: 0; }} .container {{ box-shadow: none; }} }}
  </style>
</head>
<body>
  <div class="container">
    <h1>HashGuard Password-Hash Strength Assessment Report</h1>
    <div class="meta">Dataset: <strong>{escape(audit.dataset_name)}</strong> &middot; Generated: {escape(generated_at)} &middot; Standard: OWASP Password Storage Cheat Sheet &amp; NIST SP 800-63B</div>
    <div class="summary">{escape(audit.executive_summary)}</div>
    <div class="kpis">
      <div class="kpi"><div class="kpi-label">Posture Score</div><div class="kpi-value">{audit.posture_score}/100 ({escape(audit.posture_grade)})</div></div>
      <div class="kpi"><div class="kpi-label">OWASP Compliance</div><div class="kpi-value">{audit.owasp_compliance_rate}%</div></div>
      <div class="kpi"><div class="kpi-label">Memory-Hard KDFs</div><div class="kpi-value">{audit.memory_hard_count}/{audit.total_entries}</div></div>
      <div class="kpi"><div class="kpi-label">Duplicate Hashes / Salts</div><div class="kpi-value">{audit.duplicate_hash_groups} / {audit.duplicate_salt_groups}</div></div>
    </div>
    <h2>Cross-Entry Findings</h2>
    {findings_html}
    <h2>Algorithm Distribution</h2>
    <table><thead><tr><th>Algorithm</th><th>Entries</th></tr></thead><tbody>{algo_rows}</tbody></table>
    <h2>Credential Hash Audit Matrix</h2>
    <table>
      <thead><tr><th>Identifier</th><th>Algorithm</th><th>Salted</th><th>Score</th><th>Severity</th><th>RTX 4090 (8-char Mixed)</th><th>Primary Remediation</th></tr></thead>
      <tbody>{"".join(entry_rows)}</tbody>
    </table>
  </div>
</body>
</html>
"""
