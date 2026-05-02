"""Generate HTML audit report for firewall rule findings."""
from datetime import datetime

SEVERITY_COLOR = {"HIGH": "#d32f2f", "MEDIUM": "#f57c00", "LOW": "#388e3c"}


def generate_html_report(result: dict, output_path: str):
    findings  = result.get("findings", [])
    high      = [f for f in findings if f["severity"] == "HIGH"]
    medium    = [f for f in findings if f["severity"] == "MEDIUM"]
    low       = [f for f in findings if f["severity"] == "LOW"]

    rows = ""
    for f in sorted(findings, key=lambda x: ("HIGH", "MEDIUM", "LOW").index(x["severity"])):
        color = SEVERITY_COLOR[f["severity"]]
        rows += f"""
        <tr>
          <td><span style="color:{color};font-weight:bold">{f['severity']}</span></td>
          <td>{f['check']}</td>
          <td>{f['description']}</td>
          <td><code>{f.get('rule') or '—'}</code></td>
          <td><code>{f.get('remediation') or '—'}</code></td>
        </tr>"""

    if not rows:
        rows = '<tr><td colspan="5" style="color:#388e3c">No findings</td></tr>'

    html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Firewall Rule Audit — {result.get('file', '')}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 40px; color: #333; }}
    h1 {{ color: #b71c1c; }}
    .summary {{ background: #fafafa; padding: 16px; border-radius: 4px; margin-bottom: 24px; border-left: 4px solid #b71c1c; }}
    .summary span {{ margin-right: 24px; font-size: 1.1em; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 0.9em; }}
    th {{ background: #b71c1c; color: white; padding: 8px 12px; text-align: left; }}
    td {{ padding: 8px 12px; border-bottom: 1px solid #eee; vertical-align: top; }}
    tr:hover {{ background: #f9f9f9; }}
    code {{ background: #f5f5f5; padding: 2px 6px; border-radius: 3px; font-size: 0.82em; word-break: break-all; }}
  </style>
</head>
<body>
  <h1>Firewall Rule Audit Report</h1>
  <p>Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>

  <div class="summary">
    <span><strong>File:</strong> {result.get('file', '—')}</span>
    <span><strong>Platform:</strong> {result.get('platform', '—').upper()}</span>
    <span><strong>Rules parsed:</strong> {result.get('rule_count', 0)}</span>
    <span><strong>Total findings:</strong> {len(findings)}</span>
    <span style="color:#d32f2f"><strong>HIGH:</strong> {len(high)}</span>
    <span style="color:#f57c00"><strong>MEDIUM:</strong> {len(medium)}</span>
    <span style="color:#388e3c"><strong>LOW:</strong> {len(low)}</span>
  </div>

  <table>
    <thead>
      <tr><th>Severity</th><th>Check</th><th>Description</th><th>Rule</th><th>Remediation</th></tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
