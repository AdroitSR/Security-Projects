"""
Report Generator — JSON + HTML output
Produces machine-readable JSON and a standalone HTML dashboard
mirroring the GCP/Azure auditor report format.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from engine import AuditSummary


# ── JSON Report ────────────────────────────────────────────────────────────────

def write_json_report(summary: AuditSummary, output_dir: str = "reports") -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(output_dir, f"k8s_audit_{timestamp}.json")
    with open(filename, "w") as f:
        json.dump(summary.to_dict(), f, indent=2, default=str)
    return filename


# ── HTML Report ────────────────────────────────────────────────────────────────

SEVERITY_COLOR = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
    "INFO": "#6b7280",
}

STATUS_BADGE = {
    "PASS": ("✅", "#16a34a"),
    "FAIL": ("❌", "#dc2626"),
    "WARN": ("⚠️", "#d97706"),
    "ERROR": ("🔥", "#9333ea"),
    "NOT_APPLICABLE": ("➖", "#6b7280"),
}


def write_html_report(summary: AuditSummary, output_dir: str = "reports") -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(output_dir, f"k8s_audit_{timestamp}.html")

    score_color = "#16a34a" if summary.compliance_score >= 80 else \
        "#d97706" if summary.compliance_score >= 60 else "#dc2626"

    # Group findings by severity
    by_severity: dict = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    for f in summary.findings:
        if f.status == "FAIL":
            by_severity.setdefault(f.severity, []).append(f)

    findings_rows = ""
    for f in sorted(summary.findings, key=lambda x: (
            ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x.severity)
            if x.severity in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] else 99
    )):
        badge_icon, badge_color = STATUS_BADGE.get(f.status, ("?", "#666"))
        sev_color = SEVERITY_COLOR.get(f.severity, "#666")
        evidence_str = json.dumps(f.evidence, indent=2) if f.evidence else ""
        findings_rows += f"""
        <tr>
          <td><code style="font-size:11px">{f.control_id}</code></td>
          <td>{f.title}</td>
          <td><span style="color:{sev_color};font-weight:bold">{f.severity}</span></td>
          <td><span style="color:{badge_color}">{badge_icon} {f.status}</span></td>
          <td>{f.resource_type}</td>
          <td><code>{f.resource_name}</code></td>
          <td>{f.namespace}</td>
          <td style="max-width:300px;font-size:12px">{f.remediation[:120]}{'...' if len(f.remediation)>120 else ''}</td>
        </tr>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>K8s Security Audit Report — {summary.start_time[:10]}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: #0f172a; color: #e2e8f0; padding: 24px; }}
  h1 {{ font-size: 28px; color: #f1f5f9; margin-bottom: 4px; }}
  .subtitle {{ color: #64748b; font-size: 14px; margin-bottom: 32px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
           gap: 16px; margin-bottom: 32px; }}
  .card {{ background: #1e293b; border-radius: 12px; padding: 20px;
           border: 1px solid #334155; }}
  .card .label {{ font-size: 12px; color: #64748b; text-transform: uppercase;
                  letter-spacing: 0.05em; margin-bottom: 8px; }}
  .card .value {{ font-size: 32px; font-weight: 700; }}
  .score {{ color: {score_color}; }}
  .critical {{ color: #dc2626; }}
  .high {{ color: #ea580c; }}
  .pass {{ color: #16a34a; }}
  .fail {{ color: #dc2626; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b;
           border-radius: 12px; overflow: hidden; }}
  th {{ background: #334155; color: #94a3b8; font-size: 12px; font-weight: 600;
        text-align: left; padding: 12px 16px; text-transform: uppercase;
        letter-spacing: 0.05em; }}
  td {{ padding: 12px 16px; border-bottom: 1px solid #1e293b; font-size: 13px;
        vertical-align: top; background: #1e293b; }}
  tr:hover td {{ background: #243045; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px;
          font-family: 'JetBrains Mono', monospace; font-size: 11px; color: #7dd3fc; }}
  .section-title {{ font-size: 18px; font-weight: 600; color: #f1f5f9;
                    margin: 32px 0 16px; }}
  .progress-bar {{ background: #334155; border-radius: 9999px; height: 12px;
                   margin: 16px 0 32px; overflow: hidden; }}
  .progress-fill {{ height: 100%; border-radius: 9999px;
                    background: linear-gradient(90deg, {score_color}, {score_color}cc);
                    width: {summary.compliance_score:.1f}%; transition: width 1s; }}
</style>
</head>
<body>
  <h1>🔐 Kubernetes Security Audit Report</h1>
  <div class="subtitle">
    Framework: {summary.framework} &nbsp;|&nbsp;
    Cluster scan: {summary.start_time[:19]} UTC &nbsp;|&nbsp;
    Duration: {summary.duration_seconds:.1f}s
  </div>

  <div class="grid">
    <div class="card">
      <div class="label">Compliance Score</div>
      <div class="value score">{summary.compliance_score:.1f}%</div>
    </div>
    <div class="card">
      <div class="label">Total Checks</div>
      <div class="value">{summary.total_checks}</div>
    </div>
    <div class="card">
      <div class="label">Passed</div>
      <div class="value pass">{summary.passed}</div>
    </div>
    <div class="card">
      <div class="label">Failed</div>
      <div class="value fail">{summary.failed}</div>
    </div>
    <div class="card">
      <div class="label">Critical</div>
      <div class="value critical">{summary.critical_findings}</div>
    </div>
    <div class="card">
      <div class="label">High</div>
      <div class="value high">{summary.high_findings}</div>
    </div>
    <div class="card">
      <div class="label">Warnings</div>
      <div class="value" style="color:#d97706">{summary.warnings}</div>
    </div>
  </div>

  <div class="progress-bar">
    <div class="progress-fill"></div>
  </div>

  <div class="section-title">All Findings</div>
  <table>
    <thead>
      <tr>
        <th>Control ID</th>
        <th>Title</th>
        <th>Severity</th>
        <th>Status</th>
        <th>Resource Type</th>
        <th>Resource</th>
        <th>Namespace</th>
        <th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      {findings_rows}
    </tbody>
  </table>

  <div style="margin-top:32px; color:#334155; font-size:12px">
    Generated by K8s Security Auditor — {datetime.utcnow().isoformat()} UTC
  </div>
</body>
</html>"""

    with open(filename, "w") as f:
        f.write(html)
    return filename