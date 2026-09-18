# auditor/reporters/html_reporter.py
from jinja2 import Template
from ..engine import AuditResult
from typing import List

TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
  <title>GCP Security Audit Report</title>
  <style>
    body { font-family: sans-serif; margin: 2rem; color: #1a1a1a; }
    h1 { font-size: 1.5rem; }
    .summary { display: flex; gap: 2rem; margin: 1.5rem 0; }
    .card { padding: 1rem 1.5rem; border-radius: 8px; background: #f5f5f5; }
    .CRITICAL { color: #b91c1c; font-weight: 600; }
    .HIGH     { color: #c2410c; font-weight: 600; }
    .MEDIUM   { color: #b45309; }
    .LOW      { color: #15803d; }
    .PASS     { color: #15803d; }
    .FAIL     { color: #b91c1c; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th { background: #f0f0f0; padding: 8px 12px; text-align: left; border-bottom: 2px solid #ddd; }
    td { padding: 8px 12px; border-bottom: 1px solid #eee; vertical-align: top; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.78rem;
             background: #e5e7eb; color: #374151; margin: 1px; }
  </style>
</head>
<body>
  <h1>GCP Security Compliance Report — {{ project_id }}</h1>
  <p>Generated: {{ generated_at }} &nbsp;|&nbsp; Total controls: {{ results|length }}</p>

  <div class="summary">
    <div class="card"><strong>{{ pass_count }}</strong><br>Passed</div>
    <div class="card"><strong class="FAIL">{{ fail_count }}</strong><br>Failed</div>
    <div class="card"><strong class="CRITICAL">{{ critical_count }}</strong><br>Critical</div>
    <div class="card"><strong class="HIGH">{{ high_count }}</strong><br>High</div>
  </div>

  <table>
    <thead>
      <tr>
        <th>Control</th><th>Title</th><th>Status</th><th>Severity</th>
        <th>CIS</th><th>NIST 800-53</th><th>SOC2</th><th>ISO 27001</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>
    {% for r in results %}
      <tr>
        <td>{{ r.control_id }}</td>
        <td>{{ r.title }}</td>
        <td class="{{ r.status }}">{{ r.status }}</td>
        <td class="{{ r.severity }}">{{ r.severity }}</td>
        <td><span class="badge">{{ r.frameworks.get('CIS', '—') }}</span></td>
        <td>{% for ctrl in r.frameworks.get('NIST', '—').split(',') %}
            <span class="badge">{{ ctrl.strip() }}</span>
            {% endfor %}</td>
        <td><span class="badge">{{ r.frameworks.get('SOC2', '—') }}</span></td>
        <td><span class="badge">{{ r.frameworks.get('ISO', '—') }}</span></td>
        <td>{{ r.details }}{% if r.remediation %}<br><em>Fix: {{ r.remediation }}</em>{% endif %}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
</body>
</html>
"""

def generate_html_report(results: List[AuditResult], project_id: str) -> str:
    from datetime import datetime
    fails = [r for r in results if r.status == "FAIL"]
    tmpl = Template(TEMPLATE)
    return tmpl.render(
        results=results,
        project_id=project_id,
        generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        pass_count=sum(1 for r in results if r.status == "PASS"),
        fail_count=len(fails),
        critical_count=sum(1 for r in fails if r.severity == "CRITICAL"),
        high_count=sum(1 for r in fails if r.severity == "HIGH"),
    )