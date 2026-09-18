"""Report renderers: console, JSON, Markdown, HTML.

Two report *modes* over the same scan data:

* ``compliance`` - framework coverage, pass/fail, evidence. For auditors.
* ``pentest``    - CVSS-ranked findings, exploitability, attack scenarios
  and chains. For the security team and for a red-team readout.
"""

from __future__ import annotations

import html
import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ..analysis.scoring import compliance_score, posture_grade, risk_score
from ..frameworks import SUPPORTED_FRAMEWORKS, coverage
from ..models import ScanResult, Severity, Status

_STATUS_STYLE = {
    Status.PASS: "green",
    Status.FAIL: "red",
    Status.WARN: "yellow",
    Status.SKIP: "dim",
    Status.ERROR: "magenta",
}

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SEVERITY_HEX = {
    Severity.CRITICAL: "#b3261e",
    Severity.HIGH: "#c1571b",
    Severity.MEDIUM: "#8a6300",
    Severity.LOW: "#2b6a8f",
    Severity.INFO: "#5f6368",
}


# ---------------------------------------------------------------------------
# Console
# ---------------------------------------------------------------------------


def render_console(
    scan: ScanResult, mode: str = "compliance", console: Console | None = None
) -> None:
    """Print a scan to the terminal in the requested mode."""
    console = console or Console()
    summary = scan.summary()
    risk = risk_score(scan.results, scan.chains)

    console.print(
        Panel(
            f"[bold]Tenant[/bold] {scan.tenant}    "
            f"[bold]Cloud[/bold] {scan.cloud}    "
            f"[bold]Auth[/bold] {scan.auth_mode}\n"
            f"[bold]Controls[/bold] {summary['total_controls']}    "
            f"[bold]Compliance[/bold] {summary['compliance_score']}%    "
            f"[bold]Risk[/bold] {risk}/100 (grade {posture_grade(risk)})    "
            f"[bold]Chains[/bold] {summary['attack_chains']}\n"
            f"[dim]{scan.duration_seconds:.1f}s[/dim]",
            title="Zscaler Vulnerability & Compliance Audit",
            border_style="blue",
        )
    )

    table = Table(show_lines=False, header_style="bold")
    table.add_column("Control", no_wrap=True)
    table.add_column("Product", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    if mode == "pentest":
        table.add_column("CVSS", justify="right", no_wrap=True)
        table.add_column("Exploitability", no_wrap=True)
    else:
        table.add_column("Severity", no_wrap=True)
    table.add_column("Title")

    ordered = sorted(
        scan.results,
        key=lambda r: (0 if r.failed else 1, -r.severity.rank, r.control_id),
    )
    for result in ordered:
        status_cell = f"[{_STATUS_STYLE[result.status]}]{result.status.value}[/]"
        row = [result.control_id, result.product.value, status_cell]
        if mode == "pentest":
            row += [
                f"{result.cvss_score:.1f}" if result.cvss_score else "-",
                result.exploitability.value.replace("_", " ").title()
                if result.failed
                else "-",
            ]
        else:
            row.append(
                f"[{_SEVERITY_STYLE[result.severity]}]{result.severity.value}[/]"
            )
        row.append(result.title)
        table.add_row(*row)
    console.print(table)

    failures = scan.failures()
    if failures:
        console.print("\n[bold]Findings[/bold]")
        for result in failures:
            body = result.rationale
            if mode == "pentest" and result.attack_scenario:
                body += f"\n\n[bold]Attack path:[/bold] {result.attack_scenario}"
                if result.mitre_attack:
                    body += f"\n[dim]ATT&CK: {', '.join(result.mitre_attack)}[/dim]"
            else:
                mapped = ", ".join(
                    f"{m.framework.split()[0]} {m.control_id}" for m in result.frameworks
                )
                if mapped:
                    body += f"\n\n[dim]Maps to: {mapped}[/dim]"
            body += f"\n\n[bold]Fix:[/bold] {result.remediation}"
            if result.evidence:
                shown = result.evidence[:3]
                lines = "\n".join(
                    f"  - {e.resource_type} {e.resource_name or e.resource_id}: "
                    f"{json.dumps(e.observed, default=str)[:160]}"
                    for e in shown
                )
                more = len(result.evidence) - len(shown)
                body += f"\n\n[bold]Evidence:[/bold]\n{lines}"
                if more > 0:
                    body += f"\n  [dim]... and {more} more[/dim]"
            console.print(
                Panel(
                    body,
                    title=f"[{_SEVERITY_STYLE[result.severity]}]{result.severity.value}[/] "
                    f"{result.control_id} - {result.title}"
                    + (f"  (CVSS {result.cvss_score:.1f})" if result.cvss_score else ""),
                    border_style=_SEVERITY_STYLE[result.severity].split()[-1],
                )
            )

    if scan.chains:
        console.print("\n[bold red]Attack chains[/bold red]")
        for chain in scan.chains:
            console.print(
                Panel(
                    f"{chain.narrative}\n\n"
                    f"[bold]Contributing controls:[/bold] {', '.join(chain.control_ids)}\n"
                    f"[dim]ATT&CK: {', '.join(chain.mitre_attack)}[/dim]",
                    title=f"[bold red]{chain.chain_id}[/] {chain.name} "
                    f"(CVSS {chain.cvss_score})",
                    border_style="red",
                )
            )

    errors = scan.by_status(Status.ERROR)
    if errors:
        console.print(
            f"\n[magenta]{len(errors)} control(s) could not be evaluated:[/magenta]"
        )
        for result in errors:
            console.print(f"  {result.control_id}: {result.error}")


def render_framework_coverage(scan: ScanResult, framework: str, console=None) -> None:
    """Print one framework's control-objective coverage."""
    console = console or Console()
    rows = coverage(scan.results, framework)
    if not rows:
        console.print(f"[yellow]No controls map to {framework}.[/yellow]")
        return
    table = Table(title=f"{framework} coverage", header_style="bold")
    table.add_column("Objective", no_wrap=True)
    table.add_column("Title")
    table.add_column("Pass", justify="right")
    table.add_column("Fail", justify="right")
    table.add_column("Controls")
    for control_id, data in rows.items():
        style = "red" if data["fail"] else "green"
        table.add_row(
            f"[{style}]{control_id}[/]",
            data["title"],
            str(data["pass"]),
            str(data["fail"]),
            ", ".join(data["controls"]),
        )
    console.print(table)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def render_json(scan: ScanResult, indent: int = 2) -> str:
    """Full machine-readable scan payload, suitable for a SIEM or a diff."""
    payload = scan.to_dict()
    payload["summary"]["risk_score"] = risk_score(scan.results, scan.chains)
    payload["summary"]["posture_grade"] = posture_grade(
        payload["summary"]["risk_score"]
    )
    payload["framework_coverage"] = {
        framework: coverage(scan.results, framework)
        for framework in SUPPORTED_FRAMEWORKS
    }
    return json.dumps(payload, indent=indent, default=str)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def render_markdown(scan: ScanResult, mode: str = "compliance") -> str:
    """A report that reads well in a PR, a ticket, or a Confluence page."""
    summary = scan.summary()
    risk = risk_score(scan.results, scan.chains)
    lines: list[str] = [
        "# Zscaler Vulnerability & Compliance Audit",
        "",
        f"**Tenant:** {scan.tenant} &nbsp;&nbsp; **Cloud:** {scan.cloud} "
        f"&nbsp;&nbsp; **Mode:** {scan.auth_mode}",
        f"**Scanned:** {scan.started_at:%Y-%m-%d %H:%M UTC} "
        f"({scan.duration_seconds:.1f}s)",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Controls evaluated | {summary['total_controls']} |",
        f"| Compliance score | {summary['compliance_score']}% |",
        f"| Risk score | {risk}/100 (grade {posture_grade(risk)}) |",
        f"| Critical failures | {summary['failures_by_severity']['CRITICAL']} |",
        f"| High failures | {summary['failures_by_severity']['HIGH']} |",
        f"| Attack chains | {summary['attack_chains']} |",
        "",
    ]

    if scan.chains:
        lines += ["## Attack chains", ""]
        for chain in scan.chains:
            lines += [
                f"### {chain.chain_id} - {chain.name}",
                "",
                f"**Severity:** {chain.severity.value} &nbsp;&nbsp; "
                f"**CVSS:** {chain.cvss_score}",
                "",
                chain.narrative,
                "",
                f"**Contributing controls:** {', '.join(chain.control_ids)}",
                f"**MITRE ATT&CK:** {', '.join(chain.mitre_attack)}",
                "",
            ]

    lines += ["## Findings", ""]
    failures = scan.failures()
    if not failures:
        lines += ["No failing controls.", ""]
    for result in failures:
        lines += [
            f"### {result.control_id} - {result.title}",
            "",
            f"**Product:** {result.product.value} &nbsp;&nbsp; "
            f"**Status:** {result.status.value} &nbsp;&nbsp; "
            f"**Severity:** {result.severity.value}"
            + (f" &nbsp;&nbsp; **CVSS:** {result.cvss_score:.1f}" if result.cvss_score else ""),
            "",
            result.rationale,
            "",
        ]
        if mode == "pentest" and result.attack_scenario:
            lines += [
                f"**Attack path.** {result.attack_scenario}",
                "",
                f"**Exploitability:** {result.exploitability.value} &nbsp;&nbsp; "
                f"**Vector:** `{result.cvss_vector}`",
                "",
            ]
            if result.mitre_attack:
                lines += [f"**ATT&CK:** {', '.join(result.mitre_attack)}", ""]
            if result.cve_references:
                lines += [f"**Related CVEs:** {', '.join(result.cve_references)}", ""]
        else:
            if result.frameworks:
                lines += ["**Framework mappings**", "", "| Framework | Objective |", "| --- | --- |"]
                for m in result.frameworks:
                    label = f"{m.control_id}" + (f" - {m.title}" if m.title else "")
                    lines.append(f"| {m.framework} | {label} |")
                lines.append("")
        lines += [f"**Remediation.** {result.remediation}", ""]
        if result.evidence:
            lines += ["<details><summary>Evidence</summary>", "", "```json"]
            lines.append(json.dumps([e.to_dict() for e in result.evidence], indent=2, default=str))
            lines += ["```", "", "</details>", ""]

    if mode != "pentest":
        lines += ["## Framework coverage", ""]
        for framework in SUPPORTED_FRAMEWORKS:
            rows = coverage(scan.results, framework)
            if not rows:
                continue
            lines += [f"### {framework}", "", "| Objective | Title | Pass | Fail |", "| --- | --- | --- | --- |"]
            for control_id, data in rows.items():
                lines.append(
                    f"| {control_id} | {data['title']} | {data['pass']} | {data['fail']} |"
                )
            lines.append("")

    passed = [r for r in scan.results if r.status is Status.PASS]
    if passed:
        lines += [
            "## Passing controls",
            "",
            "| Control | Product | Title |",
            "| --- | --- | --- |",
        ]
        lines += [
            f"| {r.control_id} | {r.product.value} | {r.title} |" for r in passed
        ]
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------


def _bar(label: str, value: float, color: str) -> str:
    pct = max(0.0, min(value, 100.0))
    return (
        f'<div class="bar-row"><span class="bar-label">{html.escape(label)}</span>'
        f'<span class="bar-track"><span class="bar-fill" style="width:{pct}%;'
        f'background:{color}"></span></span>'
        f'<span class="bar-value">{value:.1f}</span></div>'
    )


def render_html(scan: ScanResult, mode: str = "compliance") -> str:
    """Self-contained HTML report - no external assets, safe to email."""
    summary = scan.summary()
    risk = risk_score(scan.results, scan.chains)
    comp = compliance_score(scan.results)

    def esc(value) -> str:
        return html.escape(str(value))

    chain_html = ""
    if scan.chains:
        items = "".join(
            f'<article class="chain"><h3>{esc(c.chain_id)} &middot; {esc(c.name)}'
            f'<span class="pill crit">CVSS {c.cvss_score}</span></h3>'
            f"<p>{esc(c.narrative)}</p>"
            f'<p class="meta">Contributing controls: {esc(", ".join(c.control_ids))}'
            f'<br>ATT&amp;CK: {esc(", ".join(c.mitre_attack))}</p></article>'
            for c in scan.chains
        )
        chain_html = f"<section><h2>Attack chains</h2>{items}</section>"

    finding_rows = []
    for r in scan.failures():
        extra = (
            f'<p class="scenario"><strong>Attack path.</strong> {esc(r.attack_scenario)}</p>'
            if mode == "pentest" and r.attack_scenario
            else ""
        )
        mapped = ", ".join(f"{m.framework.split()[0]} {m.control_id}" for m in r.frameworks)
        finding_rows.append(
            f'<article class="finding" style="border-left-color:{_SEVERITY_HEX[r.severity]}">'
            f"<h3>{esc(r.control_id)} &middot; {esc(r.title)}"
            f'<span class="pill" style="background:{_SEVERITY_HEX[r.severity]}">'
            f"{esc(r.severity.value)}</span>"
            + (f'<span class="pill grey">CVSS {r.cvss_score:.1f}</span>' if r.cvss_score else "")
            + f"</h3><p>{esc(r.rationale)}</p>{extra}"
            f'<p class="fix"><strong>Remediation.</strong> {esc(r.remediation)}</p>'
            f'<p class="meta">{esc(r.product.value)} &middot; {esc(r.status.value)}'
            + (f" &middot; Maps to: {esc(mapped)}" if mapped else "")
            + "</p></article>"
        )

    control_rows = "".join(
        "<tr>"
        f"<td><code>{esc(r.control_id)}</code></td>"
        f"<td>{esc(r.product.value)}</td>"
        f'<td><span class="status {r.status.value.lower()}">{esc(r.status.value)}</span></td>'
        f"<td>{esc(r.severity.value)}</td>"
        f"<td>{f'{r.cvss_score:.1f}' if r.cvss_score else '&ndash;'}</td>"
        f"<td>{esc(r.title)}</td>"
        "</tr>"
        for r in sorted(scan.results, key=lambda x: (0 if x.failed else 1, x.control_id))
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Zscaler Audit &middot; {esc(scan.tenant)}</title>
<style>
:root {{ color-scheme: light dark; --bg:#fbfbfa; --fg:#1d1d1b; --muted:#5f6368;
  --card:#ffffff; --line:#e3e3e0; --accent:#2b6a8f; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#16171a; --fg:#ececec;
  --muted:#9aa0a6; --card:#1e2024; --line:#2e3136; }} }}
* {{ box-sizing:border-box }}
body {{ margin:0; background:var(--bg); color:var(--fg); padding:32px 16px;
  font:15px/1.6 ui-sans-serif,-apple-system,"Segoe UI",Roboto,sans-serif; }}
main {{ max-width:960px; margin:0 auto }}
h1 {{ font-size:1.6rem; margin:0 0 4px }}
h2 {{ font-size:1.15rem; margin:32px 0 12px; border-bottom:1px solid var(--line);
  padding-bottom:6px }}
h3 {{ font-size:1rem; margin:0 0 8px }}
.meta {{ color:var(--muted); font-size:.85rem }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:12px; margin:20px 0 }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:10px;
  padding:14px }}
.card .n {{ font-size:1.7rem; font-weight:600 }}
.card .l {{ color:var(--muted); font-size:.8rem; text-transform:uppercase;
  letter-spacing:.04em }}
.bar-row {{ display:flex; align-items:center; gap:10px; margin:6px 0 }}
.bar-label {{ width:140px; font-size:.85rem; color:var(--muted) }}
.bar-track {{ flex:1; height:9px; background:var(--line); border-radius:5px;
  overflow:hidden }}
.bar-fill {{ display:block; height:100% }}
.bar-value {{ width:46px; text-align:right; font-variant-numeric:tabular-nums;
  font-size:.85rem }}
article.finding, article.chain {{ background:var(--card); border:1px solid var(--line);
  border-left:4px solid var(--accent); border-radius:8px; padding:14px 16px;
  margin-bottom:12px }}
article.chain {{ border-left-color:#b3261e }}
.pill {{ float:right; font-size:.7rem; font-weight:600; color:#fff; padding:2px 8px;
  border-radius:20px; margin-left:6px }}
.pill.grey {{ background:var(--muted) }} .pill.crit {{ background:#b3261e }}
.fix {{ font-size:.9rem }}
.scenario {{ font-size:.9rem; background:rgba(179,38,30,.07); padding:8px 10px;
  border-radius:6px }}
table {{ width:100%; border-collapse:collapse; font-size:.88rem }}
th,td {{ text-align:left; padding:7px 10px; border-bottom:1px solid var(--line) }}
th {{ color:var(--muted); font-weight:600; font-size:.78rem; text-transform:uppercase;
  letter-spacing:.04em }}
code {{ font:.85em ui-monospace,SFMono-Regular,Menlo,monospace }}
.status {{ font-weight:600; font-size:.78rem }}
.status.pass {{ color:#1e7a43 }} .status.fail {{ color:#b3261e }}
.status.warn {{ color:#8a6300 }} .status.skip, .status.error {{ color:var(--muted) }}
footer {{ margin-top:36px; color:var(--muted); font-size:.8rem }}
</style></head><body><main>
<h1>Zscaler Vulnerability &amp; Compliance Audit</h1>
<p class="meta">{esc(scan.tenant)} &middot; cloud {esc(scan.cloud)} &middot;
 {esc(scan.auth_mode)} mode &middot; {scan.started_at:%Y-%m-%d %H:%M} UTC &middot;
 {mode} report</p>
<div class="cards">
  <div class="card"><div class="n">{summary['total_controls']}</div><div class="l">Controls</div></div>
  <div class="card"><div class="n">{comp:.0f}%</div><div class="l">Compliant</div></div>
  <div class="card"><div class="n">{risk:.0f}</div><div class="l">Risk / grade {posture_grade(risk)}</div></div>
  <div class="card"><div class="n">{summary['failures_by_severity']['CRITICAL']}</div><div class="l">Critical</div></div>
  <div class="card"><div class="n">{summary['attack_chains']}</div><div class="l">Attack chains</div></div>
</div>
<section><h2>Posture</h2>
{_bar("Compliance", comp, "#1e7a43")}
{_bar("Risk exposure", risk, "#b3261e")}
</section>
{chain_html}
<section><h2>Findings</h2>{''.join(finding_rows) or '<p>No failing controls.</p>'}</section>
<section><h2>All controls</h2>
<table><thead><tr><th>Control</th><th>Product</th><th>Status</th><th>Severity</th>
<th>CVSS</th><th>Title</th></tr></thead><tbody>{control_rows}</tbody></table>
</section>
<footer>Generated by zscaler-compliance-auditor &middot; read-only configuration
assessment &middot; findings reflect tenant configuration at scan time.</footer>
</main></body></html>"""


def render(scan: ScanResult, fmt: str, mode: str = "compliance") -> str:
    """Dispatch to a renderer that returns text."""
    renderers = {
        "json": lambda: render_json(scan),
        "markdown": lambda: render_markdown(scan, mode),
        "md": lambda: render_markdown(scan, mode),
        "html": lambda: render_html(scan, mode),
    }
    try:
        return renderers[fmt.lower()]()
    except KeyError:
        raise ValueError(
            f"unknown format {fmt!r}; expected one of: console, json, markdown, html"
        ) from None


def exit_code(scan: ScanResult, fail_on: Severity | None = Severity.HIGH) -> int:
    """CI-friendly exit code: non-zero if any failure meets ``fail_on``."""
    if fail_on is None:
        return 0
    for result in scan.results:
        if result.failed and result.severity.rank >= fail_on.rank:
            return 1
    return 0


__all__ = [
    "render",
    "render_console",
    "render_json",
    "render_markdown",
    "render_html",
    "render_framework_coverage",
    "exit_code",
]
