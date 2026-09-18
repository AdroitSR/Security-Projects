"""Typer CLI for the Zscaler Vulnerability & Compliance Auditor."""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .client import ZscalerClient
from .config import AuthMode, Settings
from .controls import all_controls, select
from .engine import scan as run_scan
from .frameworks import SUPPORTED_FRAMEWORKS
from .models import Severity
from .report.renderers import (
    exit_code,
    render,
    render_console,
    render_framework_coverage,
)

app = typer.Typer(
    add_completion=False,
    help="Read-only vulnerability and compliance auditing for Zscaler ZIA, ZPA "
    "and Client Connector tenants.",
)
console = Console()


def _severity(value: str | None) -> Severity | None:
    if not value:
        return None
    try:
        return Severity(value.upper())
    except ValueError:
        raise typer.BadParameter(
            f"{value!r} is not a severity; expected one of: "
            + ", ".join(s.value for s in Severity)
        ) from None


def _settings(auth_mode: str | None, env_file: Path | None) -> Settings:
    try:
        settings = Settings.from_env(env_file if env_file else ".env")
    except ValueError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from None
    if auth_mode:
        try:
            settings.auth_mode = AuthMode(auth_mode.lower())
        except ValueError:
            raise typer.BadParameter(
                f"{auth_mode!r} is not an auth mode; expected: "
                + ", ".join(m.value for m in AuthMode)
            ) from None
        try:
            settings.validate()
        except ValueError as exc:
            console.print(f"[red]Configuration error:[/red] {exc}")
            raise typer.Exit(code=2) from None
    return settings


@app.callback()
def main(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug logging."),
) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )


@app.command()
def version() -> None:
    """Print the auditor version."""
    console.print(f"zscaler-compliance-auditor {__version__}")


@app.command("list-controls")
def list_controls(
    product: str | None = typer.Option(None, "--product", "-p", help="ZIA|ZPA|ZCC"),
    min_severity: str | None = typer.Option(None, "--min-severity"),
) -> None:
    """Show the control catalogue without contacting a tenant."""
    controls = select(
        [product] if product else None, None, _severity(min_severity)
    )
    table = Table(title=f"Control catalogue ({len(controls)} controls)", header_style="bold")
    table.add_column("ID", no_wrap=True)
    table.add_column("Product", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("CVSS", justify="right", no_wrap=True)
    table.add_column("Title")
    for control in controls:
        from .cvss import base_score

        score = base_score(control.cvss_vector) if control.cvss_vector else 0.0
        table.add_row(
            control.control_id,
            control.product.value,
            control.severity.value,
            f"{score:.1f}" if score else "-",
            control.title,
        )
    console.print(table)


@app.command("list-frameworks")
def list_frameworks() -> None:
    """Show the compliance frameworks the catalogue maps to."""
    controls = all_controls()
    table = Table(title="Framework coverage", header_style="bold")
    table.add_column("Framework")
    table.add_column("Objectives", justify="right")
    table.add_column("Controls mapped", justify="right")
    for framework in SUPPORTED_FRAMEWORKS:
        objectives = {
            m.control_id for c in controls for m in c.frameworks if m.framework == framework
        }
        mapped = sum(
            1 for c in controls if any(m.framework == framework for m in c.frameworks)
        )
        table.add_row(framework, str(len(objectives)), str(mapped))
    console.print(table)


@app.command("verify-auth")
def verify_auth(
    auth_mode: str | None = typer.Option(None, "--auth-mode"),
    env_file: Path | None = typer.Option(None, "--env-file"),
) -> None:
    """Probe each product API and report reachability. Run this before a scan."""
    settings = _settings(auth_mode, env_file)

    async def _run() -> dict[str, str]:
        async with ZscalerClient(settings) as client:
            return await client.verify_connectivity()

    results = asyncio.run(_run())
    table = Table(title=f"Connectivity ({settings.auth_mode.value} mode)", header_style="bold")
    table.add_column("Product")
    table.add_column("Result")
    failed = False
    for product, status in results.items():
        ok = status == "OK"
        failed = failed or not ok
        table.add_row(product.upper(), f"[{'green' if ok else 'red'}]{status}[/]")
    console.print(table)
    raise typer.Exit(code=1 if failed else 0)


@app.command()
def scan(
    auth_mode: str | None = typer.Option(
        None, "--auth-mode", help="mock | oneapi | legacy (default: from env)"
    ),
    env_file: Path | None = typer.Option(None, "--env-file"),
    product: list[str] | None = typer.Option(
        None, "--product", "-p", help="Restrict to ZIA / ZPA / ZCC. Repeatable."
    ),
    control: list[str] | None = typer.Option(
        None, "--control", "-c", help="Run specific control IDs. Repeatable."
    ),
    min_severity: str | None = typer.Option(None, "--min-severity"),
    report_type: str = typer.Option(
        "compliance", "--report-type", "-r", help="compliance | pentest"
    ),
    fmt: str = typer.Option(
        "console", "--format", "-f", help="console | json | markdown | html"
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the report to a file instead of stdout."
    ),
    concurrency: int = typer.Option(5, "--concurrency", min=1, max=20),
    fail_on: str | None = typer.Option(
        "HIGH", "--fail-on", help="Exit non-zero if a failure at this severity or "
        "above is found. Use NONE to always exit 0."
    ),
) -> None:
    """Run the audit against a tenant (or the bundled fixture tenant)."""
    settings = _settings(auth_mode, env_file)
    if report_type not in ("compliance", "pentest"):
        raise typer.BadParameter("--report-type must be 'compliance' or 'pentest'")

    if settings.auth_mode is AuthMode.MOCK:
        console.print(
            "[dim]Running against the bundled fixture tenant "
            "(ZSCALER_AUTH_MODE=mock). No network calls are made.[/dim]"
        )

    try:
        result = asyncio.run(
            run_scan(
                settings,
                products=product or None,
                control_ids=control or None,
                min_severity=_severity(min_severity),
                concurrency=concurrency,
            )
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from None

    if fmt.lower() == "console":
        render_console(result, report_type, console)
    else:
        text = render(result, fmt, report_type)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            console.print(f"[green]Report written to[/green] {output}")
        else:
            sys.stdout.write(text + "\n")

    threshold = None if (fail_on or "").upper() == "NONE" else _severity(fail_on)
    raise typer.Exit(code=exit_code(result, threshold))


@app.command("framework-report")
def framework_report(
    framework: str = typer.Argument(..., help="Framework name or a unique prefix."),
    auth_mode: str | None = typer.Option(None, "--auth-mode"),
    env_file: Path | None = typer.Option(None, "--env-file"),
) -> None:
    """Scan, then show coverage for one compliance framework."""
    settings = _settings(auth_mode, env_file)
    matches = [f for f in SUPPORTED_FRAMEWORKS if f.lower().startswith(framework.lower())]
    if len(matches) != 1:
        console.print(
            f"[red]{framework!r} matched {len(matches)} frameworks.[/red] Known: "
            + "; ".join(SUPPORTED_FRAMEWORKS)
        )
        raise typer.Exit(code=2)

    result = asyncio.run(run_scan(settings))
    render_framework_coverage(result, matches[0], console)


if __name__ == "__main__":  # pragma: no cover
    app()
