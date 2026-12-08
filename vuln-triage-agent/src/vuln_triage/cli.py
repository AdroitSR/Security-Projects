"""Command line entry point: `vuln-triage run | eval | refresh`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

import typer
from rich.console import Console
from rich.table import Table

from .enrich import EnrichmentCache, build_inputs, load_assets, refresh_epss, refresh_kev
from .eval import evaluate, load_golden, write_reports
from .guards import GatePolicy, apply_gates
from .models import TriageResult
from .normalize import load_findings
from .triagers import get_triager
from .vex import build_document

app = typer.Typer(add_completion=False, help="LLM-assisted vulnerability triage with VEX output")
console = Console()

DEFAULT_KEV = Path("fixtures/kev.json")
DEFAULT_EPSS = Path("fixtures/epss.json")


def _pipeline(scans, assets_path, kev, epss, triager_name, min_conf):
    findings = load_findings(scans)
    inputs = build_inputs(findings, EnrichmentCache(kev, epss), load_assets(assets_path))
    triager = get_triager(triager_name)
    policy = GatePolicy(min_confidence=min_conf)
    results: list[TriageResult] = []
    for item in inputs:
        verdict = triager.triage(item)
        results.append(apply_gates(verdict, item, triager.name, policy))
    return {f.id: f for f in findings}, results


def _print_results(results: list[TriageResult], findings) -> None:
    table = Table(title="Triage results")
    for col in ("image", "cve", "package", "raw", "final", "conf", "gate"):
        table.add_column(col)
    for r in results:
        f = findings[r.finding_id]
        table.add_row(
            f.image.split("/")[-1], f.cve, f.package, r.raw_status.value, r.status.value,
            f"{r.confidence:.2f}", "; ".join(r.gate_reasons)[:60],
        )
    console.print(table)


@app.command()
def run(
    scan: List[Path] = typer.Option(..., "--scan", help="Trivy JSON report(s)"),
    assets: Path = typer.Option(..., help="Asset context YAML"),
    out: Path = typer.Option(Path("out/vex.json"), help="OpenVEX output path"),
    triager: str = typer.Option("baseline", help="baseline | gemini | gemini:<model>"),
    kev: Path = DEFAULT_KEV,
    epss: Path = DEFAULT_EPSS,
    min_confidence: float = 0.7,
    author: str = "vuln-triage-agent",
):
    """Triage findings and write an OpenVEX document plus raw results."""
    findings, results = _pipeline(scan, assets, kev, epss, triager, min_confidence)
    _print_results(results, findings)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_document(results, findings, author), indent=2))
    out.with_name("results.jsonl").write_text("\n".join(r.model_dump_json() for r in results) + "\n")
    console.print(f"Wrote {out} and {out.with_name('results.jsonl')}")


@app.command("eval")
def eval_cmd(
    scan: List[Path] = typer.Option(..., "--scan"),
    assets: Path = typer.Option(...),
    golden: Path = typer.Option(Path("golden/labels.jsonl")),
    triager: str = typer.Option("baseline"),
    out_dir: Path = typer.Option(Path("out/eval")),
    kev: Path = DEFAULT_KEV,
    epss: Path = DEFAULT_EPSS,
    min_confidence: float = 0.7,
):
    """Run a triager against the golden set and report metrics plus a failure log."""
    findings, results = _pipeline(scan, assets, kev, epss, triager, min_confidence)
    reports, failures = evaluate(results, findings, load_golden(golden))
    write_reports(reports, failures, out_dir / triager.replace(":", "_"))
    table = Table(title=f"Eval: {triager}")
    for col in ("stage", "n", "accuracy", "false_not_affected", "human_review_rate", "auto_decided_acc"):
        table.add_column(col)
    for r in reports:
        table.add_row(
            r.stage, str(r.n), str(r.accuracy), str(r.false_not_affected),
            str(r.human_review_rate), str(r.auto_decided_accuracy),
        )
    console.print(table)
    console.print(f"{len(failures)} disagreements written to {out_dir}")


@app.command()
def refresh(
    scan: List[Path] = typer.Option(..., "--scan", help="Reports whose CVEs need EPSS scores"),
    kev: Path = DEFAULT_KEV,
    epss: Path = DEFAULT_EPSS,
):
    """Pull live CISA KEV and FIRST EPSS data into the cache files."""
    n_kev = refresh_kev(kev)
    n_epss = refresh_epss((f.cve for f in load_findings(scan)), epss)
    console.print(f"KEV entries: {n_kev}, EPSS scores: {n_epss}")


if __name__ == "__main__":
    app()
