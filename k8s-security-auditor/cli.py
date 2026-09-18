#!/usr/bin/env python3
"""
K8s Security Auditor CLI
Usage:
    python cli.py --help
    python cli.py audit
    python cli.py audit --namespace default production
    python cli.py audit --kubeconfig ~/.kube/config --context my-cluster
    python cli.py audit --in-cluster --frameworks cis_k8s nsa_cisa
    python cli.py audit --output-format json
    python cli.py audit --severity CRITICAL HIGH --fail-on-critical
"""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent))

from engine import K8sAuditEngine
from reports.report_generator import write_json_report, write_html_report

# ── Logging setup ──────────────────────────────────────────────────────────────

def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)-8s] %(name)s — %(message)s",
        datefmt="%H:%M:%S",
    )
    # Suppress noisy kubernetes client debug logs unless -vv
    if not verbose:
        logging.getLogger("kubernetes").setLevel(logging.WARNING)
        logging.getLogger("urllib3").setLevel(logging.WARNING)


# ── CLI Definition ─────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8s-auditor",
        description=(
            "K8s Security Auditor — CIS Kubernetes Benchmark compliance scanner\n"
            "Part of the multi-cloud security auditing framework (AWS | Azure | GCP | K8s)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Audit all namespaces using current kubeconfig context
  python cli.py audit

  # Audit specific namespaces only
  python cli.py audit --namespace default staging

  # Use a specific kubeconfig and context
  python cli.py audit --kubeconfig ~/.kube/prod.yaml --context prod-cluster

  # Run inside a pod (in-cluster auth)
  python cli.py audit --in-cluster

  # Only report CRITICAL and HIGH findings
  python cli.py audit --severity CRITICAL HIGH

  # CI/CD: exit code 1 if CRITICAL findings exist
  python cli.py audit --fail-on-critical

  # Export JSON only (for SIEM ingestion)
  python cli.py audit --output-format json --output-dir /tmp/reports
""",
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # ── audit subcommand ───────────────────────────────────────────────────────
    audit_parser = subparsers.add_parser("audit", help="Run the security audit")

    # Auth / cluster
    auth_group = audit_parser.add_argument_group("Cluster Authentication")
    auth_group.add_argument(
        "--kubeconfig", metavar="PATH",
        help="Path to kubeconfig file (default: ~/.kube/config)",
    )
    auth_group.add_argument(
        "--context", metavar="NAME",
        help="kubeconfig context to use (default: current context)",
    )
    auth_group.add_argument(
        "--in-cluster", action="store_true",
        help="Use in-cluster ServiceAccount token (for pods running inside K8s)",
    )

    # Scope
    scope_group = audit_parser.add_argument_group("Audit Scope")
    scope_group.add_argument(
        "--namespace", "-n", nargs="+", metavar="NS",
        help="Namespaces to audit (default: all namespaces)",
    )
    scope_group.add_argument(
        "--frameworks", nargs="+",
        choices=["cis_k8s", "nsa_cisa", "all"],
        default=["cis_k8s"],
        help="Compliance frameworks to run (default: cis_k8s)",
    )
    scope_group.add_argument(
        "--severity", nargs="+",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Only report findings at or above these severities",
    )

    # Output
    output_group = audit_parser.add_argument_group("Output")
    output_group.add_argument(
        "--output-format", "-f",
        choices=["both", "json", "html", "console"],
        default="both",
        help="Report output format (default: both)",
    )
    output_group.add_argument(
        "--output-dir", "-o",
        default="reports",
        metavar="DIR",
        help="Directory for report files (default: ./reports)",
    )

    # CI/CD
    cicd_group = audit_parser.add_argument_group("CI/CD")
    cicd_group.add_argument(
        "--fail-on-critical", action="store_true",
        help="Exit with code 1 if any CRITICAL findings exist (for pipeline gates)",
    )
    cicd_group.add_argument(
        "--fail-on-high", action="store_true",
        help="Exit with code 1 if any HIGH findings exist",
    )

    # Debug
    audit_parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable debug logging",
    )

    return parser


# ── Audit runner ───────────────────────────────────────────────────────────────

async def run_audit(args) -> int:
    """Execute audit and return exit code."""
    setup_logging(args.verbose)
    logger = logging.getLogger("cli")

    frameworks = args.frameworks
    if "all" in frameworks:
        frameworks = ["cis_k8s", "nsa_cisa"]

    engine = K8sAuditEngine(
        kubeconfig=args.kubeconfig,
        context=args.context,
        in_cluster=args.in_cluster,
        namespaces=args.namespace,
        frameworks=frameworks,
    )

    logger.info("Starting K8s Security Audit...")
    summary = await engine.run()

    # ── Filter by severity if requested ───────────────────────────────────────
    if args.severity:
        summary.findings = [
            f for f in summary.findings
            if f.severity in args.severity
        ]

    # ── Console output ─────────────────────────────────────────────────────────
    if args.output_format in ("both", "console"):
        _print_console_summary(summary)

    # ── File reports ───────────────────────────────────────────────────────────
    if args.output_format in ("both", "json"):
        json_path = write_json_report(summary, args.output_dir)
        logger.info("JSON report: %s", json_path)
        print(f"\n📄 JSON report: {json_path}")

    if args.output_format in ("both", "html"):
        html_path = write_html_report(summary, args.output_dir)
        logger.info("HTML report: %s", html_path)
        print(f"🌐 HTML report: {html_path}")

    # ── Exit code for CI/CD ────────────────────────────────────────────────────
    if args.fail_on_critical and summary.critical_findings > 0:
        logger.error(
            "GATE FAILED: %d CRITICAL finding(s) detected. Failing pipeline.",
            summary.critical_findings,
        )
        return 1

    if args.fail_on_high and summary.high_findings > 0:
        logger.error(
            "GATE FAILED: %d HIGH finding(s) detected. Failing pipeline.",
            summary.high_findings,
        )
        return 1

    return 0


def _print_console_summary(summary) -> None:
    """Pretty-print findings to stdout."""
    SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    COLORS = {
        "CRITICAL": "\033[91m",
        "HIGH": "\033[33m",
        "MEDIUM": "\033[93m",
        "LOW": "\033[34m",
        "INFO": "\033[37m",
        "PASS": "\033[92m",
        "FAIL": "\033[91m",
        "WARN": "\033[93m",
        "RESET": "\033[0m",
    }

    C = COLORS
    R = C["RESET"]

    print(f"\n{'='*70}")
    print(f"  🔐 K8s Security Audit — {summary.start_time[:19]} UTC")
    print(f"{'='*70}")
    print(f"  Framework  : {summary.framework}")
    print(f"  Duration   : {summary.duration_seconds:.1f}s")
    print(f"  Total Checks: {summary.total_checks}")
    score_color = C["PASS"] if summary.compliance_score >= 80 else C["FAIL"]
    print(f"  Score      : {score_color}{summary.compliance_score:.1f}%{R}")
    print(f"  ✅ PASS     : {C['PASS']}{summary.passed}{R}")
    print(f"  ❌ FAIL     : {C['FAIL']}{summary.failed}{R}")
    print(f"  ⚠️  WARN     : {C['MEDIUM']}{summary.warnings}{R}")
    print(f"  🔥 CRITICAL : {C['CRITICAL']}{summary.critical_findings}{R}")
    print(f"  🟠 HIGH     : {C['HIGH']}{summary.high_findings}{R}")
    print(f"{'='*70}\n")

    # Print failures by severity
    failures = [f for f in summary.findings if f.status == "FAIL"]
    for sev in SEVERITY_ORDER:
        sev_failures = [f for f in failures if f.severity == sev]
        if not sev_failures:
            continue
        print(f"{C.get(sev, '')}━━ {sev} ({len(sev_failures)}) ━━{R}")
        for finding in sev_failures:
            print(f"  [{finding.control_id}] {finding.title}")
            print(f"    Resource : {finding.resource_type}/{finding.resource_name} ({finding.namespace})")
            print(f"    Fix      : {finding.remediation[:100]}...")
            print()


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "audit":
        exit_code = asyncio.run(run_audit(args))
        sys.exit(exit_code)


if __name__ == "__main__":
    main()