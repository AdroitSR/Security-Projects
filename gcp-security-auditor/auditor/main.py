# auditor/main.py
import asyncio
import argparse
import os
import json
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

from .engine import GCPAuditEngine
from .reporters.html_reporter import generate_html_report
from .controls import iam, compute, storage, network, logging_audit, kms

def build_engine(project_id: str) -> GCPAuditEngine:
    engine = GCPAuditEngine(project_id=project_id)
    engine.register(
        # IAM
        iam.check_service_account_user_managed_keys,
        iam.check_primitive_roles,
        iam.check_sa_key_rotation,
        iam.check_corporate_credentials,
        # Compute
        compute.check_os_login,
        compute.check_serial_port_disabled,
        compute.check_public_ip_instances,
        compute.check_shielded_vm,
        compute.check_disk_encryption,
        # Storage
        storage.check_public_access,
        storage.check_uniform_bucket_access,
        storage.check_bucket_versioning,
        storage.check_bucket_logging,
        # Network
        network.check_ssh_open,
        network.check_rdp_open,
        network.check_vpc_flow_logs,
        network.check_dnssec,
        # Logging
        logging_audit.check_audit_logs_enabled,
        logging_audit.check_log_sinks,
        logging_audit.check_log_metric_root_login,
        logging_audit.check_log_metric_firewall_changes,
        # KMS
        kms.check_key_rotation_90,
        kms.check_separation_of_duties,
        kms.check_key_access_logging,
    )
    return engine

async def run(project_id: str, output_dir: str, fmt: str):
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    engine = build_engine(project_id)

    print(f"[*] Auditing project: {project_id}")
    print(f"[*] Controls registered: {len(engine._controls)}")
    results = await engine.run_all()

    passed  = sum(1 for r in results if r.status == "PASS")
    failed  = sum(1 for r in results if r.status == "FAIL")
    errors  = sum(1 for r in results if r.status == "ERROR")
    print(f"[+] PASS={passed}  FAIL={failed}  ERROR={errors}")

    if fmt in ("html", "both"):
        html = generate_html_report(results, project_id)
        p = Path(output_dir) / "report.html"
        p.write_text(html)
        print(f"[+] HTML report → {p.resolve()}")

    if fmt in ("json", "both"):
        data = [
            {k: v for k, v in r.__dict__.items() if v is not None}
            for r in results
        ]
        p = Path(output_dir) / "results.json"
        p.write_text(json.dumps(data, indent=2))
        print(f"[+] JSON report → {p.resolve()}")

    # Exit non-zero if any CRITICAL findings — enables CI quality gates
    critical = sum(1 for r in results if r.status == "FAIL" and r.severity == "CRITICAL")
    if critical:
        raise SystemExit(f"[!] {critical} CRITICAL finding(s) — gate failed")

def main():
    p = argparse.ArgumentParser(description="GCP Security Auditor")
    p.add_argument("--project",  default=os.getenv("GCP_PROJECT_ID"))
    p.add_argument("--output",   default=os.getenv("AUDIT_OUTPUT_DIR", "./reports"))
    p.add_argument("--format",   choices=["html", "json", "both"], default="both")
    args = p.parse_args()

    if not args.project:
        raise SystemExit("GCP_PROJECT_ID not set. Use --project or set env var.")

    asyncio.run(run(args.project, args.output, args.format))



if __name__ == "__main__":
    main()