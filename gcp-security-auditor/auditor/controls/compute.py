from ..auth import build_service
from ..engine import AuditResult
from ..frameworks import FRAMEWORK_MAP


def _list_instances(compute, project_id: str):
    """Return all VM instances across all zones in the project."""
    instances = []
    result = compute.instances().aggregatedList(project=project_id).execute()
    for zone_data in result.get("items", {}).values():
        instances.extend(zone_data.get("instances", []))
    return instances


def check_os_login(project_id: str) -> AuditResult:
    """CIS 4.4 | NIST AC-3, IA-2 — OS Login should be enabled on all instances."""
    compute = build_service("compute", "v1")
    instances = _list_instances(compute, project_id)

    violations = []
    for inst in instances:
        meta = {
            m["key"]: m["value"]
            for m in inst.get("metadata", {}).get("items", [])
        }
        if meta.get("enable-oslogin", "").lower() != "true":
            violations.append(inst["name"])

    return AuditResult(
        control_id="COMPUTE-4.4",
        title="OS Login disabled on instances",
        status="FAIL" if violations else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"OS Login disabled on: {', '.join(violations)}" if violations else "OS Login enabled on all instances",
        frameworks=FRAMEWORK_MAP["compute.os_login"],
        remediation="Set metadata key enable-oslogin=TRUE at project or instance level."
    )


def check_serial_port_disabled(project_id: str) -> AuditResult:
    """CIS 4.5 | NIST CM-7 — Serial port access must be disabled."""
    compute = build_service("compute", "v1")
    instances = _list_instances(compute, project_id)

    violations = []
    for inst in instances:
        meta = {
            m["key"]: m["value"]
            for m in inst.get("metadata", {}).get("items", [])
        }
        if meta.get("serial-port-enable", "0") in ("true", "1", "True"):
            violations.append(inst["name"])

    return AuditResult(
        control_id="COMPUTE-4.5",
        title="Serial port access enabled",
        status="FAIL" if violations else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Serial port enabled on: {', '.join(violations)}" if violations else "Serial port disabled on all instances",
        frameworks=FRAMEWORK_MAP["compute.serial_port_disabled"],
        remediation="Set serial-port-enable=false in instance metadata or via org policy."
    )


def check_public_ip_instances(project_id: str) -> AuditResult:
    """CIS 4.9 | NIST SC-7, AC-17 — Instances should not have public IP addresses."""
    compute = build_service("compute", "v1")
    instances = _list_instances(compute, project_id)

    public = []
    for inst in instances:
        for iface in inst.get("networkInterfaces", []):
            if iface.get("accessConfigs"):
                for ac in iface["accessConfigs"]:
                    if ac.get("natIP"):
                        public.append(f"{inst['name']} ({ac['natIP']})")

    return AuditResult(
        control_id="COMPUTE-4.9",
        title="Instances with public IP addresses",
        status="FAIL" if public else "PASS",
        severity="HIGH",
        resource=project_id,
        details=f"Public IPs found: {', '.join(public)}" if public else "No instances with public IPs",
        frameworks=FRAMEWORK_MAP["compute.public_ip"],
        remediation="Remove external IPs. Use Cloud NAT for outbound and IAP for inbound access."
    )


def check_shielded_vm(project_id: str) -> AuditResult:
    """CIS 4.8 | NIST SI-7, SC-28 — Shielded VM features must be enabled."""
    compute = build_service("compute", "v1")
    instances = _list_instances(compute, project_id)

    violations = []
    for inst in instances:
        shield = inst.get("shieldedInstanceConfig", {})
        if not (
                shield.get("enableSecureBoot")
                and shield.get("enableVtpm")
                and shield.get("enableIntegrityMonitoring")
        ):
            violations.append(inst["name"])

    return AuditResult(
        control_id="COMPUTE-4.8",
        title="Shielded VM not fully enabled",
        status="FAIL" if violations else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Shielded VM incomplete on: {', '.join(violations)}" if violations else "Shielded VM fully enabled on all instances",
        frameworks=FRAMEWORK_MAP["compute.shielded_vm"],
        remediation="Enable Secure Boot, vTPM, and Integrity Monitoring on all instances."
    )


def check_disk_encryption(project_id: str) -> AuditResult:
    """CIS 4.7 | NIST SC-28 — Disks should use CSEK or CMEK, not Google-managed keys only."""
    compute = build_service("compute", "v1")
    instances = _list_instances(compute, project_id)

    google_managed = []
    for inst in instances:
        for disk in inst.get("disks", []):
            # If no diskEncryptionKey present, it's Google-managed (default)
            if not disk.get("diskEncryptionKey"):
                google_managed.append(f"{inst['name']}:{disk.get('source', '').split('/')[-1]}")

    return AuditResult(
        control_id="COMPUTE-4.7",
        title="Disks using Google-managed encryption only",
        status="WARN" if google_managed else "PASS",
        severity="LOW",
        resource=project_id,
        details=f"Google-managed key disks: {', '.join(google_managed[:5])}" if google_managed else "All disks use CSEK or CMEK",
        frameworks=FRAMEWORK_MAP["compute.disk_encryption"],
        remediation="Use CMEK via Cloud KMS for sensitive workloads to maintain key control."
    )


def check_default_sa_full_access(project_id: str) -> AuditResult:
    """CIS 4.1 | NIST AC-6 — Default SA should not have project-wide full access scopes."""
    compute = build_service("compute", "v1")
    instances = _list_instances(compute, project_id)

    violations = []
    for inst in instances:
        for sa in inst.get("serviceAccounts", []):
            if "iam.gserviceaccount.com" not in sa.get("email", ""):
                continue
            scopes = sa.get("scopes", [])
            if (
                    "https://www.googleapis.com/auth/cloud-platform" in scopes
                    or "https://www.googleapis.com/auth/compute" in scopes
            ):
                violations.append(inst["name"])

    return AuditResult(
        control_id="COMPUTE-4.1",
        title="Default SA with full access scopes",
        status="FAIL" if violations else "PASS",
        severity="HIGH",
        resource=project_id,
        details=f"Full-access SA scopes on: {', '.join(violations)}" if violations else "No instances with overly broad SA scopes",
        frameworks=FRAMEWORK_MAP["iam.primitive_roles"],
        remediation="Set specific scopes or use a dedicated SA with only required roles."
    )