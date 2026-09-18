from ..auth import build_service
from ..engine import AuditResult
from ..frameworks import FRAMEWORK_MAP

OPEN_RANGES = {"0.0.0.0/0", "::/0"}


def _get_firewall_rules(project_id: str):
    compute = build_service("compute", "v1")
    return compute.firewalls().list(project=project_id).execute().get("items", [])


def check_ssh_open(project_id: str) -> AuditResult:
    """CIS 3.6 | NIST SC-7, AC-17 — No firewall rule allows SSH (22) from the internet."""
    violations = []
    for rule in _get_firewall_rules(project_id):
        if rule.get("direction") != "INGRESS" or rule.get("disabled"):
            continue
        sources = set(rule.get("sourceRanges", []))
        if not sources.intersection(OPEN_RANGES):
            continue
        for allow in rule.get("allowed", []):
            ports = allow.get("ports", [])
            # No ports = all ports allowed
            if not ports or "22" in ports or any("-" in p and _port_in_range(22, p) for p in ports):
                violations.append(rule["name"])
                break

    return AuditResult(
        control_id="NET-3.6",
        title="SSH open to the internet (0.0.0.0/0)",
        status="FAIL" if violations else "PASS",
        severity="CRITICAL",
        resource=project_id,
        details=f"Violating rules: {', '.join(violations)}" if violations else "No firewall rules allow SSH from internet",
        frameworks=FRAMEWORK_MAP["network.ssh_open"],
        remediation="Restrict SSH to specific IPs or use Identity-Aware Proxy (IAP) for access."
    )


def check_rdp_open(project_id: str) -> AuditResult:
    """CIS 3.7 | NIST SC-7, AC-17 — No firewall rule allows RDP (3389) from the internet."""
    violations = []
    for rule in _get_firewall_rules(project_id):
        if rule.get("direction") != "INGRESS" or rule.get("disabled"):
            continue
        sources = set(rule.get("sourceRanges", []))
        if not sources.intersection(OPEN_RANGES):
            continue
        for allow in rule.get("allowed", []):
            ports = allow.get("ports", [])
            if not ports or "3389" in ports or any("-" in p and _port_in_range(3389, p) for p in ports):
                violations.append(rule["name"])
                break

    return AuditResult(
        control_id="NET-3.7",
        title="RDP open to the internet (0.0.0.0/0)",
        status="FAIL" if violations else "PASS",
        severity="CRITICAL",
        resource=project_id,
        details=f"Violating rules: {', '.join(violations)}" if violations else "No firewall rules allow RDP from internet",
        frameworks=FRAMEWORK_MAP["network.rdp_open"],
        remediation="Restrict RDP to specific IPs or use IAP for Windows access."
    )


def check_vpc_flow_logs(project_id: str) -> AuditResult:
    """CIS 3.9 | NIST AU-2, SI-4 — VPC flow logs should be enabled on all subnets."""
    compute = build_service("compute", "v1")
    result = compute.subnetworks().aggregatedList(project=project_id).execute()

    no_flow_logs = []
    for region_data in result.get("items", {}).values():
        for subnet in region_data.get("subnetworks", []):
            if not subnet.get("enableFlowLogs", False):
                no_flow_logs.append(
                    f"{subnet['name']} ({subnet.get('region','').split('/')[-1]})"
                )

    return AuditResult(
        control_id="NET-3.9",
        title="VPC flow logs disabled",
        status="FAIL" if no_flow_logs else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Flow logs off on: {', '.join(no_flow_logs)}" if no_flow_logs else "Flow logs enabled on all subnets",
        frameworks=FRAMEWORK_MAP["network.vpc_flow_logs"],
        remediation="Enable flow logs on all subnets for network traffic visibility and incident response."
    )


def check_dnssec(project_id: str) -> AuditResult:
    """CIS 3.3 | NIST SC-20, SC-21 — DNSSEC must be enabled on Cloud DNS managed zones."""
    dns = build_service("dns", "v1")
    zones = dns.managedZones().list(project=project_id).execute().get("managedZones", [])

    violations = [
        z["name"]
        for z in zones
        if z.get("visibility") == "public"
           and z.get("dnssecConfig", {}).get("state") != "on"
    ]

    return AuditResult(
        control_id="NET-3.3",
        title="DNSSEC disabled on managed zones",
        status="FAIL" if violations else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"DNSSEC off on: {', '.join(violations)}" if violations else "DNSSEC enabled on all public zones",
        frameworks=FRAMEWORK_MAP["network.dnssec"],
        remediation="Enable DNSSEC on all public Cloud DNS managed zones."
    )


def check_private_google_access(project_id: str) -> AuditResult:
    """CIS 3.8 | NIST SC-7 — Private Google Access should be enabled on all subnets."""
    compute = build_service("compute", "v1")
    result = compute.subnetworks().aggregatedList(project=project_id).execute()

    violations = []
    for region_data in result.get("items", {}).values():
        for subnet in region_data.get("subnetworks", []):
            if not subnet.get("privateIpGoogleAccess", False):
                violations.append(
                    f"{subnet['name']} ({subnet.get('region','').split('/')[-1]})"
                )

    return AuditResult(
        control_id="NET-3.8",
        title="Private Google Access disabled",
        status="WARN" if violations else "PASS",
        severity="LOW",
        resource=project_id,
        details=f"Private Google Access off on: {', '.join(violations)}" if violations else "Private Google Access enabled on all subnets",
        frameworks=FRAMEWORK_MAP["network.private_google_access"],
        remediation="Enable Private Google Access to allow VMs without public IPs to reach Google APIs."
    )


def check_default_firewall_rules(project_id: str) -> AuditResult:
    """CIS 3.1 | NIST SC-7, CM-7 — Default network firewall rules should be deleted."""
    violations = [
        r["name"]
        for r in _get_firewall_rules(project_id)
        if r["name"].startswith("default-allow-")
    ]

    return AuditResult(
        control_id="NET-3.1",
        title="Default allow firewall rules present",
        status="FAIL" if violations else "PASS",
        severity="HIGH",
        resource=project_id,
        details=f"Default rules found: {', '.join(violations)}" if violations else "No default allow rules found",
        frameworks=FRAMEWORK_MAP["network.ssh_open"],
        remediation="Delete default-allow-* firewall rules and replace with explicit deny-all + specific allow rules."
    )


def _port_in_range(port: int, port_range: str) -> bool:
    """Check if a port number falls within a 'start-end' range string."""
    try:
        start, end = port_range.split("-")
        return int(start) <= port <= int(end)
    except (ValueError, AttributeError):
        return False