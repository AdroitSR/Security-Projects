from ..auth import build_service
from ..engine import AuditResult
from ..frameworks import FRAMEWORK_MAP


def _get_log_metrics(project_id: str):
    logging_svc = build_service("logging", "v2")
    return logging_svc.projects().metrics().list(
        parent=f"projects/{project_id}"
    ).execute().get("metrics", [])


def _has_metric_and_alert(project_id: str, filter_fragment: str) -> bool:
    """Check if a log metric matching the filter_fragment has an alerting policy."""
    metrics = _get_log_metrics(project_id)
    matching = [
        m for m in metrics
        if filter_fragment.lower() in m.get("filter", "").lower()
    ]
    if not matching:
        return False
    # Check that at least one matching metric has an alert policy
    monitoring = build_service("monitoring", "v3")
    policies = monitoring.projects().alertPolicies().list(
        name=f"projects/{project_id}"
    ).execute().get("alertPolicies", [])

    metric_names = {m["name"].split("/")[-1] for m in matching}
    for policy in policies:
        for condition in policy.get("conditions", []):
            threshold = condition.get("conditionThreshold", {})
            filter_str = threshold.get("filter", "")
            if any(name in filter_str for name in metric_names):
                return True
    return False


def check_audit_logs_enabled(project_id: str) -> AuditResult:
    """CIS 2.1 | NIST AU-2, AU-3, AU-12 — Admin activity and data access audit logs must be on."""
    crm = build_service("cloudresourcemanager", "v1")
    policy = crm.projects().getIamPolicy(
        resource=project_id, body={}
    ).execute()

    audit_configs = policy.get("auditConfigs", [])
    has_admin_activity = False
    has_data_read = False

    for config in audit_configs:
        for log_config in config.get("auditLogConfigs", []):
            lt = log_config.get("logType")
            if lt == "ADMIN_READ":
                has_admin_activity = True
            if lt == "DATA_READ":
                has_data_read = True

    issues = []
    if not has_admin_activity:
        issues.append("ADMIN_READ audit logs not enabled")
    if not has_data_read:
        issues.append("DATA_READ audit logs not enabled")

    return AuditResult(
        control_id="LOG-2.1",
        title="Audit logs not fully enabled",
        status="FAIL" if issues else "PASS",
        severity="HIGH",
        resource=project_id,
        details="; ".join(issues) if issues else "Admin activity and data access audit logs are enabled",
        frameworks=FRAMEWORK_MAP["logging.audit_logs"],
        remediation="Enable Admin Activity and Data Access audit logs for all services in IAM → Audit Logs."
    )


def check_log_sinks(project_id: str) -> AuditResult:
    """CIS 2.2 | NIST AU-9, AU-4 — Logs should be exported to a secure sink."""
    logging_svc = build_service("logging", "v2")
    sinks = logging_svc.projects().sinks().list(
        parent=f"projects/{project_id}"
    ).execute().get("sinks", [])

    # At least one sink should capture all logs (no filter = all logs)
    full_export_sinks = [s for s in sinks if not s.get("filter")]

    return AuditResult(
        control_id="LOG-2.2",
        title="No full log export sink configured",
        status="FAIL" if not full_export_sinks else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Found {len(full_export_sinks)} full export sink(s)" if full_export_sinks else "No sink exports all logs — logs may be lost after retention window",
        frameworks=FRAMEWORK_MAP["logging.log_sinks"],
        remediation="Create a log sink to Cloud Storage or BigQuery with no filter to export all audit logs."
    )


def check_log_metric_root_login(project_id: str) -> AuditResult:
    """CIS 2.4 | NIST AC-2(4), AU-6 — Alert on root/owner login activity."""
    found = _has_metric_and_alert(
        project_id,
        'protoPayload.authenticationInfo.principalEmail="admin"'
    )
    # Also check for role escalation patterns
    found = found or _has_metric_and_alert(project_id, "SetIamPolicy")

    return AuditResult(
        control_id="LOG-2.4",
        title="No alert for IAM privilege escalation",
        status="PASS" if found else "WARN",
        severity="MEDIUM",
        resource=project_id,
        details="Metric and alert exist for IAM changes" if found else "No log metric + alert for IAM policy changes",
        frameworks=FRAMEWORK_MAP["logging.log_metric_root_login"],
        remediation="Create a log metric on protoPayload.methodName='SetIamPolicy' with an alerting policy."
    )


def check_log_metric_firewall_changes(project_id: str) -> AuditResult:
    """CIS 2.7 | NIST CM-3, AU-6 — Alert on firewall rule changes."""
    found = _has_metric_and_alert(project_id, "compute.firewalls")

    return AuditResult(
        control_id="LOG-2.7",
        title="No alert for firewall rule changes",
        status="PASS" if found else "WARN",
        severity="MEDIUM",
        resource=project_id,
        details="Metric and alert exist for firewall changes" if found else "No log metric + alert watching firewall modifications",
        frameworks=FRAMEWORK_MAP["logging.log_metric_firewall_changes"],
        remediation="Create a log metric filtering compute.firewalls with an alerting policy."
    )


def check_log_metric_route_changes(project_id: str) -> AuditResult:
    """CIS 2.8 | NIST CM-3, AU-6 — Alert on VPC route changes."""
    found = _has_metric_and_alert(project_id, "compute.routes")

    return AuditResult(
        control_id="LOG-2.8",
        title="No alert for VPC route changes",
        status="PASS" if found else "WARN",
        severity="LOW",
        resource=project_id,
        details="Metric and alert exist for route changes" if found else "No log metric + alert watching route modifications",
        frameworks=FRAMEWORK_MAP["logging.log_metric_firewall_changes"],
        remediation="Create a log metric filtering compute.routes with an alerting policy."
    )


def check_retention_policy(project_id: str) -> AuditResult:
    """CIS 2.3 | NIST AU-11 — Log buckets should have a locked retention policy (365+ days)."""
    logging_svc = build_service("logging", "v2")
    buckets = logging_svc.projects().locations().buckets().list(
        parent=f"projects/{project_id}/locations/-"
    ).execute().get("buckets", [])

    short_retention = []
    for b in buckets:
        retention_days = b.get("retentionDays", 0)
        locked = b.get("locked", False)
        if retention_days < 365 or not locked:
            short_retention.append(
                f"{b['name'].split('/')[-1]} ({retention_days}d, locked={locked})"
            )

    return AuditResult(
        control_id="LOG-2.3",
        title="Log bucket retention policy insufficient",
        status="FAIL" if short_retention else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Short/unlocked retention: {', '.join(short_retention)}" if short_retention else "All log buckets have 365+ day locked retention",
        frameworks=FRAMEWORK_MAP["logging.retention_policy"],
        remediation="Set retention to 365+ days and lock the policy to prevent tampering."
    )