# auditor/controls/iam.py
from googleapiclient import discovery
from google.auth import default
from ..engine import AuditResult
from ..frameworks import FRAMEWORK_MAP

def _build(service, version):
    creds, _ = default()
    return discovery.build(service, version, credentials=creds)

def check_service_account_user_managed_keys(project_id: str) -> AuditResult:
    """CIS 1.4 | NIST IA-5, AC-2 — No user-managed SA keys should exist."""
    iam = _build("iam", "v1")
    sas = iam.projects().serviceAccounts().list(
        name=f"projects/{project_id}"
    ).execute().get("accounts", [])

    violations = []
    for sa in sas:
        keys = iam.projects().serviceAccounts().keys().list(
            name=sa["name"], keyTypes=["USER_MANAGED"]
        ).execute().get("keys", [])
        if keys:
            violations.append(f"{sa['email']} ({len(keys)} key(s))")

    return AuditResult(
        control_id="IAM-1.4",
        title="User-managed service account keys",
        status="FAIL" if violations else "PASS",
        severity="HIGH",
        resource=project_id,
        details="; ".join(violations) if violations else "No user-managed SA keys found",
        frameworks=FRAMEWORK_MAP["iam.sa_user_managed_keys"],
        remediation="Delete user-managed keys. Use Workload Identity Federation instead."
    )

def check_primitive_roles(project_id: str) -> AuditResult:
    """CIS 1.5 | NIST AC-3, AC-6 — No primitive Owner/Editor roles."""
    crm = _build("cloudresourcemanager", "v1")
    policy = crm.projects().getIamPolicy(
        resource=project_id, body={}
    ).execute()

    primitive = {"roles/owner", "roles/editor"}
    violations = [
        f"{b['role']} → {', '.join(b['members'][:3])}"
        for b in policy.get("bindings", [])
        if b["role"] in primitive
    ]
    return AuditResult(
        control_id="IAM-1.5",
        title="Primitive roles at project level",
        status="FAIL" if violations else "PASS",
        severity="CRITICAL",
        resource=project_id,
        details="; ".join(violations) if violations else "No primitive roles found",
        frameworks=FRAMEWORK_MAP["iam.primitive_roles"],
        remediation="Replace with predefined roles following least-privilege (NIST AC-6)."
    )

def check_corporate_credentials(project_id: str) -> AuditResult:
    """CIS 1.1 | NIST IA-2, AC-2 — No personal Gmail accounts in IAM bindings."""
    try:
        crm = build_service("cloudresourcemanager", "v1")
        policy = crm.projects().getIamPolicy(
            resource=project_id, body={}
        ).execute()

        personal = []
        for binding in policy.get("bindings", []):
            for member in binding.get("members", []):
                if "gmail.com" in member or "googlemail.com" in member:
                    personal.append(f"{member} → {binding['role']}")

        return AuditResult(
            control_id="IAM-1.1",
            title="Personal Gmail accounts in IAM",
            status="FAIL" if personal else "PASS",
            severity="CRITICAL",
            resource=project_id,
            details="; ".join(personal) if personal else "No personal Gmail accounts found in IAM",
            frameworks=FRAMEWORK_MAP["iam.corporate_credentials"],
            remediation="Remove personal Gmail accounts. Use corporate Google Workspace accounts only."
        )
    except Exception as e:
        return AuditResult(
            control_id="IAM-1.1", title="Personal Gmail accounts in IAM",
            status="ERROR", severity="CRITICAL", resource=project_id,
            details=str(e), frameworks=FRAMEWORK_MAP["iam.corporate_credentials"]
        )

def check_sa_key_rotation(project_id: str) -> AuditResult:
    """CIS 1.7 | NIST IA-5(1) — SA keys older than 90 days must be rotated."""
    from datetime import datetime, timezone, timedelta
    iam = _build("iam", "v1")
    sas = iam.projects().serviceAccounts().list(
        name=f"projects/{project_id}"
    ).execute().get("accounts", [])

    stale = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)

    for sa in sas:
        keys = iam.projects().serviceAccounts().keys().list(
            name=sa["name"], keyTypes=["USER_MANAGED"]
        ).execute().get("keys", [])
        for key in keys:
            created = datetime.fromisoformat(
                key["validAfterTime"].replace("Z", "+00:00")
            )
            if created < cutoff:
                stale.append(f"{sa['email']} key created {created.date()}")

    return AuditResult(
        control_id="IAM-1.7",
        title="SA key rotation (90 days)",
        status="FAIL" if stale else "PASS",
        severity="HIGH",
        resource=project_id,
        details="; ".join(stale) if stale else "All SA keys rotated within 90 days",
        frameworks=FRAMEWORK_MAP["iam.sa_key_rotation"],
        remediation="Rotate keys older than 90 days. Automate via Cloud Scheduler."
    )