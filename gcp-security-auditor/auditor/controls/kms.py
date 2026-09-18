# auditor/controls/kms.py
from datetime import datetime, timezone, timedelta
from ..auth import build_service
from ..engine import AuditResult
from ..frameworks import FRAMEWORK_MAP


def _list_all_keys(project_id: str):
    """Return all CryptoKeys across all key rings in all locations."""
    kms = build_service("cloudkms", "v1")
    keys = []

    locations = kms.projects().locations().list(
        name=f"projects/{project_id}"
    ).execute().get("locations", [])

    for loc in locations:
        rings = kms.projects().locations().keyRings().list(
            parent=loc["name"]
        ).execute().get("keyRings", [])

        for ring in rings:
            ring_keys = kms.projects().locations().keyRings().cryptoKeys().list(
                parent=ring["name"]
            ).execute().get("cryptoKeys", [])
            keys.extend(ring_keys)

    return keys


def check_key_rotation_90(project_id: str) -> AuditResult:
    """CIS 1.10 | NIST SC-12, IA-5(1) — All symmetric KMS keys must rotate within 90 days."""
    try:
        keys = _list_all_keys(project_id)
        max_period = timedelta(days=90)
        violations = []

        for key in keys:
            if key.get("purpose") != "ENCRYPT_DECRYPT":
                continue
            rotation_period = key.get("rotationPeriod")
            if not rotation_period:
                violations.append(f"{key['name'].split('/')[-1]} (no rotation set)")
                continue
            period_seconds = int(rotation_period.rstrip("s"))
            if period_seconds > max_period.total_seconds():
                days = period_seconds // 86400
                violations.append(f"{key['name'].split('/')[-1]} ({days}d rotation)")

        return AuditResult(
            control_id="KMS-1.10",
            title="KMS keys without 90-day rotation",
            status="FAIL" if violations else "PASS",
            severity="HIGH",
            resource=project_id,
            details=f"Keys exceeding 90-day rotation: {', '.join(violations)}" if violations else "All KMS keys rotate within 90 days",
            frameworks=FRAMEWORK_MAP["kms.key_rotation_90"],
            remediation="Set rotation period to 90 days or less on all symmetric KMS keys."
        )
    except Exception as e:
        return AuditResult(
            control_id="KMS-1.10", title="KMS keys without 90-day rotation",
            status="ERROR", severity="HIGH", resource=project_id,
            details=str(e), frameworks=FRAMEWORK_MAP["kms.key_rotation_90"]
        )


def check_separation_of_duties(project_id: str) -> AuditResult:
    """CIS 1.11 | NIST AC-5 — No user should have both KMS Admin and CryptoKey Encrypter/Decrypter."""
    try:
        crm = build_service("cloudresourcemanager", "v1")
        policy = crm.projects().getIamPolicy(
            resource=project_id, body={}
        ).execute()

        kms_admin_members, kms_user_members = set(), set()

        for binding in policy.get("bindings", []):
            role = binding["role"]
            members = set(binding.get("members", []))
            if role == "roles/cloudkms.admin":
                kms_admin_members.update(members)
            if role in ("roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoOperator"):
                kms_user_members.update(members)

        overlap = kms_admin_members.intersection(kms_user_members)

        return AuditResult(
            control_id="KMS-1.11",
            title="KMS separation of duties violation",
            status="FAIL" if overlap else "PASS",
            severity="HIGH",
            resource=project_id,
            details=f"Members with both roles: {', '.join(overlap)}" if overlap else "KMS admin and user roles properly separated",
            frameworks=FRAMEWORK_MAP["kms.separation_of_duties"],
            remediation="Separate KMS admin and CryptoKey user roles across different identities."
        )
    except Exception as e:
        return AuditResult(
            control_id="KMS-1.11", title="KMS separation of duties violation",
            status="ERROR", severity="HIGH", resource=project_id,
            details=str(e), frameworks=FRAMEWORK_MAP["kms.separation_of_duties"]
        )


def check_key_access_logging(project_id: str) -> AuditResult:
    """NIST AU-2, AU-12 — Data Access audit logs must be enabled for Cloud KMS."""
    try:
        crm = build_service("cloudresourcemanager", "v1")
        policy = crm.projects().getIamPolicy(
            resource=project_id, body={}
        ).execute()

        kms_logging = False
        for config in policy.get("auditConfigs", []):
            if config.get("service") in ("cloudkms.googleapis.com", "allServices"):
                for log_config in config.get("auditLogConfigs", []):
                    if log_config.get("logType") in ("DATA_READ", "DATA_WRITE"):
                        kms_logging = True
                        break

        return AuditResult(
            control_id="KMS-LOG",
            title="KMS data access audit logging disabled",
            status="PASS" if kms_logging else "FAIL",
            severity="HIGH",
            resource=project_id,
            details="KMS data access logs are enabled" if kms_logging else "DATA_READ/DATA_WRITE audit logs not enabled for Cloud KMS",
            frameworks=FRAMEWORK_MAP["kms.key_access_logging"],
            remediation="Enable DATA_READ and DATA_WRITE audit logs for cloudkms.googleapis.com in IAM → Audit Logs."
        )
    except Exception as e:
        return AuditResult(
            control_id="KMS-LOG", title="KMS data access audit logging disabled",
            status="ERROR", severity="HIGH", resource=project_id,
            details=str(e), frameworks=FRAMEWORK_MAP["kms.key_access_logging"]
        )


def check_key_version_state(project_id: str) -> AuditResult:
    """NIST SC-12 — Disabled key versions should be reviewed and scheduled for destruction."""
    try:
        kms = build_service("cloudkms", "v1")
        keys = _list_all_keys(project_id)
        issues = []

        for key in keys:
            versions = kms.projects().locations().keyRings().cryptoKeys(
            ).cryptoKeyVersions().list(
                parent=key["name"]
            ).execute().get("cryptoKeyVersions", [])

            for v in versions:
                if v.get("state") == "DISABLED":
                    issues.append(
                        f"{key['name'].split('/')[-1]} "
                        f"v{v['name'].split('/')[-1]} is DISABLED"
                    )

        return AuditResult(
            control_id="KMS-VER",
            title="Disabled KMS key versions found",
            status="WARN" if issues else "PASS",
            severity="LOW",
            resource=project_id,
            details=f"Disabled versions: {', '.join(issues[:5])}" if issues else "No disabled key versions found",
            frameworks=FRAMEWORK_MAP["kms.key_rotation_90"],
            remediation="Schedule destruction of disabled key versions once data is re-encrypted."
        )
    except Exception as e:
        return AuditResult(
            control_id="KMS-VER", title="Disabled KMS key versions found",
            status="ERROR", severity="LOW", resource=project_id,
            details=str(e), frameworks=FRAMEWORK_MAP["kms.key_rotation_90"]
        )