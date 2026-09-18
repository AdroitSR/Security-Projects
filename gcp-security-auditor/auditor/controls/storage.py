from google.cloud import storage as gcs
from google.api_core.exceptions import Forbidden, NotFound
from ..auth import get_credentials
from ..engine import AuditResult
from ..frameworks import FRAMEWORK_MAP


def _get_client(project_id: str):
    return gcs.Client(project=project_id, credentials=get_credentials())


def check_public_access(project_id: str) -> AuditResult:
    """CIS 5.1 | NIST AC-3, AC-22 — No bucket should allow public access."""
    client = _get_client(project_id)
    public_buckets = []

    for bucket in client.list_buckets():
        try:
            policy = bucket.get_iam_policy(requested_policy_version=3)
            for binding in policy.bindings:
                members = binding.get("members", [])
                if "allUsers" in members or "allAuthenticatedUsers" in members:
                    public_buckets.append(bucket.name)
                    break
        except (Forbidden, NotFound):
            continue

    return AuditResult(
        control_id="STG-5.1",
        title="Publicly accessible buckets",
        status="FAIL" if public_buckets else "PASS",
        severity="CRITICAL",
        resource=project_id,
        details=f"Public buckets: {', '.join(public_buckets)}" if public_buckets else "No publicly accessible buckets found",
        frameworks=FRAMEWORK_MAP["storage.public_access"],
        remediation="Remove allUsers/allAuthenticatedUsers from IAM policies. Enable uniform bucket-level access."
    )


def check_uniform_bucket_access(project_id: str) -> AuditResult:
    """CIS 5.2 | NIST AC-3 — Uniform bucket-level access should be enabled on all buckets."""
    client = _get_client(project_id)
    violations = []

    for bucket in client.list_buckets():
        bucket.reload()
        if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
            violations.append(bucket.name)

    return AuditResult(
        control_id="STG-5.2",
        title="Uniform bucket-level access disabled",
        status="FAIL" if violations else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"ACL-based access on: {', '.join(violations)}" if violations else "Uniform access enabled on all buckets",
        frameworks=FRAMEWORK_MAP["storage.uniform_bucket_access"],
        remediation="Enable uniform bucket-level access to disable per-object ACLs."
    )


def check_bucket_versioning(project_id: str) -> AuditResult:
    """CIS 5.3 | NIST CP-9, SI-12 — Versioning should be enabled on all buckets."""
    client = _get_client(project_id)
    no_versioning = []

    for bucket in client.list_buckets():
        bucket.reload()
        if not bucket.versioning_enabled:
            no_versioning.append(bucket.name)

    return AuditResult(
        control_id="STG-5.3",
        title="Bucket versioning disabled",
        status="FAIL" if no_versioning else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Versioning off on: {', '.join(no_versioning)}" if no_versioning else "Versioning enabled on all buckets",
        frameworks=FRAMEWORK_MAP["storage.bucket_versioning"],
        remediation="Enable versioning to protect against accidental deletion and overwrites."
    )


def check_bucket_logging(project_id: str) -> AuditResult:
    """CIS 5.4 | NIST AU-2, AU-12 — Access logging should be enabled on all buckets."""
    client = _get_client(project_id)
    no_logging = []

    for bucket in client.list_buckets():
        bucket.reload()
        if not bucket.logging:
            no_logging.append(bucket.name)

    return AuditResult(
        control_id="STG-5.4",
        title="Bucket access logging disabled",
        status="FAIL" if no_logging else "PASS",
        severity="MEDIUM",
        resource=project_id,
        details=f"Logging disabled on: {', '.join(no_logging)}" if no_logging else "Access logging enabled on all buckets",
        frameworks=FRAMEWORK_MAP["storage.bucket_logging"],
        remediation="Enable access logging on all buckets and store logs in a dedicated audit bucket."
    )


def check_kms_encryption(project_id: str) -> AuditResult:
    """CIS 5.5 | NIST SC-28, SC-12 — Buckets should use CMEK, not Google-managed keys."""
    client = _get_client(project_id)
    no_cmek = []

    for bucket in client.list_buckets():
        bucket.reload()
        if not bucket.default_kms_key_name:
            no_cmek.append(bucket.name)

    return AuditResult(
        control_id="STG-5.5",
        title="Buckets not using CMEK",
        status="WARN" if no_cmek else "PASS",
        severity="LOW",
        resource=project_id,
        details=f"Google-managed encryption on: {', '.join(no_cmek[:5])}" if no_cmek else "All buckets use CMEK",
        frameworks=FRAMEWORK_MAP["storage.kms_encryption"],
        remediation="Set a default Cloud KMS key on buckets that store sensitive data."
    )


def check_retention_policy(project_id: str) -> AuditResult:
    """NIST AU-11 — Audit log buckets should have a retention policy lock."""
    client = _get_client(project_id)
    no_retention = []

    for bucket in client.list_buckets():
        bucket.reload()
        if bucket.retention_policy is None or not bucket.retention_policy_locked:
            no_retention.append(bucket.name)

    return AuditResult(
        control_id="STG-5.6",
        title="Bucket retention policy not locked",
        status="WARN" if no_retention else "PASS",
        severity="LOW",
        resource=project_id,
        details=f"No locked retention on: {', '.join(no_retention[:5])}" if no_retention else "All buckets have locked retention policies",
        frameworks=FRAMEWORK_MAP["storage.bucket_logging"],
        remediation="Set and lock a retention policy on buckets used for audit logs."
    )