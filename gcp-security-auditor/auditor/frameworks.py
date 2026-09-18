# auditor/frameworks.py
"""
Central framework mapping registry.
Each key is a GCP control domain. Values map to control IDs across
CIS GCP v2.0, NIST 800-53 Rev5, SOC2 Trust Services, and ISO 27001.
"""

FRAMEWORK_MAP = {

    # ── IAM ────────────────────────────────────────────────────────────────
    "iam.sa_user_managed_keys": {
        "CIS":  "1.4",
        "NIST": "IA-5, AC-2",        # Authenticator Mgmt, Account Mgmt
        "SOC2": "CC6.1, CC6.3",
        "ISO":  "A.9.2.4",
    },
    "iam.primitive_roles": {
        "CIS":  "1.5",
        "NIST": "AC-3, AC-6",        # Access Enforcement, Least Privilege
        "SOC2": "CC6.3",
        "ISO":  "A.9.2.2",
    },
    "iam.sa_key_rotation": {
        "CIS":  "1.7",
        "NIST": "IA-5(1)",           # Authenticator Mgmt: Password-Based Auth
        "SOC2": "CC6.1",
        "ISO":  "A.9.2.4",
    },
    "iam.corporate_credentials": {
        "CIS":  "1.1",
        "NIST": "IA-2, AC-2",
        "SOC2": "CC6.1",
        "ISO":  "A.9.2.1",
    },

    # ── Compute ────────────────────────────────────────────────────────────
    "compute.os_login": {
        "CIS":  "4.4",
        "NIST": "AC-3, IA-2",
        "SOC2": "CC6.1",
        "ISO":  "A.9.4.2",
    },
    "compute.serial_port_disabled": {
        "CIS":  "4.5",
        "NIST": "CM-7",              # Least Functionality
        "SOC2": "CC6.6",
        "ISO":  "A.9.4.4",
    },
    "compute.public_ip": {
        "CIS":  "4.9",
        "NIST": "SC-7, AC-17",       # Boundary Protection, Remote Access
        "SOC2": "CC6.6",
        "ISO":  "A.13.1.1",
    },
    "compute.shielded_vm": {
        "CIS":  "4.8",
        "NIST": "SI-7, SC-28",       # Software Integrity, Data at Rest
        "SOC2": "CC6.7",
        "ISO":  "A.12.6.1",
    },
    "compute.disk_encryption": {
        "CIS":  "4.7",
        "NIST": "SC-28",             # Protection of Info at Rest
        "SOC2": "CC6.7",
        "ISO":  "A.10.1.1",
    },

    # ── Storage ────────────────────────────────────────────────────────────
    "storage.public_access": {
        "CIS":  "5.1",
        "NIST": "AC-3, AC-22",       # Access Enforcement, Publicly Accessible Content
        "SOC2": "CC6.6",
        "ISO":  "A.13.1.1",
    },
    "storage.uniform_bucket_access": {
        "CIS":  "5.2",
        "NIST": "AC-3",
        "SOC2": "CC6.1",
        "ISO":  "A.9.4.1",
    },
    "storage.bucket_versioning": {
        "CIS":  "5.3",
        "NIST": "CP-9, SI-12",       # Info Backup, Info Management
        "SOC2": "A1.2",
        "ISO":  "A.12.3.1",
    },
    "storage.bucket_logging": {
        "CIS":  "5.4",
        "NIST": "AU-2, AU-12",       # Audit Events, Audit Record Generation
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.1",
    },
    "storage.kms_encryption": {
        "CIS":  "5.5",
        "NIST": "SC-28, SC-12",      # Data at Rest, Crypto Key Establishment
        "SOC2": "CC6.7",
        "ISO":  "A.10.1.1",
    },

    # ── Network / VPC ──────────────────────────────────────────────────────
    "network.ssh_open": {
        "CIS":  "3.6",
        "NIST": "SC-7, AC-17",
        "SOC2": "CC6.6",
        "ISO":  "A.13.1.2",
    },
    "network.rdp_open": {
        "CIS":  "3.7",
        "NIST": "SC-7, AC-17",
        "SOC2": "CC6.6",
        "ISO":  "A.13.1.2",
    },
    "network.vpc_flow_logs": {
        "CIS":  "3.9",
        "NIST": "AU-2, SI-4",        # Audit Events, System Monitoring
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.1",
    },
    "network.dnssec": {
        "CIS":  "3.3",
        "NIST": "SC-20, SC-21",      # Secure Name / Address Resolution
        "SOC2": "CC6.6",
        "ISO":  "A.13.1.1",
    },
    "network.private_google_access": {
        "CIS":  "3.8",
        "NIST": "SC-7",
        "SOC2": "CC6.6",
        "ISO":  "A.13.1.3",
    },

    # ── Logging & Monitoring ────────────────────────────────────────────────
    "logging.audit_logs": {
        "CIS":  "2.1",
        "NIST": "AU-2, AU-3, AU-12",
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.1",
    },
    "logging.log_metric_root_login": {
        "CIS":  "2.4",
        "NIST": "AC-2(4), AU-6",     # Automated Audit Actions, Audit Review
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.3",
    },
    "logging.log_metric_firewall_changes": {
        "CIS":  "2.7",
        "NIST": "CM-3, AU-6",        # Configuration Change Control
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.1",
    },
    "logging.log_sinks": {
        "CIS":  "2.2",
        "NIST": "AU-9, AU-4",        # Audit Info Protection, Audit Log Storage
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.2",
    },
    "logging.retention_policy": {
        "CIS":  "2.3",
        "NIST": "AU-11",             # Audit Record Retention
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.1",
    },

    # ── KMS ────────────────────────────────────────────────────────────────
    "kms.key_rotation_90": {
        "CIS":  "1.10",
        "NIST": "SC-12, IA-5(1)",
        "SOC2": "CC6.1",
        "ISO":  "A.10.1.2",
    },
    "kms.separation_of_duties": {
        "CIS":  "1.11",
        "NIST": "AC-5",              # Separation of Duties
        "SOC2": "CC6.3",
        "ISO":  "A.6.1.2",
    },
    "kms.key_access_logging": {
        "CIS":  "1.10",
        "NIST": "AU-2, AU-12",
        "SOC2": "CC7.2",
        "ISO":  "A.12.4.1",
    },
}