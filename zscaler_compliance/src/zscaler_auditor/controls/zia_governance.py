"""ZIA data protection, administrative access and audit controls."""

from __future__ import annotations

import time

from ..client import ZscalerClient
from ..frameworks import map_many
from ..models import Evidence, Exploitability, Product, Severity, Status
from .base import Control, register

_STALE_ADMIN_DAYS = 90
_PRIVILEGED_ROLES = {"SUPER ADMIN", "SUPERADMIN", "ORG ADMIN"}


def _days_since(epoch_ms: int | None) -> float | None:
    if not epoch_ms:
        return None
    return (time.time() - (epoch_ms / 1000)) / 86400


@register
class DLPRulesEnforce(Control):
    control_id = "ZS-ZIA-30"
    title = "Web DLP rules block rather than merely log sensitive-data egress"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Checks each enabled Web DLP rule's action, and whether an incident "
        "receiver and auditor are attached."
    )
    rationale = (
        "A DLP rule in ALLOW/monitor mode produces evidence of a breach after "
        "it happens. For regulated data classes - PHI, cardholder data - the "
        "control objective is prevention, and an unattached incident receiver "
        "means nobody is reviewing the evidence either."
    )
    remediation = (
        "ZIA Admin > Policy > Data Loss Prevention: set regulated-data rules to "
        "BLOCK, assign an auditor, and enable the Zscaler Incident Receiver so "
        "match evidence is retained for investigation."
    )
    frameworks = map_many(
        NIST=["SC-7", "AC-3", "AU-2"],
        CIS="3.3",
        SOC2=["CC6.7", "CC7.2"],
        ISO=["A.8.20", "A.8.15"],
        HIPAA=["164.312(e)(1)", "164.312(b)"],
        PCI=["1.3", "10.2"],
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "An insider (or an implant using the user's browser session) uploads a "
        "PHI extract to personal cloud storage. The monitor-mode rule records "
        "the match and lets the upload complete."
    )
    mitre_attack = ["T1567.002", "T1530"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/webDlpRules") or []
        enabled = [r for r in rules if str(r.get("state", "")).upper() == "ENABLED"]
        weak = [r for r in enabled if str(r.get("action", "")).upper() != "BLOCK"]
        no_receiver = [r for r in enabled if not r.get("zscalerIncidentReceiver")]

        evidence = [
            Evidence(
                resource_type="web_dlp_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={
                    "action": r.get("action"),
                    "severity": r.get("severity"),
                    "auditor": (r.get("auditor") or {}).get("name") if r.get("auditor") else None,
                    "zscalerIncidentReceiver": r.get("zscalerIncidentReceiver"),
                    "withoutContentInspection": r.get("withoutContentInspection"),
                },
                expected={"action": "BLOCK", "zscalerIncidentReceiver": True},
                api_path="/webDlpRules",
            )
            for r in enabled
        ]
        if not enabled:
            return Status.FAIL, evidence, "No enabled Web DLP rules in the tenant."
        problems: list[str] = []
        if weak:
            problems.append(
                f"{len(weak)} of {len(enabled)} rule(s) monitor without blocking"
            )
        if no_receiver:
            problems.append(f"{len(no_receiver)} rule(s) have no incident receiver")
        if not problems:
            return Status.PASS, evidence, ""
        return Status.FAIL, evidence, "; ".join(problems) + "."


@register
class AdminPasswordLoginRestricted(Control):
    control_id = "ZS-ZIA-31"
    title = "Privileged admins authenticate via SSO, not local password login"
    product = Product.ZIA
    severity = Severity.CRITICAL
    description = (
        "Flags Super Admin accounts with isPasswordLoginAllowed=true, which "
        "bypasses the IdP and therefore the organisation's MFA and conditional "
        "access."
    )
    rationale = (
        "A ZIA Super Admin can disable inspection, rewrite policy and export "
        "logs for the whole organisation. A local password on that account is "
        "an MFA bypass for the most privileged role in the platform. One "
        "break-glass account is defensible; a population of them is not."
    )
    remediation = (
        "ZIA Admin > Administration > Administrator Management: set privileged "
        "admins to SSO-only, retain at most one documented break-glass account "
        "with a vaulted credential and alerting on its use."
    )
    frameworks = map_many(
        NIST=["IA-2", "AC-2", "AC-6", "IA-5"],
        CIS=["5.4", "6.5"],
        SOC2="CC6.1",
        ISO=["A.5.15", "A.5.18"],
        HIPAA="164.312(d)",
        PCI=["8.4", "7.2"],
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Credential from an infostealer log or password reuse authenticates "
        "directly to the ZIA admin portal, skipping the IdP entirely. The "
        "attacker adds a global SSL bypass for their own infrastructure and "
        "the tenant is blind to their traffic."
    )
    mitre_attack = ["T1078.004", "T1556", "T1562.001"]

    async def check(self, client: ZscalerClient):
        admins = await client.zia("/adminUsers") or []
        offenders = [
            a
            for a in admins
            if not a.get("disabled")
            and a.get("isPasswordLoginAllowed")
            and str((a.get("role") or {}).get("name", "")).upper() in _PRIVILEGED_ROLES
        ]
        evidence = [
            Evidence(
                resource_type="admin_user",
                resource_id=str(a.get("id")),
                resource_name=str(a.get("loginName")),
                observed={
                    "role": (a.get("role") or {}).get("name"),
                    "isPasswordLoginAllowed": a.get("isPasswordLoginAllowed"),
                    "adminScopeType": a.get("adminScopeType"),
                },
                expected={"isPasswordLoginAllowed": False},
                api_path="/adminUsers",
            )
            for a in offenders
        ]
        if not offenders:
            return Status.PASS, evidence, ""
        if len(offenders) == 1:
            return (
                Status.WARN,
                evidence,
                "One privileged password-login account; confirm it is the "
                "documented break-glass account.",
            )
        return (
            Status.FAIL,
            evidence,
            f"{len(offenders)} privileged accounts can log in with a local password.",
        )


@register
class StaleAdminAccounts(Control):
    control_id = "ZS-ZIA-32"
    title = "No enabled administrator account is dormant"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        f"Flags enabled admin accounts with no login in {_STALE_ADMIN_DAYS} days."
    )
    rationale = (
        "Dormant admin accounts are the residue of offboarding that stopped at "
        "the IdP. They retain full platform privilege, nobody watches their "
        "login alerts, and their credentials are the oldest in the tenant."
    )
    remediation = (
        "Disable or delete dormant admin accounts, and add ZIA to the joiner/"
        "mover/leaver checklist so SCIM deprovisioning covers the admin plane "
        "as well as the user plane."
    )
    frameworks = map_many(
        NIST=["AC-2", "AC-6"],
        CIS="5.4",
        SOC2="CC6.1",
        ISO="A.5.18",
        HIPAA="164.312(a)(1)",
        PCI="7.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "A departed contractor's admin credential, still valid, is reused from "
        "a breach corpus. Because the account is dormant, its first successful "
        "login in a year raises no behavioural alert anywhere."
    )
    mitre_attack = ["T1078.002", "T1098"]

    async def check(self, client: ZscalerClient):
        admins = await client.zia("/adminUsers") or []
        stale = []
        for admin in admins:
            if admin.get("disabled"):
                continue
            age = _days_since(admin.get("lastLoginTime"))
            if age is not None and age > _STALE_ADMIN_DAYS:
                stale.append((admin, age))

        evidence = [
            Evidence(
                resource_type="admin_user",
                resource_id=str(a.get("id")),
                resource_name=str(a.get("loginName")),
                observed={
                    "role": (a.get("role") or {}).get("name"),
                    "days_since_login": round(age),
                },
                expected={"days_since_login": f"<= {_STALE_ADMIN_DAYS}"},
                api_path="/adminUsers",
            )
            for a, age in stale
        ]
        if not stale:
            return Status.PASS, evidence, ""
        return (
            Status.FAIL,
            evidence,
            f"{len(stale)} dormant admin account(s) beyond {_STALE_ADMIN_DAYS} days.",
        )


@register
class IdentityProvisioningAutomated(Control):
    control_id = "ZS-ZIA-33"
    title = "SAML SSO and SCIM provisioning are both enabled"
    product = Product.ZIA
    severity = Severity.HIGH
    description = "Checks the tenant authentication settings for SAML and SCIM."
    rationale = (
        "SAML without SCIM means users authenticate through the IdP but their "
        "group memberships and deprovisioning do not follow. Policy then keys "
        "off stale directory attributes, and a disabled employee keeps their "
        "ZIA entitlements."
    )
    remediation = (
        "ZIA Admin > Administration > Authentication Settings: enable SAML with "
        "the IdP, then configure SCIM provisioning and confirm deprovisioning "
        "events propagate within the SLA."
    )
    frameworks = map_many(
        NIST=["IA-2", "AC-2"],
        CIS=["5.4", "6.3"],
        SOC2="CC6.1",
        ISO="A.5.18",
        HIPAA="164.312(d)",
        PCI="8.4",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "A terminated employee's account is disabled in the IdP but remains "
        "provisioned in ZIA, so their exceptions and policy group memberships "
        "persist and can be reached with a cached session or a local password."
    )
    mitre_attack = ["T1078.004"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/authSettings")
        saml = bool(settings.get("samlEnabled"))
        scim = bool(settings.get("scimEnabled"))
        evidence = [
            Evidence(
                resource_type="auth_settings",
                resource_id="tenant",
                resource_name="Authentication Settings",
                observed={
                    "samlEnabled": saml,
                    "scimEnabled": scim,
                    "autoProvision": settings.get("autoProvision"),
                    "passwordStrength": settings.get("passwordStrength"),
                    "passwordExpiry": settings.get("passwordExpiry"),
                },
                expected={"samlEnabled": True, "scimEnabled": True},
                api_path="/authSettings",
            )
        ]
        if saml and scim:
            return Status.PASS, evidence, ""
        if saml:
            return Status.FAIL, evidence, "SAML is enabled but SCIM provisioning is not."
        return Status.FAIL, evidence, "SAML SSO is not enabled for the tenant."


@register
class AuditLogRetention(Control):
    control_id = "ZS-ZIA-34"
    title = "Audit log retention and log streaming meet investigation needs"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = (
        "Checks in-tenant audit retention and that a log stream (NSS or LSS) is "
        "feeding an external system."
    )
    rationale = (
        "Median dwell time exceeds the default in-console retention window. "
        "Without an external stream, the logs covering the start of an incident "
        "have already aged out by the time the incident is detected."
    )
    remediation = (
        "Enable NSS/Cloud NSS feeds to the SIEM, retain at least 12 months of "
        "audit records externally, and verify the feed with a synthetic event "
        "on a schedule."
    )
    frameworks = map_many(
        NIST=["AU-2", "AU-6", "AU-12"],
        CIS="8.2",
        SOC2="CC7.2",
        ISO=["A.8.15", "A.8.16"],
        HIPAA="164.312(b)",
        PCI="10.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N"
    exploitability = Exploitability.THEORETICAL
    attack_scenario = (
        "An intrusion detected at day 120 cannot be scoped: the admin-action "
        "and web logs covering initial access expired at day 30 and were never "
        "streamed anywhere."
    )
    mitre_attack = ["T1070", "T1562.008"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/auditSettings")
        retention = int(settings.get("auditLogRetentionDays") or 0)
        streaming = bool(settings.get("nssServerEnabled"))
        evidence = [
            Evidence(
                resource_type="audit_settings",
                resource_id="tenant",
                resource_name="Audit & Session Settings",
                observed={
                    "auditLogRetentionDays": retention,
                    "nssServerEnabled": streaming,
                    "sessionTimeoutMinutes": settings.get("sessionTimeoutMinutes"),
                },
                expected={"auditLogRetentionDays": ">= 180", "nssServerEnabled": True},
                api_path="/auditSettings",
            )
        ]
        if streaming and retention >= 180:
            return Status.PASS, evidence, ""
        if streaming:
            return (
                Status.WARN,
                evidence,
                f"In-tenant retention is {retention} days; external stream is active.",
            )
        return Status.FAIL, evidence, "No external log stream configured."


@register
class AdminSessionTimeout(Control):
    control_id = "ZS-ZIA-35"
    title = "Administrator session timeout is bounded"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = "Checks the admin console idle session timeout."
    rationale = (
        "A multi-hour admin session is a long-lived, highly-privileged token "
        "sitting in a browser on an endpoint that may itself be compromised."
    )
    remediation = (
        "ZIA Admin > Administration > Advanced Settings: reduce the admin "
        "session timeout to 60 minutes or less."
    )
    frameworks = map_many(
        NIST=["AC-2", "AC-17"], CIS="5.4", SOC2="CC6.1", ISO="A.5.15", PCI="8.4"
    )
    cvss_vector = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:N"
    exploitability = Exploitability.PROOF_OF_CONCEPT
    attack_scenario = (
        "Malware on an administrator's workstation steals the console session "
        "cookie; an eight-hour timeout gives the attacker a full working day of "
        "authenticated admin access without touching credentials or MFA."
    )
    mitre_attack = ["T1539", "T1550.004"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/auditSettings")
        timeout = int(settings.get("sessionTimeoutMinutes") or 0)
        evidence = [
            Evidence(
                resource_type="audit_settings",
                resource_id="tenant",
                resource_name="Audit & Session Settings",
                observed={"sessionTimeoutMinutes": timeout},
                expected={"sessionTimeoutMinutes": "<= 60"},
                api_path="/auditSettings",
            )
        ]
        if not timeout:
            return Status.SKIP, evidence, "Tenant does not expose a session timeout."
        if timeout <= 60:
            return Status.PASS, evidence, ""
        return Status.WARN, evidence, f"Admin sessions idle out after {timeout} minutes."
