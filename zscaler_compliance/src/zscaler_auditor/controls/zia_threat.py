"""ZIA sandbox, advanced threat protection and malware engine controls."""

from __future__ import annotations

from ..client import ZscalerClient
from ..frameworks import map_many
from ..models import Evidence, Exploitability, Product, Severity, Status
from .base import Control, register

# ATP toggles that should be on in any tenant, mapped to why they matter.
_REQUIRED_ATP = {
    "cmdCtlServerBlocked": "known C2 servers",
    "cmdCtlTrafficBlocked": "C2 traffic patterns",
    "malwareSitesBlocked": "known malware hosts",
    "knownPhishingSitesBlocked": "known phishing sites",
    "suspectedPhishingSitesBlocked": "suspected phishing sites",
    "browserExploitsBlocked": "browser exploit kits",
    "fileFormatVunerabilitesBlocked": "malicious document formats",
    "cryptoMiningBlocked": "cryptomining",
    "dnsOverHttpsBlocked": "unsanctioned DNS-over-HTTPS",
}

_REQUIRED_MALWARE = {
    "virusBlocked": "viruses",
    "trojanBlocked": "trojans",
    "wormBlocked": "worms",
    "ransomwareBlocked": "ransomware",
    "remoteAccessToolBlocked": "remote access tools",
    "unwantedApplicationsBlocked": "potentially unwanted applications",
}


@register
class SandboxQuarantineFirstSeen(Control):
    control_id = "ZS-ZIA-20"
    title = "Cloud Sandbox quarantines first-seen files rather than allowing and scanning"
    product = Product.ZIA
    severity = Severity.CRITICAL
    description = (
        "Checks the sandbox 'first-time action' setting for files with no prior "
        "verdict."
    )
    rationale = (
        "'Allow and scan' delivers the file to the endpoint while analysis runs. "
        "For a targeted payload - which is by definition first-seen - that is "
        "detection after execution, not prevention."
    )
    remediation = (
        "ZIA Admin > Policy > Sandbox: set the first-time action to Quarantine "
        "for executables, archives and script types, and enable AI Instant "
        "Verdict to keep the latency cost low."
    )
    frameworks = map_many(
        NIST=["SI-3", "SC-18"],
        CIS="10.1",
        SOC2=["CC6.8", "CC7.1"],
        ISO="A.8.7",
        HIPAA="164.308(a)(5)",
        PCI="5.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Operator compiles a unique dropper per target, so no hash verdict "
        "exists. ZIA passes it through while the sandbox detonates; the payload "
        "executes on the endpoint minutes before the verdict lands."
    )
    mitre_attack = ["T1204.002", "T1027"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/sandbox/settings")
        operation = str(settings.get("firstTimeOperation", "")).upper()
        quarantine = bool(settings.get("enableQuarantine"))
        evidence = [
            Evidence(
                resource_type="sandbox_settings",
                resource_id="tenant",
                resource_name="Cloud Sandbox",
                observed={
                    "firstTimeEnable": settings.get("firstTimeEnable"),
                    "firstTimeOperation": settings.get("firstTimeOperation"),
                    "enableQuarantine": settings.get("enableQuarantine"),
                    "fileTypeCategories": settings.get("fileTypeCategories"),
                },
                expected={
                    "firstTimeOperation": "QUARANTINE",
                    "enableQuarantine": True,
                },
                api_path="/sandbox/settings",
            )
        ]
        if not settings.get("firstTimeEnable"):
            return Status.FAIL, evidence, "First-time file analysis is disabled entirely."
        if quarantine and operation == "QUARANTINE":
            return Status.PASS, evidence, ""
        return (
            Status.FAIL,
            evidence,
            f"First-time action is {operation or 'unset'} with quarantine "
            f"{'on' if quarantine else 'off'}.",
        )


@register
class AdvancedThreatProtectionCoverage(Control):
    control_id = "ZS-ZIA-21"
    title = "Advanced Threat Protection categories are all set to block"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Enumerates the ATP engine toggles and reports any left unblocked."
    )
    rationale = (
        "Each ATP toggle corresponds to a distinct detection family. Tenants "
        "commonly leave cryptomining and DoH unblocked as 'low impact', which "
        "are precisely the two an attacker uses for resource abuse and for "
        "evading DNS-based detection."
    )
    remediation = (
        "ZIA Admin > Policy > Advanced Threat Protection: set every category to "
        "Block, then tune with explicit allowlist rules rather than by "
        "disabling an engine."
    )
    frameworks = map_many(
        NIST=["SI-3", "SI-4", "SC-7"],
        CIS=["10.1", "9.3"],
        SOC2=["CC6.8", "CC7.1"],
        ISO="A.8.7",
        PCI="5.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:L"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "With DNS-over-HTTPS unblocked, the implant resolves its C2 through a "
        "public DoH resolver, bypassing every DNS-based detection the SOC "
        "built its hunting on."
    )
    mitre_attack = ["T1071.004", "T1496", "T1568.002"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/cyberThreatProtection/advancedThreatSettings")
        unblocked = {
            key: label for key, label in _REQUIRED_ATP.items() if not settings.get(key)
        }
        evidence = [
            Evidence(
                resource_type="atp_settings",
                resource_id="tenant",
                resource_name="Advanced Threat Protection",
                observed={key: settings.get(key) for key in _REQUIRED_ATP},
                expected={key: True for key in _REQUIRED_ATP},
                api_path="/cyberThreatProtection/advancedThreatSettings",
            )
        ]
        if not unblocked:
            return Status.PASS, evidence, ""
        labels = ", ".join(sorted(unblocked.values()))
        status = Status.FAIL if len(unblocked) > 2 else Status.WARN
        return status, evidence, f"Unblocked: {labels}."


@register
class MalwareEngineCoverage(Control):
    control_id = "ZS-ZIA-22"
    title = "Malware protection blocks all payload classes in both directions"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Checks the malware engine's per-class block toggles and that both "
        "inbound and outbound traffic are inspected."
    )
    rationale = (
        "Outbound inspection is the one most often left off. It is what catches "
        "an internal host serving malware to partners and turns a single "
        "compromise into a third-party incident."
    )
    remediation = (
        "ZIA Admin > Policy > Malware Protection: block every payload class and "
        "enable both inbound and outbound inspection."
    )
    frameworks = map_many(
        NIST="SI-3",
        CIS="10.1",
        SOC2="CC6.8",
        ISO="A.8.7",
        HIPAA="164.308(a)(5)",
        PCI="5.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "A commodity RAT is delivered as a signed installer. With "
        "remote-access-tool blocking off it is not treated as malware, and with "
        "outbound inspection off the host then distributes it internally and to "
        "partners unchecked."
    )
    mitre_attack = ["T1219", "T1105"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/malwareProtectionPolicy")
        unblocked = {
            key: label
            for key, label in _REQUIRED_MALWARE.items()
            if not settings.get(key)
        }
        directions = {
            "inspectInbound": bool(settings.get("inspectInbound")),
            "inspectOutbound": bool(settings.get("inspectOutbound")),
        }
        evidence = [
            Evidence(
                resource_type="malware_settings",
                resource_id="tenant",
                resource_name="Malware Protection",
                observed={
                    **{k: settings.get(k) for k in _REQUIRED_MALWARE},
                    **directions,
                },
                expected={
                    **{k: True for k in _REQUIRED_MALWARE},
                    "inspectInbound": True,
                    "inspectOutbound": True,
                },
                api_path="/malwareProtectionPolicy",
            )
        ]
        problems: list[str] = []
        if unblocked:
            problems.append("unblocked classes: " + ", ".join(sorted(unblocked.values())))
        missing_dirs = [k for k, v in directions.items() if not v]
        if missing_dirs:
            problems.append("inspection off for: " + ", ".join(missing_dirs))
        if not problems:
            return Status.PASS, evidence, ""
        return Status.FAIL, evidence, "; ".join(problems) + "."


@register
class ThreatRiskTolerance(Control):
    control_id = "ZS-ZIA-23"
    title = "Page Risk Index tolerance is set conservatively"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = (
        "Checks the ATP risk-tolerance threshold above which pages are blocked."
    )
    rationale = (
        "The Page Risk Index scores a page's structural risk indicators. A "
        "permissive threshold means only the most blatant pages are stopped, "
        "and the index stops contributing to defence in depth."
    )
    remediation = (
        "ZIA Admin > Policy > Advanced Threat Protection: lower the risk "
        "tolerance to 40 or below, monitoring the block log for a week before "
        "tightening further."
    )
    frameworks = map_many(NIST=["SI-3", "SI-4"], CIS="9.3", SOC2="CC7.1", ISO="A.8.23")
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    exploitability = Exploitability.PROOF_OF_CONCEPT
    attack_scenario = (
        "A newly-registered domain hosting an obfuscated credential-harvest "
        "page scores just under the tolerance threshold and loads normally."
    )
    mitre_attack = ["T1566.002"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/cyberThreatProtection/advancedThreatSettings")
        tolerance = settings.get("riskTolerance")
        evidence = [
            Evidence(
                resource_type="atp_settings",
                resource_id="tenant",
                resource_name="Advanced Threat Protection",
                observed={"riskTolerance": tolerance},
                expected={"riskTolerance": "<= 40"},
                api_path="/cyberThreatProtection/advancedThreatSettings",
            )
        ]
        if tolerance is None:
            return Status.SKIP, evidence, "Tenant does not expose riskTolerance."
        if int(tolerance) <= 40:
            return Status.PASS, evidence, ""
        return Status.WARN, evidence, f"Risk tolerance is {tolerance}."
