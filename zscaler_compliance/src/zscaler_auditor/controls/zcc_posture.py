"""Zscaler Client Connector (ZCC) enforcement and device-hygiene controls.

ZIA and ZPA policy only apply to traffic that reaches them. The client
connector is what puts traffic on that path, so its tamper resistance and
forwarding behaviour are the foundation the other two products stand on.
"""

from __future__ import annotations

from ..client import ZscalerClient
from ..frameworks import map_many
from ..models import Evidence, Exploitability, Product, Severity, Status
from .base import Control, register

# Minimum agent version considered current for this catalogue revision.
_MIN_AGENT_VERSION = (4, 4)


def _parse_version(value: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in str(value).split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            break
    return tuple(parts) or (0,)


def _active(profile: dict) -> bool:
    return str(profile.get("active", "0")) == "1"


@register
class ConnectorTamperProtection(Control):
    control_id = "ZS-ZCC-01"
    title = "Client Connector profiles prevent users disabling or uninstalling the agent"
    product = Product.ZCC
    severity = Severity.CRITICAL
    description = (
        "Checks each active app profile for logout, disable and uninstall "
        "passwords plus anti-tampering."
    )
    rationale = (
        "If a user - or malware running as that user - can disable the "
        "connector, every ZIA and ZPA control evaporates for that device at "
        "will. Tamper protection is what makes the rest of the tenant's policy "
        "an actual control rather than a default."
    )
    remediation = (
        "ZCC Admin > App Profiles: set logout, disable and uninstall passwords "
        "on every active profile, enable Anti-Tampering and Strict Enforcement, "
        "and store the passwords in the privileged-access vault."
    )
    frameworks = map_many(
        NIST=["CM-7", "SI-4", "SC-7"],
        CIS=["4.1", "13.4"],
        SOC2=["CC6.6", "CC6.8"],
        ISO=["A.8.20", "A.8.16"],
        PCI="1.3",
    )
    cvss_vector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Initial-access payload runs as the logged-in user and shuts the "
        "connector down as a first action. The endpoint drops off the Zscaler "
        "data path entirely, so subsequent C2, payload staging and exfiltration "
        "never appear in any ZIA or ZPA log."
    )
    mitre_attack = ["T1562.001", "T1562.004", "T1489"]

    async def check(self, client: ZscalerClient):
        profiles = await client.zcc("/getAppProfiles") or []
        active = [p for p in profiles if _active(p)]
        offenders = []
        for profile in active:
            missing = [
                field
                for field in ("logoutPassword", "disablePassword", "uninstallPassword")
                if not str(profile.get(field, "")).strip()
            ]
            if missing or not profile.get("enableAntiTampering"):
                offenders.append((profile, missing))

        evidence = [
            Evidence(
                resource_type="zcc_app_profile",
                resource_id=str(p.get("id")),
                resource_name=str(p.get("name")),
                observed={
                    "missing_passwords": missing,
                    "enableAntiTampering": p.get("enableAntiTampering"),
                    "strictEnforcement": p.get("strictEnforcement"),
                },
                expected={
                    "missing_passwords": [],
                    "enableAntiTampering": True,
                },
                api_path="/getAppProfiles",
            )
            for p, missing in offenders
        ]
        if not active:
            return Status.FAIL, [], "No active Client Connector app profiles."
        if offenders:
            names = ", ".join(str(p.get("name")) for p, _ in offenders)
            return Status.FAIL, evidence, f"Tamper-protection gaps in: {names}."
        return Status.PASS, evidence, ""


@register
class TrustedNetworkForwarding(Control):
    control_id = "ZS-ZCC-02"
    title = "Forwarding profiles tunnel traffic on trusted networks as well as off them"
    product = Product.ZCC
    severity = Severity.HIGH
    description = (
        "Flags forwarding profiles whose on-trusted-network action is NONE or "
        "DIRECT rather than TUNNEL."
    )
    rationale = (
        "'Trusted network' means the office LAN, which is exactly where lateral "
        "movement happens. Sending that traffic direct assumes a perimeter the "
        "organisation bought Zscaler to stop relying on, and creates an "
        "inspection gap an attacker can reach by being on-site or on VPN."
    )
    remediation = (
        "ZCC Admin > Forwarding Profiles: set the on-trusted-network action to "
        "Tunnel (Z-Tunnel 2.0). If on-premises appliances handle egress today, "
        "plan the cutover rather than leaving a permanent bypass."
    )
    frameworks = map_many(
        NIST=["SC-7", "AC-17"],
        CIS=["12.2", "13.4"],
        SOC2="CC6.6",
        ISO="A.8.20",
        PCI="1.3",
    )
    cvss_vector = "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "Attacker establishes a foothold on a device while it is on the "
        "corporate LAN. Traffic goes direct, bypassing URL filtering, TLS "
        "inspection and sandboxing, so the C2 channel establishes cleanly and "
        "is invisible to the SWG logs the SOC monitors."
    )
    mitre_attack = ["T1562.001", "T1071"]

    async def check(self, client: ZscalerClient):
        profiles = await client.zcc("/getForwardingProfiles") or []
        offenders = [
            p
            for p in profiles
            if str(p.get("onTrustedNetwork", "")).upper() not in ("TUNNEL", "TUNNEL_2")
        ]
        evidence = [
            Evidence(
                resource_type="zcc_forwarding_profile",
                resource_id=str(p.get("id")),
                resource_name=str(p.get("name")),
                observed={
                    "onTrustedNetwork": p.get("onTrustedNetwork"),
                    "offTrustedNetwork": p.get("offTrustedNetwork"),
                    "tunnelDriverType": p.get("tunnelDriverType"),
                },
                expected={"onTrustedNetwork": "TUNNEL"},
                api_path="/getForwardingProfiles",
            )
            for p in offenders
        ]
        if not profiles:
            return Status.SKIP, [], "No forwarding profiles returned."
        if offenders:
            names = ", ".join(str(p.get("name")) for p in offenders)
            return Status.FAIL, evidence, f"Profile(s) bypassing on trusted networks: {names}."
        return Status.PASS, evidence, ""


@register
class BothServicesEnabled(Control):
    control_id = "ZS-ZCC-03"
    title = "Active app profiles enable both ZIA and ZPA services"
    product = Product.ZCC
    severity = Severity.MEDIUM
    description = "Checks the enableZia / enableZpa flags on active app profiles."
    rationale = (
        "A profile with one service disabled leaves that device outside either "
        "the web security or the private access control plane, usually as a "
        "leftover from a phased rollout."
    )
    remediation = (
        "ZCC Admin > App Profiles: enable both services on profiles intended "
        "for full coverage, or rename the profile to make its limited scope "
        "explicit and document why."
    )
    frameworks = map_many(NIST=["SC-7", "CM-7"], CIS="12.2", SOC2="CC6.6", ISO="A.8.20")
    cvss_vector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
    exploitability = Exploitability.THEORETICAL
    attack_scenario = (
        "Devices in a partially-configured profile are outside the expected "
        "control coverage, creating a population the SOC's detection baselines "
        "do not account for."
    )
    mitre_attack = ["T1562"]

    async def check(self, client: ZscalerClient):
        profiles = await client.zcc("/getAppProfiles") or []
        active = [p for p in profiles if _active(p)]
        offenders = [p for p in active if not (p.get("enableZia") and p.get("enableZpa"))]
        evidence = [
            Evidence(
                resource_type="zcc_app_profile",
                resource_id=str(p.get("id")),
                resource_name=str(p.get("name")),
                observed={"enableZia": p.get("enableZia"), "enableZpa": p.get("enableZpa")},
                expected={"enableZia": True, "enableZpa": True},
                api_path="/getAppProfiles",
            )
            for p in offenders
        ]
        if offenders:
            return Status.WARN, evidence, f"{len(offenders)} profile(s) enable only one service."
        return Status.PASS, evidence, ""


@register
class AgentVersionCurrency(Control):
    control_id = "ZS-ZCC-04"
    title = "Enrolled devices run a current Client Connector build"
    product = Product.ZCC
    severity = Severity.MEDIUM
    description = (
        f"Flags registered devices below Client Connector "
        f"{_MIN_AGENT_VERSION[0]}.{_MIN_AGENT_VERSION[1]}."
    )
    rationale = (
        "The connector is a privileged endpoint agent with a network driver. "
        "Old builds miss both security fixes and the enforcement features later "
        "policy assumes is present."
    )
    remediation = (
        "ZCC Admin > Administration > Client Connector Support: set the update "
        "policy to auto-upgrade, then chase the residual devices that are not "
        "checking in."
    )
    frameworks = map_many(
        NIST=["CM-7", "SI-4"],
        CIS="4.1",
        SOC2="CC7.1",
        ISO="A.8.7",
    )
    cvss_vector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    exploitability = Exploitability.PROOF_OF_CONCEPT
    attack_scenario = (
        "A local privilege-escalation issue fixed in a newer connector build "
        "remains exploitable on the stale population, letting a low-privileged "
        "process reach SYSTEM on those endpoints."
    )
    mitre_attack = ["T1068"]

    async def check(self, client: ZscalerClient):
        devices = await client.zcc("/getDevices") or []
        registered = [
            d
            for d in devices
            if str(d.get("registrationState", "")).upper() == "REGISTERED"
        ]
        stale = [
            d
            for d in registered
            if _parse_version(d.get("agentVersion", "0")) < _MIN_AGENT_VERSION
        ]
        evidence = [
            Evidence(
                resource_type="zcc_device",
                resource_id=str(d.get("udid")),
                resource_name=str(d.get("user")),
                observed={
                    "agentVersion": d.get("agentVersion"),
                    "osVersion": d.get("osVersion"),
                },
                expected={
                    "agentVersion": (
                        f">= {_MIN_AGENT_VERSION[0]}.{_MIN_AGENT_VERSION[1]}"
                    )
                },
                api_path="/getDevices",
            )
            for d in stale
        ]
        if not registered:
            return Status.SKIP, [], "No registered devices returned."
        if stale:
            pct = round(len(stale) / len(registered) * 100)
            status = Status.FAIL if pct > 25 else Status.WARN
            return (
                status,
                evidence,
                f"{len(stale)} of {len(registered)} devices ({pct}%) run a stale build.",
            )
        return Status.PASS, evidence, ""
