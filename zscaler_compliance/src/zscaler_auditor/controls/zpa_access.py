"""ZPA application segmentation, access policy and identity controls.

ZPA's security value is the *narrowness* of what it publishes. These
controls check that segments stay narrow, that access rules actually
constrain who and what, and that the identity plane behind them is sound.
"""

from __future__ import annotations

from ..client import ZscalerClient
from ..frameworks import map_many
from ..models import Evidence, Exploitability, Product, Severity, Status
from .base import Control, register

_WIDE_PORT_SPAN = 1024
_HIGH_RISK_PORTS = {"22", "3389", "5985", "5986", "1433", "3306", "5432", "445"}


def _port_pairs(segment: dict) -> list[tuple[int, int]]:
    """ZPA returns port ranges as a flat [from, to, from, to, ...] list."""
    raw = segment.get("tcpPortRanges") or []
    pairs: list[tuple[int, int]] = []
    for i in range(0, len(raw) - 1, 2):
        try:
            pairs.append((int(raw[i]), int(raw[i + 1])))
        except (TypeError, ValueError):
            continue
    return pairs


def _operand_types(rule: dict) -> set[str]:
    types: set[str] = set()
    for condition in rule.get("conditions", []):
        for operand in condition.get("operands", []):
            types.add(str(operand.get("objectType", "")).upper())
    return types


@register
class NoWildcardAppSegments(Control):
    control_id = "ZS-ZPA-01"
    title = "No application segment publishes a wildcard domain over a wide port range"
    product = Product.ZPA
    severity = Severity.CRITICAL
    description = (
        "Flags enabled app segments combining a wildcard FQDN with a port span "
        "wider than 1024 ports."
    )
    rationale = (
        "ZPA's premise is that users reach named applications, not networks. A "
        "wildcard segment over the full port range recreates a flat VPN inside "
        "a zero-trust product - every host in the domain, on every port, for "
        "anyone the access policy lets through."
    )
    remediation = (
        "ZPA Admin > Application Segments: replace the wildcard with explicit "
        "FQDNs, narrow the port ranges to the ports each application actually "
        "listens on, and split infrastructure hosts into their own segment "
        "group with a dedicated access rule."
    )
    frameworks = map_many(
        NIST=["AC-3", "AC-6", "SC-7", "AC-17"],
        CIS=["12.2", "13.4"],
        SOC2=["CC6.1", "CC6.6"],
        ISO=["A.8.20", "A.8.21"],
        HIPAA="164.312(a)(1)",
        PCI=["1.3", "7.2"],
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Attacker with one valid user session enumerates the wildcard segment "
        "by resolving internal hostnames, then reaches SMB, RDP and database "
        "ports on every datacenter host - lateral movement delivered by the "
        "remote access product itself."
    )
    mitre_attack = ["T1021", "T1210", "T1046"]

    async def check(self, client: ZscalerClient):
        segments = await client.zpa("/application") or []
        offenders = []
        for segment in segments:
            if not segment.get("enabled", True):
                continue
            domains = [str(d) for d in segment.get("domainNames", [])]
            wildcard = any(d.startswith("*") for d in domains)
            widest = max(
                (hi - lo for lo, hi in _port_pairs(segment)), default=0
            )
            if wildcard and widest > _WIDE_PORT_SPAN:
                offenders.append((segment, widest))

        evidence = [
            Evidence(
                resource_type="app_segment",
                resource_id=str(s.get("id")),
                resource_name=str(s.get("name")),
                observed={
                    "domainNames": s.get("domainNames"),
                    "tcpPortRanges": s.get("tcpPortRanges"),
                    "port_span": span,
                    "segmentGroupName": s.get("segmentGroupName"),
                },
                expected={"domainNames": "explicit FQDNs", "port_span": "narrow"},
                api_path="/application",
            )
            for s, span in offenders
        ]
        if offenders:
            names = ", ".join(str(s.get("name")) for s, _ in offenders)
            return Status.FAIL, evidence, f"Wildcard wide-port segment(s): {names}."
        return Status.PASS, evidence, ""


@register
class AccessRulesRequirePosture(Control):
    control_id = "ZS-ZPA-02"
    title = "Every ALLOW access rule constrains both identity and device posture"
    product = Product.ZPA
    severity = Severity.CRITICAL
    description = (
        "Checks that each enabled ALLOW rule in the access policy carries both "
        "a SCIM/SAML group condition and a POSTURE condition."
    )
    rationale = (
        "An ALLOW rule with only an application condition grants that "
        "application to every authenticated principal on any device. Identity "
        "without posture means a compromised or unmanaged endpoint with valid "
        "credentials is indistinguishable from a corporate laptop."
    )
    remediation = (
        "ZPA Admin > Access Policy: add a SCIM group criterion and a posture "
        "profile criterion (disk encryption, client certificate, or EDR "
        "presence) to every ALLOW rule, starting with rules that publish "
        "infrastructure segment groups."
    )
    frameworks = map_many(
        NIST=["AC-3", "AC-6", "AC-17", "IA-2"],
        CIS=["6.3", "13.4"],
        SOC2="CC6.1",
        ISO=["A.5.15", "A.8.21"],
        HIPAA=["164.312(a)(1)", "164.312(d)"],
        PCI=["7.2", "8.4"],
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Credentials phished from an employee are replayed from the attacker's "
        "own machine. With no posture requirement, ZPA brokers the connection "
        "to internal applications exactly as it would for the real laptop."
    )
    mitre_attack = ["T1078", "T1133", "T1021"]

    async def check(self, client: ZscalerClient):
        policy = await client.zpa("/policySet/rules/policyType/ACCESS_POLICY") or {}
        rules = policy.get("rules", [])
        allow_rules = [r for r in rules if str(r.get("action", "")).upper() == "ALLOW"]
        offenders = []
        for rule in allow_rules:
            types = _operand_types(rule)
            has_identity = bool(types & {"SCIM_GROUP", "SCIM", "SAML", "IDP", "CLIENT_TYPE"})
            has_posture = "POSTURE" in types
            if not (has_identity and has_posture):
                offenders.append((rule, has_identity, has_posture))

        evidence = [
            Evidence(
                resource_type="access_policy_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={
                    "ruleOrder": r.get("ruleOrder"),
                    "condition_types": sorted(_operand_types(r)),
                    "has_identity_condition": ident,
                    "has_posture_condition": posture,
                },
                expected={
                    "has_identity_condition": True,
                    "has_posture_condition": True,
                },
                api_path="/policySet/rules/policyType/ACCESS_POLICY",
            )
            for r, ident, posture in offenders
        ]
        if not allow_rules:
            return Status.SKIP, [], "No ALLOW rules in the access policy."
        if offenders:
            unscoped = [r for r, ident, _ in offenders if not ident]
            detail = (
                f"{len(offenders)} of {len(allow_rules)} ALLOW rule(s) lack "
                f"identity and/or posture conditions"
            )
            if unscoped:
                detail += f"; {len(unscoped)} grant access to any authenticated user"
            return Status.FAIL, evidence, detail + "."
        return Status.PASS, evidence, ""


@register
class NoSegmentBypass(Control):
    control_id = "ZS-ZPA-03"
    title = "No application segment is configured to bypass the ZPA data path"
    product = Product.ZPA
    severity = Severity.HIGH
    description = "Flags enabled segments with bypassType set to ALWAYS."
    rationale = (
        "A bypassed segment is published in the console but never brokered: "
        "traffic goes direct. Its access policy, posture checks and session "
        "logging are all decorative, while the console still shows the "
        "application as protected."
    )
    remediation = (
        "ZPA Admin > Application Segments: set bypass to NEVER and route the "
        "traffic through App Connectors. If the bypass exists for latency, "
        "solve it with connector placement rather than by leaving the data "
        "path."
    )
    frameworks = map_many(
        NIST=["AC-17", "SC-7", "AU-12"],
        CIS="13.4",
        SOC2="CC6.6",
        ISO="A.8.21",
        PCI="1.3",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "RDP jump hosts published as a bypassed segment are reachable directly "
        "from wherever the client sits. Brute-force and credential-stuffing "
        "against them never appear in ZPA logs, and no posture check applies."
    )
    mitre_attack = ["T1133", "T1021.001"]

    async def check(self, client: ZscalerClient):
        segments = await client.zpa("/application") or []
        offenders = [
            s
            for s in segments
            if s.get("enabled", True)
            and str(s.get("bypassType", "")).upper() == "ALWAYS"
        ]
        evidence = [
            Evidence(
                resource_type="app_segment",
                resource_id=str(s.get("id")),
                resource_name=str(s.get("name")),
                observed={
                    "bypassType": s.get("bypassType"),
                    "domainNames": s.get("domainNames"),
                    "tcpPortRanges": s.get("tcpPortRanges"),
                },
                expected={"bypassType": "NEVER"},
                api_path="/application",
            )
            for s in offenders
        ]
        if offenders:
            names = ", ".join(str(s.get("name")) for s in offenders)
            return Status.FAIL, evidence, f"Bypassed segment(s): {names}."
        return Status.PASS, evidence, ""


@register
class HighRiskPortSegmentsHardened(Control):
    control_id = "ZS-ZPA-04"
    title = "Segments exposing administrative ports use double encryption and health reporting"
    product = Product.ZPA
    severity = Severity.MEDIUM
    description = (
        "For segments publishing SSH, RDP, WinRM or database ports, checks that "
        "double encryption and on-access health reporting are enabled."
    )
    rationale = (
        "Administrative protocols are the highest-value targets a ZPA tenant "
        "publishes. Double encryption removes the connector operator from the "
        "trust path, and health reporting is what makes access to them "
        "auditable in near-real time."
    )
    remediation = (
        "ZPA Admin > Application Segments: enable Double Encryption and set "
        "Health Reporting to 'On Access' for segments carrying administrative "
        "protocols; prefer privileged remote access (PRA) for RDP/SSH."
    )
    frameworks = map_many(
        NIST=["AC-17", "SC-8", "AU-12"],
        CIS=["5.4", "13.4"],
        SOC2=["CC6.6", "CC7.2"],
        ISO=["A.8.21", "A.8.16"],
        PCI="4.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N"
    exploitability = Exploitability.PROOF_OF_CONCEPT
    attack_scenario = (
        "An RDP segment without health reporting gives no per-access record, so "
        "an attacker's interactive sessions to jump hosts blend into normal "
        "connector traffic volume."
    )
    mitre_attack = ["T1021.001", "T1021.004"]

    async def check(self, client: ZscalerClient):
        segments = await client.zpa("/application") or []
        risky = []
        for segment in segments:
            if not segment.get("enabled", True):
                continue
            ports = {str(p) for pair in _port_pairs(segment) for p in pair}
            if not ports & _HIGH_RISK_PORTS:
                continue
            weak = not segment.get("doubleEncrypt") or str(
                segment.get("healthReporting", "")
            ).upper() in ("", "NONE")
            if weak:
                risky.append(segment)

        evidence = [
            Evidence(
                resource_type="app_segment",
                resource_id=str(s.get("id")),
                resource_name=str(s.get("name")),
                observed={
                    "tcpPortRanges": s.get("tcpPortRanges"),
                    "doubleEncrypt": s.get("doubleEncrypt"),
                    "healthReporting": s.get("healthReporting"),
                },
                expected={"doubleEncrypt": True, "healthReporting": "ON_ACCESS"},
                api_path="/application",
            )
            for s in risky
        ]
        if risky:
            names = ", ".join(str(s.get("name")) for s in risky)
            return Status.WARN, evidence, f"Administrative-port segment(s) unhardened: {names}."
        return Status.PASS, evidence, ""


@register
class IdPScimAndSigning(Control):
    control_id = "ZS-ZPA-05"
    title = "Every enabled IdP has SCIM provisioning and signed SAML requests"
    product = Product.ZPA
    severity = Severity.HIGH
    description = (
        "Checks each enabled IdP controller for scimEnabled and signSamlRequest."
    )
    rationale = (
        "Without SCIM, group membership in ZPA drifts from the directory and "
        "deprovisioning does not propagate - access policy keys off stale "
        "groups. Unsigned SAML requests weaken the federation trust the whole "
        "access model rests on."
    )
    remediation = (
        "ZPA Admin > Identity Providers: enable SCIM on every IdP used for user "
        "SSO, turn on SAML request signing, and retire IdPs that cannot support "
        "both."
    )
    frameworks = map_many(
        NIST=["IA-2", "AC-2", "IA-5"],
        CIS=["6.3", "5.4"],
        SOC2="CC6.1",
        ISO="A.5.18",
        HIPAA="164.312(d)",
        PCI="8.4",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "A departed user removed from the directory keeps their ZPA group "
        "membership because SCIM never ran; their cached federation assertion "
        "or a re-issued one still resolves to an entitled principal."
    )
    mitre_attack = ["T1078.004", "T1550.001"]

    async def check(self, client: ZscalerClient):
        idps = await client.zpa("/idp") or []
        enabled = [i for i in idps if i.get("enabled", True)]
        offenders = [
            i
            for i in enabled
            if not i.get("scimEnabled") or str(i.get("signSamlRequest", "0")) != "1"
        ]
        evidence = [
            Evidence(
                resource_type="idp_controller",
                resource_id=str(i.get("id")),
                resource_name=str(i.get("name")),
                observed={
                    "scimEnabled": i.get("scimEnabled"),
                    "signSamlRequest": i.get("signSamlRequest"),
                    "forceAuth": i.get("forceAuth"),
                    "ssoType": i.get("ssoType"),
                },
                expected={"scimEnabled": True, "signSamlRequest": "1"},
                api_path="/idp",
            )
            for i in offenders
        ]
        if not enabled:
            return Status.FAIL, [], "No enabled identity provider configured."
        if offenders:
            names = ", ".join(str(i.get("name")) for i in offenders)
            return Status.FAIL, evidence, f"IdP(s) missing SCIM or request signing: {names}."
        return Status.PASS, evidence, ""


@register
class ReauthenticationTimeout(Control):
    control_id = "ZS-ZPA-06"
    title = "Timeout policy forces periodic re-authentication on idle sessions"
    product = Product.ZPA
    severity = Severity.HIGH
    description = (
        "Checks the ZPA timeout policy for an idle re-authentication interval."
    )
    rationale = (
        "An idle timeout of -1 means a brokered session never expires from "
        "inactivity. Combined with a long absolute timeout, a stolen session on "
        "an endpoint stays usable for weeks regardless of what the IdP does."
    )
    remediation = (
        "ZPA Admin > Policy > Timeout Policy: set an idle re-auth timeout "
        "(1 hour or less for privileged segments) and cap the absolute session "
        "timeout at 12 hours."
    )
    frameworks = map_many(
        NIST=["AC-17", "IA-2"],
        CIS="6.3",
        SOC2="CC6.1",
        ISO="A.5.15",
        PCI="8.4",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "An implant on a laptop inherits the live ZPA session. With no idle "
        "re-auth, the attacker reaches internal applications on the victim's "
        "behalf indefinitely, and disabling the account in the IdP does not "
        "sever the established session."
    )
    mitre_attack = ["T1550", "T1539"]

    async def check(self, client: ZscalerClient):
        policy = await client.zpa("/policySet/rules/policyType/TIMEOUT_POLICY") or {}
        rules = policy.get("rules", [])
        offenders = []
        for rule in rules:
            idle = str(rule.get("reauthIdleTimeout", "-1"))
            try:
                idle_seconds = int(idle)
            except ValueError:
                idle_seconds = -1
            if idle_seconds <= 0 or idle_seconds > 12 * 3600:
                offenders.append((rule, idle_seconds))

        evidence = [
            Evidence(
                resource_type="timeout_policy_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={
                    "reauthIdleTimeout": r.get("reauthIdleTimeout"),
                    "reauthTimeout": r.get("reauthTimeout"),
                },
                expected={"reauthIdleTimeout": "positive, <= 43200 seconds"},
                api_path="/policySet/rules/policyType/TIMEOUT_POLICY",
            )
            for r, _ in offenders
        ]
        if not rules:
            return Status.FAIL, [], "No timeout policy rules configured."
        if offenders:
            return (
                Status.FAIL,
                evidence,
                f"{len(offenders)} timeout rule(s) never force idle re-authentication.",
            )
        return Status.PASS, evidence, ""


@register
class ConnectorGroupResilience(Control):
    control_id = "ZS-ZPA-07"
    title = "Every enabled connector group has redundant, current App Connectors"
    product = Product.ZPA
    severity = Severity.MEDIUM
    description = (
        "Checks connector group membership count and whether the group is "
        "pinned to a frozen version profile."
    )
    rationale = (
        "A single-connector group is a single point of failure for every "
        "application behind it; a frozen version profile means those connectors "
        "stop receiving security fixes, and they terminate privileged internal "
        "sessions."
    )
    remediation = (
        "ZPA Admin > App Connector Groups: deploy at least two connectors per "
        "group across fault domains, and move off frozen version profiles onto "
        "Default or a scheduled update window."
    )
    frameworks = map_many(
        NIST=["SC-7", "CM-7", "SI-4"],
        CIS=["4.1", "12.2"],
        SOC2=["CC7.1", "CC6.6"],
        ISO="A.8.21",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H"
    exploitability = Exploitability.PROOF_OF_CONCEPT
    attack_scenario = (
        "A connector left on a frozen profile misses a fix for a published "
        "connector vulnerability; because the group has no second member, it is "
        "also never drained for patching, so the exposure persists."
    )
    mitre_attack = ["T1190", "T1499"]

    async def check(self, client: ZscalerClient):
        groups = await client.zpa("/appConnectorGroup") or []
        offenders = []
        for group in groups:
            if not group.get("enabled", True):
                continue
            count = len(group.get("connectors") or [])
            frozen = bool(group.get("overrideVersionProfile")) and "default" not in str(
                group.get("versionProfileName", "")
            ).lower()
            if count < 2 or frozen:
                offenders.append((group, count, frozen))

        evidence = [
            Evidence(
                resource_type="app_connector_group",
                resource_id=str(g.get("id")),
                resource_name=str(g.get("name")),
                observed={
                    "connector_count": count,
                    "versionProfileName": g.get("versionProfileName"),
                    "overrideVersionProfile": g.get("overrideVersionProfile"),
                },
                expected={"connector_count": ">= 2", "versionProfile": "maintained"},
                api_path="/appConnectorGroup",
            )
            for g, count, frozen in offenders
        ]
        if offenders:
            names = ", ".join(str(g.get("name")) for g, _, _ in offenders)
            return Status.WARN, evidence, f"Connector group(s) at risk: {names}."
        return Status.PASS, evidence, ""
