"""ZIA URL filtering and cloud firewall policy controls."""

from __future__ import annotations

from ..client import ZscalerClient
from ..frameworks import map_many
from ..models import Evidence, Exploitability, Product, Severity, Status
from .base import Control, register

# Categories whose traffic should never be permitted outright.
_MALICIOUS_CATEGORIES = {
    "OTHER_SECURITY",
    "SPYWARE_OR_ADWARE",
    "PHISHING",
    "MALICIOUS_CONTENT",
    "BOTNET",
    "MALICIOUS_SITES",
}


def _enabled(rule: dict) -> bool:
    return str(rule.get("state", "")).upper() == "ENABLED"


@register
class MaliciousCategoriesBlocked(Control):
    control_id = "ZS-ZIA-10"
    title = "An enabled URL filtering rule blocks known-malicious categories"
    product = Product.ZIA
    severity = Severity.CRITICAL
    description = (
        "Confirms at least one enabled BLOCK rule covers the security URL "
        "categories (phishing, malicious content, spyware, botnet)."
    )
    rationale = (
        "These categories are Zscaler's own threat intelligence rendered as "
        "policy. Leaving them unblocked discards the highest-signal, "
        "lowest-false-positive control the platform offers."
    )
    remediation = (
        "ZIA Admin > Policy > URL & Cloud App Control: create a rule with "
        "action BLOCK covering the Security categories, applied to all users, "
        "and order it above any broad ALLOW rule."
    )
    frameworks = map_many(
        NIST=["SI-3", "SC-7"],
        CIS=["9.3", "10.1"],
        SOC2="CC6.8",
        ISO=["A.8.7", "A.8.23"],
        HIPAA="164.308(a)(5)",
        PCI="5.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:L"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "A phishing link in a mail that bypassed the mail gateway resolves to a "
        "site already categorised as PHISHING. With no blocking rule the "
        "credential-harvest page loads normally."
    )
    mitre_attack = ["T1566.002", "T1189"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/urlFilteringRules") or []
        covered: set[str] = set()
        matching: list[dict] = []
        for rule in rules:
            if not _enabled(rule) or str(rule.get("action", "")).upper() != "BLOCK":
                continue
            cats = {str(c).upper() for c in rule.get("urlCategories", [])}
            hit = cats & _MALICIOUS_CATEGORIES
            if hit:
                covered |= hit
                matching.append(rule)

        missing = sorted(_MALICIOUS_CATEGORIES - covered)
        evidence = [
            Evidence(
                resource_type="url_filtering_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={
                    "action": r.get("action"),
                    "state": r.get("state"),
                    "urlCategories": r.get("urlCategories"),
                },
                expected={"action": "BLOCK", "state": "ENABLED"},
                api_path="/urlFilteringRules",
            )
            for r in matching
        ]
        if not covered:
            return Status.FAIL, evidence, "No enabled BLOCK rule covers security categories."
        if missing:
            return (
                Status.WARN,
                evidence,
                "Uncovered security categories: " + ", ".join(missing) + ".",
            )
        return Status.PASS, evidence, ""


@register
class NoBroadAllowRule(Control):
    control_id = "ZS-ZIA-11"
    title = "No enabled URL rule allows all categories for a user population"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Flags enabled ALLOW rules whose URL category selector is ANY or empty, "
        "which short-circuits every rule ordered beneath them."
    )
    rationale = (
        "ZIA evaluates URL rules in order and stops at the first match. A "
        "catch-all ALLOW rule near the top silently disables every control "
        "below it for the users it matches - typically the contractor or "
        "executive exception nobody revisits."
    )
    remediation = (
        "ZIA Admin > Policy > URL & Cloud App Control: scope the rule to the "
        "specific categories it was created for, move it below the security "
        "block rules, and set an expiry/review owner."
    )
    frameworks = map_many(
        NIST=["AC-3", "CM-7", "SC-7"], CIS=["9.3", "4.1"], SOC2="CC6.1", ISO="A.8.23"
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "Attacker targets a user in the exempted group (identifiable from "
        "LinkedIn or a vendor portal). For that user, every category-based "
        "block below the catch-all rule is inert."
    )
    mitre_attack = ["T1566", "T1204.001"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/urlFilteringRules") or []
        offenders = []
        for rule in rules:
            if not _enabled(rule) or str(rule.get("action", "")).upper() != "ALLOW":
                continue
            cats = {str(c).upper() for c in rule.get("urlCategories", [])}
            if not cats or "ANY" in cats:
                offenders.append(rule)

        evidence = [
            Evidence(
                resource_type="url_filtering_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={
                    "action": r.get("action"),
                    "order": r.get("order"),
                    "urlCategories": r.get("urlCategories"),
                    "users": r.get("users", []),
                },
                expected={"urlCategories": "explicit list, not ANY"},
                api_path="/urlFilteringRules",
            )
            for r in offenders
        ]
        if offenders:
            names = ", ".join(str(r.get("name")) for r in offenders)
            return Status.FAIL, evidence, f"Catch-all ALLOW rule(s): {names}."
        return Status.PASS, evidence, ""


@register
class AnonymizerCategoryBlocked(Control):
    control_id = "ZS-ZIA-12"
    title = "Anonymizer and proxy-avoidance categories are blocked, not cautioned"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Checks that anonymiser categories carry a BLOCK action rather than "
        "CAUTION or ALLOW."
    )
    rationale = (
        "Anonymisers exist to defeat exactly this proxy. A CAUTION action shows "
        "an interstitial the user clicks through, which is not a control - it "
        "is a speed bump with an audit trail."
    )
    remediation = (
        "ZIA Admin > Policy > URL & Cloud App Control: change the anonymiser "
        "rule action to BLOCK. Grant named exceptions to security researchers "
        "via a scoped rule above it if needed."
    )
    frameworks = map_many(NIST=["SC-7", "CM-7"], CIS="9.3", SOC2="CC6.6", ISO="A.8.23")
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "User (or insider) clicks through the caution page to a web proxy and "
        "from there reaches any blocked destination; all subsequent traffic is "
        "attributed to the anonymiser, not the real target."
    )
    mitre_attack = ["T1090.003", "T1562.001"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/urlFilteringRules") or []
        weak = []
        blocking = []
        for rule in rules:
            cats = {str(c).upper() for c in rule.get("urlCategories", [])}
            if "ANONYMIZER" not in cats and "PROXY_AVOIDANCE" not in cats:
                continue
            action = str(rule.get("action", "")).upper()
            if action == "BLOCK" and _enabled(rule):
                blocking.append(rule)
            else:
                weak.append(rule)

        evidence = [
            Evidence(
                resource_type="url_filtering_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={"action": r.get("action"), "state": r.get("state")},
                expected={"action": "BLOCK", "state": "ENABLED"},
                api_path="/urlFilteringRules",
            )
            for r in (weak or blocking)
        ]
        if blocking:
            return Status.PASS, evidence, ""
        if weak:
            return Status.FAIL, evidence, "Anonymiser traffic is cautioned or allowed."
        return Status.FAIL, evidence, "No rule addresses anonymiser categories."


@register
class DisabledPolicyRules(Control):
    control_id = "ZS-ZIA-13"
    title = "No security-relevant URL filtering rule is left disabled"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = "Reports enabled=false BLOCK rules still present in the policy."
    rationale = (
        "A disabled block rule is the fingerprint of a troubleshooting session "
        "that was never reverted. It reads as coverage in a policy export while "
        "enforcing nothing."
    )
    remediation = (
        "Re-enable the rule, or delete it and record the decision. Do not leave "
        "disabled rules in the policy as documentation."
    )
    frameworks = map_many(NIST="CM-7", CIS="4.1", SOC2="CC6.8", ISO="A.8.23")
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    exploitability = Exploitability.THEORETICAL
    attack_scenario = (
        "Coverage assumed from the policy document does not exist in the data "
        "path; the gap is discovered during incident response rather than "
        "during review."
    )
    mitre_attack = ["T1562.001"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/urlFilteringRules") or []
        disabled = [
            r
            for r in rules
            if not _enabled(r) and str(r.get("action", "")).upper() == "BLOCK"
        ]
        evidence = [
            Evidence(
                resource_type="url_filtering_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={"state": r.get("state"), "action": r.get("action")},
                expected={"state": "ENABLED"},
                api_path="/urlFilteringRules",
            )
            for r in disabled
        ]
        if disabled:
            return Status.WARN, evidence, f"{len(disabled)} disabled BLOCK rule(s)."
        return Status.PASS, evidence, ""


@register
class FirewallDefaultAllow(Control):
    control_id = "ZS-ZIA-14"
    title = "Cloud firewall does not permit any-service egress by default"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Flags enabled ALLOW firewall rules whose network service selector is "
        "ANY with no source or destination constraint."
    )
    rationale = (
        "A default-allow egress rule makes the cloud firewall observational. "
        "Every non-web protocol an attacker chooses for exfiltration or C2 "
        "leaves unimpeded."
    )
    remediation = (
        "ZIA Admin > Policy > Firewall Control: replace the any/any ALLOW with "
        "explicit service rules, and place a default DENY at the bottom of the "
        "rule set with full logging enabled."
    )
    frameworks = map_many(
        NIST=["SC-7", "AC-3"],
        CIS=["13.4", "12.2"],
        SOC2="CC6.6",
        ISO="A.8.20",
        PCI="1.3",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Implant exfiltrates over DNS or a non-standard high port. The any/any "
        "ALLOW rule matches first, so no firewall control applies and, with "
        "full logging off, the session is barely recorded."
    )
    mitre_attack = ["T1048", "T1071.004"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/firewallFilteringRules") or []
        offenders = []
        for rule in rules:
            if not _enabled(rule) or str(rule.get("action", "")).upper() != "ALLOW":
                continue
            services = {
                str(s.get("name", "")).upper() for s in rule.get("nwServices", [])
            }
            unscoped = not (
                rule.get("srcIpGroups")
                or rule.get("destIpGroups")
                or rule.get("destAddresses")
            )
            if ("ANY" in services or not services) and unscoped:
                offenders.append(rule)

        evidence = [
            Evidence(
                resource_type="firewall_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={
                    "action": r.get("action"),
                    "nwServices": r.get("nwServices"),
                    "enableFullLogging": r.get("enableFullLogging"),
                },
                expected={"nwServices": "explicit services", "scope": "constrained"},
                api_path="/firewallFilteringRules",
            )
            for r in offenders
        ]
        if offenders:
            return Status.FAIL, evidence, f"{len(offenders)} any/any ALLOW rule(s)."
        return Status.PASS, evidence, ""


@register
class FirewallFullLogging(Control):
    control_id = "ZS-ZIA-15"
    title = "Firewall ALLOW rules have full session logging enabled"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = "Checks the enableFullLogging flag on enabled ALLOW firewall rules."
    rationale = (
        "Aggregated logging records that a session happened but not enough to "
        "reconstruct it. Incident response on a non-web egress path needs the "
        "full session record."
    )
    remediation = (
        "ZIA Admin > Policy > Firewall Control: enable full logging on ALLOW "
        "rules covering non-web services, and confirm the NSS/log stream feed "
        "reaches the SIEM."
    )
    frameworks = map_many(
        NIST=["AU-2", "AU-12", "SI-4"],
        CIS="8.2",
        SOC2="CC7.2",
        ISO=["A.8.15", "A.8.16"],
        HIPAA="164.312(b)",
        PCI="10.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    exploitability = Exploitability.THEORETICAL
    attack_scenario = (
        "Post-compromise, responders cannot establish which internal hosts "
        "reached the attacker's infrastructure, extending dwell time and "
        "widening the eventual breach-notification scope."
    )
    mitre_attack = ["T1562.008"]

    async def check(self, client: ZscalerClient):
        rules = await client.zia("/firewallFilteringRules") or []
        allow_rules = [
            r for r in rules if _enabled(r) and str(r.get("action", "")).upper() == "ALLOW"
        ]
        unlogged = [r for r in allow_rules if not r.get("enableFullLogging")]
        evidence = [
            Evidence(
                resource_type="firewall_rule",
                resource_id=str(r.get("id")),
                resource_name=str(r.get("name")),
                observed={"enableFullLogging": r.get("enableFullLogging")},
                expected={"enableFullLogging": True},
                api_path="/firewallFilteringRules",
            )
            for r in unlogged
        ]
        if not allow_rules:
            return Status.SKIP, [], "No enabled ALLOW firewall rules to evaluate."
        if unlogged:
            return (
                Status.WARN if len(unlogged) < len(allow_rules) else Status.FAIL,
                evidence,
                f"{len(unlogged)} of {len(allow_rules)} ALLOW rules log in aggregate only.",
            )
        return Status.PASS, evidence, ""
