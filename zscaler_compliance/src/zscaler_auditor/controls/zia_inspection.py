"""ZIA TLS/SSL inspection and traffic-handling controls.

An SWG that cannot see inside TLS is a DNS filter with extra latency. These
controls check that inspection is on, that its exemption list has not
quietly grown into a bypass, and that undecryptable traffic fails closed.
"""

from __future__ import annotations

from ..client import ZscalerClient
from ..frameworks import map_many
from ..models import Evidence, Exploitability, Product, Severity, Status
from .base import Control, register

_WEAK_TLS = {"TLS_1_0", "TLS_1_1", "SSL_3_0"}


@register
class SSLInspectionEnabled(Control):
    control_id = "ZS-ZIA-01"
    title = "TLS/SSL inspection is enabled for the tenant"
    product = Product.ZIA
    severity = Severity.CRITICAL
    description = (
        "Verifies that ZIA TLS inspection is switched on so that URL filtering, "
        "malware scanning, sandboxing and DLP can see decrypted payloads."
    )
    rationale = (
        "Over 95% of web traffic is TLS. With inspection off, every downstream "
        "ZIA security engine is reduced to hostname and SNI heuristics."
    )
    remediation = (
        "ZIA Admin > Policy > SSL Inspection: enable inspection and attach an "
        "inspection rule matching all users, then stage the intermediate CA to "
        "endpoints before enforcing."
    )
    frameworks = map_many(
        NIST=["SC-8", "SC-13", "SI-3"],
        CIS=["13.10", "10.1"],
        SOC2=["CC6.6", "CC6.7"],
        ISO=["A.8.24", "A.8.23"],
        HIPAA="164.312(e)(1)",
        PCI="4.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Attacker hosts a payload on an HTTPS site in an uncategorised domain. "
        "Without decryption ZIA sees only the hostname, the download completes, "
        "and C2 beacons back out over TLS 443 unexamined."
    )
    mitre_attack = ["T1071.001", "T1573.002"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/sslSettings")
        enabled = bool(settings.get("enableSSLScan"))
        evidence = [
            Evidence(
                resource_type="ssl_settings",
                resource_id="tenant",
                resource_name="SSL Inspection Settings",
                observed={"enableSSLScan": settings.get("enableSSLScan")},
                expected={"enableSSLScan": True},
                api_path="/sslSettings",
            )
        ]
        return (Status.PASS if enabled else Status.FAIL), evidence, ""


@register
class SSLInspectionBypassScope(Control):
    control_id = "ZS-ZIA-02"
    title = "TLS inspection exemption list contains no wildcard or category-wide bypass"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Inspects the SSL exemption list for entries that bypass decryption for "
        "an entire URL category or for a wildcard domain."
    )
    rationale = (
        "Exemptions are legitimate for regulated categories, but a '*' entry or "
        "a stale migration exception turns a targeted carve-out into a "
        "tenant-wide inspection hole that no dashboard highlights."
    )
    remediation = (
        "ZIA Admin > Policy > SSL Inspection > Exemptions: remove wildcard "
        "entries, scope each remaining exemption to a specific FQDN with a "
        "documented owner and review date, and enable 'Evaluate policy on "
        "global SSL bypass' so URL filtering still applies."
    )
    frameworks = map_many(
        NIST=["SC-8", "CM-7"],
        CIS=["4.1", "13.10"],
        SOC2="CC6.7",
        ISO="A.8.24",
        PCI="4.2",
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "Attacker identifies a bypassed domain (trivially, by observing which "
        "sites present the real certificate rather than the Zscaler CA) and "
        "stages payload delivery and C2 on a host under that domain or category."
    )
    mitre_attack = ["T1090", "T1071.001"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/sslSettings")
        exemptions = settings.get("sslInspectionExemptions") or []
        offenders = [
            e
            for e in exemptions
            if str(e.get("url", "")).strip() in ("*", "*.*")
            or str(e.get("url", "")).startswith("*.")
            and str(e.get("url", "")).count(".") <= 1
        ]
        evidence = [
            Evidence(
                resource_type="ssl_exemption",
                resource_id=str(e.get("id", "")),
                resource_name=str(e.get("url") or e.get("category") or "unnamed"),
                observed={"entry": e},
                expected={"scope": "specific FQDN with documented owner"},
                api_path="/sslSettings",
            )
            for e in (offenders or exemptions)
        ]
        if offenders:
            detail = f"{len(offenders)} wildcard exemption(s) of {len(exemptions)} total."
            return Status.FAIL, evidence, detail
        if len(exemptions) > 10:
            return (
                Status.WARN,
                evidence,
                f"{len(exemptions)} exemptions configured; review for drift.",
            )
        return Status.PASS, evidence, ""


@register
class UndecryptableTrafficBlocked(Control):
    control_id = "ZS-ZIA-03"
    title = "Undecryptable TLS traffic is blocked rather than passed through"
    product = Product.ZIA
    severity = Severity.HIGH
    description = (
        "Checks that sessions ZIA cannot decrypt (pinned certificates, "
        "unsupported ciphers, client-certificate handshakes) fail closed."
    )
    rationale = (
        "Failing open on undecryptable traffic gives an attacker a documented "
        "evasion: pin a certificate, or negotiate an unsupported cipher, and "
        "the session passes uninspected by design."
    )
    remediation = (
        "ZIA Admin > Policy > SSL Inspection: enable 'Block Undecrypted "
        "Traffic', then allowlist the specific business applications that "
        "legitimately pin certificates."
    )
    frameworks = map_many(
        NIST=["SC-8", "SI-3"], CIS="13.10", SOC2="CC6.7", ISO="A.8.24", PCI="4.2"
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "Malware pins its own certificate for C2. ZIA cannot decrypt, fails "
        "open, and the channel runs unexamined for the life of the implant."
    )
    mitre_attack = ["T1573.002", "T1090.004"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/sslSettings")
        blocked = bool(settings.get("blockUndecryptTraffic"))
        no_sni = bool(settings.get("blockSslTrafficWithNoSniEnabled"))
        evidence = [
            Evidence(
                resource_type="ssl_settings",
                resource_id="tenant",
                resource_name="SSL Inspection Settings",
                observed={
                    "blockUndecryptTraffic": settings.get("blockUndecryptTraffic"),
                    "blockSslTrafficWithNoSniEnabled": settings.get(
                        "blockSslTrafficWithNoSniEnabled"
                    ),
                },
                expected={
                    "blockUndecryptTraffic": True,
                    "blockSslTrafficWithNoSniEnabled": True,
                },
                api_path="/sslSettings",
            )
        ]
        if blocked and no_sni:
            return Status.PASS, evidence, ""
        if blocked or no_sni:
            return Status.WARN, evidence, "Only one of the two fail-closed toggles is set."
        return Status.FAIL, evidence, ""


@register
class MinimumTLSVersion(Control):
    control_id = "ZS-ZIA-04"
    title = "Minimum negotiated TLS version is 1.2 or higher"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = "Checks the lowest TLS version ZIA will negotiate with origin servers."
    rationale = (
        "TLS 1.0/1.1 are deprecated (RFC 8996) and carry known downgrade and "
        "padding-oracle weaknesses; PCI DSS has disallowed them for years."
    )
    remediation = (
        "ZIA Admin > Policy > SSL Inspection > Advanced: set the minimum TLS "
        "version to 1.2, and to 1.3 where application compatibility allows."
    )
    frameworks = map_many(
        NIST=["SC-8", "SC-13"], CIS="3.3", SOC2="CC6.7", ISO="A.8.24", PCI="4.2"
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"
    exploitability = Exploitability.PROOF_OF_CONCEPT
    attack_scenario = (
        "A network-positioned attacker forces a downgrade to TLS 1.0 and "
        "attacks the CBC construction (BEAST/Lucky13 class) to recover session "
        "material."
    )
    cve_references = ["CVE-2011-3389", "CVE-2013-0169"]
    mitre_attack = ["T1557"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/sslSettings")
        version = str(settings.get("minTLSVersion", "")).upper()
        evidence = [
            Evidence(
                resource_type="ssl_settings",
                resource_id="tenant",
                resource_name="SSL Inspection Settings",
                observed={"minTLSVersion": version},
                expected={"minTLSVersion": "TLS_1_2 or higher"},
                api_path="/sslSettings",
            )
        ]
        if version in _WEAK_TLS:
            return Status.FAIL, evidence, f"Tenant negotiates down to {version}."
        return Status.PASS, evidence, ""


@register
class NonHttpOnHttpPortBlocked(Control):
    control_id = "ZS-ZIA-05"
    title = "Non-HTTP traffic on HTTP/HTTPS ports is blocked"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = (
        "Checks whether arbitrary protocols tunnelled over ports 80/443 are "
        "permitted through the proxy."
    )
    rationale = (
        "Port 443 is open outbound almost everywhere. Allowing non-HTTP "
        "protocols on it hands attackers a general-purpose egress tunnel that "
        "no web policy inspects."
    )
    remediation = (
        "ZIA Admin > Administration > Advanced Settings: enable 'Block non-HTTP "
        "traffic on HTTP ports' and disable 'Allow non-HTTP traffic on HTTPS "
        "port', then onboard legitimate non-HTTP applications through the "
        "firewall policy instead."
    )
    frameworks = map_many(
        NIST=["SC-7", "CM-7"], CIS=["13.4", "12.2"], SOC2="CC6.6", ISO="A.8.20"
    )
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"
    exploitability = Exploitability.WEAPONIZED
    attack_scenario = (
        "Operator runs an SSH or raw-socket C2 channel over TCP/443. The "
        "session never speaks HTTP, so URL filtering and TLS inspection never "
        "engage, and the traffic blends with normal HTTPS volume."
    )
    mitre_attack = ["T1571", "T1048"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/advancedSettings")
        block_http = bool(settings.get("blockNonHttpOnHttpPortEnabled"))
        allow_https = bool(settings.get("enableNonHttpOnHttpsPort"))
        evidence = [
            Evidence(
                resource_type="advanced_settings",
                resource_id="tenant",
                resource_name="ZIA Advanced Settings",
                observed={
                    "blockNonHttpOnHttpPortEnabled": settings.get(
                        "blockNonHttpOnHttpPortEnabled"
                    ),
                    "enableNonHttpOnHttpsPort": settings.get("enableNonHttpOnHttpsPort"),
                },
                expected={
                    "blockNonHttpOnHttpPortEnabled": True,
                    "enableNonHttpOnHttpsPort": False,
                },
                api_path="/advancedSettings",
            )
        ]
        if block_http and not allow_https:
            return Status.PASS, evidence, ""
        return Status.FAIL, evidence, ""


@register
class PolicyEvaluatedOnSSLBypass(Control):
    control_id = "ZS-ZIA-06"
    title = "URL policy is still evaluated for globally SSL-bypassed traffic"
    product = Product.ZIA
    severity = Severity.MEDIUM
    description = (
        "Checks that bypassing decryption does not also bypass URL filtering "
        "and threat categorisation."
    )
    rationale = (
        "Without this setting an SSL exemption is a total policy exemption: the "
        "session skips both decryption and categorisation, so even a "
        "known-malicious destination is allowed."
    )
    remediation = (
        "ZIA Admin > Administration > Advanced Settings: enable 'Evaluate "
        "Policy on Global SSL Bypass'."
    )
    frameworks = map_many(NIST=["SC-7", "SI-3"], CIS="9.3", SOC2="CC6.8", ISO="A.8.23")
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"
    exploitability = Exploitability.FUNCTIONAL
    attack_scenario = (
        "Payload is served from a domain covered by an SSL bypass. Because "
        "policy is not evaluated on bypassed flows, even a category-blocked "
        "destination is reachable."
    )
    mitre_attack = ["T1071.001"]

    async def check(self, client: ZscalerClient):
        settings = await client.zia("/advancedSettings")
        enabled = bool(settings.get("enableEvaluatePolicyOnGlobalSSLBypass"))
        evidence = [
            Evidence(
                resource_type="advanced_settings",
                resource_id="tenant",
                resource_name="ZIA Advanced Settings",
                observed={"enableEvaluatePolicyOnGlobalSSLBypass": enabled},
                expected={"enableEvaluatePolicyOnGlobalSSLBypass": True},
                api_path="/advancedSettings",
            )
        ]
        return (Status.PASS if enabled else Status.FAIL), evidence, ""
