"""Compliance framework catalogue and mapping helpers.

Zscaler is a SaaS security-service-edge platform, so there is no CIS
Benchmark for it the way there is for AWS/Azure/GCP. What the frameworks
*do* have are control objectives that a secure-web-gateway / ZTNA tenant is
expected to satisfy (encryption in transit, boundary protection, least
privilege, audit logging, malicious-code protection). This module maps each
auditor control onto those objectives so a single scan renders against any
of the six supported frameworks.
"""

from __future__ import annotations

from .models import FrameworkMapping

# Canonical framework names, used as report section headers.
NIST = "NIST SP 800-53 Rev 5"
CIS = "CIS Critical Security Controls v8"
SOC2 = "SOC 2 (TSC 2017)"
ISO = "ISO/IEC 27001:2022"
HIPAA = "HIPAA Security Rule"
PCI = "PCI DSS v4.0"

SUPPORTED_FRAMEWORKS = (NIST, CIS, SOC2, ISO, HIPAA, PCI)

# Short titles so reports can print something human next to an ID.
_TITLES: dict[tuple[str, str], str] = {
    (NIST, "AC-2"): "Account Management",
    (NIST, "AC-3"): "Access Enforcement",
    (NIST, "AC-6"): "Least Privilege",
    (NIST, "AC-17"): "Remote Access",
    (NIST, "AU-2"): "Event Logging",
    (NIST, "AU-6"): "Audit Record Review",
    (NIST, "AU-12"): "Audit Record Generation",
    (NIST, "CM-7"): "Least Functionality",
    (NIST, "IA-2"): "Identification and Authentication",
    (NIST, "IA-5"): "Authenticator Management",
    (NIST, "SC-7"): "Boundary Protection",
    (NIST, "SC-8"): "Transmission Confidentiality and Integrity",
    (NIST, "SC-13"): "Cryptographic Protection",
    (NIST, "SC-18"): "Mobile Code",
    (NIST, "SI-3"): "Malicious Code Protection",
    (NIST, "SI-4"): "System Monitoring",
    (CIS, "3.3"): "Configure Data Access Control Lists",
    (CIS, "4.1"): "Secure Configuration Process",
    (CIS, "5.4"): "Restrict Administrator Privileges",
    (CIS, "6.3"): "Require MFA for Externally-Exposed Applications",
    (CIS, "6.5"): "Require MFA for Administrative Access",
    (CIS, "8.2"): "Collect Audit Logs",
    (CIS, "9.3"): "Maintain and Enforce Network-Based URL Filters",
    (CIS, "10.1"): "Deploy and Maintain Anti-Malware Software",
    (CIS, "12.2"): "Establish and Maintain a Secure Network Architecture",
    (CIS, "13.4"): "Perform Traffic Filtering Between Network Segments",
    (CIS, "13.10"): "Perform Application Layer Filtering",
    (SOC2, "CC6.1"): "Logical Access Security",
    (SOC2, "CC6.6"): "Boundary Protection Measures",
    (SOC2, "CC6.7"): "Restricted Data Transmission",
    (SOC2, "CC6.8"): "Unauthorized Software Prevention",
    (SOC2, "CC7.1"): "Vulnerability Detection",
    (SOC2, "CC7.2"): "Security Event Monitoring",
    (ISO, "A.5.15"): "Access Control",
    (ISO, "A.5.18"): "Access Rights",
    (ISO, "A.8.7"): "Protection Against Malware",
    (ISO, "A.8.15"): "Logging",
    (ISO, "A.8.16"): "Monitoring Activities",
    (ISO, "A.8.20"): "Networks Security",
    (ISO, "A.8.21"): "Security of Network Services",
    (ISO, "A.8.23"): "Web Filtering",
    (ISO, "A.8.24"): "Use of Cryptography",
    (HIPAA, "164.312(a)(1)"): "Access Control",
    (HIPAA, "164.312(b)"): "Audit Controls",
    (HIPAA, "164.312(d)"): "Person or Entity Authentication",
    (HIPAA, "164.312(e)(1)"): "Transmission Security",
    (HIPAA, "164.308(a)(5)"): "Security Awareness and Training",
    (PCI, "1.3"): "Restrict Network Access to CDE",
    (PCI, "4.2"): "Strong Cryptography for Transmission",
    (PCI, "5.2"): "Anti-Malware Deployed",
    (PCI, "7.2"): "Access Assigned by Need to Know",
    (PCI, "8.4"): "Multi-Factor Authentication",
    (PCI, "10.2"): "Audit Logs Capture Events",
}


def mapping(framework: str, control_id: str) -> FrameworkMapping:
    """Build a :class:`FrameworkMapping`, filling in the short title if known."""
    return FrameworkMapping(
        framework=framework,
        control_id=control_id,
        title=_TITLES.get((framework, control_id), ""),
    )


def map_many(**by_framework: str | list[str]) -> list[FrameworkMapping]:
    """Convenience builder: ``map_many(NIST="SC-8", CIS=["3.3", "9.3"])``.

    Keyword names are the module-level short aliases below.
    """
    alias = {
        "NIST": NIST,
        "CIS": CIS,
        "SOC2": SOC2,
        "ISO": ISO,
        "HIPAA": HIPAA,
        "PCI": PCI,
    }
    out: list[FrameworkMapping] = []
    for key, value in by_framework.items():
        framework = alias[key.upper()]
        ids = [value] if isinstance(value, str) else list(value)
        out.extend(mapping(framework, cid) for cid in ids)
    return out


def coverage(results, framework: str) -> dict[str, dict]:
    """Group control results by their control IDs within one framework.

    Returns ``{control_id: {"title": ..., "pass": n, "fail": n, "controls": [...]}}``.
    """
    from .models import Status

    out: dict[str, dict] = {}
    for result in results:
        for m in result.frameworks:
            if m.framework != framework:
                continue
            bucket = out.setdefault(
                m.control_id,
                {"title": m.title, "pass": 0, "fail": 0, "controls": []},
            )
            bucket["controls"].append(result.control_id)
            if result.status is Status.PASS:
                bucket["pass"] += 1
            elif result.failed:
                bucket["fail"] += 1
    return dict(sorted(out.items()))
