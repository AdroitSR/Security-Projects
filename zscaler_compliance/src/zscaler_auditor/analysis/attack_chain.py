"""Attack chain analysis.

Individually, most control failures are a finding with a severity and a
ticket. What actually produces an incident is a *combination*: inspection
that cannot see, a client the user can switch off, and a private-access
policy that trusts anything with a valid credential.

This analyzer encodes those combinations explicitly. A chain fires only
when every one of its member controls failed, which keeps it honest - it
never infers a path from a partial set.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ..models import AttackChain, ControlResult, Severity


@dataclass(frozen=True)
class ChainDefinition:
    """A named combination of failures that escalates beyond its parts."""

    chain_id: str
    name: str
    requires: tuple[str, ...]
    severity: Severity
    cvss_score: float
    narrative: str
    mitre_attack: tuple[str, ...] = ()
    # Optional: any one of these, rather than all, satisfies the extra leg.
    requires_any: tuple[str, ...] = ()


CHAIN_DEFINITIONS: tuple[ChainDefinition, ...] = (
    ChainDefinition(
        chain_id="CHAIN-01",
        name="Blind delivery to unexamined C2",
        requires=("ZS-ZIA-02", "ZS-ZIA-20"),
        requires_any=("ZS-ZIA-01", "ZS-ZIA-03", "ZS-ZIA-06"),
        severity=Severity.CRITICAL,
        cvss_score=9.6,
        narrative=(
            "A wildcard TLS inspection exemption means a chosen domain is never "
            "decrypted, and the sandbox allows first-seen files through while it "
            "analyses them. An attacker who stages a unique payload on a bypassed "
            "domain therefore gets delivery with no content inspection and no "
            "detonation verdict in the traffic path - and the same bypass carries "
            "the C2 channel back out. Neither control failure alone would do it: "
            "inspection alone would catch the payload, and the sandbox alone would "
            "catch the file."
        ),
        mitre_attack=("T1189", "T1204.002", "T1071.001"),
    ),
    ChainDefinition(
        chain_id="CHAIN-02",
        name="Agent kill to full control bypass",
        requires=("ZS-ZCC-01", "ZS-ZCC-02"),
        severity=Severity.CRITICAL,
        cvss_score=9.1,
        narrative=(
            "The Client Connector can be disabled by the logged-in user, and "
            "forwarding profiles already send traffic direct on 'trusted' "
            "networks. An attacker with user-level code execution turns off the "
            "agent as step one and the endpoint leaves the Zscaler data path "
            "entirely - every ZIA and ZPA control, and every log the SOC watches, "
            "stops applying to that device with no alert to say so."
        ),
        mitre_attack=("T1562.001", "T1562.004"),
    ),
    ChainDefinition(
        chain_id="CHAIN-03",
        name="Credential replay to flat internal network",
        requires=("ZS-ZPA-01", "ZS-ZPA-02"),
        severity=Severity.CRITICAL,
        cvss_score=9.8,
        narrative=(
            "A wildcard application segment publishes the datacenter over the "
            "full port range, and the access rules that reach it require neither "
            "a directory group nor device posture. Any credential an attacker "
            "phishes therefore brokers, from any device, to every host in that "
            "domain on every port. This is the VPN flat-network problem "
            "reproduced inside the product bought to eliminate it."
        ),
        mitre_attack=("T1078", "T1133", "T1021", "T1210"),
    ),
    ChainDefinition(
        chain_id="CHAIN-04",
        name="Admin takeover without touching MFA",
        requires=("ZS-ZIA-31", "ZS-ZIA-32"),
        severity=Severity.CRITICAL,
        cvss_score=9.4,
        narrative=(
            "Privileged accounts can authenticate with a local password rather "
            "than through the IdP, and dormant admin accounts remain enabled. "
            "The dormant accounts are the ones with the oldest, most likely "
            "breached credentials, and nobody reviews their login alerts. "
            "Together they give an attacker a full Super Admin path that never "
            "meets conditional access or MFA - and from there policy itself can "
            "be rewritten."
        ),
        mitre_attack=("T1078.004", "T1556", "T1098"),
    ),
    ChainDefinition(
        chain_id="CHAIN-05",
        name="Silent exfiltration path",
        requires=("ZS-ZIA-14", "ZS-ZIA-30"),
        requires_any=("ZS-ZIA-15", "ZS-ZIA-34"),
        severity=Severity.HIGH,
        cvss_score=8.6,
        narrative=(
            "The cloud firewall permits any-service egress, DLP rules observe "
            "rather than block, and the corresponding sessions are logged only in "
            "aggregate or not streamed off-platform. Sensitive data can therefore "
            "leave over a non-web protocol, the DLP engine records a match it does "
            "not act on, and the forensic record needed to scope the loss expires "
            "before anyone looks."
        ),
        mitre_attack=("T1048", "T1567", "T1562.008"),
    ),
    ChainDefinition(
        chain_id="CHAIN-06",
        name="Stale identity with a session that never ends",
        requires=("ZS-ZPA-05", "ZS-ZPA-06"),
        severity=Severity.HIGH,
        cvss_score=8.1,
        narrative=(
            "SCIM provisioning is absent, so directory deprovisioning never "
            "reaches ZPA, and the timeout policy never forces idle "
            "re-authentication. An offboarded user - or an attacker holding their "
            "session - keeps brokered access to internal applications, and "
            "disabling the account upstream does not sever it."
        ),
        mitre_attack=("T1078.004", "T1550"),
    ),
    ChainDefinition(
        chain_id="CHAIN-07",
        name="Policy-free path for an exempted user population",
        requires=("ZS-ZIA-11", "ZS-ZIA-12"),
        severity=Severity.HIGH,
        cvss_score=8.3,
        narrative=(
            "A catch-all ALLOW rule short-circuits URL policy for one user "
            "group, and anonymiser categories are cautioned rather than blocked. "
            "An attacker who targets a user in that group - or any user willing "
            "to click through the caution page - has an unfiltered route to any "
            "destination, with the traffic attributed to the proxy service "
            "rather than the real target."
        ),
        mitre_attack=("T1090.003", "T1566"),
    ),
)


class AttackChainAnalyzer:
    """Correlate individual control failures into named attack paths."""

    def __init__(self, definitions: Iterable[ChainDefinition] | None = None) -> None:
        self._definitions = tuple(definitions or CHAIN_DEFINITIONS)

    def analyze(self, results: Iterable[ControlResult]) -> list[AttackChain]:
        """Return every chain whose required control failures are all present."""
        failed = {r.control_id for r in results if r.failed}
        chains: list[AttackChain] = []

        for definition in self._definitions:
            if not set(definition.requires).issubset(failed):
                continue
            extra: list[str] = []
            if definition.requires_any:
                extra = [c for c in definition.requires_any if c in failed]
                if not extra:
                    continue
            chains.append(
                AttackChain(
                    chain_id=definition.chain_id,
                    name=definition.name,
                    narrative=definition.narrative,
                    severity=definition.severity,
                    control_ids=list(definition.requires) + extra,
                    mitre_attack=list(definition.mitre_attack),
                    cvss_score=definition.cvss_score,
                )
            )

        chains.sort(key=lambda c: (-c.severity.rank, -c.cvss_score, c.chain_id))
        return chains
