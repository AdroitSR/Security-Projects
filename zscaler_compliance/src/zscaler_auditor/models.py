"""Core data model for the Zscaler Vulnerability & Compliance Auditor.

Every control emits a :class:`ControlResult`. A result carries both a
*compliance* face (framework mappings, pass/fail) and a *pen-test* face
(CVSS vector, exploitability, attack scenario, CVE references) so a single
scan can be rendered as either report type.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


class Product(str, enum.Enum):
    """Zscaler product a control interrogates."""

    ZIA = "ZIA"
    ZPA = "ZPA"
    ZCC = "ZCC"
    ZDX = "ZDX"
    TENANT = "TENANT"


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]

    @classmethod
    def from_score(cls, score: float) -> Severity:
        """CVSS v3.1 qualitative severity rating scale."""
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


class Status(str, enum.Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"
    ERROR = "ERROR"


class Exploitability(str, enum.Enum):
    """How much work an attacker needs to turn the finding into access."""

    WEAPONIZED = "WEAPONIZED"  # public exploit / trivially abused config
    FUNCTIONAL = "FUNCTIONAL"  # reliable technique, no tooling needed
    PROOF_OF_CONCEPT = "PROOF_OF_CONCEPT"
    THEORETICAL = "THEORETICAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True)
class FrameworkMapping:
    """One control's tie to an external compliance framework."""

    framework: str  # e.g. "NIST SP 800-53 Rev 5"
    control_id: str  # e.g. "SC-8"
    title: str = ""

    def __str__(self) -> str:  # pragma: no cover - display helper
        return f"{self.framework} {self.control_id}"


@dataclass
class Evidence:
    """Concrete configuration observed in the tenant, for audit defensibility."""

    resource_type: str
    resource_id: str
    resource_name: str = ""
    observed: dict[str, Any] = field(default_factory=dict)
    expected: dict[str, Any] = field(default_factory=dict)
    api_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_name": self.resource_name,
            "observed": self.observed,
            "expected": self.expected,
            "api_path": self.api_path,
        }


@dataclass
class ControlResult:
    """Outcome of one control against one tenant."""

    control_id: str
    title: str
    product: Product
    status: Status
    severity: Severity
    description: str = ""
    rationale: str = ""
    remediation: str = ""
    frameworks: list[FrameworkMapping] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)

    # Pen-test face
    cvss_vector: str = ""
    cvss_score: float = 0.0
    exploitability: Exploitability = Exploitability.NOT_APPLICABLE
    attack_scenario: str = ""
    cve_references: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)

    error: str = ""
    checked_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    @property
    def failed(self) -> bool:
        return self.status in (Status.FAIL, Status.WARN)

    @property
    def effective_severity(self) -> Severity:
        """Passing controls contribute no risk regardless of declared severity."""
        return self.severity if self.failed else Severity.INFO

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "product": self.product.value,
            "status": self.status.value,
            "severity": self.severity.value,
            "description": self.description,
            "rationale": self.rationale,
            "remediation": self.remediation,
            "frameworks": [
                {"framework": m.framework, "control_id": m.control_id, "title": m.title}
                for m in self.frameworks
            ],
            "evidence": [e.to_dict() for e in self.evidence],
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "exploitability": self.exploitability.value,
            "attack_scenario": self.attack_scenario,
            "cve_references": list(self.cve_references),
            "mitre_attack": list(self.mitre_attack),
            "error": self.error,
            "checked_at": self.checked_at.isoformat(),
        }


@dataclass
class AttackChain:
    """A set of individually-survivable failures that combine into a real path."""

    chain_id: str
    name: str
    narrative: str
    severity: Severity
    control_ids: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)
    cvss_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "name": self.name,
            "narrative": self.narrative,
            "severity": self.severity.value,
            "control_ids": list(self.control_ids),
            "mitre_attack": list(self.mitre_attack),
            "cvss_score": self.cvss_score,
        }


@dataclass
class ScanResult:
    """Everything one `zscaler-audit scan` produced."""

    tenant: str
    cloud: str
    auth_mode: str
    started_at: datetime
    finished_at: datetime
    results: list[ControlResult] = field(default_factory=list)
    chains: list[AttackChain] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    def by_status(self, status: Status) -> list[ControlResult]:
        return [r for r in self.results if r.status is status]

    def failures(self) -> list[ControlResult]:
        return sorted(
            (r for r in self.results if r.failed),
            key=lambda r: (-r.severity.rank, -r.cvss_score, r.control_id),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant": self.tenant,
            "cloud": self.cloud,
            "auth_mode": self.auth_mode,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat(),
            "duration_seconds": self.duration_seconds,
            "summary": self.summary(),
            "results": [r.to_dict() for r in self.results],
            "attack_chains": [c.to_dict() for c in self.chains],
        }

    def summary(self) -> dict[str, Any]:
        counts = {s.value: len(self.by_status(s)) for s in Status}
        sev_counts: dict[str, int] = {s.value: 0 for s in Severity}
        for r in self.results:
            if r.failed:
                sev_counts[r.severity.value] += 1
        scored = counts[Status.PASS.value] + counts[Status.FAIL.value] + counts[
            Status.WARN.value
        ]
        pct = (counts[Status.PASS.value] / scored * 100) if scored else 0.0
        return {
            "total_controls": len(self.results),
            "status_counts": counts,
            "failures_by_severity": sev_counts,
            "compliance_score": round(pct, 1),
            "attack_chains": len(self.chains),
        }
