"""Tenant-level risk scoring.

Two numbers, deliberately kept separate:

* **Compliance score** - pass rate over scored controls. What an auditor
  asks for. Every control counts the same, because a framework does not
  weight its own control objectives.
* **Risk score** - severity-weighted, 0-100, where higher is worse, with
  attack chains applying a multiplier. What an engineer should act on.

A tenant can score 85% compliant and still carry a critical risk score, and
that gap is usually the most useful thing in the report.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..models import AttackChain, ControlResult, Severity, Status

_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 6.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}

# A WARN is a partial failure; count it at 40% of the weight of a FAIL.
_WARN_FACTOR = 0.4
_CHAIN_MULTIPLIER = 0.08  # each chain adds 8% to the weighted risk, capped


def compliance_score(results: Iterable[ControlResult]) -> float:
    """Pass rate as a percentage over PASS/FAIL/WARN controls."""
    scored = [r for r in results if r.status in (Status.PASS, Status.FAIL, Status.WARN)]
    if not scored:
        return 0.0
    passed = sum(1 for r in scored if r.status is Status.PASS)
    return round(passed / len(scored) * 100, 1)


def risk_score(
    results: Iterable[ControlResult], chains: Iterable[AttackChain] = ()
) -> float:
    """Severity-weighted risk, 0 (clean) to 100 (every control failed critically).

    Normalised against the worst case *for this control set*, so the number is
    comparable across scans of the same catalogue revision but is not a
    universal scale.
    """
    results = list(results)
    scored = [r for r in results if r.status in (Status.PASS, Status.FAIL, Status.WARN)]
    if not scored:
        return 0.0

    incurred = 0.0
    possible = 0.0
    for result in scored:
        weight = _SEVERITY_WEIGHT[result.severity]
        possible += weight
        if result.status is Status.FAIL:
            incurred += weight
        elif result.status is Status.WARN:
            incurred += weight * _WARN_FACTOR

    if possible == 0:
        return 0.0

    base = incurred / possible * 100
    chain_count = len(list(chains))
    multiplier = 1 + min(chain_count * _CHAIN_MULTIPLIER, 0.5)
    return round(min(base * multiplier, 100.0), 1)


def posture_grade(risk: float) -> str:
    """Letter grade for the risk score, for an executive summary line."""
    if risk < 10:
        return "A"
    if risk < 25:
        return "B"
    if risk < 45:
        return "C"
    if risk < 65:
        return "D"
    return "F"


def top_risks(results: Iterable[ControlResult], limit: int = 5) -> list[ControlResult]:
    """The failures worth fixing first: severity, then CVSS, then ID."""
    failures = [r for r in results if r.failed]
    failures.sort(key=lambda r: (-r.severity.rank, -r.cvss_score, r.control_id))
    return failures[:limit]
