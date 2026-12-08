"""Guardrails between the triager and the VEX output.

These are deterministic checks that catch the failure modes that matter most:
made-up evidence, unsupported not_affected claims, and low-confidence calls on
findings where a wrong answer is expensive.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import (
    Justification,
    LLMVerdict,
    Severity,
    TriageInput,
    TriageResult,
    TriageStatus,
)


@dataclass(frozen=True)
class GatePolicy:
    min_confidence: float = 0.7
    human_review_not_affected_on_kev: bool = True
    human_review_not_affected_on_critical: bool = True
    human_review_not_affected_internet_facing: bool = False


def check_evidence(verdict: LLMVerdict, item: TriageInput) -> list[str]:
    """Every cited field must exist in the input. Uncited verdicts are rejected too."""
    available = item.evidence_fields()
    problems = []
    if not verdict.evidence:
        problems.append("no evidence cited")
    for field in verdict.evidence:
        if field not in available:
            problems.append(f"cited unknown field '{field}'")
    return problems


def check_justification(verdict: LLMVerdict, item: TriageInput) -> list[str]:
    """not_affected must carry a justification that the input actually supports."""
    if verdict.status != TriageStatus.NOT_AFFECTED:
        return []
    j = verdict.justification
    if j is None:
        return ["not_affected without justification"]
    asset = item.asset
    if j == Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH:
        if asset is None or asset.runtime_loaded_packages is None:
            return ["not_in_execute_path claimed but runtime data is unknown"]
        if item.finding.package in asset.runtime_loaded_packages:
            return ["not_in_execute_path claimed but package is loaded at runtime"]
    if j == Justification.INLINE_MITIGATIONS_ALREADY_EXIST:
        if asset is None or not asset.compensating_controls:
            return ["mitigation claimed but no compensating controls recorded"]
    return []


def check_remediation(verdict: LLMVerdict, item: TriageInput) -> list[str]:
    """A recommended upgrade must not invent a version the scanner never reported."""
    action = verdict.recommended_action or ""
    fixed = item.finding.fixed_version
    if verdict.status == TriageStatus.AFFECTED and fixed and fixed not in action:
        return [f"recommended_action does not reference the known fixed version {fixed}"]
    return []


def apply_gates(
    verdict: LLMVerdict, item: TriageInput, triager_name: str, policy: GatePolicy = GatePolicy()
) -> TriageResult:
    reasons: list[str] = []
    reasons += check_evidence(verdict, item)
    reasons += check_justification(verdict, item)
    reasons += check_remediation(verdict, item)

    if verdict.confidence < policy.min_confidence and verdict.status != TriageStatus.NEEDS_HUMAN:
        reasons.append(f"confidence {verdict.confidence:.2f} below {policy.min_confidence}")

    if verdict.status == TriageStatus.NOT_AFFECTED:
        if policy.human_review_not_affected_on_kev and item.enrichment.in_kev:
            reasons.append("not_affected on a KEV-listed CVE")
        if policy.human_review_not_affected_on_critical and item.finding.severity == Severity.CRITICAL:
            reasons.append("not_affected on a CRITICAL finding")
        if (
            policy.human_review_not_affected_internet_facing
            and item.asset is not None
            and item.asset.internet_facing
        ):
            reasons.append("not_affected on an internet-facing service")

    final = TriageStatus.NEEDS_HUMAN if reasons else verdict.status
    return TriageResult(
        finding_id=item.finding.id,
        natural_key=item.finding.natural_key,
        triager=triager_name,
        raw_status=verdict.status,
        status=final,
        justification=verdict.justification,
        evidence=verdict.evidence,
        confidence=verdict.confidence,
        rationale=verdict.rationale,
        recommended_action=verdict.recommended_action,
        gate_reasons=reasons,
    )
