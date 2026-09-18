"""Minimal, dependency-free CVSS v3.1 base score calculator.

Implements the Base metric equations from the CVSS v3.1 specification
(FIRST, section 7.1). Only the Base group is needed here: temporal and
environmental scores would be tenant-specific judgement calls that do not
belong in an automated configuration audit.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CVSSError(ValueError):
    """Raised for a malformed or incomplete CVSS v3.1 vector string."""


def parse_vector(vector: str) -> dict[str, str]:
    """Parse ``CVSS:3.1/AV:N/AC:L/...`` into a metric dict.

    Raises:
        CVSSError: if the prefix, a metric, or a metric value is invalid.
    """
    if not vector:
        raise CVSSError("empty CVSS vector")
    parts = vector.strip().split("/")
    if not parts[0].upper().startswith("CVSS:3."):
        raise CVSSError(f"not a CVSS v3.x vector: {vector!r}")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CVSSError(f"malformed metric segment: {part!r}")
        key, _, value = part.partition(":")
        metrics[key.upper()] = value.upper()
    missing = [m for m in _REQUIRED if m not in metrics]
    if missing:
        raise CVSSError(f"vector missing base metrics: {', '.join(missing)}")
    return metrics


def _round_up1(value: float) -> float:
    """CVSS v3.1 Roundup: smallest one-decimal number >= value.

    Uses the integer form from the spec appendix to avoid float drift.
    """
    int_input = int(round(value * 100_000))
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def base_score(vector: str) -> float:
    """Compute the CVSS v3.1 base score for a vector string."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    try:
        iss = (1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]]))
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
        ui = _UI[m["UI"]]
    except KeyError as exc:  # pragma: no cover - defensive
        raise CVSSError(f"invalid metric value in {vector!r}: {exc}") from exc

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + exploitability), 10.0) if scope_changed else min(
        impact + exploitability, 10.0
    )
    return _round_up1(raw)


def score_and_severity(vector: str) -> tuple[float, str]:
    """Return ``(score, qualitative_rating)`` for a vector."""
    from .models import Severity

    score = base_score(vector)
    return score, Severity.from_score(score).value
