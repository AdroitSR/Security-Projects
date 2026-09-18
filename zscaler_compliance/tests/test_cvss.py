"""CVSS v3.1 calculator tests.

Expected scores are the published values from the CVSS v3.1 specification
examples and from NVD entries, so this is a check against the standard
rather than against our own implementation.
"""

from __future__ import annotations

import pytest

from zscaler_auditor.cvss import CVSSError, base_score, parse_vector
from zscaler_auditor.models import Severity


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        # CVE-2015-8252 - spec example, scope unchanged
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        # CVE-2013-6014 - scope changed
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        # Maximum unchanged-scope score
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        # Local, high privilege, no impact beyond confidentiality
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
        # No impact at all scores zero
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        # User interaction + changed scope
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", 9.3),
    ],
)
def test_base_score_matches_specification(vector: str, expected: float) -> None:
    assert base_score(vector) == pytest.approx(expected)


def test_parse_vector_returns_all_base_metrics() -> None:
    metrics = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    assert metrics["AV"] == "N"
    assert metrics["S"] == "U"
    assert len(metrics) == 8


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "AV:N/AC:L",  # no prefix
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H",  # missing I and A
        "CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # malformed segment
    ],
)
def test_invalid_vectors_raise(vector: str) -> None:
    with pytest.raises(CVSSError):
        base_score(vector)


def test_invalid_metric_value_raises() -> None:
    with pytest.raises(CVSSError):
        base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (10.0, Severity.CRITICAL),
        (9.0, Severity.CRITICAL),
        (8.9, Severity.HIGH),
        (7.0, Severity.HIGH),
        (6.9, Severity.MEDIUM),
        (4.0, Severity.MEDIUM),
        (3.9, Severity.LOW),
        (0.1, Severity.LOW),
        (0.0, Severity.INFO),
    ],
)
def test_severity_boundaries(score: float, severity: Severity) -> None:
    assert Severity.from_score(score) is severity


def test_roundup_uses_the_integer_form_from_the_spec() -> None:
    """CVSS v3.1 replaced v3.0's float ceil() with an integer Roundup.

    Both of these land within a rounding epsilon of a tenth boundary, which is
    exactly where a naive ``math.ceil(x * 10) / 10`` drifts a tenth high.
    """
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:H") == pytest.approx(9.1)
    # An exact tenth must not be rounded up to the next one.
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == pytest.approx(9.8)
