"""Attack chain, scoring, engine and renderer tests."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from zscaler_auditor.analysis.attack_chain import (
    CHAIN_DEFINITIONS,
    AttackChainAnalyzer,
    ChainDefinition,
)
from zscaler_auditor.analysis.scoring import (
    compliance_score,
    posture_grade,
    risk_score,
    top_risks,
)
from zscaler_auditor.engine import scan as run_scan
from zscaler_auditor.frameworks import NIST, SUPPORTED_FRAMEWORKS, coverage, map_many
from zscaler_auditor.models import (
    ControlResult,
    Product,
    ScanResult,
    Severity,
    Status,
)
from zscaler_auditor.report.renderers import (
    exit_code,
    render,
    render_html,
    render_json,
    render_markdown,
)


def _result(control_id: str, status: Status, severity: Severity) -> ControlResult:
    return ControlResult(
        control_id=control_id,
        title=f"Control {control_id}",
        product=Product.ZIA,
        status=status,
        severity=severity,
        frameworks=map_many(NIST="SC-8"),
    )


def _scan(results: list[ControlResult], chains=()) -> ScanResult:
    now = datetime.now(timezone.utc)
    return ScanResult(
        tenant="t",
        cloud="zscaler",
        auth_mode="mock",
        started_at=now,
        finished_at=now,
        results=results,
        chains=list(chains),
    )


# ---------------------------------------------------------------------------
# Attack chains
# ---------------------------------------------------------------------------


def test_chain_fires_only_when_every_required_control_failed() -> None:
    analyzer = AttackChainAnalyzer()
    partial = [
        _result("ZS-ZCC-01", Status.FAIL, Severity.CRITICAL),
        _result("ZS-ZCC-02", Status.PASS, Severity.HIGH),
    ]
    assert analyzer.analyze(partial) == []

    both = [
        _result("ZS-ZCC-01", Status.FAIL, Severity.CRITICAL),
        _result("ZS-ZCC-02", Status.FAIL, Severity.HIGH),
    ]
    chains = analyzer.analyze(both)
    assert [c.chain_id for c in chains] == ["CHAIN-02"]


def test_requires_any_leg_must_be_satisfied() -> None:
    analyzer = AttackChainAnalyzer()
    # CHAIN-01 needs ZIA-02 and ZIA-20, plus any of ZIA-01/03/06.
    without = [
        _result("ZS-ZIA-02", Status.FAIL, Severity.HIGH),
        _result("ZS-ZIA-20", Status.FAIL, Severity.CRITICAL),
    ]
    assert analyzer.analyze(without) == []

    with_leg = without + [_result("ZS-ZIA-03", Status.FAIL, Severity.HIGH)]
    chains = analyzer.analyze(with_leg)
    assert chains and chains[0].chain_id == "CHAIN-01"
    assert "ZS-ZIA-03" in chains[0].control_ids


def test_warn_counts_as_a_failure_for_chaining() -> None:
    analyzer = AttackChainAnalyzer()
    results = [
        _result("ZS-ZCC-01", Status.WARN, Severity.CRITICAL),
        _result("ZS-ZCC-02", Status.FAIL, Severity.HIGH),
    ]
    assert len(analyzer.analyze(results)) == 1


def test_chains_are_ordered_by_severity_then_score() -> None:
    analyzer = AttackChainAnalyzer()
    results = [
        _result(cid, Status.FAIL, Severity.CRITICAL)
        for definition in CHAIN_DEFINITIONS
        for cid in definition.requires + definition.requires_any
    ]
    chains = analyzer.analyze(results)
    scores = [(c.severity.rank, c.cvss_score) for c in chains]
    assert scores == sorted(scores, reverse=True)


def test_chain_definitions_reference_real_controls() -> None:
    from zscaler_auditor.controls import all_controls

    known = {c.control_id for c in all_controls()}
    for definition in CHAIN_DEFINITIONS:
        for control_id in definition.requires + definition.requires_any:
            assert control_id in known, f"{definition.chain_id} -> unknown {control_id}"


def test_custom_chain_definitions_are_supported() -> None:
    custom = ChainDefinition(
        chain_id="X-01",
        name="Custom",
        requires=("ZS-ZIA-01",),
        severity=Severity.HIGH,
        cvss_score=7.0,
        narrative="n",
    )
    chains = AttackChainAnalyzer([custom]).analyze(
        [_result("ZS-ZIA-01", Status.FAIL, Severity.CRITICAL)]
    )
    assert chains[0].chain_id == "X-01"


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def test_compliance_score_ignores_skipped_and_errored_controls() -> None:
    results = [
        _result("A", Status.PASS, Severity.HIGH),
        _result("B", Status.FAIL, Severity.HIGH),
        _result("C", Status.SKIP, Severity.HIGH),
        _result("D", Status.ERROR, Severity.HIGH),
    ]
    assert compliance_score(results) == 50.0


def test_compliance_score_of_an_empty_scan_is_zero() -> None:
    assert compliance_score([]) == 0.0


def test_risk_score_weights_critical_above_low() -> None:
    critical_fail = [
        _result("A", Status.FAIL, Severity.CRITICAL),
        _result("B", Status.PASS, Severity.LOW),
    ]
    low_fail = [
        _result("A", Status.PASS, Severity.CRITICAL),
        _result("B", Status.FAIL, Severity.LOW),
    ]
    assert risk_score(critical_fail) > risk_score(low_fail)


def test_warn_carries_less_risk_than_fail() -> None:
    warn = [_result("A", Status.WARN, Severity.HIGH)]
    fail = [_result("A", Status.FAIL, Severity.HIGH)]
    assert 0 < risk_score(warn) < risk_score(fail)


def test_attack_chains_increase_the_risk_score() -> None:
    # Mix in passing controls so the base score is below the 100 cap and the
    # chain multiplier has room to show.
    results = [
        _result("A", Status.FAIL, Severity.MEDIUM),
        _result("B", Status.PASS, Severity.CRITICAL),
        _result("C", Status.PASS, Severity.HIGH),
    ]
    chains = AttackChainAnalyzer(
        [
            ChainDefinition(
                chain_id="X",
                name="n",
                requires=("A",),
                severity=Severity.HIGH,
                cvss_score=8.0,
                narrative="n",
            )
        ]
    ).analyze(results)
    assert risk_score(results, chains) > risk_score(results)


def test_risk_score_is_capped_at_one_hundred() -> None:
    results = [_result(str(i), Status.FAIL, Severity.CRITICAL) for i in range(10)]
    chains = [object()] * 20  # only the count matters
    assert risk_score(results, chains) == 100.0


def test_clean_tenant_scores_zero_risk_and_grade_a() -> None:
    results = [_result("A", Status.PASS, Severity.CRITICAL)]
    assert risk_score(results) == 0.0
    assert posture_grade(0.0) == "A"


@pytest.mark.parametrize(
    ("risk", "grade"), [(5, "A"), (20, "B"), (35, "C"), (55, "D"), (80, "F")]
)
def test_posture_grade_bands(risk: float, grade: str) -> None:
    assert posture_grade(risk) == grade


def test_top_risks_are_ordered_by_severity() -> None:
    results = [
        _result("A", Status.FAIL, Severity.MEDIUM),
        _result("B", Status.FAIL, Severity.CRITICAL),
        _result("C", Status.PASS, Severity.CRITICAL),
    ]
    top = top_risks(results, limit=2)
    assert [r.control_id for r in top] == ["B", "A"]


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


async def test_full_scan_against_the_fixture_tenant(settings) -> None:
    result = await run_scan(settings)
    assert len(result.results) >= 20
    assert result.failures(), "the fixture tenant is seeded to fail controls"
    assert result.chains, "seeded failures should correlate into chains"
    assert result.summary()["compliance_score"] < 100


async def test_scan_can_be_scoped_to_one_product(settings) -> None:
    result = await run_scan(settings, products=["ZPA"])
    assert {r.product for r in result.results} == {Product.ZPA}


async def test_scan_can_be_scoped_to_one_control(settings) -> None:
    result = await run_scan(settings, control_ids=["ZS-ZIA-01"])
    assert [r.control_id for r in result.results] == ["ZS-ZIA-01"]


async def test_scan_with_no_matching_controls_raises(settings) -> None:
    with pytest.raises(ValueError):
        await run_scan(settings, control_ids=["NOPE"])


async def test_progress_callback_fires_once_per_control(settings) -> None:
    seen: list[str] = []
    await run_scan(settings, products=["ZCC"], on_result=lambda r: seen.append(r.control_id))
    assert len(seen) == len(set(seen)) >= 4


async def test_results_are_returned_in_catalogue_order(settings) -> None:
    result = await run_scan(settings)
    ids = [r.control_id for r in result.results]
    assert ids == sorted(ids)


# ---------------------------------------------------------------------------
# Frameworks
# ---------------------------------------------------------------------------


def test_every_framework_has_mapped_controls() -> None:
    from zscaler_auditor.controls import all_controls

    controls = all_controls()
    for framework in SUPPORTED_FRAMEWORKS:
        mapped = [c for c in controls if any(m.framework == framework for m in c.frameworks)]
        assert mapped, f"no controls map to {framework}"


def test_coverage_counts_pass_and_fail_per_objective() -> None:
    results = [
        _result("A", Status.PASS, Severity.HIGH),
        _result("B", Status.FAIL, Severity.HIGH),
    ]
    rows = coverage(results, NIST)
    assert rows["SC-8"]["pass"] == 1
    assert rows["SC-8"]["fail"] == 1


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------


async def test_json_report_is_valid_and_complete(settings) -> None:
    result = await run_scan(settings)
    payload = json.loads(render_json(result))
    assert payload["summary"]["risk_score"] > 0
    assert payload["summary"]["posture_grade"] in list("ABCDF")
    assert len(payload["results"]) == len(result.results)
    assert payload["framework_coverage"]
    assert payload["attack_chains"]


async def test_markdown_compliance_report_includes_framework_tables(settings) -> None:
    result = await run_scan(settings)
    text = render_markdown(result, "compliance")
    assert "## Framework coverage" in text
    assert "NIST SP 800-53" in text
    assert "Attack path." not in text


async def test_markdown_pentest_report_includes_attack_paths(settings) -> None:
    result = await run_scan(settings)
    text = render_markdown(result, "pentest")
    assert "**Attack path.**" in text
    assert "CVSS:3.1/" in text


async def test_html_report_is_self_contained(settings) -> None:
    result = await run_scan(settings)
    page = render_html(result)
    assert page.startswith("<!doctype html>")
    assert "<script" not in page.lower()
    assert "http://" not in page and "https://" not in page
    assert "prefers-color-scheme" in page


async def test_html_escapes_tenant_supplied_strings(settings, tenant) -> None:
    from zscaler_auditor.client import ZscalerClient
    from zscaler_auditor.mock.transport import mock_transport

    tenant["/zia/urlFilteringRules"][1]["name"] = "<img src=x onerror=alert(1)>"
    async with ZscalerClient(settings, transport=mock_transport(tenant)) as client:
        result = await run_scan(settings, client=client)
    page = render_html(result)
    assert "<img src=x" not in page
    assert "&lt;img" in page


async def test_render_dispatch_rejects_an_unknown_format(settings) -> None:
    result = await run_scan(settings, control_ids=["ZS-ZIA-01"])
    with pytest.raises(ValueError):
        render(result, "pdf")


def test_exit_code_reflects_the_fail_on_threshold() -> None:
    clean = _scan([_result("A", Status.PASS, Severity.CRITICAL)])
    medium = _scan([_result("A", Status.FAIL, Severity.MEDIUM)])
    critical = _scan([_result("A", Status.FAIL, Severity.CRITICAL)])

    assert exit_code(clean, Severity.HIGH) == 0
    assert exit_code(medium, Severity.HIGH) == 0
    assert exit_code(medium, Severity.MEDIUM) == 1
    assert exit_code(critical, Severity.HIGH) == 1
    assert exit_code(critical, None) == 0
