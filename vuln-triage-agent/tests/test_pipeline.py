from pathlib import Path

import pytest

from vuln_triage.enrich import EnrichmentCache, build_inputs, load_assets
from vuln_triage.eval import evaluate, golden_key, load_golden
from vuln_triage.guards import apply_gates
from vuln_triage.models import Justification, LLMVerdict, TriageStatus
from vuln_triage.normalize import load_findings
from vuln_triage.triagers import BaselineTriager, render_input
from vuln_triage.vex import build_document

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"
SCANS = [FIX / "checkout-api.trivy.json", FIX / "report-worker.trivy.json"]


@pytest.fixture(scope="module")
def inputs():
    findings = load_findings(SCANS)
    cache = EnrichmentCache(FIX / "kev.json", FIX / "epss.json")
    return build_inputs(findings, cache, load_assets(FIX / "assets.yaml"))


def by_key(inputs, image_part, cve):
    return next(i for i in inputs if image_part in i.finding.image and i.finding.cve == cve)


def test_exact_dedup_merges_targets(inputs):
    log4j = [i for i in inputs if i.finding.cve == "CVE-2021-44228"]
    assert len(log4j) == 1
    assert len(log4j[0].finding.targets) == 2


def test_same_cve_in_two_images_stays_separate(inputs):
    curl = [i for i in inputs if i.finding.cve == "CVE-2023-38545"]
    assert len(curl) == 2
    assert len({i.finding.id for i in curl}) == 2


def test_total_unique_findings(inputs):
    assert len(inputs) == 9


def test_enrichment(inputs):
    item = by_key(inputs, "checkout-api", "CVE-2021-44228")
    assert item.enrichment.in_kev
    assert item.enrichment.epss_score > 0.9
    assert item.asset.internet_facing


def test_every_golden_label_matches_a_finding(inputs):
    golden = load_golden(ROOT / "golden" / "labels.jsonl")
    keys = {golden_key(i.finding) for i in inputs}
    assert set(golden) == keys


def verdict(status, evidence, justification=None, confidence=0.9, action=None):
    return LLMVerdict(
        status=status, justification=justification, evidence=evidence,
        confidence=confidence, rationale="test", recommended_action=action,
    )


def test_gate_rejects_made_up_evidence(inputs):
    item = by_key(inputs, "checkout-api", "CVE-2023-38545")
    v = verdict(TriageStatus.NOT_AFFECTED, ["asset.seccomp_profile"],
                Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH)
    r = apply_gates(v, item, "fake")
    assert r.status == TriageStatus.NEEDS_HUMAN
    assert any("unknown field" in g for g in r.gate_reasons)


def test_gate_allows_supported_not_affected(inputs):
    item = by_key(inputs, "checkout-api", "CVE-2023-38545")
    v = verdict(TriageStatus.NOT_AFFECTED, ["asset.runtime_loaded_packages", "finding.package"],
                Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH)
    r = apply_gates(v, item, "fake")
    assert r.status == TriageStatus.NOT_AFFECTED, r.gate_reasons


def test_gate_blocks_execute_path_claim_when_runtime_unknown(inputs):
    item = by_key(inputs, "report-worker", "CVE-2005-2541")
    v = verdict(TriageStatus.NOT_AFFECTED, ["asset.runtime_loaded_packages"],
                Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH)
    r = apply_gates(v, item, "fake")
    assert r.status == TriageStatus.NEEDS_HUMAN


def test_gate_blocks_execute_path_claim_when_package_loaded(inputs):
    item = by_key(inputs, "checkout-api", "CVE-2021-44228")
    v = verdict(TriageStatus.NOT_AFFECTED, ["asset.runtime_loaded_packages"],
                Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH)
    r = apply_gates(v, item, "fake")
    assert r.status == TriageStatus.NEEDS_HUMAN
    assert any("loaded at runtime" in g for g in r.gate_reasons)


def test_kev_gate_on_not_affected(inputs):
    item = by_key(inputs, "checkout-api", "CVE-2023-4863")
    v = verdict(TriageStatus.NOT_AFFECTED, ["asset.runtime_loaded_packages"],
                Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH)
    r = apply_gates(v, item, "fake")
    assert r.raw_status == TriageStatus.NOT_AFFECTED
    assert r.status == TriageStatus.NEEDS_HUMAN
    assert "not_affected on a KEV-listed CVE" in r.gate_reasons


def test_remediation_must_use_known_fixed_version(inputs):
    item = by_key(inputs, "checkout-api", "CVE-2021-44228")
    bad = verdict(TriageStatus.AFFECTED, ["finding.fixed_version"], action="Upgrade log4j-core to 2.99.0")
    good = verdict(TriageStatus.AFFECTED, ["finding.fixed_version"], action="Upgrade log4j-core to 2.15.0")
    assert apply_gates(bad, item, "fake").status == TriageStatus.NEEDS_HUMAN
    assert apply_gates(good, item, "fake").status == TriageStatus.AFFECTED


def test_low_confidence_goes_to_human(inputs):
    item = by_key(inputs, "report-worker", "CVE-2023-38545")
    v = verdict(TriageStatus.AFFECTED, ["asset.notes"], confidence=0.4,
                action="Upgrade libcurl4 to 7.88.1-10+deb12u4")
    assert apply_gates(v, item, "fake").status == TriageStatus.NEEDS_HUMAN


def test_prompt_input_is_flat_and_contains_context(inputs):
    text = render_input(by_key(inputs, "report-worker", "CVE-2023-44487"))
    assert '"asset.internet_facing": false' in text
    assert '"enrichment.in_kev": true' in text


def test_baseline_eval_and_vex(inputs):
    triager = BaselineTriager()
    results = [apply_gates(triager.triage(i), i, triager.name) for i in inputs]
    findings = {i.finding.id: i.finding for i in inputs}
    reports, failures = evaluate(results, findings, load_golden(ROOT / "golden" / "labels.jsonl"))
    raw, gated = reports
    assert raw.n == 9
    assert raw.per_class["not_affected"]["recall"] == 0.0
    assert failures

    doc = build_document(results, findings, "test")
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(doc["statements"]) == 9
    statuses = {s["status"] for s in doc["statements"]}
    assert statuses <= {"affected", "not_affected", "under_investigation"}
