"""Control tests.

Each control is exercised twice: against the deliberately-flawed fixture
tenant (expecting a failure) and against a corrected copy (expecting a
pass). A control that cannot pass is as useless as one that cannot fail.
"""

from __future__ import annotations

from zscaler_auditor.client import ZscalerClient
from zscaler_auditor.controls import all_controls, select
from zscaler_auditor.cvss import base_score
from zscaler_auditor.mock.transport import mock_transport
from zscaler_auditor.models import Product, Severity, Status


async def _run(control_id: str, settings, tenant) -> ControlResult:  # noqa: F821
    control = next(c for c in all_controls() if c.control_id == control_id)
    async with ZscalerClient(settings, transport=mock_transport(tenant)) as client:
        return await control.run(client)


# ---------------------------------------------------------------------------
# Catalogue integrity
# ---------------------------------------------------------------------------


def test_catalogue_is_not_empty() -> None:
    assert len(all_controls()) >= 20


def test_control_ids_are_unique_and_well_formed() -> None:
    ids = [c.control_id for c in all_controls()]
    assert len(ids) == len(set(ids))
    for control_id in ids:
        parts = control_id.split("-")
        assert parts[0] == "ZS" and len(parts) == 3, control_id


def test_every_control_has_the_metadata_a_report_needs() -> None:
    for control in all_controls():
        assert control.title, control.control_id
        assert control.rationale, control.control_id
        assert control.remediation, control.control_id
        assert control.frameworks, control.control_id
        assert control.product is not Product.TENANT, control.control_id


def test_every_cvss_vector_parses_and_matches_declared_severity() -> None:
    for control in all_controls():
        assert control.cvss_vector, control.control_id
        score = base_score(control.cvss_vector)
        derived = Severity.from_score(score)
        # Declared severity may be one band more conservative than CVSS, but
        # never more than one band apart - that would mean the vector and the
        # severity disagree about what the finding is.
        assert abs(derived.rank - control.severity.rank) <= 1, (
            f"{control.control_id}: declared {control.severity.value}, "
            f"CVSS {score} implies {derived.value}"
        )


def test_selection_filters_by_product() -> None:
    zpa = select(products=["ZPA"])
    assert zpa and all(c.product is Product.ZPA for c in zpa)


def test_selection_filters_by_severity() -> None:
    critical = select(min_severity=Severity.CRITICAL)
    assert critical and all(c.severity is Severity.CRITICAL for c in critical)


def test_selection_by_explicit_id() -> None:
    chosen = select(control_ids=["ZS-ZIA-01"])
    assert [c.control_id for c in chosen] == ["ZS-ZIA-01"]


# ---------------------------------------------------------------------------
# ZIA - inspection
# ---------------------------------------------------------------------------


async def test_ssl_inspection_enabled_passes_on_the_fixture(settings, tenant) -> None:
    result = await _run("ZS-ZIA-01", settings, tenant)
    assert result.status is Status.PASS


async def test_ssl_inspection_disabled_fails(settings, tenant) -> None:
    tenant["/zia/sslSettings"]["enableSSLScan"] = False
    result = await _run("ZS-ZIA-01", settings, tenant)
    assert result.status is Status.FAIL
    assert result.evidence[0].observed["enableSSLScan"] is False


async def test_wildcard_ssl_exemption_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-02", settings, tenant)
    assert result.status is Status.FAIL
    assert "wildcard" in result.rationale.lower()


async def test_scoped_ssl_exemptions_pass(settings, tenant) -> None:
    tenant["/zia/sslSettings"]["sslInspectionExemptions"] = [
        {"id": 1, "url": "bank.example.com", "reason": "regulatory"}
    ]
    result = await _run("ZS-ZIA-02", settings, tenant)
    assert result.status is Status.PASS


async def test_fail_closed_tls_handling_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-03", settings, tenant)
    assert result.status is Status.PASS


async def test_undecryptable_traffic_failing_open_is_caught(settings, tenant) -> None:
    tenant["/zia/sslSettings"]["blockUndecryptTraffic"] = False
    tenant["/zia/sslSettings"]["blockSslTrafficWithNoSniEnabled"] = False
    result = await _run("ZS-ZIA-03", settings, tenant)
    assert result.status is Status.FAIL


async def test_only_one_fail_closed_toggle_warns(settings, tenant) -> None:
    tenant["/zia/sslSettings"]["blockSslTrafficWithNoSniEnabled"] = False
    result = await _run("ZS-ZIA-03", settings, tenant)
    assert result.status is Status.WARN


async def test_tls_12_minimum_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-04", settings, tenant)
    assert result.status is Status.PASS


async def test_weak_tls_minimum_is_caught(settings, tenant) -> None:
    tenant["/zia/sslSettings"]["minTLSVersion"] = "TLS_1_0"
    result = await _run("ZS-ZIA-04", settings, tenant)
    assert result.status is Status.FAIL
    assert "TLS_1_0" in result.rationale


async def test_blocked_non_http_tunnelling_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-05", settings, tenant)
    assert result.status is Status.PASS


async def test_non_http_on_https_port_is_caught(settings, tenant) -> None:
    tenant["/zia/advancedSettings"]["enableNonHttpOnHttpsPort"] = True
    result = await _run("ZS-ZIA-05", settings, tenant)
    assert result.status is Status.FAIL


# ---------------------------------------------------------------------------
# ZIA - policy
# ---------------------------------------------------------------------------


async def test_full_malicious_category_coverage_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-10", settings, tenant)
    assert result.status is Status.PASS


async def test_partial_malicious_category_coverage_warns(settings, tenant) -> None:
    rule = tenant["/zia/urlFilteringRules"][0]
    rule["urlCategories"] = ["PHISHING", "MALICIOUS_CONTENT"]
    result = await _run("ZS-ZIA-10", settings, tenant)
    assert result.status is Status.WARN
    assert "BOTNET" in result.rationale


async def test_no_blocking_rule_at_all_fails(settings, tenant) -> None:
    for rule in tenant["/zia/urlFilteringRules"]:
        rule["action"] = "ALLOW"
    result = await _run("ZS-ZIA-10", settings, tenant)
    assert result.status is Status.FAIL


async def test_catch_all_allow_rule_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-11", settings, tenant)
    assert result.status is Status.FAIL
    assert any("helpdesk" in e.resource_name for e in result.evidence)


async def test_no_catch_all_rule_passes(settings, tenant) -> None:
    tenant["/zia/urlFilteringRules"] = [
        r for r in tenant["/zia/urlFilteringRules"] if r["id"] != 102
    ]
    result = await _run("ZS-ZIA-11", settings, tenant)
    assert result.status is Status.PASS


async def test_blocked_anonymizers_pass(settings, tenant) -> None:
    result = await _run("ZS-ZIA-12", settings, tenant)
    assert result.status is Status.PASS


async def test_cautioned_anonymizers_fail(settings, tenant) -> None:
    for rule in tenant["/zia/urlFilteringRules"]:
        if "ANONYMIZER" in rule.get("urlCategories", []):
            rule["action"] = "CAUTION"
    result = await _run("ZS-ZIA-12", settings, tenant)
    assert result.status is Status.FAIL


async def test_no_anonymizer_rule_at_all_fails(settings, tenant) -> None:
    tenant["/zia/urlFilteringRules"] = [
        r
        for r in tenant["/zia/urlFilteringRules"]
        if "ANONYMIZER" not in r.get("urlCategories", [])
    ]
    result = await _run("ZS-ZIA-12", settings, tenant)
    assert result.status is Status.FAIL


async def test_all_block_rules_enabled_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-13", settings, tenant)
    assert result.status is Status.PASS


async def test_disabled_block_rule_warns(settings, tenant) -> None:
    tenant["/zia/urlFilteringRules"][3]["state"] = "DISABLED"
    result = await _run("ZS-ZIA-13", settings, tenant)
    assert result.status is Status.WARN


async def test_any_any_firewall_allow_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-14", settings, tenant)
    assert result.status is Status.FAIL


async def test_scoped_firewall_rules_pass(settings, tenant) -> None:
    tenant["/zia/firewallFilteringRules"] = [
        r for r in tenant["/zia/firewallFilteringRules"] if r["id"] != 201
    ]
    tenant["/zia/firewallFilteringRules"][-1]["destAddresses"] = ["10.0.0.0/8"]
    result = await _run("ZS-ZIA-14", settings, tenant)
    assert result.status is Status.PASS


# ---------------------------------------------------------------------------
# ZIA - threat and governance
# ---------------------------------------------------------------------------


async def test_sandbox_allow_and_scan_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-20", settings, tenant)
    assert result.status is Status.FAIL
    assert result.severity is Severity.CRITICAL


async def test_sandbox_quarantine_passes(settings, tenant) -> None:
    tenant["/zia/sandbox/settings"].update(
        {"firstTimeOperation": "QUARANTINE", "enableQuarantine": True}
    )
    result = await _run("ZS-ZIA-20", settings, tenant)
    assert result.status is Status.PASS


async def test_full_atp_coverage_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-21", settings, tenant)
    assert result.status is Status.PASS


async def test_atp_gaps_are_enumerated(settings, tenant) -> None:
    atp = tenant["/zia/cyberThreatProtection/advancedThreatSettings"]
    atp["cryptoMiningBlocked"] = False
    atp["dnsOverHttpsBlocked"] = False
    atp["suspectedPhishingSitesBlocked"] = False
    result = await _run("ZS-ZIA-21", settings, tenant)
    assert result.status is Status.FAIL
    assert "cryptomining" in result.rationale


async def test_a_single_atp_gap_only_warns(settings, tenant) -> None:
    atp = tenant["/zia/cyberThreatProtection/advancedThreatSettings"]
    atp["cryptoMiningBlocked"] = False
    result = await _run("ZS-ZIA-21", settings, tenant)
    assert result.status is Status.WARN


async def test_complete_malware_coverage_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-22", settings, tenant)
    assert result.status is Status.PASS


async def test_outbound_malware_inspection_off_is_caught(settings, tenant) -> None:
    tenant["/zia/malwareProtectionPolicy"]["inspectOutbound"] = False
    result = await _run("ZS-ZIA-22", settings, tenant)
    assert result.status is Status.FAIL
    assert "inspectOutbound" in result.rationale


async def test_privileged_password_login_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-31", settings, tenant)
    assert result.status is Status.FAIL
    assert len(result.evidence) == 2  # superadmin + offboarded contractor


async def test_single_break_glass_account_only_warns(settings, tenant) -> None:
    tenant["/zia/adminUsers"] = [
        a for a in tenant["/zia/adminUsers"] if a["id"] != 403
    ]
    result = await _run("ZS-ZIA-31", settings, tenant)
    assert result.status is Status.WARN


async def test_dormant_admin_accounts_are_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-32", settings, tenant)
    assert result.status is Status.FAIL


async def test_saml_and_scim_enabled_passes(settings, tenant) -> None:
    result = await _run("ZS-ZIA-33", settings, tenant)
    assert result.status is Status.PASS


async def test_scim_disabled_is_caught(settings, tenant) -> None:
    tenant["/zia/authSettings"]["scimEnabled"] = False
    result = await _run("ZS-ZIA-33", settings, tenant)
    assert result.status is Status.FAIL
    assert "SCIM" in result.rationale


async def test_saml_disabled_is_caught(settings, tenant) -> None:
    tenant["/zia/authSettings"]["samlEnabled"] = False
    result = await _run("ZS-ZIA-33", settings, tenant)
    assert result.status is Status.FAIL
    assert "SAML" in result.rationale


async def test_monitor_only_dlp_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZIA-30", settings, tenant)
    assert result.status is Status.FAIL


async def test_blocking_dlp_with_receiver_passes(settings, tenant) -> None:
    for rule in tenant["/zia/webDlpRules"]:
        rule["action"] = "BLOCK"
        rule["zscalerIncidentReceiver"] = True
    result = await _run("ZS-ZIA-30", settings, tenant)
    assert result.status is Status.PASS


# ---------------------------------------------------------------------------
# ZPA
# ---------------------------------------------------------------------------


async def test_wildcard_app_segment_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZPA-01", settings, tenant)
    assert result.status is Status.FAIL
    assert "Datacenter Wildcard" in result.rationale


async def test_narrow_segments_pass(settings, tenant) -> None:
    tenant["/zpa/application"] = [
        s for s in tenant["/zpa/application"] if s["id"] != "502"
    ]
    result = await _run("ZS-ZPA-01", settings, tenant)
    assert result.status is Status.PASS


async def test_access_rule_without_posture_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZPA-02", settings, tenant)
    assert result.status is Status.FAIL
    # Rule 601 has identity + posture; 602 and 603 do not.
    assert len(result.evidence) == 2


async def test_fully_conditioned_access_rules_pass(settings, tenant) -> None:
    policy = tenant["/zpa/policySet/rules/policyType/ACCESS_POLICY"]
    policy["rules"] = [policy["rules"][0]]
    result = await _run("ZS-ZPA-02", settings, tenant)
    assert result.status is Status.PASS


async def test_bypassed_segment_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZPA-03", settings, tenant)
    assert result.status is Status.FAIL
    assert "Legacy RDP Jump Hosts" in result.rationale


async def test_idp_without_scim_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZPA-05", settings, tenant)
    assert result.status is Status.FAIL
    assert "Legacy-ADFS" in result.rationale


async def test_no_idp_configured_fails(settings, tenant) -> None:
    tenant["/zpa/idp"] = []
    result = await _run("ZS-ZPA-05", settings, tenant)
    assert result.status is Status.FAIL


async def test_infinite_idle_timeout_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZPA-06", settings, tenant)
    assert result.status is Status.FAIL


async def test_bounded_idle_timeout_passes(settings, tenant) -> None:
    tenant["/zpa/policySet/rules/policyType/TIMEOUT_POLICY"]["rules"][0][
        "reauthIdleTimeout"
    ] = "3600"
    result = await _run("ZS-ZPA-06", settings, tenant)
    assert result.status is Status.PASS


async def test_redundant_connector_groups_pass(settings, tenant) -> None:
    result = await _run("ZS-ZPA-07", settings, tenant)
    assert result.status is Status.PASS


async def test_single_connector_group_warns(settings, tenant) -> None:
    tenant["/zpa/appConnectorGroup"][1]["connectors"].pop()
    result = await _run("ZS-ZPA-07", settings, tenant)
    assert result.status is Status.WARN


async def test_frozen_version_profile_warns(settings, tenant) -> None:
    group = tenant["/zpa/appConnectorGroup"][1]
    group["overrideVersionProfile"] = True
    group["versionProfileName"] = "Frozen 2023"
    result = await _run("ZS-ZPA-07", settings, tenant)
    assert result.status is Status.WARN


# ---------------------------------------------------------------------------
# ZCC
# ---------------------------------------------------------------------------


async def test_missing_tamper_protection_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZCC-01", settings, tenant)
    assert result.status is Status.FAIL
    assert "Windows Corp Profile" in result.rationale


async def test_full_tamper_protection_passes(settings, tenant) -> None:
    for profile in tenant["/zcc/getAppProfiles"]:
        profile.update(
            {
                "logoutPassword": "SET",
                "disablePassword": "SET",
                "uninstallPassword": "SET",
                "enableAntiTampering": True,
            }
        )
    result = await _run("ZS-ZCC-01", settings, tenant)
    assert result.status is Status.PASS


async def test_trusted_network_bypass_is_caught(settings, tenant) -> None:
    result = await _run("ZS-ZCC-02", settings, tenant)
    assert result.status is Status.FAIL


async def test_current_agent_fleet_passes(settings, tenant) -> None:
    result = await _run("ZS-ZCC-04", settings, tenant)
    # dev-003 runs 3.9 but is REMOVAL_PENDING, so it is not counted.
    assert result.status is Status.PASS


async def test_stale_agent_population_is_reported(settings, tenant) -> None:
    tenant["/zcc/getDevices"][1]["agentVersion"] = "4.2.0.190"
    result = await _run("ZS-ZCC-04", settings, tenant)
    assert result.status in (Status.WARN, Status.FAIL)
    assert len(result.evidence) == 1


# ---------------------------------------------------------------------------
# Failure handling
# ---------------------------------------------------------------------------


async def test_api_error_becomes_an_error_result_not_an_exception(settings) -> None:
    control = next(c for c in all_controls() if c.control_id == "ZS-ZIA-01")
    transport = mock_transport(fail_paths=("sslSettings",))
    async with ZscalerClient(settings, transport=transport) as client:
        result = await control.run(client)
    assert result.status is Status.ERROR
    assert "403" in result.error


async def test_unexpected_exception_is_contained(settings, tenant, monkeypatch) -> None:
    control = next(c for c in all_controls() if c.control_id == "ZS-ZIA-01")

    async def boom(self, client):
        raise RuntimeError("control bug")

    monkeypatch.setattr(type(control), "check", boom)
    async with ZscalerClient(settings, transport=mock_transport(tenant)) as client:
        result = await control.run(client)
    assert result.status is Status.ERROR
    assert "control bug" in result.error


def test_error_and_skip_results_carry_no_risk_weight() -> None:
    control = next(c for c in all_controls() if c.control_id == "ZS-ZIA-01")
    result = control._result(Status.SKIP, [])
    assert result.effective_severity is Severity.INFO
    assert not result.failed
