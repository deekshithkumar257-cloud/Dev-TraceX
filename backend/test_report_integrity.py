"""
Regression & Integrity Validation Tests for TraceX Investigation PDF Dossiers.

Covers every defect identified in TraceX_Cybersecurity_Investigation_Report.pdf:
1. Alert counter consistency (incident scope vs global scope + zero-trigger reconciliation)
2. Separated MITRE ATT&CK validation semantics (Rule, Analytic, Sufficiency, Mapping)
3. Evidence-grounded correlation explanations (authentication-only never claims network boundaries)
4. Raw evidence completeness (8 vs 9 mismatch rejection, missing IDs, full JSON wrapping)
5. Source IP (private vs public vs simulated) and host vs target endpoint context
6. Score methodology & prioritizer consistency
7. Mandatory synthetic test data banner
8. ATT&CK version currency (v20.1) & invalid version rejection
9. Automated validator failure gates (8 vs 9, missing ID, network claim w/o network events, invalid version)
10. Large exports (>5,000 events retaining 100% incident-linked evidence) & long JSON records
"""

import copy
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))

import database
from detector import run_correlation_engine
from exporter import generate_pdf_report, prepare_pdf_report_context
from main import app
from mitre_stix import import_stix_bundle, map_detection_to_mitre
from report_validator import (
    ReportIntegrityError,
    SYNTHETIC_BANNER,
    classify_host_entity,
    classify_ip_address,
    extract_pdf_text,
    validate_report_integrity,
)

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    database.init_db()
    database.clear_db()
    yield
    database.clear_db()


def _make_jchen_auth_only_fixture():
    """Reproduces the 9-event j.chen AUTH-only synthetic alert from eventlens.db."""
    base = datetime(2026, 10, 13, 8, 27, 50, tzinfo=timezone.utc)
    ips = [
        "192.168.1.39", "192.168.3.249", "192.168.6.185",
        "192.168.2.47", "192.168.7.18", "192.168.7.20",
        "192.168.2.2", "192.168.10.104", "192.168.6.157",
    ]
    ports = [22, 53, 53, 53, 22, 53, 53, 80, 445]
    events = []
    for i in range(9):
        ts = (base + timedelta(seconds=i * 70)).strftime("%Y-%m-%dT%H:%M:%SZ")
        eid = f"E-0000{10000 + i}"
        raw_obj = {
            "event_id": eid,
            "timestamp": ts,
            "source_system": "synthetic-endpoint",
            "event_type": "authentication",
            "action": "login_failure",
            "user": "j.chen",
            "source_ip": ips[i],
            "dest_ip": f"10.0.1.{10 + i}",
            "host": "PROD-DB01",
            "dest_host": "PROD-DB01",
            "port": str(ports[i]),
            "protocol": "UDP" if ports[i] == 53 else "TCP",
            "bytes": str(100000 + i * 1111),
            "result": "failure",
            "process": "",
            "message": "login_failure for j.chen on PROD-DB01",
        }
        events.append({
            "id": eid,
            "timestamp": ts,
            "category": "AUTHENTICATION",
            "event_type": "authentication",
            "user": "j.chen",
            "source_ip": ips[i],
            "dest_ip": f"10.0.1.{10 + i}",
            "host": "PROD-DB01",
            "dest_host": "PROD-DB01",
            "port": ports[i],
            "protocol": "UDP" if ports[i] == 53 else "TCP",
            "bytes_out": 0,
            "action": "login_failure",
            "severity_score": 5.5,
            "status": "failure",
            "raw_log": json.dumps(raw_obj),
            "metadata": {"source_system": "synthetic-endpoint", "_timestamp_status": "ok"},
        })
    return events


def test_jchen_current_incident_accuracy_and_completeness():
    """
    Reproduces exact j.chen 9-event AUTH-only synthetic alert scenario and verifies:
    - All 9 events appear in BOTH Timeline and Preserved Raw Evidence (no 8 vs 9 truncation)
    - Authentication-only explanation (no 'network boundaries' claim)
    - Counter reconciliation explains why detection_alerts=0 while correlated_alerts>0
    - T1110 is labeled Candidate (not Validated) due to generic synthetic-endpoint telemetry
    - Private RFC 1918 IP boundary and SYNTHETIC TEST DATA banner appear
    - Complete untruncated raw JSON records appear in PDF text
    """
    events = _make_jchen_auth_only_fixture()
    database.insert_events_batch(events)
    alerts = run_correlation_engine(events)
    assert len(alerts) == 1
    alert, eids = alerts[0]
    assert len(eids) == 9
    database.insert_alert(alert, eids)

    loaded_alert = database.get_alert_by_id(alert["id"])
    stats = database.get_stats_aggregated()
    assert stats["detection_alerts"] == 0
    assert stats["correlated_alerts"] == 1
    assert stats["elevated_or_failed_events"] == 9

    pdf_bytes = generate_pdf_report(
        alert=loaded_alert,
        all_events=events,
        all_alerts=[loaded_alert],
        stats=stats,
        is_general_report=True,
        validate=True,
    )
    txt = extract_pdf_text(pdf_bytes)
    compact_txt = re.sub(r"\s+", "", txt)

    # 1. All 9 events in BOTH timeline and raw evidence (no 8 vs 9 mismatch)
    assert "9 of 9 Incident Events" in txt
    assert "9 of 9 Incident Records" in txt
    for ev in events:
        assert ev["id"] in txt
        assert re.sub(r"\s+", "", ev["raw_log"]) in compact_txt

    # 2. Counter reconciliation + separated incident/global scope
    assert "COUNTER RECONCILIATION" in txt
    assert "INCIDENT EVENTS" in txt
    assert "GLOBAL DB RECORDS" in txt

    # 3. Authentication-only explanation; must NOT claim network boundaries
    assert "Authentication-only correlation" in txt
    assert "across authentication and network boundaries" not in txt.lower()

    # 4. Synthetic banner & RFC 1918 Private IP boundary & ATT&CK v20.1
    assert "SYNTHETIC TEST DATA" in txt
    assert "NOT A VERIFIED REAL-WORLD INCIDENT" in txt
    assert "Private IP" in txt
    assert "20.1" in txt

    # 5. Separated MITRE semantics: generic synthetic-endpoint must be Candidate, NOT Validated
    assert "Candidate" in txt
    assert "Partial" in txt
    norm_txt = " ".join(txt.split())
    assert "Severity (Impact)" in norm_txt
    assert "Confidence (Evidence Index)" in norm_txt
    assert "Priority (Triage)" in norm_txt
    assert "Missing Telemetry" in norm_txt


def test_validator_rejects_eight_vs_nine_timeline_mismatch():
    events = _make_jchen_auth_only_fixture()
    alert, _ = run_correlation_engine(events)[0]
    ctx = prepare_pdf_report_context(alert=alert, all_events=events, all_alerts=[alert])
    # Deliberately introduce 8 vs 9 mismatch
    ctx["raw_evidence_events"] = ctx["raw_evidence_events"][:8]
    with pytest.raises(ReportIntegrityError) as exc:
        validate_report_integrity(ctx, strict=True)
    failed_names = {c["check"] for c in exc.value.failures}
    assert "timeline_evidence_count_agreement" in failed_names
    assert "all_incident_evidence_included" in failed_names


def test_validator_rejects_missing_raw_event_ids():
    events = _make_jchen_auth_only_fixture()
    alert, _ = run_correlation_engine(events)[0]
    ctx = prepare_pdf_report_context(alert=alert, all_events=events, all_alerts=[alert])
    ctx["events_pool"] = []
    ctx["chronological_events"] = []
    # Reference an ID not in events_pool or chronological_events
    ctx["timeline_events"] = [{"id": "E-MISSING-999", "category": "AUTHENTICATION"}]
    ctx["raw_evidence_events"] = [{"id": "E-MISSING-999", "category": "AUTHENTICATION"}]
    with pytest.raises(ReportIntegrityError) as exc:
        validate_report_integrity(ctx, strict=True)
    failed_names = {c["check"] for c in exc.value.failures}
    assert "referenced_event_ids_exist" in failed_names


def test_validator_rejects_unexplained_zero_detection_counters():
    events = _make_jchen_auth_only_fixture()
    alert, _ = run_correlation_engine(events)[0]
    ctx = prepare_pdf_report_context(alert=alert, all_events=events, all_alerts=[alert])
    ctx["counters"]["global_detection_alerts"] = 0
    ctx["counters"]["global_correlated_alerts"] = 4194
    ctx["counters"]["reconciliation_note"] = ""  # Strip mandatory explanation
    with pytest.raises(ReportIntegrityError) as exc:
        validate_report_integrity(ctx, strict=True)
    failed_names = {c["check"] for c in exc.value.failures}
    assert "detection_counter_consistency" in failed_names


def test_validator_rejects_network_correlation_claim_without_network_events():
    events = _make_jchen_auth_only_fixture()
    alert, _ = run_correlation_engine(events)[0]
    ctx = prepare_pdf_report_context(alert=alert, all_events=events, all_alerts=[alert])
    ctx["correlation_info"]["explanation"] = (
        "Triggered via temporal event chaining across authentication and network boundaries."
    )
    with pytest.raises(ReportIntegrityError) as exc:
        validate_report_integrity(ctx, strict=True)
    failed_names = {c["check"] for c in exc.value.failures}
    assert "correlation_explanation_matches_events" in failed_names


def test_mitre_candidate_and_insufficient_telemetry_and_validator_guard():
    # 1. Partial evidence -> Candidate
    partial_auth_only = [{
        "id": "CAND-1", "timestamp": "2026-11-10T10:00:00Z", "category": "AUTHENTICATION",
        "event_type": "successful_login", "user": "alice", "host": "WS-1",
        "action": "login_success", "status": "success",
        "raw_log": "sshd accepted password for alice",
    }]
    # T1078 requires DC0002 (present) + DC0032 Process Creation (missing) -> Candidate!
    m_cand = map_detection_to_mitre(["T1078"], partial_auth_only, rule_id="RULE-SEC-005")
    assert m_cand[0]["mapping_status"] == "Candidate"
    assert m_cand[0]["evidence_sufficiency"] == "Partial"
    assert len(m_cand[0]["missing_telemetry"]) >= 1

    # 2. Insufficient evidence -> Insufficient Evidence
    m_insuff = map_detection_to_mitre(["T1068"], partial_auth_only, rule_id="RULE-TEST")
    assert m_insuff[0]["mapping_status"] == "Insufficient Evidence"
    assert m_insuff[0]["evidence_sufficiency"] == "Insufficient"

    # 3. Validator must reject falsely marking Insufficient technique as Validated
    events = _make_jchen_auth_only_fixture()
    alert, _ = run_correlation_engine(events)[0]
    ctx = prepare_pdf_report_context(alert=alert, all_events=events, all_alerts=[alert])
    ctx["mitre_items"] = [{
        "id": "T1068",
        "validation_status": "Validated",
        "mapping_status": "Validated",
        "rule_validation_status": "Rule Triggered",
        "analytic_validation_status": "Insufficient",
        "evidence_sufficiency": "Insufficient",
        "available_telemetry": [],
        "supporting_event_ids": [],
    }]
    with pytest.raises(ReportIntegrityError) as exc:
        validate_report_integrity(ctx, strict=True)
    assert "mitre_validation_semantics_supported" in {c["check"] for c in exc.value.failures}


def test_large_export_preserves_all_incident_evidence_and_long_json_records():
    """
    Tests >5,000 DB events where the active incident lies BEYOND the first 5,000 rows,
    PLUS includes long >1,200-char JSON raw_log payloads. Verifies:
    - /api/reports/pdf, /api/reports/csv, /api/reports/json preserve 100% of incident events
    - Long JSON records appear in full in generated PDF without silent truncation
    """
    base = datetime(2026, 10, 1, 0, 0, 0, tzinfo=timezone.utc)
    noise = [
        {
            "id": f"NOISE-{i:05d}",
            "timestamp": (base + timedelta(seconds=i * 5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "category": "NETWORK",
            "event_type": "dns_query",
            "user": f"norm_{i % 10}",
            "source_ip": "10.1.0.5",
            "dest_ip": "10.0.0.53",
            "host": f"WS-{(i % 20) + 1}",
            "dest_host": "DNS-01",
            "port": 53,
            "protocol": "UDP",
            "bytes_out": 64,
            "action": "resolved",
            "severity_score": 1.0,
            "status": "success",
            "raw_log": "routine dns query",
        }
        for i in range(5200)
    ]

    # Incident occurs AFTER the first 5,000 chronological records AND contains >1,200 char JSON
    inc_start = base + timedelta(seconds=5200 * 5 + 60)
    long_command_blob = "Get-Process | Select-Object " + ",".join(f"FieldName_{j:03d}" for j in range(95))
    incident_evs = []
    for idx in range(6):
        ts = (inc_start + timedelta(seconds=idx * 30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        eid = f"INC-LONG-{idx:03d}"
        raw_payload = json.dumps({
            "event_id": eid,
            "timestamp": ts,
            "source_system": "linux-auth",
            "host": "APP-GATEWAY-01",
            "user": "v.sato",
            "source_ip": "203.0.113.44",
            "extended_audit_payload": long_command_blob,
            "final_sentinel_key": f"SENTINEL_END_{idx:03d}",
        })
        assert len(raw_payload) > 1200
        incident_evs.append({
            "id": eid,
            "timestamp": ts,
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "v.sato",
            "source_ip": "203.0.113.44",
            "dest_ip": "10.0.10.5",
            "host": "APP-GATEWAY-01",
            "dest_host": "APP-GATEWAY-01",
            "port": 22,
            "protocol": "SSH",
            "bytes_out": 0,
            "action": "login_failure",
            "severity_score": 6.0,
            "status": "failure",
            "raw_log": raw_payload,
            "metadata": {"source_system": "linux-auth", "_timestamp_status": "ok"},
        })

    all_evs = noise + incident_evs
    database.insert_events_batch(all_evs)
    alerts = run_correlation_engine(all_evs)
    assert alerts
    alert, eids = alerts[0]
    assert len(eids) == 6
    database.insert_alert(alert, eids)

    # Export endpoints MUST include INC-LONG-000..005 despite 5,000 DB cap!
    pdf_resp = client.get("/api/reports/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers.get("X-Export-Truncated") == "true"
    assert pdf_resp.headers.get("X-Report-Validation") == "passed"
    txt = extract_pdf_text(pdf_resp.content)
    for ev in incident_evs:
        assert ev["id"] in txt
        assert f"SENTINEL_END_{ev['id'][-3:]}" in txt
    assert "203.0.113.44" in txt and "Simulated" in txt
    assert "Gateway" in txt  # APP-GATEWAY-01 verified gateway token
    assert SYNTHETIC_BANNER in txt

    csv_resp = client.get("/api/reports/csv")
    assert csv_resp.status_code == 200
    assert "INC-LONG-005" in csv_resp.text

    json_resp = client.get("/api/reports/json")
    assert json_resp.status_code == 200
    assert any(e["id"] == "INC-LONG-005" for e in json_resp.json()["events"])


def test_validator_rejects_invalid_attack_versions_and_score_mismatch():
    events = _make_jchen_auth_only_fixture()
    alert, _ = run_correlation_engine(events)[0]

    # Invalid ATT&CK version rejected automatically
    bad_ver_alert = copy.deepcopy(alert)
    bad_ver_alert["mitre_version"] = "99.9-fake"
    with pytest.raises(ReportIntegrityError) as exc:
        generate_pdf_report(alert=bad_ver_alert, all_events=events, all_alerts=[bad_ver_alert], validate=True)
    assert "attack_version_valid" in {c["check"] for c in exc.value.failures}

    # Tampered priority score rejected automatically
    tampered_alert = copy.deepcopy(alert)
    tampered_alert["priority_score"] = 12
    with pytest.raises(ReportIntegrityError) as exc_sc:
        generate_pdf_report(alert=tampered_alert, all_events=events, all_alerts=[tampered_alert], validate=True)
    assert "scores_consistent_with_prioritizer" in {c["check"] for c in exc_sc.value.failures}


def test_ip_and_host_context_distinctions():
    priv = classify_ip_address("192.168.1.39")
    assert priv["is_private"] is True and priv["is_public"] is False and "external attacker" in priv["note"].lower()
    pub = classify_ip_address("8.8.8.8")
    assert pub["is_public"] is True and pub["is_private"] is False
    sim = classify_ip_address("198.51.100.10")
    assert sim["is_simulated"] is True

    gw = classify_host_entity("VPN-GW-01")
    assert gw["gateway_verified"] is True
    db = classify_host_entity("PROD-DB01")
    assert db["gateway_verified"] is False
    ext = classify_host_entity("EXTERNAL-HOST-88")
    assert "External" in ext["classification"]


def test_historical_outdated_attack_version_preserved_and_flagged():
    """Preserves v16.1 mapped on a historical alert while clearly flagging latest v20.1 availability."""
    events = _make_jchen_auth_only_fixture()
    alert, eids = run_correlation_engine(events)[0]
    alert["mitre_version"] = "16.1"
    pdf_bytes = generate_pdf_report(alert=alert, all_events=events, all_alerts=[alert], validate=True)
    txt = extract_pdf_text(pdf_bytes)
    assert "Mapped: v16.1" in txt
    assert "v20.1" in txt
    assert "OUTDATED MAPPING NOTICE" in txt


def test_confidence_repeated_single_source_vs_independent_corroboration():
    """
    Verifies:
    - 9 repeated events from ONE source/category do NOT receive independent corroboration points
    - 3 independent sources & categories earn higher multi-source corroboration confidence
    - Exact formula sum & non-probability scale disclosure match backend prioritizer
    """
    from prioritizer import evaluate_alert_prioritization

    single_src_evs = _make_jchen_auth_only_fixture()
    single = evaluate_alert_prioritization(
        rule_severity="High",
        base_risk=72,
        supporting_events=single_src_evs,
        rule_id="RULE-SEC-002-BRUTE-FORCE",
        primary_host="PROD-DB01",
        rule_reliability=0.85,
    )
    cbd_single = single["priority_breakdown"]["confidence_breakdown"]
    assert cbd_single["independent_corroboration_available"] is False
    assert cbd_single["components"]["independent_sources"] == 0.0
    assert cbd_single["components"]["independent_categories"] == 0.0
    assert cbd_single["components"]["repeated_observations_capped"] == 7.0
    assert single["confidence_score"] == 59  # 29.75 + 7.0 + 0 + 0 + 12.0 + 10.0 + 0 = 58.75 -> 59
    assert "not a calibrated statistical probability" in cbd_single["scale"].lower()

    multi_src_evs = [
        {"id": "M-1", "timestamp": "2026-10-13T10:00:00Z", "category": "AUTHENTICATION", "event_type": "login_failure", "user": "m.vasquez", "source_ip": "192.168.1.105", "host": "WORKSTATION-04", "severity_score": 5.5, "metadata": {"source_system": "linux-auth", "_timestamp_status": "ok"}},
        {"id": "M-2", "timestamp": "2026-10-13T10:01:00Z", "category": "AUTHENTICATION", "event_type": "login_success", "user": "m.vasquez", "source_ip": "192.168.1.105", "host": "WORKSTATION-04", "severity_score": 8.0, "metadata": {"source_system": "linux-auth", "_timestamp_status": "ok"}},
        {"id": "M-3", "timestamp": "2026-10-13T10:02:00Z", "category": "SYSTEM", "event_type": "process_execution", "user": "m.vasquez", "source_ip": "192.168.1.105", "host": "WORKSTATION-04", "severity_score": 7.0, "metadata": {"source_system": "sysmon", "_timestamp_status": "ok"}},
        {"id": "M-4", "timestamp": "2026-10-13T10:03:00Z", "category": "NETWORK", "event_type": "lateral_connection", "user": "m.vasquez", "source_ip": "192.168.1.105", "dest_ip": "10.0.2.20", "host": "WORKSTATION-04", "dest_host": "FILE-SRV02", "port": 445, "severity_score": 8.5, "metadata": {"source_system": "zeek", "_timestamp_status": "ok"}},
    ]
    multi = evaluate_alert_prioritization(
        rule_severity="Critical",
        base_risk=90,
        supporting_events=multi_src_evs,
        rule_id="RULE-SEC-001-CANONICAL-PIVOT",
        has_lateral=True,
        primary_host="WORKSTATION-04",
        targeted_hosts=["FILE-SRV02"],
        rule_reliability=0.92,
    )
    cbd_multi = multi["priority_breakdown"]["confidence_breakdown"]
    assert cbd_multi["independent_corroboration_available"] is True
    assert cbd_multi["independent_source_count"] == 3
    assert cbd_multi["independent_category_count"] == 3
    assert multi["confidence_score"] > single["confidence_score"]
    assert multi["confidence_score"] == 88  # 32.2 + 4.0 + 15.0 + 15.0 + 12.0 + 10.0 + 0 = 88.2 -> 88


def test_asset_importance_estimated_vs_verified_and_missing_cmdb_priority_recalc():
    """
    Verifies Asset Importance provenance ('Verified asset inventory', 'Estimated from hostname', 'Unknown')
    and checks exact Priority recalculation across missing vs verified CMDB scenarios.
    """
    from prioritizer import (
        ASSET_CLASSIFICATION_ESTIMATED,
        ASSET_CLASSIFICATION_UNKNOWN,
        ASSET_CLASSIFICATION_VERIFIED,
        evaluate_alert_prioritization,
    )

    evs = _make_jchen_auth_only_fixture()

    # 1. Missing CMDB (Estimated from hostname 'PROD-DB01' -> conservatively capped at 60/100)
    est = evaluate_alert_prioritization(
        rule_severity="High",
        base_risk=72,
        supporting_events=evs,
        rule_id="RULE-SEC-002-BRUTE-FORCE",
        primary_host="PROD-DB01",
        rule_reliability=0.85,
    )
    assert est["asset_classification"] == ASSET_CLASSIFICATION_ESTIMATED
    assert est["priority_breakdown"]["inputs"]["asset_importance"] == 60.0
    assert est["priority_score"] == 67  # 30.0 + 14.75 + 9.0 + 9.7 + 4.0 = 67.45 -> 67

    # 2. Verified CMDB inventory ('PROD-DB01' criticality 95/100 + verified asset context bonus +6 in Confidence)
    ver = evaluate_alert_prioritization(
        rule_severity="High",
        base_risk=72,
        supporting_events=evs,
        rule_id="RULE-SEC-002-BRUTE-FORCE",
        primary_host="PROD-DB01",
        rule_reliability=0.85,
        asset_inventory={"PROD-DB01": {"criticality": 95, "tier": "Tier-0 Core DB", "verified": True}},
    )
    assert ver["asset_classification"] == ASSET_CLASSIFICATION_VERIFIED
    assert ver["priority_breakdown"]["inputs"]["asset_importance"] == 95.0
    assert ver["confidence_score"] == 65  # 58.75 + 6.0 verified bonus = 64.75 -> 65
    assert ver["priority_score"] == 74  # 30.0 + 16.25 + 14.25 + 9.7 + 4.0 = 74.2 -> 74
    assert ver["priority_score"] > est["priority_score"]

    # 3. Unknown host (no host identifier in events or args -> 35/100 default)
    no_host_evs = [{**e, "host": None, "dest_host": None} for e in evs]
    unk = evaluate_alert_prioritization(
        rule_severity="High",
        base_risk=72,
        supporting_events=no_host_evs,
        rule_id="RULE-SEC-002-BRUTE-FORCE",
        primary_host=None,
        rule_reliability=0.85,
    )
    assert unk["asset_classification"] == ASSET_CLASSIFICATION_UNKNOWN
    assert unk["priority_breakdown"]["inputs"]["asset_importance"] == 35.0


def test_nine_distinct_private_source_ips_pattern_and_hypotheses():
    """
    Verifies that 9 failures from 9 distinct RFC 1918 source IPs are classified as
    distributed_source_pattern, never attributed to one mobile device cached credential,
    never auto-inferred as a distributed hostile actor, and list distinguishing telemetry.
    """
    from report_validator import classify_source_ip_pattern

    events = _make_jchen_auth_only_fixture()
    pat = classify_source_ip_pattern(events, is_synthetic=True)
    assert pat["pattern_type"] == "distributed_source_pattern"
    assert pat["unique_ip_count"] == 9
    assert "does not explain multiple distinct source ips" in pat["uncertainty_note"].lower()
    assert any("dhcp" in t.lower() or "ipam" in t.lower() for t in pat["needed_telemetry"])
    assert any("synthetic" in h.lower() for h in pat["hypotheses"])
    assert any("shared infrastructure" in h.lower() or "nat" in h.lower() for h in pat["hypotheses"])

    # Also ensure rendered PDF includes this distributed hypothesis analysis cleanly
    alert, eids = run_correlation_engine(events)[0]
    assert "cached on mobile device" not in alert["what_remains_uncertain"].lower()
    pdf_bytes = generate_pdf_report(alert=alert, all_events=events, all_alerts=[alert], validate=True)
    txt = extract_pdf_text(pdf_bytes)
    assert "Distributed source pattern (9 distinct source IPs across 9 events)" in txt
    assert "heuristic index" in txt
    assert "83%" not in txt


def test_partial_attack_coverage_disclosure_in_api_and_pdf():
    """Verifies official ATT&CK catalogue scope & separation from detection coverage in API & PDF."""
    cov_res = client.get("/api/mitre/coverage")
    assert cov_res.status_code == 200
    cov = cov_res.json()
    scope = cov["coverage_scope"]
    assert scope["active_dataset_version"] == "20.1"
    assert scope["is_partial_subgraph"] is False
    assert scope["imported"]["techniques"] == 867
    assert scope["imported"]["detection_strategies"] == 708
    assert scope["imported"]["analytics"] == 1773
    assert scope["imported"]["data_components"] == 109
    assert "catalogue completeness does not represent detection coverage" in cov.get("catalogue_vs_coverage_disclaimer", "").lower()

    events = _make_jchen_auth_only_fixture()
    alert, eids = run_correlation_engine(events)[0]
    pdf_bytes = generate_pdf_report(alert=alert, all_events=events, all_alerts=[alert], validate=True)
    txt = extract_pdf_text(pdf_bytes)
    assert "/867" in txt
    assert "/708" in txt


def test_safe_historical_mitre_remapping_preserves_original_and_avoids_duplicates():
    """
    Tests historical v16.1 -> v20.1 remapping:
    - Preserves original alert_id, case_id, original v16.1 mapping & case notes/audit logs
    - Creates ZERO duplicate rows in alerts table (even across repeated remap calls)
    - Stores separate versioned assessment + computes v16.1 vs v20.1 diff
    """
    import sqlite3

    events = _make_jchen_auth_only_fixture()
    database.insert_events_batch(events)
    alert, eids = run_correlation_engine(events)[0]
    # Simulate historical v16.1 persisted alert attached to a case
    conn = database.get_db()
    conn.execute(
        "INSERT INTO cases (id, title, severity, status, assigned_to, summary, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("CASE-HIST-01", "Historical v16.1 Case", "High", "Active", "Analyst", "Historical", "2026-10-13T09:00:00Z", "2026-10-13T09:00:00Z"),
    )
    conn.commit()
    conn.close()

    alert["case_id"] = "CASE-HIST-01"
    alert["mitre_version"] = "16.1"
    for m in alert["mitre_tactics"]:
        m["mitre_version"] = "16.1"
        m["detection_strategies"] = [{"id": "DET0001", "name": "Legacy DET0001", "analytic_ids": ["AN1001"]}]
    database.insert_alert(alert, eids)

    count_before = len(database.get_all_alerts())
    res_remap = client.post(f"/api/alerts/{alert['id']}/remap-mitre?version=20.1")
    assert res_remap.status_code == 200
    body = res_remap.json()
    assert body["original_version"] == "16.1"
    assert body["target_version"] == "20.1"
    assert body["diff_summary"]["duplicate_alerts_created"] == 0
    assert body["diff_summary"]["case_id_preserved"] == "CASE-HIST-01"
    assert any(d["old_detection_strategies"] != d["new_detection_strategies"] for d in body["diff_summary"]["technique_diffs"])

    # Repeat remap idempotency check -> ZERO duplicates
    res_remap2 = client.post(f"/api/alerts/{alert['id']}/remap-mitre?version=20.1")
    assert res_remap2.status_code == 200
    count_after = len(database.get_all_alerts())
    assert count_after == count_before

    # Original alert row still retains mitre_version='16.1' and CASE-HIST-01, while mitre_assessments has BOTH versions!
    detail = client.get(f"/api/alerts/{alert['id']}").json()
    assert detail["id"] == alert["id"]
    assert detail["case_id"] == "CASE-HIST-01"
    assert detail["mitre_version"] == "16.1"
    versions_assessed = {a["mitre_version"] for a in detail["mitre_assessments"]}
    assert versions_assessed == {"16.1", "20.1"}


def test_validation_check_count_consistency_pre_and_post_render():
    """
    Verifies exact check counts across pre-render context validation (10 checks),
    post-render PDF validation (13 checks = 10 pre + 3 post), and GET /api/reports/validate (13 checks).
    """
    from report_validator import POST_RENDER_PDF_CHECK_NAMES, PRE_RENDER_CHECK_NAMES

    events = _make_jchen_auth_only_fixture()
    database.insert_events_batch(events)
    alert, eids = run_correlation_engine(events)[0]
    database.insert_alert(alert, eids)

    ctx = prepare_pdf_report_context(alert=alert, all_events=events, all_alerts=[alert])
    pre_res = validate_report_integrity(ctx, pdf_bytes=None, strict=True)
    assert pre_res["stage"] == "pre_render_context"
    assert pre_res["pre_render_checks_count"] == len(PRE_RENDER_CHECK_NAMES) == 10
    assert pre_res["post_render_checks_count"] == 0
    assert pre_res["total_checks"] == 10
    assert tuple(pre_res["check_names"]) == PRE_RENDER_CHECK_NAMES

    pdf_bytes = generate_pdf_report(alert=alert, all_events=events, all_alerts=[alert], validate=True)
    post_res = validate_report_integrity(ctx, pdf_bytes=pdf_bytes, strict=True)
    assert post_res["stage"] == "post_render_pdf"
    assert post_res["pre_render_checks_count"] == 10
    assert post_res["post_render_checks_count"] == len(POST_RENDER_PDF_CHECK_NAMES) == 3
    assert post_res["total_checks"] == 13
    assert tuple(post_res["check_names"]) == PRE_RENDER_CHECK_NAMES + POST_RENDER_PDF_CHECK_NAMES

    api_res = client.get("/api/reports/validate")
    assert api_res.status_code == 200
    api_json = api_res.json()
    assert api_json["total_checks"] == 13
    assert len(api_json["checks"]) == 13
    assert tuple(api_json["check_names"]) == PRE_RENDER_CHECK_NAMES + POST_RENDER_PDF_CHECK_NAMES
