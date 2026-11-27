"""
Comprehensive Validation & Ground-Truth Benchmark Suite for Upgraded TraceX:
- Hybrid SOC Rule Engine (Threshold, Unique-Value, Sequence, Novelty, Sigma-subset + explicit rejection)
- Modern MITRE ATT&CK STIX 2.1 (DET -> AN -> DC, Revoked/Deprecated/Update, 5 Coverage States, Navigator export)
- Evidence-Driven Entity Graph (8 Entity Types, Observed/Correlated/Inferred, Strict IP isolation)
- Separated Prioritization (Severity, Confidence, Priority + Breakdown)
- Investigation Lifecycle Workflow (New -> Triaged -> Investigating -> Resolved -> Closed)
- Precision, Recall, F1, FPR, FN, Correlation Accuracy, MITRE Accuracy, Latency & Memory Benchmarks
"""

import json
import os
import random
import sys
import tracemalloc
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))

import database
from detector import run_correlation_engine
from exporter import generate_pdf_report
from graph_builder import build_entity_graph
from main import app
from mitre_stix import (
    build_navigator_layer,
    compute_mitre_coverage,
    import_stix_bundle,
    map_detection_to_mitre,
)
from rule_engine import RuleValidationError, evaluate_novelty_detection, get_all_rules, validate_rule_definition

client = TestClient(app)


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def clean_db():
    database.init_db()
    database.clear_db()
    yield
    database.clear_db()


def test_ground_truth_precision_recall_f1_correlation():
    """
    Evaluates ground-truth corpus containing:
    - Normal authentication
    - Repeated failed logins (BF)
    - Failures -> Success -> Lateral pivot (Pivot)
    - Privilege escalation (Sudo)
    - Multi-port service discovery sweep (T1046)
    - Multi-user password spray (5 users, 1 IP -> T1110.003)
    - Multi-user benign logins sharing corporate VPN NAT IP (must NOT cross-merge into Pivot!)
    - Failures spread outside 15m window (must NOT fire)
    - Out-of-order timestamps (must still correlate properly)
    - Missing host/IP fields & ambiguous dates
    - Duplicate events (must deduplicate)
    """
    base = datetime(2026, 11, 10, 14, 0, 0, tzinfo=timezone.utc)
    events = []

    # [TP-1] Brute force + Pivot for a.chen (out-of-order!)
    pivot_evs = [
        {"id": "GT-PIV-3", "timestamp": _ts(base + timedelta(minutes=6)), "category": "AUTHENTICATION", "event_type": "failed_login", "user": "a.chen", "source_ip": "192.168.50.10", "host": "WS-10", "dest_host": "AUTH-01", "port": 22, "protocol": "SSH", "action": "failed", "status": "failure", "severity_score": 6.5, "raw_log": "Failed ssh"},
        {"id": "GT-PIV-1", "timestamp": _ts(base + timedelta(minutes=2)), "category": "AUTHENTICATION", "event_type": "failed_login", "user": "a.chen", "source_ip": "192.168.50.10", "host": "WS-10", "dest_host": "AUTH-01", "port": 22, "protocol": "SSH", "action": "failed", "status": "failure", "severity_score": 6.0, "raw_log": "Failed ssh"},
        {"id": "GT-PIV-4", "timestamp": _ts(base + timedelta(minutes=8)), "category": "AUTHENTICATION", "event_type": "successful_login", "user": "a.chen", "source_ip": "192.168.50.10", "host": "WS-10", "dest_host": "AUTH-01", "port": 22, "protocol": "SSH", "action": "success", "status": "success", "severity_score": 8.0, "raw_log": "Accepted password", "metadata": {"session_id": "sess-gt-1"}},
        {"id": "GT-PIV-2", "timestamp": _ts(base + timedelta(minutes=4)), "category": "AUTHENTICATION", "event_type": "failed_login", "user": "a.chen", "source_ip": "192.168.50.10", "host": "WS-10", "dest_host": "AUTH-01", "port": 22, "protocol": "SSH", "action": "failed", "status": "failure", "severity_score": 6.2, "raw_log": "Failed ssh"},
        {"id": "GT-PIV-5", "timestamp": _ts(base + timedelta(minutes=11)), "category": "NETWORK", "event_type": "lateral_connection", "user": "a.chen", "source_ip": "192.168.50.10", "dest_ip": "10.0.9.5", "host": "WS-10", "dest_host": "DB-CORE", "port": 22, "protocol": "SSH", "action": "success", "status": "success", "severity_score": 8.8, "raw_log": "SSH lateral to DB-CORE"},
    ]
    events.extend(pivot_evs)

    # [TP-2] Multi-port scan on 6 unique ports from SCANNER-DEV (10m window)
    for idx, p in enumerate([21, 22, 23, 80, 445, 3389]):
        events.append({
            "id": f"GT-SCAN-{idx}", "timestamp": _ts(base + timedelta(minutes=20, seconds=idx * 10)),
            "category": "NETWORK", "event_type": "port_probe", "user": "svc_net",
            "source_ip": "10.10.2.88", "dest_ip": f"10.10.3.{10 + idx}", "host": "DEV-BOX-9", "dest_host": f"SRV-{idx}",
            "port": p, "protocol": "TCP", "action": "attempted", "status": "success", "severity_score": 5.5,
            "raw_log": f"TCP connect port {p}",
        })

    # [TP-3] Password spray: 5 distinct users failing from 1 external IP inside 5 minutes
    for idx in range(5):
        events.append({
            "id": f"GT-SPRAY-{idx}", "timestamp": _ts(base + timedelta(minutes=35 + idx)),
            "category": "AUTHENTICATION", "event_type": "failed_login", "user": f"spray_u{idx}",
            "source_ip": "198.51.100.77", "dest_ip": "10.0.1.50", "host": "VPN-01", "dest_host": "AUTH-01",
            "port": 443, "protocol": "HTTPS", "action": "failed", "status": "failure", "severity_score": 6.0,
            "raw_log": f"Failed auth for spray_u{idx}",
        })

    # [TN-1] Normal logins & shared VPN IP across 2 different users (benign)
    for idx, u in enumerate(["norm_alice", "norm_bob", "norm_carol"]):
        events.append({
            "id": f"GT-NORM-{idx}", "timestamp": _ts(base + timedelta(minutes=50 + idx)),
            "category": "AUTHENTICATION", "event_type": "successful_login", "user": u,
            "source_ip": "198.51.100.12", "host": f"LAPTOP-{idx}", "dest_host": "AUTH-01",
            "port": 443, "protocol": "HTTPS", "action": "success", "status": "success", "severity_score": 1.5,
            "raw_log": f"Normal login {u}",
        })

    # [TN-2] Out-of-window scattered failures (40 min gaps -> outside 15m BF window!)
    for idx in range(3):
        events.append({
            "id": f"GT-OOW-{idx}", "timestamp": _ts(base + timedelta(minutes=idx * 45)),
            "category": "AUTHENTICATION", "event_type": "failed_login", "user": "oow_user",
            "source_ip": "192.168.77.5", "host": "WS-77", "dest_host": "AUTH-01",
            "action": "failed", "status": "failure", "severity_score": 4.0, "raw_log": "Out-of-window fail",
        })

    # [TN-3] Ambiguous timestamp record (must not trigger correlation)
    events.append({
        "id": "GT-AMB-1", "timestamp": "2026-11-10T14:05:00Z", "category": "AUTHENTICATION",
        "event_type": "failed_login", "user": "amb_user", "action": "failed", "status": "failure",
        "severity_score": 5.0, "raw_log": "05/06/2026 failed login",
        "metadata": {"_timestamp_status": "ambiguous"},
    })

    # [TN-4] Duplicate batch upload check
    database.insert_events_batch(events)
    new_evs, dup_skipped = database.filter_new_events(events[:5])
    assert dup_skipped == 5 and len(new_evs) == 0

    alerts = run_correlation_engine(events)
    rule_ids = {a["rule_id"] for a, _ in alerts}

    expected_tp = {
        "RULE-SEC-001-CANONICAL-PIVOT",
        "RULE-DISC-001-PORT-SCAN",
        "RULE-CRED-002-PASSWORD-SPRAY",
    }
    tp = len(expected_tp & rule_ids)
    fn = len(expected_tp - rule_ids)
    # Every triggered alert in this scenario must match expected rules (0 false alarms on oow_user / norm_*)
    unexpected = [a for a, _ in alerts if a["rule_id"] not in expected_tp]
    fp = len(unexpected)
    tn = 4  # TN-1..TN-4 scenarios held clean

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-9, precision + recall)
    fpr = fp / max(1, fp + tn)

    assert precision == 1.0, f"Unexpected alerts (FP={fp}): {[a['rule_id'] for a in unexpected]}"
    assert recall == 1.0, f"Missed rules (FN={fn}): {expected_tp - rule_ids}"
    assert f1 == 1.0
    assert fpr == 0.0

    # Verify separated Severity / Confidence / Priority + breakdown on pivot alert
    pivot = next(a for a, _ in alerts if a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT")
    assert pivot["severity"] == "Critical"
    assert pivot["severity_score"] >= 85
    assert pivot["confidence"] in ("High", "Medium")
    assert pivot["confidence_score"] >= 70
    assert pivot["priority"] in ("P1", "P2")
    assert pivot["priority_breakdown"]["contributions"]
    assert abs(sum(pivot["priority_breakdown"]["weights"].values()) - 1.0) < 0.02

    # Verify multi-user spray did not fabricate single primary_user or leak unrelated users
    spray = next(a for a, _ in alerts if a["rule_id"] == "RULE-CRED-002-PASSWORD-SPRAY")
    assert spray["primary_user"] is None
    assert "norm_alice" not in spray["supporting_event_ids"]


def test_novelty_detection_baseline_gate_and_first_seen_entities():
    """
    1. When < 20 baseline auth events exist, novelty returns status='baseline_unavailable' and emits 0 alerts.
    2. When >= 20 baseline auth events exist, unseen user/IP/host emits Low informational alert (never malicious).
    """
    rules = {r["rule_id"]: r for r in get_all_rules()}
    nov_rule = rules["RULE-NOV-001-FIRST-SEEN-ENTITY"]
    base = datetime(2026, 11, 10, 9, 0, 0, tzinfo=timezone.utc)

    # Insufficient baseline (only 8 events)
    small_evs = [
        {"id": f"NOV-S-{i}", "timestamp": _ts(base + timedelta(minutes=i)), "category": "AUTHENTICATION",
         "event_type": "successful_login", "user": f"u{i}", "source_ip": f"10.0.0.{i+1}", "host": "WS-1",
         "action": "success", "status": "success", "severity_score": 2.0, "raw_log": "ok"}
        for i in range(8)
    ]
    dt_small = {e["id"]: base + timedelta(minutes=i) for i, e in enumerate(small_evs)}
    alerts_s, diag_s = evaluate_novelty_detection(small_evs, dt_small, nov_rule)
    assert len(alerts_s) == 0
    assert diag_s["status"] == "baseline_unavailable"

    # Sufficient baseline (25 routine auth events for alice/bob on WS-BASE) + first-seen user/device/IP in active slice
    large_evs = []
    dt_large = {}
    for i in range(25):
        t = base + timedelta(minutes=i * 2)
        eid = f"NOV-B-{i}"
        large_evs.append({
            "id": eid, "timestamp": _ts(t), "category": "AUTHENTICATION", "event_type": "successful_login",
            "user": "alice" if i % 2 == 0 else "bob", "source_ip": "10.0.5.10", "host": "WS-BASE",
            "action": "success", "status": "success", "severity_score": 1.5, "raw_log": "baseline auth",
        })
        dt_large[eid] = t

    t_new = base + timedelta(minutes=70)
    large_evs.append({
        "id": "NOV-NEW-1", "timestamp": _ts(t_new), "category": "AUTHENTICATION", "event_type": "successful_login",
        "user": "new_contractor", "source_ip": "172.16.88.99", "host": "NEW-LAPTOP-99",
        "action": "success", "status": "success", "severity_score": 2.5, "raw_log": "first seen auth",
    })
    dt_large["NOV-NEW-1"] = t_new

    alerts_l, diag_l = evaluate_novelty_detection(large_evs, dt_large, nov_rule)
    assert diag_l["status"] == "evaluated"
    assert len(alerts_l) == 1
    nov_alert = alerts_l[0][0]
    assert nov_alert["severity"] == "Low"  # Never automatically malicious!
    assert "first-seen" in nov_alert["what_happened"].lower()


def test_sigma_rule_validation_and_explicit_errors():
    """Validates supported Sigma subset execution and explicit errors on unsupported Sigma syntax."""
    valid_sigma = {
        "title": "Sigma Test Root Shell Spawning",
        "id": "SIGMA-TEST-ROOT-01",
        "level": "high",
        "tags": ["attack.t1059"],
        "detection": {
            "selection": {"category": "SYSTEM", "raw_log|contains": "nc -e /bin/sh"},
            "filter": {"user": "authorized_scanner"},
            "condition": "selection and not filter",
            "timeframe": "15m",
        },
    }
    res = client.post("/api/rules/validate", json={"rule": valid_sigma, "save": True})
    assert res.status_code == 200
    assert res.json()["saved"] is True

    # Unsupported Sigma feature (`near` keyword + unsupported modifier `|base64offset`) MUST fail explicitly with 400
    bad_sigma_near = {
        "title": "Unsupported Near Rule",
        "detection": {"sel1": {"category": "SYSTEM"}, "condition": "sel1 near sel2"},
    }
    res_bad = client.post("/api/rules/validate", json={"rule": bad_sigma_near})
    assert res_bad.status_code == 400
    assert "unsupported sigma" in res_bad.json()["detail"].lower()

    bad_sigma_mod = {
        "title": "Unsupported Modifier",
        "detection": {"selection": {"raw_log|base64offset": "abc"}, "condition": "selection"},
    }
    res_mod = client.post("/api/rules/validate", json={"rule": bad_sigma_mod})
    assert res_mod.status_code == 400
    assert "|base64offset" in res_mod.json()["detail"]


def test_mitre_stix_det_an_dc_evidence_coverage_and_updates():
    """
    Verifies:
    - Official ATT&CK v20.1 revoked T1086 resolves to T1059.001
    - Deprecated T1108 / T1064 never gets 'Validated' status
    - Missing required telemetry (e.g., mapping T1068 with only AUTH event) marks 'Insufficient Evidence'
    - 5 coverage states + Navigator export + STIX version import
    """
    # 1. Insufficient telemetry check: map T1068 (requires DC0032 + DC0016 + ...) using only AUTH event
    auth_only = [{
        "id": "MIT-AUTH-1", "timestamp": "2026-11-10T10:00:00Z", "category": "AUTHENTICATION",
        "event_type": "failed_login", "user": "x", "action": "failed", "status": "failure", "raw_log": "auth fail",
    }]
    insuff = map_detection_to_mitre(["T1068"], auth_only, rule_id="TEST-RULE")
    assert insuff[0]["validation_status"] == "Insufficient Evidence"
    assert insuff[0]["evidence_sufficiency"] == "Insufficient"
    assert len(insuff[0]["missing_telemetry"]) >= 1

    # 2. Revoked & Deprecated resolution in v20.1
    proc_ev = [{
        "id": "MIT-PROC-1", "timestamp": "2026-11-10T10:01:00Z", "category": "SYSTEM",
        "event_type": "process_execution", "host": "WS-1", "action": "executed", "raw_log": "powershell.exe",
        "metadata": {"process_name": "powershell.exe"},
    }]
    rev_map = map_detection_to_mitre(["T1086", "T1108"], proc_ev, rule_id="TEST-REV")
    ids = [m["id"] for m in rev_map]
    assert "T1059.001" in ids and "T1086" not in ids  # Revoked T1086 resolved to T1059.001
    t1108 = next(m for m in rev_map if m["id"] == "T1108")
    assert t1108["deprecated"] is True
    assert t1108["validation_status"] != "Validated"

    # 3. Full coverage endpoint + Navigator export + STIX v20.2 update import
    res_cov = client.get("/api/mitre/coverage")
    assert res_cov.status_code == 200
    cov = res_cov.json()
    assert cov["mitre_version"] == "20.1"
    assert cov["summary"]["total_detection_strategies"] >= 9
    assert cov["summary"]["total_analytics"] >= 10
    assert cov["summary"]["total_data_components"] >= 7

    res_nav = client.get("/api/mitre/navigator")
    assert res_nav.status_code == 200
    nav = res_nav.json()
    assert nav["versions"]["navigator"] == "4.5"
    assert len(nav["techniques"]) >= 10

    # Import STIX update v20.2
    update_bundle = {
        "type": "bundle",
        "id": "bundle--test-20-2",
        "x_mitre_version": "20.2",
        "objects": [
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": "attack-pattern--test-v202",
                "name": "Account Manipulation (v20.2 Test)",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1098"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "persistence"}],
            }
        ],
    }
    res_imp = client.post("/api/mitre/import", json={"bundle": update_bundle, "activate": True})
    assert res_imp.status_code == 200
    assert res_imp.json()["version"] == "20.2"
    res_vers = client.get("/api/mitre/versions")
    assert res_vers.json()["active_version"] == "20.2"
    # Restore v20.1 cleanly
    client.post("/api/mitre/versions/20.1/activate")


def test_entity_graph_8_types_and_alert_workflow_lifecycle():
    """Verifies entity graph (8 types + observed/correlated/inferred) and alert lifecycle New->Triaged->Investigating->Resolved->Closed."""
    client.post("/api/reset-demo")
    alerts = client.get("/api/alerts").json()["alerts"]
    assert len(alerts) == 5
    pivot_id = alerts[0]["id"]

    # Entity graph check
    detail = client.get(f"/api/alerts/{pivot_id}").json()
    eg = detail["entity_graph"]
    entity_types = {n["entity_type"] for n in eg["nodes"]}
    assert {"user", "host", "source_ip", "dest_ip", "session", "event", "alert", "case"}.issubset(entity_types)
    classifications = {e["relationship_classification"] for e in eg["edges"]}
    assert "observed" in classifications and "correlated" in classifications
    for edge in eg["edges"]:
        assert "supporting_event_ids" in edge and "time_range" in edge and "evidence_strength" in edge

    # Workflow transitions: New -> Triaged -> Investigating -> Resolved -> Closed
    for st in ("Triaged", "Investigating", "Resolved", "Closed"):
        res_wf = client.put(f"/api/alerts/{pivot_id}/workflow", json={
            "status": st,
            "assigned_to": "Analyst Priya",
            "note": f"Moved to {st}",
            "author": "Analyst Priya",
        })
        assert res_wf.status_code == 200
        assert res_wf.json()["alert"]["status"] == st

    # Invalid workflow status rejected cleanly
    res_bad = client.put(f"/api/alerts/{pivot_id}/workflow", json={"status": "InvalidStage"})
    assert res_bad.status_code == 400

    # Audit log & PDF generation preserve full history & prioritization breakdown
    final_detail = client.get(f"/api/alerts/{pivot_id}").json()
    assert len(final_detail["notes"]) == 4
    assert len(final_detail["audit_logs"]) >= 4
    pdf_res = client.get(f"/api/reports/pdf/{pivot_id}")
    assert pdf_res.status_code == 200 and pdf_res.content.startswith(b"%PDF")


def test_50k_performance_and_memory_benchmark():
    """Measures correlation latency and peak memory allocation across 50,000 events."""
    base = datetime(2026, 11, 10, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    hosts = ["WS-01", "WS-02", "APP-01", "FILE-01", "DB-01"]
    users = ["r.silva", "j.doe", "a.kumar", "c.miller"]
    for i in range(50000):
        events.append({
            "id": f"PERF-{i:06d}",
            "timestamp": _ts(base + timedelta(milliseconds=i * 200)),
            "category": "NETWORK" if i % 2 == 0 else "AUTHENTICATION",
            "event_type": "https_request" if i % 2 == 0 else "successful_login",
            "user": users[i % len(users)],
            "source_ip": f"10.1.0.{(i % 50) + 1}",
            "dest_ip": "10.0.1.100",
            "host": hosts[i % len(hosts)],
            "dest_host": "APP-01",
            "port": 443,
            "protocol": "HTTPS",
            "bytes_out": 512,
            "action": "allowed" if i % 2 == 0 else "success",
            "status": "success",
            "severity_score": 1.5,
            "raw_log": "routine traffic",
        })

    # 1. Measure real uninstrumented latency first
    t0 = time.perf_counter()
    alerts = run_correlation_engine(events)
    elapsed = time.perf_counter() - t0

    # 2. Measure peak memory allocation separately (tracemalloc adds CPython allocator overhead)
    tracemalloc.start()
    run_correlation_engine(events)
    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert elapsed < 3.0, f"50k correlation too slow: {elapsed:.2f}s"
    assert peak_mem < 150 * 1024 * 1024, f"50k peak memory exceeded 150 MB: {peak_mem / (1024*1024):.1f} MB"
    assert len(alerts) == 0  # Routine 50k baseline yields zero false positives
