"""
Targeted regression suite for defects identified and repaired during the
TraceX complete QA & verification audit.
All tests execute against the isolated temporary SQLite DB configured by conftest.py.
"""

import json
import os
import zlib
import re
from fastapi.testclient import TestClient

from database import clear_active_telemetry, insert_events_batch, filter_new_events, get_all_alerts
from normalizer import normalize_json_payload
from detector import run_correlation_engine
from exporter import generate_pdf_report
from main import app


def _decompress_pdf_text(pdf_bytes: bytes) -> str:
    """Extract readable ASCII/UTF-8 literals from ReportLab compressed PDF streams."""
    chunks = [pdf_bytes.decode("latin-1", errors="ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL):
        raw = match.group(1)
        try:
            chunks.append(zlib.decompress(raw).decode("latin-1", errors="ignore"))
        except Exception:
            pass
    return "\n".join(chunks)


def test_pivot_plus_sudo_no_nameerror():
    events = [
        {
            "id": f"e-fail-{i}",
            "timestamp": f"2026-10-13T02:14:0{i}Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "a.chen",
            "source_ip": "192.168.10.22",
            "host": "WS-09",
            "action": "login_failure",
            "severity_score": 5.5,
            "status": "failure",
            "raw_log": "failed login",
            "metadata": {"_timestamp_status": "ok"},
        }
        for i in range(4)
    ] + [
        {
            "id": "e-succ",
            "timestamp": "2026-10-13T02:15:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "a.chen",
            "source_ip": "192.168.10.22",
            "host": "WS-09",
            "action": "login_success",
            "severity_score": 4.0,
            "status": "success",
            "raw_log": "accepted",
            "metadata": {"_timestamp_status": "ok"},
        },
        {
            "id": "e-sudo",
            "timestamp": "2026-10-13T02:16:00Z",
            "category": "PROCESS",
            "event_type": "privilege_escalation",
            "user": "a.chen",
            "source_ip": "192.168.10.22",
            "host": "WS-09",
            "action": "sudo mysqldump",
            "severity_score": 8.0,
            "status": "success",
            "raw_log": "sudo mysqldump",
            "metadata": {"_timestamp_status": "ok"},
        },
        {
            "id": "e-lat",
            "timestamp": "2026-10-13T02:18:00Z",
            "category": "NETWORK",
            "event_type": "lateral_movement",
            "user": "a.chen",
            "source_ip": "192.168.10.22",
            "host": "WS-09",
            "dest_host": "APP-02",
            "port": 22,
            "protocol": "SSH",
            "action": "ssh_connect",
            "severity_score": 7.5,
            "status": "success",
            "raw_log": "ssh APP-02",
            "metadata": {"_timestamp_status": "ok"},
        },
    ]

    alerts = run_correlation_engine(events)
    assert len(alerts) >= 1
    pivot_alerts = [a for a, _ in alerts if a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT"]
    assert pivot_alerts, "Expected RULE-SEC-001-CANONICAL-PIVOT alert"
    top_alert = pivot_alerts[0]
    assert "e-sudo" in top_alert["supporting_event_ids"]
    mitre_ids = {m["id"] for m in top_alert["mitre_tactics"]}
    assert "T1548.003" in mitre_ids
    assert "T1068" not in mitre_ids


def test_egress_isolation_from_background_dns():
    # Ensure small background DNS/WEB traffic from j.doe on PROD-DB01 does NOT get pulled
    # into m.vasquez's 88.4MB egress alert.
    events = [
        {
            "id": "bgn-dns-1",
            "timestamp": "2026-10-13T02:20:00Z",
            "category": "NETWORK",
            "event_type": "dns_query",
            "user": "j.doe",
            "source_ip": "192.168.1.116",
            "host": "PROD-DB01",
            "dest_ip": "10.0.0.53",
            "port": 53,
            "protocol": "DNS",
            "bytes_out": 128,
            "action": "query",
            "severity_score": 1.0,
            "status": "success",
            "raw_log": "dns query",
            "metadata": {"_timestamp_status": "ok"},
        },
        {
            "id": "bgn-web-1",
            "timestamp": "2026-10-13T02:25:00Z",
            "category": "NETWORK",
            "event_type": "web_request",
            "user": "r.silva",
            "source_ip": "192.168.1.120",
            "host": "PROD-DB01",
            "dest_ip": "10.0.1.100",
            "port": 443,
            "protocol": "HTTPS",
            "bytes_out": 2048,
            "action": "request",
            "severity_score": 1.0,
            "status": "success",
            "raw_log": "https request",
            "metadata": {"_timestamp_status": "ok"},
        },
        {
            "id": "e-exfil-mv",
            "timestamp": "2026-10-13T02:34:00Z",
            "category": "NETWORK",
            "event_type": "data_exfiltration",
            "user": "m.vasquez",
            "source_ip": "10.0.1.25",
            "host": "PROD-DB01",
            "dest_ip": "203.0.113.88",
            "dest_host": "EXTERNAL-C2",
            "port": 443,
            "protocol": "HTTPS",
            "bytes_out": 88400000,
            "action": "outbound_transfer",
            "severity_score": 9.0,
            "status": "success",
            "raw_log": "egress 88.4MB",
            "metadata": {"_timestamp_status": "ok"},
        },
    ]

    alerts = run_correlation_engine(events)
    egress_alerts = [a for a, _ in alerts if a["rule_id"] == "RULE-SEC-003-DATA-EGRESS-BURST"]
    assert len(egress_alerts) == 1
    eg = egress_alerts[0]
    assert eg["primary_user"] == "m.vasquez"
    assert set(eg["supporting_event_ids"]) == {"e-exfil-mv"}
    assert "bgn-dns-1" not in eg["supporting_event_ids"]
    assert "bgn-web-1" not in eg["supporting_event_ids"]


def test_off_hours_enforces_sliding_window():
    # 3 off-hours events spread days apart must NOT trigger RULE-SEC-005
    spread_events = [
        {
            "id": f"oh-spread-{i}",
            "timestamp": f"2026-10-0{i + 1}T03:00:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "k.patel",
            "source_ip": "192.168.1.40",
            "host": "WS-11",
            "action": "login_success",
            "severity_score": 3.0,
            "status": "success",
            "raw_log": "off hours spread",
            "metadata": {"_timestamp_status": "ok"},
        }
        for i in range(3)
    ]
    alerts_spread = run_correlation_engine(spread_events)
    assert not any(a["rule_id"] == "RULE-SEC-005-OFF-HOURS-ACCESS" for a, _ in alerts_spread)

    # 3 off-hours events within 15 minutes SHOULD trigger RULE-SEC-005
    clustered_events = [
        {
            "id": f"oh-cluster-{i}",
            "timestamp": f"2026-10-13T03:0{i * 4}:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "k.patel",
            "source_ip": "192.168.1.40",
            "host": "WS-11",
            "action": "login_success",
            "severity_score": 3.0,
            "status": "success",
            "raw_log": "off hours cluster",
            "metadata": {"_timestamp_status": "ok"},
        }
        for i in range(3)
    ]
    alerts_cluster = run_correlation_engine(clustered_events)
    assert any(a["rule_id"] == "RULE-SEC-005-OFF-HOURS-ACCESS" for a, _ in alerts_cluster)


def test_ambiguous_timestamps_excluded_from_correlation():
    raw_records = json.dumps([
        {
            "id": f"amb-{i}",
            "timestamp": f"04/05/2026 02:1{i}:00",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "amb.user",
            "source_ip": "198.51.100.77",
            "host": "HOST-AMB",
            "action": "login_failure",
            "severity_score": 6.0,
            "status": "failure",
        }
        for i in range(5)
    ])
    events, _ = normalize_json_payload(raw_records)
    assert all(e["metadata"]["_timestamp_status"] == "ambiguous" for e in events)
    alerts = run_correlation_engine(events)
    assert alerts == []


def test_apache_clf_with_tz_parses_cleanly():
    raw = json.dumps([
        {
            "id": "clf-tz-1",
            "timestamp": "13/Oct/2026:02:14:10 +0000",
            "category": "NETWORK",
            "event_type": "web_request",
            "user": "web.user",
            "source_ip": "198.51.100.12",
            "host": "WEB-01",
            "action": "GET /admin",
            "severity_score": 2.0,
            "status": "success",
        }
    ])
    events, errs = normalize_json_payload(raw)
    assert len(events) == 1
    assert not errs
    assert events[0]["metadata"]["_timestamp_status"] == "ok"
    assert events[0]["timestamp"] == "2026-10-13T02:14:10Z"


def test_append_upload_deduplicates_and_correlates_across_files():
    with TestClient(app) as client:
        clear_active_telemetry()
        part1 = json.dumps([
            {
                "id": f"split-f-{i}",
                "timestamp": f"2026-10-13T02:14:0{i}Z",
                "category": "AUTHENTICATION",
                "event_type": "failed_login",
                "user": "split.user",
                "source_ip": "192.168.5.50",
                "host": "WS-SPLIT",
                "action": "login_failure",
                "severity_score": 5.5,
                "status": "failure",
            }
            for i in range(3)
        ])
        part2 = json.dumps([
            {
                "id": "split-f-0",  # intentional duplicate
                "timestamp": "2026-10-13T02:14:00Z",
                "category": "AUTHENTICATION",
                "event_type": "failed_login",
                "user": "split.user",
                "source_ip": "192.168.5.50",
                "host": "WS-SPLIT",
                "action": "login_failure",
                "severity_score": 5.5,
                "status": "failure",
            },
            {
                "id": "split-succ",
                "timestamp": "2026-10-13T02:15:00Z",
                "category": "AUTHENTICATION",
                "event_type": "successful_login",
                "user": "split.user",
                "source_ip": "192.168.5.50",
                "host": "WS-SPLIT",
                "action": "login_success",
                "severity_score": 4.0,
                "status": "success",
            },
            {
                "id": "split-lat",
                "timestamp": "2026-10-13T02:17:00Z",
                "category": "NETWORK",
                "event_type": "lateral_movement",
                "user": "split.user",
                "source_ip": "192.168.5.50",
                "host": "WS-SPLIT",
                "dest_host": "DB-SPLIT",
                "port": 445,
                "protocol": "SMB",
                "action": "smb_connect",
                "severity_score": 7.5,
                "status": "success",
            },
        ])
        r1 = client.post("/api/upload", files={"file": ("part1.json", part1, "application/json")}, data={"mode": "clear"})
        assert r1.status_code == 200
        r2 = client.post("/api/upload", files={"file": ("part2.json", part2, "application/json")}, data={"mode": "append"})
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["duplicates_skipped"] == 1
        assert d2["new_events_inserted"] == 2
        assert d2["total_database_events"] == 5

        alerts = get_all_alerts()
        assert any(a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT" and a["primary_user"] == "split.user" for a in alerts)


def test_scng_missing_host_no_invented_endpoint_or_empty_edges():
    scng_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datasets", "scenario_pack", "SCN-G-MISSING-TELEMETRY.json")
    with open(scng_path, "r", encoding="utf-8") as f:
        raw_text = f.read()

    with TestClient(app) as client:
        r = client.post("/api/upload", files={"file": ("SCN-G.json", raw_text, "application/json")}, data={"mode": "clear"})
        assert r.status_code == 200
        alerts = client.get("/api/alerts").json()["alerts"]
        assert alerts, "SCN-G should yield brute-force alert"
        detail = client.get(f"/api/alerts/{alerts[0]['id']}").json()
        assert detail["primary_host"] is None
        tb = detail["traceback_graph"]
        labels = [n["data"]["label"] for n in tb["nodes"]]
        assert not any("endpoint" in lbl.lower() for lbl in labels), f"Found fabricated endpoint node: {labels}"
        for edge in tb["edges"]:
            assert edge.get("supporting_event_ids"), f"Edge missing supporting_event_ids: {edge}"
            assert edge.get("timestamp"), f"Edge missing timestamp: {edge}"


def test_missing_case_returns_404_and_health_timestamps_valid():
    with TestClient(app) as client:
        r_upd = client.put("/api/cases/CASE-DOES-NOT-EXIST", json={"status": "Closed"})
        assert r_upd.status_code == 404
        r_note = client.post("/api/cases/CASE-DOES-NOT-EXIST/notes", json={"author": "QA", "content": "note"})
        assert r_note.status_code == 404

        for ep in ("/api/health", "/api/ready"):
            res = client.get(ep)
            assert res.status_code == 200
            ts = res.json()["timestamp"]
            assert "+00:00Z" not in ts
            assert ts.endswith("Z")


def test_pdf_escapes_xml_and_reports_accurate_ssh_count():
    # 1. XML/XSS character safety in PDF generation (SCN-K pattern)
    xss_alert = {
        "id": "ALT-XSS-TEST",
        "title": "XSS Probe <img src=x onerror=alert(1)> & Test",
        "severity": "High",
        "risk_score": 82,
        "rule_id": "RULE-SEC-001",
        "first_seen": "2026-10-13T02:14:00Z",
        "last_seen": "2026-10-13T02:20:00Z",
        "primary_user": "user<script>",
        "primary_ip": "198.51.100.10",
        "primary_host": "HOST<1>",
        "targeted_hosts": ["SRV&2"],
        "what_happened": "Probe containing <tag> & special chars.",
        "why_correlated": "Matched <pattern> & rule.",
        "what_remains_uncertain": "Uncertain <context> & checks.",
        "mitre_tactics": [],
        "recommended_actions": ["Inspect <host> & isolate"],
        "status": "New",
    }
    xss_events = [
        {
            "id": "evt-xss-1",
            "timestamp": "2026-10-13T02:14:00Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "user<script>",
            "source_ip": "198.51.100.10",
            "host": "HOST<1>",
            "action": "login_failure",
            "severity_score": 6.0,
            "status": "failure",
            "port": 22,
            "raw_log": "Failed password for <img src=x onerror=alert(1)> from 198.51.100.10",
        }
    ]
    pdf_bytes = generate_pdf_report(alert=xss_alert, all_events=xss_events, all_alerts=[xss_alert])
    assert pdf_bytes.startswith(b"%PDF-")
    extracted = _decompress_pdf_text(pdf_bytes)
    assert "CERTIFICATION:" not in extracted
    assert "AUDIT NOTICE:" in extracted

    # 2. Port 22 SSH login events are NOT double-counted as lateral connections
    with TestClient(app) as client:
        r_demo = client.post("/api/reset-demo")
        assert r_demo.status_code == 200
        alerts = client.get("/api/alerts").json()["alerts"]
        pivot = next(a for a in alerts if a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT")
        pdf_res = client.get(f"/api/reports/pdf/{pivot['id']}")
        assert pdf_res.status_code == 200
        txt = _decompress_pdf_text(pdf_res.content)
        assert "1 connection\\(s\\) via SSH \\(22\\)" in txt or "1 connection(s) via SSH (22)" in txt
        assert "7 connection" not in txt


def test_exports_include_truncation_metadata():
    with TestClient(app) as client:
        client.post("/api/reset-demo")
        res_csv = client.get("/api/reports/csv")
        assert res_csv.status_code == 200
        assert res_csv.headers.get("X-Export-Truncated") == "false"

        res_json = client.get("/api/reports/json")
        assert res_json.status_code == 200
        payload = res_json.json()
        assert payload["metadata"]["truncated"] is False
        assert "+00:00" not in payload["metadata"]["exported_at"] or payload["metadata"]["exported_at"].endswith("Z")


def test_off_hours_midnight_utc_wraparound():
    # Validate 23:00-05:00 UTC boundary and midnight rollover across offsets
    raw_events = json.dumps([
        {
            "id": "mid-1",
            "timestamp": "2026-10-13T19:50:00-04:00",  # -> 2026-10-13T23:50:00Z (off-hours)
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "m.night",
            "source_ip": "198.51.100.5",
            "host": "WS-NIGHT",
            "action": "login_success",
            "severity_score": 3.0,
            "status": "success",
        },
        {
            "id": "mid-2",
            "timestamp": "2026-10-14T00:10:00Z",  # 20 min later across midnight UTC (off-hours)
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "m.night",
            "source_ip": "198.51.100.5",
            "host": "WS-NIGHT",
            "action": "login_success",
            "severity_score": 3.0,
            "status": "success",
        },
        {
            "id": "day-1",
            "timestamp": "2026-10-14T05:05:00Z",  # 05:05 UTC -> business hours, NOT off-hours
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "m.night",
            "source_ip": "198.51.100.5",
            "host": "WS-NIGHT",
            "action": "login_success",
            "severity_score": 2.0,
            "status": "success",
        },
    ])
    norm, _ = normalize_json_payload(raw_events)
    assert norm[0]["timestamp"] == "2026-10-13T23:50:00Z"
    alerts = run_correlation_engine(norm)
    off_hours = [a for a, _ in alerts if a["rule_id"] == "RULE-SEC-005-OFF-HOURS-ACCESS"]
    assert len(off_hours) == 1
    assert set(off_hours[0]["supporting_event_ids"]) == {"mid-1", "mid-2"}
    assert "day-1" not in off_hours[0]["supporting_event_ids"]


def test_general_pdf_signals_truncation_over_5000():
    sample_evs = [{"id": f"e-{i}", "timestamp": "2026-10-13T02:00:00Z", "category": "SYSTEM", "event_type": "info", "user": "u", "host": "H", "action": "ok", "severity_score": 1.0} for i in range(5)]
    trunc_pdf = generate_pdf_report(
        alert=None,
        all_events=sample_evs,
        all_alerts=[],
        stats={"total_records": 145011, "detection_alerts": 5, "correlated_alerts": 9},
        is_general_report=True,
    )
    trunc_txt = _decompress_pdf_text(trunc_pdf)
    assert "EXPORT SCOPE" in trunc_txt and "TRUNCATED" in trunc_txt and "145,011" in trunc_txt

    complete_pdf = generate_pdf_report(
        alert=None,
        all_events=sample_evs,
        all_alerts=[],
        stats={"total_records": 5, "detection_alerts": 0, "correlated_alerts": 0},
        is_general_report=True,
    )
    complete_txt = _decompress_pdf_text(complete_pdf)
    assert "EXPORT SCOPE" in complete_txt and "COMPLETE" in complete_txt
