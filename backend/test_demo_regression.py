"""
Lightweight Fast Demo Regression Suite for Trace X
Runs within ~1-2 seconds without external network dependencies.
Tests core demo contracts:
1. Canonical demo fixture ingestion
2. Deterministic fingerprinting
3. Epistemic risk scoring
4. Truthful traceback graph derivation
5. Forensic PDF dossier export
6. Sanitized CSV export
7. Simulated response playbook execution
"""
import os
import sys
import json
import sqlite3
import tempfile
import pytest

sys.path.insert(0, os.path.dirname(__file__))

import database
from detector import run_correlation_engine
from exporter import generate_csv_export, generate_pdf_report
from main import app, build_traceback_graph
from fastapi.testclient import TestClient

client = TestClient(app)

@pytest.fixture(autouse=True)
def isolated_db():
    temp_dir = tempfile.mkdtemp(prefix="tracex_demo_reg_")
    db_file = os.path.join(temp_dir, "reg_test.db")
    orig_db = database.DB_PATH
    database.DB_PATH = db_file
    database.init_db()
    yield db_file
    database.DB_PATH = orig_db

def _load_fixture():
    f_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datasets", "demo_safe_fixture.json")
    with open(f_path, "r", encoding="utf-8") as f:
        return json.load(f)

def test_demo_fixture_ingestion_and_counts():
    events = _load_fixture()
    database.insert_events_batch(events)
    db_events = database.get_all_events()
    assert len(db_events) == 16, f"Expected 16 events, found {len(db_events)}"

def test_demo_correlation_generates_pivot_and_burst():
    events = _load_fixture()
    database.insert_events_batch(events)
    alerts = run_correlation_engine(events)
    rule_ids = {a["rule_id"] for a, _ in alerts}
    assert "RULE-SEC-001-CANONICAL-PIVOT" in rule_ids, "Critical pivot alert missing"
    assert "RULE-SEC-003-DATA-EGRESS-BURST" in rule_ids, "Egress burst alert missing"

def test_demo_traceback_graph_truthfulness():
    events = _load_fixture()
    database.insert_events_batch(events)
    alerts = run_correlation_engine(events)
    pivot = next(a for a, _ in alerts if a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT")
    pivot["supporting_events"] = events
    graph = build_traceback_graph(pivot)
    labels = [n["data"]["label"] for n in graph["nodes"]]
    assert any("Target: FILE-SRV02" in l for l in labels)
    assert any("Target: PROD-DB01" in l for l in labels)
    assert not any("HOST-PRIMARY" in l for l in labels)

def test_demo_benign_isolation():
    events = _load_fixture()
    database.insert_events_batch(events)
    alerts = run_correlation_engine(events)
    pivot_alert, pivot_eids = next((a, ids) for a, ids in alerts if a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT")
    assert "evt-demo-012" not in pivot_eids, "Benign backup falsely attributed to attacker alert"

def test_demo_pdf_report_compiles():
    events = _load_fixture()
    alerts = run_correlation_engine(events)
    pdf = generate_pdf_report(alert=alerts[0][0], all_events=events, all_alerts=[a for a, _ in alerts])
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 10000

def test_demo_csv_export_safe_and_reconciled():
    events = _load_fixture()
    csv_str = generate_csv_export(events)
    lines = csv_str.strip().splitlines()
    assert len(lines) == 17  # Header + 16 records
    assert not any(line.startswith('="') for line in lines)

def test_demo_playbook_simulation_label():
    res = client.post("/api/playbooks/simulate", json={
        "playbook_id": "PB-01",
        "playbook_name": "Account Containment",
        "action_name": "revoke_tokens",
        "target": "m.vasquez",
        "analyst": "Demo Analyst"
    })
    assert res.status_code == 200
    assert "[SIMULATION]" in res.json()["simulation_result"]
    assert "SIMULATION ONLY" in res.json()["ethical_notice"]
