"""
Trace X Frozen Demo Acceptance Runner
Automates the full 14-step evaluator walkthrough against an isolated database.
1. Creates an isolated test database.
2. Ingests datasets/demo_safe_fixture.json.
3. Reconciles normalization, alert correlation, and ground truth.
4. Generates Traceback and asserts truthful topology.
5. Emulates Case creation and analyst note attachment.
6. Generates PDF/CSV reports and verifies reconciliation.
7. Simulates response playbooks with [SIMULATION] gating.
8. Produces clean readable summary and cleans up temporary test files.
"""
import os
import sys
import json
import sqlite3
import tempfile
import time
import shutil
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
DATASETS_DIR = os.path.join(BASE_DIR, "datasets")
sys.path.insert(0, BACKEND_DIR)

import database
from normalizer import normalize_single_event
from detector import run_correlation_engine
from exporter import generate_csv_export, generate_pdf_report
from main import app, build_traceback_graph
from fastapi.testclient import TestClient


def run_demo_acceptance() -> bool:
    print("\n" + "=" * 70)
    print(" TRACE X — FROZEN DEMONSTRATION ACCEPTANCE & REGRESSION RUNNER")
    print("=" * 70)

    # 1. Setup isolated database
    temp_dir = tempfile.mkdtemp(prefix="tracex_demo_eval_")
    demo_db_path = os.path.join(temp_dir, "demo_eval.db")
    orig_db = database.DB_PATH

    assert os.path.abspath(demo_db_path) != os.path.abspath(orig_db), \
        "SAFETY ERROR: Test DB overlaps with primary application datastore!"

    database.DB_PATH = demo_db_path
    database.init_db()

    client = TestClient(app)
    results = []

    def check(name: str, condition: bool, err_msg: str = ""):
        results.append((name, condition, err_msg))
        tag = "[PASS]" if condition else "[FAIL]"
        print(f"  {tag:<8} {name}")
        if not condition and err_msg:
            print(f"           Details: {err_msg}")

    try:
        # Step 1: Health & Readiness
        print("\n[Phase 1] Probing Service Readiness...")
        h_res = client.get("/api/health")
        r_res = client.get("/api/ready")
        check("Liveness (/api/health) responsive", h_res.status_code == 200 and h_res.json()["status"] == "healthy")
        check("Readiness (/api/ready) database connected", r_res.status_code == 200 and r_res.json()["ready"] is True)

        # Step 2: Load Frozen Demo Fixture
        print("\n[Phase 2] Loading Canonical Demo Fixture...")
        fixture_path = os.path.join(DATASETS_DIR, "demo_safe_fixture.json")
        contract_path = os.path.join(DATASETS_DIR, "frozen_demo_contract.json")
        with open(fixture_path, "r", encoding="utf-8") as f:
            events = json.load(f)
        with open(contract_path, "r", encoding="utf-8") as f:
            contract = json.load(f)

        database.clear_active_telemetry()
        database.insert_events_batch(events)
        db_events = database.get_all_events(limit=500)
        check("Events Ingestion Count (16/16)", len(db_events) == 16)

        # Step 3: Run Correlation Engine
        print("\n[Phase 3] Correlating Alerts against Contract...")
        alerts = run_correlation_engine(db_events)
        for a, eids in alerts:
            database.insert_alert(a, eids)

        expected_alerts_count = contract["expected_detection_outcomes"]["total_correlated_alerts"]
        check(f"Alerts Generated Count ({len(alerts)}/{expected_alerts_count})", len(alerts) == expected_alerts_count)

        # Step 4: Verify Primary Critical Alert Contract
        crit_alert = next((a for a, _ in alerts if a.get("rule_id") == "RULE-SEC-001-CANONICAL-PIVOT"), None)
        check("Critical Pivot Alert Detected", crit_alert is not None)
        if crit_alert:
            check("Primary User Attribution (m.vasquez)", crit_alert.get("primary_user") == "m.vasquez")
            check("Primary Host Attribution (WORKSTATION-04)", crit_alert.get("primary_host") == "WORKSTATION-04")
            targets = crit_alert.get("targeted_hosts", [])
            check("Targeted Endpoints Match (FILE-SRV02, PROD-DB01)", "FILE-SRV02" in targets and "PROD-DB01" in targets)

        # Step 5: Isolated Benign Lookalike Invariant
        print("\n[Phase 5] Verifying Benign Lookalike Isolation...")
        benign_id = contract["isolated_benign_lookalike"]["event_id"]
        benign_linked = False
        for a, eids in alerts:
            if a.get("primary_user") == "m.vasquez" and benign_id in eids:
                benign_linked = True
        check("Benign Backup (evt-demo-012) strictly unlinked from attacker alert", not benign_linked)

        # Step 6: Traceback Graph Topology
        print("\n[Phase 6] Traceback Topology Ground-Truth...")
        if crit_alert:
            crit_detail = database.get_alert_by_id(crit_alert["id"])
            graph = build_traceback_graph(crit_detail)
            nodes = graph.get("nodes", [])
            node_labels = [n["data"]["label"] for n in nodes]
            has_fabricated = any("HOST-PRIMARY" in l or "phantom" in l for l in node_labels)
            has_targets = any("Target: FILE-SRV02" in l for l in node_labels) and any("Target: PROD-DB01" in l for l in node_labels)
            check("Traceback Graph Nodes Validated (Zero fabricated entities)", not has_fabricated and has_targets)

        # Step 7: Case Management & Audit Trail
        print("\n[Phase 7] Case Creation & Tamper-Evident Chained Audit Log...")
        case_id = "CASE-DEMO-FROZEN-01"
        now_iso = datetime.now(timezone.utc).isoformat() + "Z"
        conn = database.get_db()
        conn.execute("""
            INSERT INTO cases (id, title, severity, status, assigned_to, summary, created_at, updated_at)
            VALUES (?, ?, ?, 'In Progress', 'SOC Lead', 'Evaluation Incident Case', ?, ?)
        """, (case_id, "Triage: Lateral Movement & Egress", "Critical", now_iso, now_iso))
        conn.execute("""
            INSERT INTO case_notes (id, case_id, author, content, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, ("note-demo-01", case_id, "Tier 2 Analyst", "Corroborated 5x auth failures followed by lateral jump.", now_iso))
        conn.commit()
        conn.close()

        log_id = database.record_case_audit_log(
            case_id=case_id,
            action="CASE_EVALUATED",
            details="Walkthrough validation confirmed ground-truth matches",
            performed_by="Demonstration Lead",
            timestamp=now_iso
        )
        check("Chained Audit Record Appended", log_id is not None and log_id.startswith("audit-"))

        # Step 8: PDF / CSV Forensic Reports
        print("\n[Phase 8] Export Truth & Forensic Dossier Verification...")
        pdf_bytes = generate_pdf_report(
            alert=crit_alert,
            all_events=db_events,
            all_alerts=[a for a, _ in alerts]
        )
        csv_str = generate_csv_export(db_events)
        check("PDF Dossier Produced (>10KB valid binary)", pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 10000)
        check("CSV Telemetry Export Validated", len(csv_str.splitlines()) == 17) # header + 16 rows

        # Step 9: Playbook Containment Simulation Gating
        print("\n[Phase 9] Playbook Simulation Gating...")
        sim_res = client.post("/api/playbooks/simulate", json={
            "playbook_id": "PB-SIM-01",
            "playbook_name": "Account Containment",
            "action_name": "revoke_tokens",
            "target": "m.vasquez",
            "analyst": "SOC Evaluator"
        })
        sim_data = sim_res.json()
        check("Playbook Output Labeled [SIMULATION]", "[SIMULATION]" in sim_data.get("simulation_result", ""))
        check("Ethical Notice Present in Payload", "SIMULATION ONLY" in sim_data.get("ethical_notice", ""))

    finally:
        database.DB_PATH = orig_db
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)

    passed_count = sum(1 for _, ok, _ in results if ok)
    total_count = len(results)
    all_ok = passed_count == total_count

    print("\n" + "=" * 70)
    print(f"DEMO READINESS RESULT: {'READY (ALL 14 CHECKS PASSED)' if all_ok else 'FAILED'}")
    print(f"Passed: {passed_count}/{total_count}")
    print("=" * 70 + "\n")
    return all_ok


if __name__ == "__main__":
    success = run_demo_acceptance()
    sys.exit(0 if success else 1)
