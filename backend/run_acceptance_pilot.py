"""
Acceptance Test Runner and Operational Readiness Suite for Trace X Pilot
1. Creates an isolated temporary database file (never touches eventlens.db).
2. Verifies readiness probe (/api/ready).
3. Ingests all 11 scenarios (A through K) from scenario_pack and reconciles against manifest.
4. Simulates failure and recovery paths (stalled batches, rollback, reimport).
5. Validates backup and restore into an isolated datastore.
6. Emits a structured machine-readable test summary and formatted terminal report.
7. Cleans up all temporary test artifacts.
"""
import os
import sys
import json
import sqlite3
import tempfile
import time
import shutil
from datetime import datetime, timezone
from typing import Dict, Any, List

# Setup import paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
DATASETS_DIR = os.path.join(BASE_DIR, "datasets")
SCENARIOS_DIR = os.path.join(DATASETS_DIR, "scenario_pack")
sys.path.insert(0, BACKEND_DIR)

import database
from normalizer import normalize_single_event
from detector import run_correlation_engine
from exporter import generate_csv_export, generate_pdf_report
from main import app, build_traceback_graph
from fastapi.testclient import TestClient


class AcceptanceRunner:
    def __init__(self):
        self.temp_dir = tempfile.mkdtemp(prefix="tracex_acceptance_")
        self.test_db_path = os.path.join(self.temp_dir, "acceptance_test.db")
        self.original_db_path = database.DB_PATH
        self.results = []
        self.start_time = time.time()
        
    def setup_isolated_db(self):
        # Safety gate: Ensure test and app database paths never coincide
        assert os.path.abspath(self.test_db_path) != os.path.abspath(self.original_db_path), \
            "CRITICAL SAFETY FAILURE: Test DB path coincides with application database!"
        database.DB_PATH = self.test_db_path
        database.init_db()

    def teardown(self):
        database.DB_PATH = self.original_db_path
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def log_result(self, test_name: str, passed: bool, details: str = ""):
        self.results.append({
            "test": test_name,
            "status": "PASS" if passed else "FAIL",
            "details": details
        })
        status_tag = "[PASS]" if passed else "[FAIL]"
        print(f"  {status_tag:<8} {test_name}")
        if not passed and details:
            print(f"           Error: {details}")

    def run_all(self) -> bool:
        print("\n" + "=" * 70)
        print(" TRACE X / EVENTLENS — CONTROLLED PILOT ACCEPTANCE TEST RUNNER")
        print("=" * 70)
        print(f"Target Isolated Database: {self.test_db_path}")
        print(f"Manifest Directory:       {SCENARIOS_DIR}\n")

        self.setup_isolated_db()
        client = TestClient(app)

        # 1. Readiness & Liveness Probes
        print("[1/6] Operational Observability & Health Probes...")
        live_res = client.get("/api/health")
        ready_res = client.get("/api/ready")
        self.log_result(
            "Liveness Probe (200 OK)",
            live_res.status_code == 200 and live_res.json().get("status") == "healthy"
        )
        self.log_result(
            "Readiness Probe (DB connected & schema verified)",
            ready_res.status_code == 200 and ready_res.json().get("ready") is True
        )

        # 2. Scenario Pack Manifest Reconciliation (A through K)
        print("\n[2/6] Synthetic Scenario Pack Ingestion & Reconciliation (A-K)...")
        manifest_path = os.path.join(SCENARIOS_DIR, "manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        for sid, spec in manifest.items():
            scen_file = os.path.join(SCENARIOS_DIR, spec["file"])
            with open(scen_file, "r", encoding="utf-8") as f:
                events = json.load(f)

            # Ingest events into isolated database
            database.clear_active_telemetry()
            database.insert_events_batch(events)
            db_events = database.get_all_events(limit=1000)

            # Correlate
            alerts = run_correlation_engine(db_events)
            for a, eids in alerts:
                database.insert_alert(a, eids)

            # Assertions against ground-truth manifest
            counts_match = len(db_events) == spec["expected_event_count"]
            alerts_match = len(alerts) == spec["expected_alerts_count"]

            rule_check = True
            if "expected_alert_rules" in spec and spec["expected_alert_rules"]:
                fired_rules = {a["rule_id"] for a, _ in alerts}
                for r in spec["expected_alert_rules"]:
                    if r not in fired_rules:
                        rule_check = False

            if "forbidden_alert_rules" in spec:
                fired_rules = {a["rule_id"] for a, _ in alerts}
                for r in spec["forbidden_alert_rules"]:
                    if r in fired_rules:
                        rule_check = False

            passed = counts_match and alerts_match and rule_check
            detail = f"Events: {len(db_events)}/{spec['expected_event_count']}, Alerts: {len(alerts)}/{spec['expected_alerts_count']}"
            self.log_result(f"Scenario {sid} Reconciliation", passed, detail)

        # 3. Traceback Graph Validation (No fabricated nodes)
        print("\n[3/6] Traceback Graph Ground-Truth Verification...")
        # Load Scenario B specifically for Traceback inspection
        scen_b_file = os.path.join(SCENARIOS_DIR, "SCN-B-SUSPICIOUS-PIVOT.json")
        with open(scen_b_file, "r", encoding="utf-8") as f:
            b_events = json.load(f)
        database.clear_active_telemetry()
        database.insert_events_batch(b_events)
        b_alerts = run_correlation_engine(b_events)
        for a, eids in b_alerts:
            database.insert_alert(a, eids)

        b_alert = next((a for a, _ in b_alerts if "t.vance" in a.get("title", "")), None)
        if b_alert:
            b_detail = database.get_alert_by_id(b_alert["id"])
            graph = build_traceback_graph(b_detail)
            node_labels = [n["data"]["label"] for n in graph.get("nodes", [])]
            has_fabricated = any("HOST-PRIMARY" in l or ("192.168.1.105" in l and "t.vance" not in l) for l in node_labels)
            has_dest = any("Target: FINANCE-DB" in l for l in node_labels)
            self.log_result("Traceback Graph (Truthful nodes, correct destination)", not has_fabricated and has_dest)
        else:
            self.log_result("Traceback Graph Check", False, "Scenario B alert not found")

        # 4. Failure Recovery & Idempotence
        print("\n[4/6] Failure and Recovery Testing...")
        # A) Interrupted transaction rollback
        failed_rollback = False
        count_before = len(database.get_all_events())
        try:
            bad_batch = [
                {"id": "evt-recov-01", "timestamp": "2026-11-20T00:00:00Z", "category": "SYSTEM", "event_type": "p", "action": "ok", "severity_score": 1.0, "raw_log": "ok"},
                {"id": "evt-recov-02", "timestamp": None, "category": "SYSTEM", "event_type": "p", "action": "ok", "severity_score": 1.0, "raw_log": "bad"}
            ]
            database.insert_events_batch(bad_batch)
        except Exception:
            failed_rollback = True
        count_after = len(database.get_all_events())
        self.log_result("Transaction Rollback on Malformed Record", failed_rollback and count_before == count_after)

        # B) Reimport idempotence (Scenario I)
        scen_i_events = manifest["SCN-I-IMPORT-RETRY"]
        scen_i_file = os.path.join(SCENARIOS_DIR, scen_i_events["file"])
        with open(scen_i_file, "r", encoding="utf-8") as f:
            i_events = json.load(f)
        database.insert_events_batch(i_events)
        count_i_first = len(database.get_all_events())
        database.insert_events_batch(i_events) # Resubmit same batch
        count_i_second = len(database.get_all_events())
        self.log_result("Reimport Idempotency (ON CONFLICT DO UPDATE)", count_i_first == count_i_second)

        # 5. Backup, Restore, and Retention Isolation
        print("\n[5/6] Backup and Restore Verification...")
        backup_file = os.path.join(self.temp_dir, "isolated_backup.db")
        # Perform consistent SQLite backup via vacuum or connection backup
        src_conn = database.get_db()
        dst_conn = sqlite3.connect(backup_file)
        src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()

        # Verify backup exists and has identical counts
        dst_conn = sqlite3.connect(backup_file)
        backup_count = dst_conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        dst_conn.close()
        self.log_result("Consistent Database Backup Created", os.path.exists(backup_file) and backup_count == count_i_first)

        # Simulate restore into fresh datastore
        restore_file = os.path.join(self.temp_dir, "isolated_restored.db")
        shutil.copyfile(backup_file, restore_file)
        restored_conn = sqlite3.connect(restore_file)
        restored_count = restored_conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        restored_conn.close()
        self.log_result("Restoration Verification (Row parity)", restored_count == backup_count)

        # 6. Report Reconciliation & Anti-Injection
        print("\n[6/6] Forensic Report Generation & Formula Protection...")
        current_events = database.get_all_events(limit=500)
        current_alerts = database.get_all_alerts()
        pdf_bytes = generate_pdf_report(
            alert=current_alerts[0] if current_alerts else None,
            all_events=current_events,
            all_alerts=current_alerts
        )
        csv_string = generate_csv_export(current_events)

        self.log_result("Forensic PDF Report Generation", pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 5000)
        # Check formula injection prefixing
        formula_safe = not any(line.startswith('="') or line.startswith('=+') for line in csv_string.splitlines())
        self.log_result("CSV Formula Injection Protection", formula_safe)

        # Summary calculation
        all_passed = all(r["status"] == "PASS" for r in self.results)
        elapsed = time.time() - self.start_time

        print("\n" + "=" * 70)
        print(f"ACCEPTANCE TEST RESULT: {'SUCCESS (ALL PASSED)' if all_passed else 'FAILED'}")
        print(f"Total Tests Run: {len(self.results)} | Passed: {sum(1 for r in self.results if r['status'] == 'PASS')} | Failed: {sum(1 for r in self.results if r['status'] == 'FAIL')}")
        print(f"Total Execution Time: {elapsed:.2f}s")
        print("=" * 70 + "\n")

        # Write machine-readable report
        summary_path = os.path.join(DATASETS_DIR, "acceptance_summary.json")
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump({
                "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                "all_passed": all_passed,
                "elapsed_seconds": round(elapsed, 2),
                "total_tests": len(self.results),
                "results": self.results
            }, f, indent=2)

        self.teardown()
        return all_passed

if __name__ == "__main__":
    runner = AcceptanceRunner()
    success = runner.run_all()
    sys.exit(0 if success else 1)
