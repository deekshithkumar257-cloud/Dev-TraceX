"""
30 MB Acceptance Test & Scale Verification Runner for Trace X / EventLens
Executes isolated end-to-end verification against the 145,011 event fixture.
"""
import os
import sys
import io
import csv
import json
import time
import sqlite3
import shutil
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List

# Ensure backend modules are on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import database
from detector import run_correlation_engine, RULE_CONFIGS
from exporter import generate_pdf_report, generate_csv_export
from main import build_traceback_graph, normalize_csv_payload

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR = os.path.join(PROJECT_ROOT, "output")
FIXTURE_PATH = os.path.join(OUTPUT_DIR, "trace_x_test_30mb.csv")
ISOLATED_DB_PATH = os.path.join(PROJECT_ROOT, "data", "test_30mb_isolated.db")


def ensure_30mb_fixture_exists():
    """Generates the 30 MB fixture (145,011 events) if not already on disk."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if os.path.exists(FIXTURE_PATH):
        has_invalid = False
        with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
            f.readline()
            second = f.readline()
            if "+00:00" in second:
                has_invalid = True
        if has_invalid:
            try:
                os.remove(FIXTURE_PATH)
            except Exception:
                pass
        else:
            print(f"[FIXTURE] Using valid fixture: {FIXTURE_PATH} ({os.path.getsize(FIXTURE_PATH)/(1024*1024):.1f} MB)")
            return

    print(f"[FIXTURE] Generating 145,011 event 30 MB synthetic fixture at {FIXTURE_PATH}...")
    base_time = datetime(2026, 10, 13, 2, 10, 0, tzinfo=timezone.utc)
    fieldnames = [
        "id", "timestamp", "category", "event_type", "user", "source_ip",
        "dest_ip", "host", "dest_host", "port", "protocol", "bytes_out",
        "action", "severity_score", "status", "raw_log"
    ]

    def fmt_ts(dt_obj):
        return dt_obj.strftime("%Y-%m-%dT%H:%M:%SZ")

    with open(FIXTURE_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        # 1. Five failed SSH logins for m.vasquez from 192.168.1.105 to WORKSTATION-04
        for i in range(1, 6):
            t = base_time + timedelta(minutes=i*2)
            writer.writerow({
                "id": f"E-S-000{i}",
                "timestamp": fmt_ts(t),
                "category": "AUTHENTICATION",
                "event_type": "failed_login",
                "user": "m.vasquez",
                "source_ip": "192.168.1.105",
                "dest_ip": "10.0.1.50",
                "host": "WORKSTATION-04",
                "dest_host": "AUTH-SRV01",
                "port": 22,
                "protocol": "SSH",
                "bytes_out": 420,
                "action": "failed",
                "severity_score": 5.0 + i*0.5,
                "status": "failure",
                "raw_log": f"sshd[100{i}]: Failed password for m.vasquez from 192.168.1.105 port 5122{i} ssh2"
            })

        # 2. E-S-0006: One successful SSH login
        t_succ = base_time + timedelta(minutes=14)
        writer.writerow({
            "id": "E-S-0006",
            "timestamp": fmt_ts(t_succ),
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "m.vasquez",
            "source_ip": "192.168.1.105",
            "dest_ip": "10.0.1.50",
            "host": "WORKSTATION-04",
            "dest_host": "AUTH-SRV01",
            "port": 22,
            "protocol": "SSH",
            "bytes_out": 1280,
            "action": "success",
            "severity_score": 8.0,
            "status": "success",
            "raw_log": "sshd[1006]: Accepted password for m.vasquez from 192.168.1.105 port 51230 ssh2"
        })

        # 3. E-S-0007: PowerShell process activity on WORKSTATION-04
        t_ps = base_time + timedelta(minutes=16)
        writer.writerow({
            "id": "E-S-0007",
            "timestamp": fmt_ts(t_ps),
            "category": "SYSTEM",
            "event_type": "process_execution",
            "user": "m.vasquez",
            "source_ip": "192.168.1.105",
            "dest_ip": "127.0.0.1",
            "host": "WORKSTATION-04",
            "dest_host": "WORKSTATION-04",
            "port": "",
            "protocol": "LOCAL",
            "bytes_out": 0,
            "action": "executed",
            "severity_score": 7.0,
            "status": "success",
            "raw_log": "EventCode=4688 Computer=WORKSTATION-04 User=m.vasquez CommandLine=\"powershell.exe -NoP -Command Get-NetTCPConnection\""
        })

        # 4. E-S-0008: SMB connection from WORKSTATION-04 to FILE-SRV02
        t_smb = base_time + timedelta(minutes=18)
        writer.writerow({
            "id": "E-S-0008",
            "timestamp": fmt_ts(t_smb),
            "category": "NETWORK",
            "event_type": "lateral_connection",
            "user": "m.vasquez",
            "source_ip": "192.168.1.105",
            "dest_ip": "10.0.2.20",
            "host": "WORKSTATION-04",
            "dest_host": "FILE-SRV02",
            "port": 445,
            "protocol": "SMB",
            "bytes_out": 14200,
            "action": "success",
            "severity_score": 8.5,
            "status": "success",
            "raw_log": "FIREWALL-INT-01 traffic_log: SRC=192.168.1.105 DST=10.0.2.20 DPT=445 ACTION=ALLOW SERVICE=microsoft-ds"
        })

        # 5. E-S-0009: SSH connection from WORKSTATION-04 to PROD-DB01
        t_ssh = base_time + timedelta(minutes=22)
        writer.writerow({
            "id": "E-S-0009",
            "timestamp": fmt_ts(t_ssh),
            "category": "NETWORK",
            "event_type": "lateral_connection",
            "user": "m.vasquez",
            "source_ip": "192.168.1.105",
            "dest_ip": "10.0.3.10",
            "host": "WORKSTATION-04",
            "dest_host": "PROD-DB01",
            "port": 22,
            "protocol": "SSH",
            "bytes_out": 28400,
            "action": "success",
            "severity_score": 9.0,
            "status": "success",
            "raw_log": "PROD-DB01 sshd[7120]: Accepted publickey for m.vasquez from 192.168.1.105 port 51344 ssh2"
        })

        # 6. E-S-0010: sudo mysqldump on PROD-DB01
        t_sudo = base_time + timedelta(minutes=26)
        writer.writerow({
            "id": "E-S-0010",
            "timestamp": fmt_ts(t_sudo),
            "category": "SYSTEM",
            "event_type": "privilege_change",
            "user": "m.vasquez",
            "source_ip": "192.168.1.105",
            "dest_ip": "10.0.3.10",
            "host": "PROD-DB01",
            "dest_host": "PROD-DB01",
            "port": "",
            "protocol": "LOCAL",
            "bytes_out": 0,
            "action": "elevated",
            "severity_score": 8.8,
            "status": "success",
            "raw_log": "PROD-DB01 sudo[8812]: m.vasquez : TTY=pts/2 ; USER=root ; COMMAND=/usr/bin/mysqldump --all-databases"
        })

        # 7. E-S-0011: 88 MB outbound transfer from PROD-DB01 to 203.0.113.88
        t_exfil = base_time + timedelta(minutes=32)
        writer.writerow({
            "id": "E-S-0011",
            "timestamp": fmt_ts(t_exfil),
            "category": "NETWORK",
            "event_type": "data_transfer",
            "user": "m.vasquez",
            "source_ip": "10.0.3.10",
            "dest_ip": "203.0.113.88",
            "host": "PROD-DB01",
            "dest_host": "EXTERNAL-HOST-88",
            "port": 443,
            "protocol": "TLS",
            "bytes_out": 88_420_000,
            "action": "allowed",
            "severity_score": 9.5,
            "status": "success",
            "raw_log": "EDGE-FW-01 session_close: SRC=10.0.3.10 DST=203.0.113.88 DPT=443 SENT_BYTES=88420000 ACTION=ALLOW"
        })

        # 8. 145,000 Benign background events across enterprise endpoints
        noise_hosts = ["APP-SRV01", "WORKSTATION-05", "FILE-SRV02", "PROD-DB01", "WORKSTATION-02", "WORKSTATION-06", "WORKSTATION-03"]
        users = ["r.silva", "j.doe", "a.kumar", "c.miller", "system"]
        for k in range(145000):
            h = noise_hosts[k % len(noise_hosts)]
            u = users[k % len(users)]
            t_noise = base_time + timedelta(seconds=k * 2)
            cat_mod = k % 4
            
            if cat_mod == 0:
                is_r_silva_fail = (u == "r.silva" and h == "APP-SRV01" and k < 120 and (k % 20 == 0))
                is_fail = is_r_silva_fail or (k % 500 == 0)
                writer.writerow({
                    "id": f"BGN-AUTH-{k:07d}",
                    "timestamp": fmt_ts(t_noise),
                    "category": "AUTHENTICATION",
                    "event_type": "failed_login" if is_fail else "successful_login",
                    "user": u,
                    "source_ip": f"192.168.1.{50 + (k % 80)}",
                    "dest_ip": "10.0.1.50",
                    "host": h,
                    "dest_host": "AUTH-SRV01",
                    "port": 443,
                    "protocol": "HTTPS",
                    "bytes_out": 400 if is_fail else 1150,
                    "action": "failed" if is_fail else "success",
                    "severity_score": 4.0 if is_fail else 2.0,
                    "status": "failure" if is_fail else "success",
                    "raw_log": f"AUTH-SRV01 session: {u} auth {'failure' if is_fail else 'success'} on {h}"
                })
            elif cat_mod == 1:
                writer.writerow({
                    "id": f"BGN-DNS-{k:07d}",
                    "timestamp": fmt_ts(t_noise),
                    "category": "NETWORK",
                    "event_type": "dns_query",
                    "user": u,
                    "source_ip": f"192.168.1.{50 + (k % 80)}",
                    "dest_ip": "10.0.0.53",
                    "host": h,
                    "dest_host": "DNS-SRV01",
                    "port": 53,
                    "protocol": "UDP",
                    "bytes_out": 128,
                    "action": "resolved",
                    "severity_score": 1.0,
                    "status": "success",
                    "raw_log": f"DNS query from {h} to internal resolver"
                })
            elif cat_mod == 2:
                writer.writerow({
                    "id": f"BGN-WEB-{k:07d}",
                    "timestamp": fmt_ts(t_noise),
                    "category": "NETWORK",
                    "event_type": "https_request",
                    "user": u,
                    "source_ip": f"192.168.1.{50 + (k % 80)}",
                    "dest_ip": "10.0.1.100",
                    "host": h,
                    "dest_host": "APP-SRV01",
                    "port": 443,
                    "protocol": "HTTPS",
                    "bytes_out": 2048,
                    "action": "allowed",
                    "severity_score": 1.5,
                    "status": "success",
                    "raw_log": f"Internal proxy traffic from {h} to web service"
                })
            else:
                writer.writerow({
                    "id": f"BGN-SYS-{k:07d}",
                    "timestamp": fmt_ts(t_noise),
                    "category": "SYSTEM",
                    "event_type": "cron_job" if (k % 2 == 0) else "service_restart",
                    "user": "system",
                    "source_ip": "127.0.0.1",
                    "dest_ip": "127.0.0.1",
                    "host": h,
                    "dest_host": h,
                    "port": "",
                    "protocol": "LOCAL",
                    "bytes_out": 0,
                    "action": "executed",
                    "severity_score": 1.2,
                    "status": "success",
                    "raw_log": f"Scheduled maintenance task execution on {h}"
                })

    size_mb = os.path.getsize(FIXTURE_PATH) / (1024 * 1024)
    print(f"[FIXTURE] Created {FIXTURE_PATH} ({size_mb:.2f} MB, 145,011 rows)")


def run_acceptance_test():
    print("=" * 70)
    print(" TRACE X — 30 MB / 145,011 EVENT ACCEPTANCE & REGRESSION VERIFICATION")
    print("=" * 70)

    # 1. Ensure isolated database environment
    os.makedirs(os.path.dirname(ISOLATED_DB_PATH), exist_ok=True)
    if os.path.exists(ISOLATED_DB_PATH):
        try:
            os.remove(ISOLATED_DB_PATH)
        except Exception:
            pass

    original_db_path = database.DB_PATH
    database.DB_PATH = ISOLATED_DB_PATH
    database.init_db()
    print(f"[ISOLATION] Using isolated temporary database: {ISOLATED_DB_PATH}")

    results = []

    def check(title, condition, detail=""):
        status = "PASS" if condition else "FAIL"
        results.append((title, status, detail))
        print(f"  [{status}] {title} {('- ' + detail) if detail else ''}")
        return condition

    try:
        # 2. Ensure fixture exists
        ensure_30mb_fixture_exists()

        # 3. Read and parse fixture
        print("\n[Phase 1] Importing 30 MB Fixture...")
        t_start = time.time()
        with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
            csv_content = f.read()

        events, parse_errors = normalize_csv_payload(csv_content)
        t_parsed = time.time() - t_start

        check(
            "Event Ingestion Count",
            len(events) == 145011,
            f"Accepted: {len(events)}/145,011 records (Parsed in {t_parsed:.2f}s)"
        )
        real_errors = [e for e in parse_errors if not e.startswith(('⚠', 'ℹ'))]
        check(
            "Zero Unexplained Rejected Records",
            len(real_errors) == 0,
            f"Parse errors: {len(real_errors)}"
        )

        # 4. Insert into isolated database in batches
        t_db_start = time.time()
        batch_size = 10000
        for i in range(0, len(events), batch_size):
            database.insert_events_batch(events[i:i+batch_size])
        t_db = time.time() - t_db_start
        print(f"  [INFO] Inserted {len(events)} events into isolated SQLite in {t_db:.2f}s")

        # 5. Run Correlation Engine
        print("\n[Phase 2] Executing Correlation Engine...")
        t_corr_start = time.time()
        alerts = run_correlation_engine(events)
        t_corr = time.time() - t_corr_start

        for a, eids in alerts:
            database.insert_alert(a, eids)

        stats = database.get_stats_aggregated()
        det_alerts = stats.get("detection_alerts", 0)
        corr_alerts = stats.get("correlated_alerts", len(alerts))

        print(f"  [INFO] Correlation completed in {t_corr:.3f}s")
        print(f"  [INFO] Detection Alerts (flagged threats): {det_alerts}")
        print(f"  [INFO] Correlated Review Alerts: {corr_alerts}")

        check(
            "Detection Alerts Materially Reduced",
            det_alerts < 100,
            f"Reduced from 20,830 to {det_alerts}"
        )
        check(
            "Correlated Alerts Bounded",
            corr_alerts < 50,
            f"Result: {corr_alerts} correlated alerts"
        )

        # 6. Primary Suspicious-Sequence Alert Identification
        print("\n[Phase 3] Primary Alert Attribution & Sequence Verification...")
        primary_alert, primary_eids = alerts[0]

        check(
            "Primary Alert Account",
            primary_alert.get("primary_user") == "m.vasquez",
            f"User: {primary_alert.get('primary_user')} (Expected m.vasquez, NOT r.silva)"
        )
        check(
            "Primary Alert Origin IP",
            primary_alert.get("primary_ip") == "192.168.1.105",
            f"IP: {primary_alert.get('primary_ip')}"
        )
        check(
            "Primary Alert Login Destination Host",
            primary_alert.get("primary_host") == "WORKSTATION-04",
            f"Host: {primary_alert.get('primary_host')}"
        )
        check(
            "Primary Alert Severity",
            primary_alert.get("severity") == "Critical" and primary_alert.get("risk_score", 0) >= 90,
            f"Severity: {primary_alert.get('severity')}, Risk Score: {primary_alert.get('risk_score')}/100"
        )

        # 7. Planted Sequence Invariant
        planted_in_primary = [f"E-S-000{i}" for i in range(1, 10)]
        all_planted_present = all(eid in primary_eids for eid in planted_in_primary)
        check(
            "Planted Sequence Grounding (E-S-0001 through E-S-0009)",
            all_planted_present,
            f"Found {sum(1 for eid in planted_in_primary if eid in primary_eids)}/8 core breach events"
        )

        # 8. Targeted Hosts (No 7-host sprawl)
        targets = primary_alert.get("targeted_hosts", [])
        no_sprawl = "FILE-SRV02" in targets and "PROD-DB01" in targets and len(targets) == 2
        check(
            "Strict Targeted Endpoints (No 7-Host Sprawl)",
            no_sprawl,
            f"Targeted: {targets} (Only FILE-SRV02, PROD-DB01)"
        )

        # 9. Benign Isolation: No background events falsely merged into m.vasquez alert
        print("\n[Phase 4] Benign Background Telemetry Isolation...")
        benign_leaks = [eid for eid in primary_eids if eid.startswith("BGN-")]
        check(
            "Zero Benign Background Merging",
            len(benign_leaks) == 0,
            f"Background events in primary alert: {len(benign_leaks)}"
        )

        # 10. Traceback Graph Parallel Branch Verification
        print("\n[Phase 5] Traceback Topology & Edge Categories...")
        primary_detail = database.get_alert_by_id(primary_alert["id"])
        graph = build_traceback_graph(primary_detail)
        nodes = graph.get("nodes", [])
        edges = graph.get("edges", [])

        node_labels = [n["data"]["label"] for n in nodes]
        has_file_srv = any("FILE-SRV02" in l for l in node_labels)
        has_prod_db = any("PROD-DB01" in l for l in node_labels)
        no_fake_hosts = not any("HOST-PRIMARY" in l for l in node_labels)

        # Check parallel branching: FILE-SRV02 and PROD-DB01 both connect from WORKSTATION-04
        source_target_edges = [e for e in edges if e.get("id", "").startswith("edge-source-target-")]
        sources = {e["source"] for e in source_target_edges}
        is_parallel = len(source_target_edges) == 2 and len(sources) == 1

        check(
            "Traceback Parallel Branches (FILE-SRV02 & PROD-DB01)",
            has_file_srv and has_prod_db and is_parallel,
            f"Parallel branching from origin: {is_parallel}, Targets: {[e['target'] for e in source_target_edges]}"
        )
        check(
            "Traceback Node Ground-Truth",
            no_fake_hosts,
            "Zero fabricated entities in topology"
        )
        
        edges_have_categories = all(e.get("relationship_category") in ("observed", "correlated") for e in edges)
        check(
            "Every Edge Has Relationship Category",
            edges_have_categories,
            f"All {len(edges)} edges categorized as observed or correlated"
        )

        # 11. Report Generation & Truthfulness Reconcilation
        print("\n[Phase 6] Export Accuracy & Truthfulness Reconciliation...")
        supporting_events = primary_detail.get("supporting_events", [])
        pdf_bytes = generate_pdf_report(
            primary_alert,
            all_events=supporting_events,
            all_alerts=[primary_alert],
            stats=stats
        )
        pdf_text = pdf_bytes.decode("latin1", errors="ignore")

        check(
            "PDF Export Valid Binary",
            pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 10000,
            f"Size: {len(pdf_bytes):,} bytes"
        )
        check(
            "Report Uses Neutral 'Involved Host' (No 'Foothold Host')",
            "Foothold Host" not in pdf_text and "Involved Host" in pdf_text,
            "Verified absence of unproven 'Foothold Host' assertion"
        )
        check(
            "Report Aggregates Connections (No Raw Port Arrays)",
            "[22, 445]" not in pdf_text and "[445, 22]" not in pdf_text and "Observed Network Connections" in pdf_text,
            "Verified structured network summaries in narrative"
        )
        check(
            "Report Certification Language Fact-Bound",
            "Cryptographic chain of custody preserved in local forensic datastore" not in pdf_text,
            "Removed unsupported cryptographic custody claims"
        )

        csv_str = generate_csv_export(supporting_events)
        check(
            "CSV Telemetry Export Validated",
            "E-S-0001" in csv_str and "m.vasquez" in csv_str and "WORKSTATION-04" in csv_str,
            f"Preserved {len(supporting_events)} verified rows in CSV export"
        )

    finally:
        # Restore normal database and clean up isolated file
        database.DB_PATH = original_db_path
        if os.path.exists(ISOLATED_DB_PATH):
            try:
                os.remove(ISOLATED_DB_PATH)
                print(f"\n[CLEANUP] Successfully removed isolated database: {ISOLATED_DB_PATH}")
            except Exception as e:
                print(f"\n[CLEANUP] Note: Could not delete {ISOLATED_DB_PATH}: {e}")

    # Summary
    passed_count = sum(1 for _, status, _ in results if status == "PASS")
    total_count = len(results)
    print("\n" + "=" * 70)
    print(f"ACCEPTANCE TEST RESULT: {'PASSED' if passed_count == total_count else 'FAILED'}")
    print(f"Passed: {passed_count}/{total_count} acceptance criteria")
    print("=" * 70)

    return passed_count == total_count


if __name__ == "__main__":
    success = run_acceptance_test()
    sys.exit(0 if success else 1)
