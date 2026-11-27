"""
Scenario Pack Generator and Manifest for Trace X Controlled Pilot
Generates deterministic synthetic fixtures A through K with ground-truth manifests.
Ground-truth answers are strictly separated from detector inputs.
"""
import os
import json
from datetime import datetime, timezone

SCENARIOS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenario_pack")
os.makedirs(SCENARIOS_DIR, exist_ok=True)

# Scenario A: Benign password retries (User mistypes password twice, succeeds, routine work)
def generate_scenario_a():
    events = [
        {
            "id": "scn-a-01",
            "timestamp": "2026-11-20T08:00:10Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "alice.smith",
            "source_ip": "10.0.1.25",
            "host": "WORKSTATION-A",
            "dest_host": "AUTH-SRV",
            "port": 443,
            "action": "failed",
            "severity_score": 4.0,
            "status": "failure",
            "raw_log": "sshd: Failed password for alice.smith from 10.0.1.25 [Typo attempt 1]"
        },
        {
            "id": "scn-a-02",
            "timestamp": "2026-11-20T08:00:30Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "alice.smith",
            "source_ip": "10.0.1.25",
            "host": "WORKSTATION-A",
            "dest_host": "AUTH-SRV",
            "port": 443,
            "action": "failed",
            "severity_score": 4.0,
            "status": "failure",
            "raw_log": "sshd: Failed password for alice.smith from 10.0.1.25 [Typo attempt 2]"
        },
        {
            "id": "scn-a-03",
            "timestamp": "2026-11-20T08:01:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "alice.smith",
            "source_ip": "10.0.1.25",
            "host": "WORKSTATION-A",
            "dest_host": "AUTH-SRV",
            "port": 443,
            "action": "success",
            "severity_score": 2.0,
            "status": "success",
            "raw_log": "sshd: Accepted password for alice.smith from 10.0.1.25"
        }
    ]
    manifest = {
        "scenario_id": "SCN-A-BENIGN-RETRIES",
        "purpose": "Verify sub-threshold password typos (2 failures) followed by legitimate login do not trigger false critical alerts.",
        "expected_event_count": 3,
        "expected_alerts_count": 0,
        "expected_alert_rules": [],
        "forbidden_alert_rules": ["RULE-SEC-001-CANONICAL-PIVOT", "RULE-SEC-002-BRUTE-FORCE"],
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario B: Suspicious authentication sequence (5 rapid failures -> success -> lateral movement)
def generate_scenario_b():
    events = [
        {
            "id": f"scn-b-0{i}",
            "timestamp": f"2026-11-20T09:10:{10*i:02d}Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "t.vance",
            "source_ip": "192.168.10.50",
            "host": "WS-REMOTE-01",
            "dest_host": "AUTH-SRV",
            "port": 443,
            "action": "failed",
            "severity_score": 6.0,
            "status": "failure",
            "raw_log": f"Failed password attempt {i} for t.vance from 192.168.10.50"
        } for i in range(1, 5)
    ]
    events.append({
        "id": "scn-b-05",
        "timestamp": "2026-11-20T09:12:00Z",
        "category": "AUTHENTICATION",
        "event_type": "successful_login",
        "user": "t.vance",
        "source_ip": "192.168.10.50",
        "host": "WS-REMOTE-01",
        "dest_host": "AUTH-SRV",
        "port": 443,
        "action": "success",
        "severity_score": 7.5,
        "status": "success",
        "raw_log": "Accepted credentials for t.vance from 192.168.10.50"
    })
    events.append({
        "id": "scn-b-06",
        "timestamp": "2026-11-20T09:15:00Z",
        "category": "NETWORK",
        "event_type": "lateral_connection",
        "user": "t.vance",
        "source_ip": "192.168.10.50",
        "dest_ip": "10.0.5.20",
        "host": "WS-REMOTE-01",
        "dest_host": "FINANCE-DB",
        "port": 445,
        "action": "success",
        "severity_score": 8.5,
        "status": "success",
        "raw_log": "SMB connection established from WS-REMOTE-01 to FINANCE-DB"
    })
    manifest = {
        "scenario_id": "SCN-B-SUSPICIOUS-PIVOT",
        "purpose": "Verify authentication brute force progressing to accepted session and internal traversal.",
        "expected_event_count": 6,
        "expected_alerts_count": 1,
        "expected_alert_rules": ["RULE-SEC-001-CANONICAL-PIVOT"],
        "expected_primary_user": "t.vance",
        "expected_primary_host": "WS-REMOTE-01",
        "expected_targeted_hosts": ["FINANCE-DB"],
        "known_malicious_intent": True
    }
    return events, manifest

# Scenario C: Shared source IP (different users sharing VPN gateway or proxy)
def generate_scenario_c():
    events = [
        {
            "id": "scn-c-01",
            "timestamp": "2026-11-20T10:00:00Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "dev_user_1",
            "source_ip": "198.51.100.99",
            "host": "VPN-GW-01",
            "dest_host": "AUTH-SRV",
            "action": "failed",
            "severity_score": 4.5,
            "status": "failure",
            "raw_log": "VPN auth fail dev_user_1"
        },
        {
            "id": "scn-c-02",
            "timestamp": "2026-11-20T10:01:00Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "dev_user_2",
            "source_ip": "198.51.100.99",
            "host": "VPN-GW-01",
            "dest_host": "AUTH-SRV",
            "action": "failed",
            "severity_score": 4.5,
            "status": "failure",
            "raw_log": "VPN auth fail dev_user_2"
        },
        {
            "id": "scn-c-03",
            "timestamp": "2026-11-20T10:02:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "dev_user_3",
            "source_ip": "198.51.100.99",
            "host": "VPN-GW-01",
            "dest_host": "AUTH-SRV",
            "action": "success",
            "severity_score": 2.0,
            "status": "success",
            "raw_log": "VPN auth accept dev_user_3"
        }
    ]
    manifest = {
        "scenario_id": "SCN-C-SHARED-IP",
        "purpose": "Verify shared IP does not falsely merge distinct accounts into a single brute-force compromise alert.",
        "expected_event_count": 3,
        "expected_alerts_count": 0,
        "forbidden_alert_rules": ["RULE-SEC-001-CANONICAL-PIVOT"],
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario D: Overlapping sessions on one host (terminal server / jump box)
def generate_scenario_d():
    events = [
        {
            "id": "scn-d-01",
            "timestamp": "2026-11-20T11:00:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "operator_a",
            "source_ip": "10.0.1.10",
            "host": "JUMPBOX-01",
            "dest_host": "JUMPBOX-01",
            "action": "success",
            "severity_score": 2.0,
            "status": "success",
            "raw_log": "Session open for operator_a on JUMPBOX-01"
        },
        {
            "id": "scn-d-02",
            "timestamp": "2026-11-20T11:05:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "operator_b",
            "source_ip": "10.0.1.20",
            "host": "JUMPBOX-01",
            "dest_host": "JUMPBOX-01",
            "action": "success",
            "severity_score": 2.0,
            "status": "success",
            "raw_log": "Session open for operator_b on JUMPBOX-01"
        },
        {
            "id": "scn-d-03",
            "timestamp": "2026-11-20T11:10:00Z",
            "category": "NETWORK",
            "event_type": "data_transfer",
            "user": "operator_b",
            "source_ip": "10.0.1.20",
            "dest_ip": "10.0.2.100",
            "host": "JUMPBOX-01",
            "dest_host": "BACKUP-STORAGE",
            "bytes_out": 2000,
            "action": "allowed",
            "severity_score": 2.5,
            "status": "success",
            "raw_log": "File transfer by operator_b"
        }
    ]
    manifest = {
        "scenario_id": "SCN-D-OVERLAPPING-SESSIONS",
        "purpose": "Verify jumpbox events retain per-user attribution without mixing operator_a and operator_b.",
        "expected_event_count": 3,
        "expected_alerts_count": 0,
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario E: Login followed by unrelated backup connection
def generate_scenario_e():
    events = [
        {
            "id": "scn-e-01",
            "timestamp": "2026-11-20T12:00:00Z",
            "category": "AUTHENTICATION",
            "event_type": "successful_login",
            "user": "john.doe",
            "source_ip": "10.0.1.15",
            "host": "WS-JOHN",
            "dest_host": "AUTH-SRV",
            "action": "success",
            "severity_score": 2.0,
            "status": "success",
            "raw_log": "Accepted login for john.doe"
        },
        {
            "id": "scn-e-02",
            "timestamp": "2026-11-20T12:02:00Z",
            "category": "NETWORK",
            "event_type": "scheduled_backup",
            "user": "svc_backup",
            "source_ip": "10.0.0.5",
            "dest_ip": "10.0.0.99",
            "host": "BACKUP-NODE",
            "dest_host": "STORAGE-SAN",
            "port": 22,
            "bytes_out": 500000,
            "action": "success",
            "severity_score": 2.0,
            "status": "success",
            "raw_log": "Automated SAN sync via svc_backup"
        }
    ]
    manifest = {
        "scenario_id": "SCN-E-LOGIN-AND-BACKUP",
        "purpose": "Verify scheduled backup initiated by svc_backup is never attributed to john.doe.",
        "expected_event_count": 2,
        "expected_alerts_count": 0,
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario F: Multi-destination remote connections branching
def generate_scenario_f():
    events = [
        {
            "id": f"scn-f-0{i}",
            "timestamp": f"2026-11-20T13:0{i}:00Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "svc_admin",
            "source_ip": "10.10.1.10",
            "host": "MGMT-STATION",
            "dest_host": "AUTH-SRV",
            "action": "failed",
            "severity_score": 5.0,
            "status": "failure",
            "raw_log": f"Failed auth {i} for svc_admin"
        } for i in range(1, 4)
    ]
    events.append({
        "id": "scn-f-04",
        "timestamp": "2026-11-20T13:04:00Z",
        "category": "AUTHENTICATION",
        "event_type": "successful_login",
        "user": "svc_admin",
        "source_ip": "10.10.1.10",
        "host": "MGMT-STATION",
        "dest_host": "AUTH-SRV",
        "action": "success",
        "severity_score": 7.0,
        "status": "success",
        "raw_log": "Accepted svc_admin on MGMT-STATION"
    })
    # Connections to two parallel destinations
    events.append({
        "id": "scn-f-05",
        "timestamp": "2026-11-20T13:06:00Z",
        "category": "NETWORK",
        "event_type": "lateral_connection",
        "user": "svc_admin",
        "source_ip": "10.10.1.10",
        "host": "MGMT-STATION",
        "dest_host": "DEST-NODE-ALPHA",
        "port": 22,
        "action": "success",
        "severity_score": 8.0,
        "status": "success",
        "raw_log": "SSH connection MGMT-STATION -> DEST-NODE-ALPHA"
    })
    events.append({
        "id": "scn-f-06",
        "timestamp": "2026-11-20T13:08:00Z",
        "category": "NETWORK",
        "event_type": "lateral_connection",
        "user": "svc_admin",
        "source_ip": "10.10.1.10",
        "host": "MGMT-STATION",
        "dest_host": "DEST-NODE-BETA",
        "port": 445,
        "action": "success",
        "severity_score": 8.0,
        "status": "success",
        "raw_log": "SMB connection MGMT-STATION -> DEST-NODE-BETA"
    })
    manifest = {
        "scenario_id": "SCN-F-PARALLEL-BRANCHES",
        "purpose": "Verify Traceback displays parallel destinations (ALPHA, BETA) as branches from MGMT-STATION.",
        "expected_event_count": 6,
        "expected_alerts_count": 1,
        "expected_alert_rules": ["RULE-SEC-001-CANONICAL-PIVOT"],
        "expected_targeted_hosts": ["DEST-NODE-ALPHA", "DEST-NODE-BETA"],
        "known_malicious_intent": True
    }
    return events, manifest

# Scenario G: Missing telemetry fields
def generate_scenario_g():
    events = [
        {
            "id": f"scn-g-0{i}",
            "timestamp": f"2026-11-20T14:1{i}:00Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "sparse_user",
            "source_ip": None,  # Missing source IP
            "host": None,       # Missing endpoint host
            "dest_host": None,
            "action": "failed",
            "severity_score": 4.5,
            "status": "failure",
            "raw_log": f"Sparse auth failure {i}"
        } for i in range(1, 4)
    ]
    manifest = {
        "scenario_id": "SCN-G-MISSING-TELEMETRY",
        "purpose": "Verify missing telemetry does not invent HOST-PRIMARY or fallback IPs in alerts or Traceback.",
        "expected_event_count": 3,
        "expected_alerts_count": 1,
        "expected_alert_rules": ["RULE-SEC-002-BRUTE-FORCE"],
        "expected_primary_host": None,
        "expected_primary_ip": None,
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario H: Clock and timezone offsets
def generate_scenario_h():
    events = [
        {
            "id": "scn-h-01",
            "timestamp": "2026-11-20T15:00:00+05:30",  # Explicit IST offset
            "category": "SYSTEM",
            "event_type": "process_execution",
            "user": "engineer",
            "host": "DEV-SRV",
            "action": "executed",
            "severity_score": 1.5,
            "raw_log": "Started build script (+05:30)"
        },
        {
            "id": "scn-h-02",
            "timestamp": "1763631000",  # Epoch seconds
            "category": "SYSTEM",
            "event_type": "process_execution",
            "user": "engineer",
            "host": "DEV-SRV",
            "action": "executed",
            "severity_score": 1.5,
            "raw_log": "Completed build (epoch)"
        }
    ]
    manifest = {
        "scenario_id": "SCN-H-TIMEZONE-OFFSETS",
        "purpose": "Verify mixed timezone offsets and epoch timestamps parse to valid UTC ISO 8601 strings.",
        "expected_event_count": 2,
        "expected_alerts_count": 0,
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario I: Import retry and reimport (Duplicate submission)
def generate_scenario_i():
    events = [
        {
            "id": f"scn-i-0{i}",
            "timestamp": f"2026-11-20T16:0{i}:00Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "retry_account",
            "source_ip": "10.0.8.8",
            "host": "WS-RETRY",
            "action": "failed",
            "severity_score": 5.0,
            "status": "failure",
            "raw_log": f"Retry test failure {i}"
        } for i in range(1, 4)
    ]
    manifest = {
        "scenario_id": "SCN-I-IMPORT-RETRY",
        "purpose": "Verify repeated submissions with identical event IDs update in-place without duplicating rows or alerts.",
        "expected_event_count": 3,
        "expected_alerts_count": 1,
        "expected_alert_rules": ["RULE-SEC-002-BRUTE-FORCE"],
        "known_malicious_intent": False
    }
    return events, manifest

# Scenario J: Substantial background with small embedded incident
def generate_scenario_j():
    events = []
    # 50 benign background events
    for i in range(50):
        events.append({
            "id": f"scn-j-bg-{i:03d}",
            "timestamp": f"2026-11-20T17:{i//2:02d}:{30*(i%2):02d}Z",
            "category": "NETWORK" if i % 2 == 0 else "SYSTEM",
            "event_type": "routine_traffic" if i % 2 == 0 else "heartbeat",
            "user": f"svc_{i%5}",
            "source_ip": f"10.0.{i%10}.{i+1}",
            "host": f"SERVER-{i%8:02d}",
            "action": "success",
            "severity_score": 1.0,
            "status": "success",
            "raw_log": f"Routine background telemetry record {i}"
        })
    # 3 embedded brute force events
    for k in range(3):
        events.append({
            "id": f"scn-j-atk-{k}",
            "timestamp": f"2026-11-20T17:15:{10*k:02d}Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "embedded_target",
            "source_ip": "198.51.100.77",
            "host": "GATEWAY-01",
            "action": "failed",
            "severity_score": 5.5,
            "status": "failure",
            "raw_log": f"Embedded attack attempt {k}"
        })
    manifest = {
        "scenario_id": "SCN-J-BACKGROUND-NOISE",
        "purpose": "Verify correct detection of target sequence amidst 50 routine background events.",
        "expected_event_count": 53,
        "expected_alerts_count": 1,
        "expected_alert_rules": ["RULE-SEC-002-BRUTE-FORCE"],
        "expected_primary_user": "embedded_target",
        "known_malicious_intent": True
    }
    return events, manifest

# Scenario K: Unsafe input handling
def generate_scenario_k():
    events = [
        {
            "id": "scn-k-01",
            "timestamp": "2026-11-20T18:00:00Z",
            "category": "SYSTEM",
            "event_type": "process",
            "user": "<script>alert('xss')</script>",
            "source_ip": "10.0.0.1",
            "host": "WS-SAFE",
            "action": "executed",
            "severity_score": 3.0,
            "status": "success",
            "raw_log": "=cmd|' /C calc'!A0 <img src=x onerror=alert(1)>"
        },
        {
            "id": "scn-k-02",
            "timestamp": "2026-11-20T18:01:00Z",
            "category": "SYSTEM",
            "event_type": "process",
            "user": "@SUM(1+1)*cmd",
            "source_ip": "10.0.0.1",
            "host": "WS-SAFE",
            "action": "executed",
            "severity_score": 3.0,
            "status": "success",
            "raw_log": "Standard log with long string " + ("A" * 500)
        }
    ]
    manifest = {
        "scenario_id": "SCN-K-UNSAFE-INPUT",
        "purpose": "Verify HTML/CSV formula injection payloads are accepted as raw data without execution or script breakage.",
        "expected_event_count": 2,
        "expected_alerts_count": 0,
        "known_malicious_intent": False
    }
    return events, manifest

ALL_GENERATORS = [
    generate_scenario_a,
    generate_scenario_b,
    generate_scenario_c,
    generate_scenario_d,
    generate_scenario_e,
    generate_scenario_f,
    generate_scenario_g,
    generate_scenario_h,
    generate_scenario_i,
    generate_scenario_j,
    generate_scenario_k
]

def build_all_scenarios():
    master_manifest = {}
    for gen in ALL_GENERATORS:
        events, manifest = gen()
        sid = manifest["scenario_id"]
        # Save events JSON
        events_path = os.path.join(SCENARIOS_DIR, f"{sid}.json")
        with open(events_path, "w", encoding="utf-8") as f:
            json.dump(events, f, indent=2)
        # Record manifest
        manifest["file"] = f"{sid}.json"
        master_manifest[sid] = manifest

    manifest_path = os.path.join(SCENARIOS_DIR, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(master_manifest, f, indent=2)
    print(f"Scenario pack built successfully with {len(ALL_GENERATORS)} scenarios in: {SCENARIOS_DIR}")

if __name__ == "__main__":
    build_all_scenarios()
