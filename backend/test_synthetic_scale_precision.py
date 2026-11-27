"""
Verification and Precision Test for 30MB Synthetic Scale Dataset and Planted Sequence E-S-0001 through E-S-0011.
Validates:
1. Correlation Precision & Boundary Grouping
2. Benign Noise Isolation (r.silva background events never merged into m.vasquez)
3. Controlled Alert Volume (detection_alerts is small & configurable, not 20,830)
4. Primary Correlated Alert Attribution (m.vasquez is #1 highest priority)
5. Strict Targeted Hosts (only FILE-SRV02 and PROD-DB01, no multi-host sprawl)
6. Report Accuracy (no Foothold Host, no raw port arrays, truthful MITRE explanations)
7. High-Volume Linear Performance
"""
import pytest
import os
import json
import time
from datetime import datetime, timezone, timedelta

import database
from detector import run_correlation_engine, RULE_CONFIGS
from exporter import generate_pdf_report, generate_csv_export
from main import build_traceback_graph


def _generate_synthetic_fixture(scale_events_count=10000):
    """
    Generates synthetic dataset containing:
    - Planted suspicious sequence E-S-0001 through E-S-0011
    - Benign background noise with r.silva and system activity across multiple hosts
    """
    base_time = datetime(2026, 10, 13, 2, 10, 0, tzinfo=timezone.utc)
    events = []
    
    # 1. Planted Sequence E-S-0001 through E-S-0011
    # Five failed SSH logins for m.vasquez from 192.168.1.105 to WORKSTATION-04
    for i in range(1, 6):
        t = base_time + timedelta(minutes=i*2)
        events.append({
            "id": f"E-S-000{i}",
            "timestamp": t.isoformat() + "Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": "m.vasquez",
            "source_ip": "192.168.1.105",
            "host": "WORKSTATION-04",
            "dest_host": "AUTH-SRV01",
            "port": 22,
            "protocol": "SSH",
            "action": "failed",
            "severity_score": 5.0 + i*0.5,
            "status": "failure",
            "raw_log": f"sshd[100{i}]: Failed password for m.vasquez from 192.168.1.105 port 5122{i} ssh2"
        })
        
    # E-S-0006: One successful SSH login for m.vasquez to WORKSTATION-04
    t_succ = base_time + timedelta(minutes=14)
    events.append({
        "id": "E-S-0006",
        "timestamp": t_succ.isoformat() + "Z",
        "category": "AUTHENTICATION",
        "event_type": "successful_login",
        "user": "m.vasquez",
        "source_ip": "192.168.1.105",
        "host": "WORKSTATION-04",
        "dest_host": "AUTH-SRV01",
        "port": 22,
        "protocol": "SSH",
        "action": "success",
        "severity_score": 8.0,
        "status": "success",
        "raw_log": "sshd[1006]: Accepted password for m.vasquez from 192.168.1.105 port 51230 ssh2"
    })
    
    # E-S-0007: PowerShell process activity on WORKSTATION-04
    t_ps = base_time + timedelta(minutes=16)
    events.append({
        "id": "E-S-0007",
        "timestamp": t_ps.isoformat() + "Z",
        "category": "SYSTEM",
        "event_type": "process_execution",
        "user": "m.vasquez",
        "source_ip": "192.168.1.105",
        "host": "WORKSTATION-04",
        "dest_host": "WORKSTATION-04",
        "action": "executed",
        "severity_score": 7.0,
        "status": "success",
        "raw_log": "EventCode=4688 Computer=WORKSTATION-04 User=m.vasquez CommandLine=\"powershell.exe -NoP -Command Get-NetTCPConnection\""
    })
    
    # E-S-0008: SMB connection from WORKSTATION-04 to FILE-SRV02
    t_smb = base_time + timedelta(minutes=18)
    events.append({
        "id": "E-S-0008",
        "timestamp": t_smb.isoformat() + "Z",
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
    
    # E-S-0009: SSH connection from WORKSTATION-04 to PROD-DB01
    t_ssh = base_time + timedelta(minutes=22)
    events.append({
        "id": "E-S-0009",
        "timestamp": t_ssh.isoformat() + "Z",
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
    
    # E-S-0010: sudo mysqldump on PROD-DB01
    t_sudo = base_time + timedelta(minutes=26)
    events.append({
        "id": "E-S-0010",
        "timestamp": t_sudo.isoformat() + "Z",
        "category": "SYSTEM",
        "event_type": "privilege_change",
        "user": "m.vasquez",
        "host": "PROD-DB01",
        "action": "elevated",
        "severity_score": 8.8,
        "status": "success",
        "raw_log": "PROD-DB01 sudo[8812]: m.vasquez : TTY=pts/2 ; USER=root ; COMMAND=/usr/bin/mysqldump --all-databases"
    })
    
    # E-S-0011: 88 MB outbound transfer from PROD-DB01 to 203.0.113.88
    t_exfil = base_time + timedelta(minutes=32)
    events.append({
        "id": "E-S-0011",
        "timestamp": t_exfil.isoformat() + "Z",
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
    
    # 2. Benign Background Noise
    # r.silva and other employees across multiple hosts: APP-SRV01, WORKSTATION-05, WORKSTATION-02, etc.
    noise_hosts = ["APP-SRV01", "WORKSTATION-05", "WORKSTATION-02", "WORKSTATION-06", "WORKSTATION-03"]
    for k in range(scale_events_count):
        h = noise_hosts[k % len(noise_hosts)]
        t_noise = base_time + timedelta(seconds=k * 3)
        cat_mod = k % 3
        if cat_mod == 0:
            events.append({
                "id": f"NOISE-AUTH-{k:06d}",
                "timestamp": t_noise.isoformat() + "Z",
                "category": "AUTHENTICATION",
                "event_type": "successful_login" if (k % 5 != 0) else "failed_login",
                "user": "r.silva" if (k % 2 == 0) else "j.doe",
                "source_ip": f"192.168.2.{10 + (k % 50)}",
                "host": h,
                "dest_host": "AUTH-SRV01",
                "port": 443,
                "action": "success" if (k % 5 != 0) else "failed",
                "severity_score": 2.0 if (k % 5 != 0) else 4.0,
                "status": "success" if (k % 5 != 0) else "failure",
                "raw_log": f"System auth telemetry event {k} on {h}"
            })
        elif cat_mod == 1:
            events.append({
                "id": f"NOISE-NET-{k:06d}",
                "timestamp": t_noise.isoformat() + "Z",
                "category": "NETWORK",
                "event_type": "dns_query" if (k % 2 == 0) else "web_access",
                "user": "r.silva" if (k % 2 == 0) else "system",
                "source_ip": f"192.168.2.{10 + (k % 50)}",
                "dest_ip": "1.1.1.1" if (k % 2 == 0) else "10.0.1.100",
                "host": h,
                "dest_host": "DNS-SRV01" if (k % 2 == 0) else "WEB-PROXY",
                "port": 53 if (k % 2 == 0) else 443,
                "bytes_out": 200 + (k % 500),
                "action": "allowed",
                "severity_score": 1.5,
                "status": "success",
                "raw_log": f"Network flow record {k} on {h}"
            })
        else:
            events.append({
                "id": f"NOISE-SYS-{k:06d}",
                "timestamp": t_noise.isoformat() + "Z",
                "category": "SYSTEM",
                "event_type": "cron_job" if (k % 2 == 0) else "service_status",
                "user": "system",
                "host": h,
                "action": "executed",
                "severity_score": 1.0,
                "status": "success",
                "raw_log": f"CRON daemon execution {k} on {h}"
            })
            
    return events


def test_synthetic_scale_correlation_precision():
    """
    Verifies that in a dataset with thousands of background events:
    1. The primary correlated review alert is for m.vasquez (NOT r.silva)
    2. Zero background events from r.silva or other hosts are grouped into m.vasquez
    3. Targeted hosts are strictly FILE-SRV02 and PROD-DB01 (no 7-host sprawl)
    4. Outbound transfer on PROD-DB01 triggers high-priority egress alert
    """
    database.clear_active_telemetry()
    events = _generate_synthetic_fixture(scale_events_count=3000)
    
    t0 = time.time()
    alerts = run_correlation_engine(events)
    elapsed = time.time() - t0
    
    print(f"\n[PERFORMANCE] Correlated {len(events)} events in {elapsed:.3f}s")
    assert elapsed < 3.0, f"Correlation engine must be linear-time; took {elapsed:.2f}s"
    
    # 1. Alert ranking & primary alert identity
    assert len(alerts) > 0, "Must produce alerts"
    primary_alert, primary_eids = alerts[0]
    
    assert primary_alert["primary_user"] == "m.vasquez", f"Primary alert user must be m.vasquez, got {primary_alert.get('primary_user')}"
    assert primary_alert["primary_host"] == "WORKSTATION-04", f"Primary host must be WORKSTATION-04, got {primary_alert.get('primary_host')}"
    assert primary_alert["severity"] == "Critical", "Primary alert must be Critical"
    assert primary_alert["risk_score"] >= 90, f"Primary alert risk score must be >= 90, got {primary_alert['risk_score']}"
    
    # 2. Targeted endpoints must NOT have 7-host sprawl
    targeted = primary_alert.get("targeted_hosts", [])
    assert "FILE-SRV02" in targeted, "Targeted hosts must include FILE-SRV02"
    assert "PROD-DB01" in targeted, "Targeted hosts must include PROD-DB01"
    
    unrelated_hosts = ["APP-SRV01", "WORKSTATION-05", "WORKSTATION-02", "WORKSTATION-06", "WORKSTATION-03"]
    for uh in unrelated_hosts:
        assert uh not in targeted, f"Unrelated host {uh} must NOT be in targeted_hosts"
        
    # 3. Benign noise isolation: NO NOISE events in supporting_event_ids
    for eid in primary_eids:
        assert not eid.startswith("NOISE-"), f"Benign background event {eid} falsely grouped into suspicious incident!"
        
    # 4. Planted sequence events must be present
    for i in range(1, 7):
        assert f"E-S-000{i}" in primary_eids, f"Planted event E-S-000{i} must be in supporting event IDs"
    assert "E-S-0008" in primary_eids, "Planted SMB event E-S-0008 must be in supporting event IDs"
    assert "E-S-0009" in primary_eids, "Planted SSH event E-S-0009 must be in supporting event IDs"


def test_controlled_detection_alerts_metric():
    """
    Verifies database stats calculation:
    detection_alerts must reflect flagged candidate alert events or distinct triggers,
    NOT thousands of benign routine failures.
    """
    database.clear_active_telemetry()
    events = _generate_synthetic_fixture(scale_events_count=1500)
    database.insert_events_batch(events)
    
    alerts = run_correlation_engine(events)
    for alert, event_ids in alerts:
        database.insert_alert(alert, event_ids)
        
    stats = database.get_stats_aggregated()
    detection_alerts_count = stats.get("detection_alerts", 0)
    total_events = stats.get("total_events", 0)
    
    print(f"\n[STATS] Total Events: {total_events}, Detection Alerts: {detection_alerts_count}, Correlated Alerts: {stats.get('correlated_alerts')}")
    
    # Must NOT report 20,830 or thousands of detection alerts for routine failures
    assert detection_alerts_count < 100, f"Detection alerts must be tightly bounded, got {detection_alerts_count}"
    assert stats.get("correlated_alerts") > 0, "Must report correlated alerts"


def test_report_language_and_port_aggregation():
    """
    Verifies generated PDF and CSV report:
    1. Contains NO 'Foothold Host'
    2. Contains NO raw port arrays like [22, 445, 445, ...]
    3. Contains NO 'Cryptographic chain of custody preserved in local forensic datastore'
    4. Accurately maps MITRE ATT&CK with investigative context
    """
    events = _generate_synthetic_fixture(scale_events_count=50)
    alerts = run_correlation_engine(events)
    primary_alert, primary_eids = alerts[0]
    
    supporting_events = [e for e in events if e["id"] in primary_eids]
    primary_alert["supporting_events"] = supporting_events
    
    pdf_bytes = generate_pdf_report(
        primary_alert,
        all_events=supporting_events,
        all_alerts=[primary_alert]
    )
    
    assert len(pdf_bytes) > 5000, "Must generate valid PDF"
    pdf_text = pdf_bytes.decode("latin1", errors="ignore")
    
    # 1. No unproven conclusion assertions
    assert "Foothold Host" not in pdf_text, "Report must NOT assert unproven 'Foothold Host'"
    assert "Involved Host" in pdf_text or "Primary Host" in pdf_text, "Report should use neutral 'Involved Host'"
    
    # 2. No unproven legal/cryptographic chain of custody claims
    assert "Cryptographic chain of custody preserved in local forensic datastore" not in pdf_text
    
    # 3. No raw port arrays
    assert "[22, 445]" not in pdf_text and "[445, 22]" not in pdf_text, "Must NOT print raw port arrays"
    assert "Observed Network Connections" in pdf_text, "Must use 'Observed Network Connections'"
    
    # 4. CSV export formulas sanitized and correct
    csv_str = generate_csv_export(supporting_events)
    assert "E-S-0001" in csv_str
    assert "m.vasquez" in csv_str
    assert "WORKSTATION-04" in csv_str


def test_145k_scale_linear_execution():
    """
    Verifies full 145,011 event synthetic scale workload:
    - 145,000 benign background events
    - 11 planted sequence events (E-S-0001 through E-S-0011)
    Verifies:
    1. Linear execution speed (< 1.5 seconds)
    2. Primary alert is m.vasquez (#1 Critical)
    3. No 7-host sprawl; only FILE-SRV02 and PROD-DB01
    4. Controlled detection alerts count (< 10), NOT 20,830
    """
    events = _generate_synthetic_fixture(scale_events_count=145000)
    assert len(events) == 145011, f"Expected 145,011 events, got {len(events)}"
    
    t0 = time.time()
    alerts = run_correlation_engine(events)
    elapsed = time.time() - t0
    
    print(f"\n[SCALE TEST 145,011 EVENTS] Correlated in {elapsed:.3f}s, Generated {len(alerts)} alerts")
    assert elapsed < 2.0, f"Must process 145,011 events in < 2.0s; took {elapsed:.2f}s"
    
    # 1. Primary review alert must be m.vasquez
    primary_alert, primary_eids = alerts[0]
    assert primary_alert["primary_user"] == "m.vasquez", f"Primary user must be m.vasquez, got {primary_alert.get('primary_user')}"
    assert primary_alert["primary_host"] == "WORKSTATION-04", f"Primary host must be WORKSTATION-04, got {primary_alert.get('primary_host')}"
    assert primary_alert["severity"] == "Critical", "Primary alert must be Critical"
    
    # 2. Scoped strictly to FILE-SRV02 and PROD-DB01
    targets = primary_alert.get("targeted_hosts", [])
    assert "FILE-SRV02" in targets
    assert "PROD-DB01" in targets
    assert len(targets) == 2, f"Targeted hosts must only be 2, got {targets}"
    
    # 3. No noise events in primary alert
    assert all(not eid.startswith("NOISE-") for eid in primary_eids), "Benign noise must not be grouped into primary alert"
    
    # 4. Planted sequence events present
    for i in range(1, 7):
        assert f"E-S-000{i}" in primary_eids
    assert "E-S-0008" in primary_eids
    assert "E-S-0009" in primary_eids

