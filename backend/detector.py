"""
TraceX / EventLens Modular Detection & Correlation Engine
Evidence-First, Defensive Cybersecurity Telemetry Correlation

Responsibilities:
1. Event classification & temporal parsing (strict, no silent current-time replacement)
2. Entity extraction & bounded-window grouping
3. Configurable threshold & sliding time-window correlation
4. Deterministic alert fingerprinting & deduplication
5. Transparent, explainable risk scoring with factor breakdowns
6. Epistemic modesty & hypotheses explanation
"""

import gc
import hashlib
import json
from bisect import bisect_left, bisect_right
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional, Tuple, Set, FrozenSet

from mitre import get_mitre_context
from mitre_stix import load_stix_model, map_detection_to_mitre, collect_available_data_components
from prioritizer import evaluate_alert_prioritization
from report_validator import (
    build_evidence_grounded_correlation_explanation,
    classify_source_ip_pattern,
    detect_synthetic_telemetry,
)
from rule_engine import (
    get_all_rules,
    evaluate_port_discovery_rule,
    evaluate_password_spray_rule,
    evaluate_sequence_execution_rule,
    evaluate_novelty_detection,
    evaluate_sigma_rules,
)

# Stores last run telemetry diagnostics (e.g., novelty baseline availability)
LAST_CORRELATION_DIAGNOSTICS: Dict[str, Any] = {}


# ─── Configuration Layer ───────────────────────────────────────────────────────

class RuleConfig:
    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        enabled: bool = True,
        threshold: int = 3,
        window_minutes: int = 15,
        secondary_window_minutes: int = 60,
        bytes_threshold: int = 20_000_000,
        severity: str = "Medium",
        base_risk: int = 60
    ):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.enabled = enabled
        self.threshold = threshold
        self.window_minutes = window_minutes
        self.secondary_window_minutes = secondary_window_minutes
        self.bytes_threshold = bytes_threshold
        self.severity = severity
        self.base_risk = base_risk


RULE_CONFIGS: Dict[str, RuleConfig] = {
    "RULE-SEC-001-CANONICAL-PIVOT": RuleConfig(
        rule_id="RULE-SEC-001-CANONICAL-PIVOT",
        name="Authentication Failure Cluster Followed by Successful Login & Internal Lateral Movement",
        description="Correlates multiple authentication rejections against an identity, subsequent successful session, and lateral network traversal.",
        threshold=3,
        window_minutes=30,
        secondary_window_minutes=60,
        severity="Critical",
        base_risk=90
    ),
    "RULE-SEC-002-BRUTE-FORCE": RuleConfig(
        rule_id="RULE-SEC-002-BRUTE-FORCE",
        name="Repeated Authentication Failures Within Window",
        description="Detects rapid successive authentication rejections for a user identity or origin IP.",
        threshold=3,
        window_minutes=15,
        severity="High",
        base_risk=72
    ),
    "RULE-SEC-003-DATA-EGRESS-BURST": RuleConfig(
        rule_id="RULE-SEC-003-DATA-EGRESS-BURST",
        name="Anomalous High-Volume Egress Burst",
        description="Identifies outbound data volume exceeding threshold from a single host within window.",
        threshold=1,
        window_minutes=30,
        bytes_threshold=20_000_000,  # 20 MB
        severity="High",
        base_risk=80
    ),
    "RULE-SEC-004-PRIVILEGE-ESCALATION": RuleConfig(
        rule_id="RULE-SEC-004-PRIVILEGE-ESCALATION",
        name="Elevated Privilege Execution / Sudo Invocation",
        description="Detects security context transition or administrative command invocation on an endpoint.",
        threshold=1,
        window_minutes=15,
        severity="Medium",
        base_risk=65
    ),
    "RULE-SEC-005-OFF-HOURS-ACCESS": RuleConfig(
        rule_id="RULE-SEC-005-OFF-HOURS-ACCESS",
        name="Anomalous Off-Hours Activity Cluster",
        description="Detects authentication or system activity outside standard operating hours (23:00 - 05:00 UTC).",
        threshold=2,
        window_minutes=60,
        severity="Medium",
        base_risk=60
    )
}


# ─── Strict Temporal Parsing ──────────────────────────────────────────────────

def utc_now_iso() -> str:
    """Return current UTC timestamp in strict ISO-8601 Z notation."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time_strict(ts: Optional[str]) -> Optional[datetime]:
    """
    Parses timestamp string to a timezone-aware UTC datetime.
    Returns None if timestamp is missing or unparsable.
    CRITICAL: Never silently replaces an invalid timestamp with current time.
    """
    if not ts:
        return None
    clean = ts.strip() if isinstance(ts, str) else str(ts).strip()
    if not clean:
        return None

    # Fast path for canonical normalized ISO UTC strings in Python 3.11 C parser
    if clean.endswith("Z"):
        iso_cand = clean[:-1] if (clean.endswith("+00:00Z") or clean.endswith("-00:00Z")) else clean
        try:
            dt = datetime.fromisoformat(iso_cand)
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    if clean.endswith("+00:00Z") or clean.endswith("-00:00Z"):
        clean = clean[:-1]
    elif clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt
    except Exception:
        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y/%m/%d %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%m/%d/%Y %H:%M:%S"
        ):
            try:
                dt = datetime.strptime(str(ts).strip(), fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _is_reliable_timestamp(event: Dict[str, Any]) -> bool:
    """Rejects missing, unparsed, or ambiguous timestamps from reliable time-window correlation."""
    meta = event.get("metadata")
    if isinstance(meta, dict):
        ts_status = meta.get("_timestamp_status")
        if ts_status in ("ambiguous", "unparsed", "missing"):
            return False
    return True


def _build_dt_map(events: List[Dict[str, Any]]) -> Dict[str, datetime]:
    """Single-pass cached timestamp parsing for all events with reliable timestamps."""
    dt_map: Dict[str, datetime] = {}
    bad_statuses = ("ambiguous", "unparsed", "missing")
    parse_fn = parse_time_strict
    last_ts = None
    last_dt = None
    for e in events:
        meta = e.get("metadata")
        if meta is not None and isinstance(meta, dict):
            if meta.get("_timestamp_status") in bad_statuses:
                continue
        ts_str = e.get("timestamp")
        if not ts_str:
            continue
        if ts_str == last_ts:
            dt = last_dt
        else:
            dt = parse_fn(ts_str)
            last_ts = ts_str
            last_dt = dt
        if dt is not None:
            dt_map[e["id"]] = dt
    return dt_map


# ─── Deterministic Alert Fingerprinting ───────────────────────────────────────

def generate_alert_fingerprint(
    rule_id: str,
    primary_entity: Optional[str],
    first_seen: str,
    supporting_ids: List[str]
) -> str:
    """
    Generates a deterministic alert ID based on rule, primary entity, and supporting event IDs.
    Ensures repeated uploads or re-runs update the existing alert rather than generating duplicates.
    """
    sorted_ids = sorted(supporting_ids)
    ids_hash = hashlib.sha256(",".join(sorted_ids).encode("utf-8")).hexdigest()[:8]
    entity_clean = (primary_entity or "SYSTEM").upper().replace(" ", "_")[:12]
    rule_short = rule_id.split("-")[-1][:8]
    return f"ALT-{rule_short}-{entity_clean}-{ids_hash}".upper()


# ─── Transparent Risk Assessment ──────────────────────────────────────────────

def calculate_transparent_risk(
    base_score: int,
    supporting_events: List[Dict[str, Any]],
    rule_id: str,
    has_lateral: bool = False,
    missing_entities: Optional[List[str]] = None,
    rule_severity: Optional[str] = None,
    primary_host: Optional[str] = None,
    targeted_hosts: Optional[List[str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """
    Calculates explainable severity, confidence, and priority assessment with contributing factors.
    Maintains legacy `score` (`risk_score`) alongside separated `severity_score`,
    `confidence_score`, `priority`, `priority_score`, and `priority_breakdown`.
    """
    sev = rule_severity or (RULE_CONFIGS[rule_id].severity if rule_id in RULE_CONFIGS else "Medium")
    reliability = 0.92 if "PIVOT" in rule_id else (0.85 if "BRUTE-FORCE" in rule_id else 0.80)
    prio = evaluate_alert_prioritization(
        rule_severity=sev,
        base_risk=base_score,
        supporting_events=supporting_events,
        rule_id=rule_id,
        has_lateral=has_lateral,
        missing_entities=missing_entities,
        primary_host=primary_host,
        targeted_hosts=targeted_hosts,
        rule_reliability=reliability,
    )
    return prio["risk_score"], prio["risk_assessment"]


# ─── Modular Detection Rule Evaluators ────────────────────────────────────────

def evaluate_brute_force_and_pivot(
    events: List[Dict[str, Any]],
    dt_map: Optional[Dict[str, datetime]] = None,
    preindexed: Optional[Tuple[Dict[Tuple[str, str], List[Tuple[datetime, Dict[str, Any]]]], Dict[str, List[Tuple[datetime, Dict[str, Any]]]], Dict[str, List[Tuple[datetime, Dict[str, Any]]]]]] = None,
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """
    Evaluates:
      A) Repeated failed logins within bounded time window (RULE-SEC-002)
      B) Successful login following failures & lateral movement within bounded window (RULE-SEC-001)
    """
    alerts = []
    rule_pivot = RULE_CONFIGS["RULE-SEC-001-CANONICAL-PIVOT"]
    rule_bf = RULE_CONFIGS["RULE-SEC-002-BRUTE-FORCE"]
    if dt_map is None:
        dt_map = _build_dt_map(events)

    if preindexed is not None:
        by_target, net_by_host, sys_by_host = preindexed
    else:
        # Pre-index events by category and host for O(N) performance
        by_target = {}
        net_by_host = {}
        sys_by_host = {}

        for e in events:
            dt = dt_map.get(e.get("id"))
            if dt is None:
                continue
            cat = e.get("category")
            if cat == "AUTHENTICATION":
                user = e.get("user") or e.get("source_ip") or "unknown"
                host = e.get("host") or e.get("dest_host") or ""
                by_target.setdefault((user, host), []).append((dt, e))
            elif cat == "NETWORK":
                h = e.get("host") or e.get("source_ip")
                if h:
                    net_by_host.setdefault(h, []).append((dt, e))
            elif cat in ("SYSTEM", "PROCESS"):
                h = e.get("host")
                if h:
                    sys_by_host.setdefault(h, []).append((dt, e))

    net_times_by_host: Dict[str, List[datetime]] = {}
    sys_times_by_host: Dict[str, List[datetime]] = {}

    for (target_user, target_host), auth_chain in by_target.items():
        if len(auth_chain) < rule_bf.threshold:
            continue
        auth_chain.sort(key=lambda x: x[0])
        failed_chain = []
        success_chain = []
        for dt, e in auth_chain:
            st = e.get("status")
            if st == "failure":
                failed_chain.append((dt, e))
            elif st == "success":
                success_chain.append((dt, e))
            else:
                act_l = (e.get("action") or "").lower()
                et_l = (e.get("event_type") or "").lower()
                if "fail" in act_l or "fail" in et_l:
                    failed_chain.append((dt, e))
                elif "succ" in act_l:
                    success_chain.append((dt, e))

        if len(failed_chain) < rule_bf.threshold:
            continue

        success_times = [x[0] for x in success_chain]

        # Sliding time-window evaluation for failures (15-30 minutes)
        window_delta = timedelta(minutes=rule_bf.window_minutes)
        clusters = []
        current_cluster = [failed_chain[0]]

        for item in failed_chain[1:]:
            if item[0] - current_cluster[0][0] <= window_delta:
                current_cluster.append(item)
            else:
                if len(current_cluster) >= rule_bf.threshold:
                    clusters.append(current_cluster)
                current_cluster = [item]
        if len(current_cluster) >= rule_bf.threshold:
            clusters.append(current_cluster)

        for cluster in clusters:
            fails = [item[1] for item in cluster]
            first_fail_time = cluster[0][0]
            last_fail_time = cluster[-1][0]

            user = fails[0].get("user")
            source_ip = fails[0].get("source_ip")
            # Preserve None when host is absent rather than inventing a placeholder host
            primary_host = fails[0].get("host") or (target_host if target_host else None)

            missing_entities = []
            if not source_ip:
                missing_entities.append("source IP")
            if not primary_host:
                missing_entities.append("primary host")

            # O(log N) lookup for subsequent successful login within secondary window (60 minutes)
            pivot_window = timedelta(minutes=rule_pivot.secondary_window_minutes)
            s_hi = last_fail_time + pivot_window
            lo_idx = bisect_left(success_times, first_fail_time)
            hi_idx = bisect_right(success_times, s_hi)
            success_logins = [
                success_chain[i][1]
                for i in range(lo_idx, hi_idx)
                if user is None or success_chain[i][1].get("user") == user
            ]

            # Check for lateral connections originating from the primary host
            lateral_events = []
            execution_events = []
            dest_hosts_set = set()

            if success_logins and rule_pivot.enabled and primary_host:
                succ_dt = dt_map.get(success_logins[0]["id"]) or first_fail_time
                window_end = s_hi

                # Check for execution on primary host between successful login and window end
                if primary_host in sys_by_host:
                    sys_items = sys_by_host[primary_host]
                    sys_ts = sys_times_by_host.get(primary_host)
                    if sys_ts is None:
                        sys_items.sort(key=lambda x: x[0])
                        sys_ts = [x[0] for x in sys_items]
                        sys_times_by_host[primary_host] = sys_ts
                    for i in range(bisect_left(sys_ts, succ_dt), bisect_right(sys_ts, window_end)):
                        execution_events.append(sys_items[i][1])

                # Check for lateral movement originating from primary host
                if primary_host in net_by_host:
                    net_items = net_by_host[primary_host]
                    net_ts = net_times_by_host.get(primary_host)
                    if net_ts is None:
                        net_items.sort(key=lambda x: x[0])
                        net_ts = [x[0] for x in net_items]
                        net_times_by_host[primary_host] = net_ts
                    for i in range(bisect_left(net_ts, succ_dt), bisect_right(net_ts, window_end)):
                        e = net_items[i][1]
                        d_host = e.get("dest_host")
                        port = e.get("port")
                        proto = (e.get("protocol") or "").upper()
                        etype = (e.get("event_type") or "").lower()

                        is_lateral_port = port in (22, 445, 3389, 5985, 5986, 135, 139, 21) or proto in ("SSH", "SMB", "RDP", "WINRM")
                        is_lateral_type = "lateral" in etype or is_lateral_port
                        is_not_routine = port not in (53, 80, 443, 123) or is_lateral_type

                        if is_lateral_type and is_not_routine and d_host and d_host != primary_host:
                            lateral_events.append(e)
                            dest_hosts_set.add(d_host)

            dest_hosts = sorted(list(dest_hosts_set))

            if success_logins and lateral_events and rule_pivot.enabled:
                # Correlated incident: Failed logins -> Success -> Lateral Movement (+ Endpoint Execution)
                all_evs = {e["id"]: e for e in fails + success_logins + execution_events + lateral_events}
                sorted_evs = sorted(all_evs.values(), key=lambda x: dt_map.get(x["id"]) or datetime.min.replace(tzinfo=timezone.utc))
                supporting_ids = [e["id"] for e in sorted_evs]

                alert_id = generate_alert_fingerprint(
                    rule_pivot.rule_id, user or source_ip, sorted_evs[0]["timestamp"], supporting_ids
                )

                final_score, risk_data = calculate_transparent_risk(
                    rule_pivot.base_risk, sorted_evs, rule_pivot.rule_id,
                    has_lateral=True, missing_entities=missing_entities
                )

                user_label = user or "unspecified user"
                host_label = primary_host or "unspecified host"
                ip_label = source_ip or "unrecorded IP"
                targets_str = ", ".join(dest_hosts) if dest_hosts else "adjacent systems"

                # Build MITRE tactics with evidence grounding (T1548.003 for sudo, never T1068 without exploit evidence)
                mitre_list = [
                    get_mitre_context("T1110"),  # Brute force (supported by failed logins)
                    get_mitre_context("T1078"),  # Valid accounts (supported by subsequent login)
                    get_mitre_context("T1021")   # Remote services (SSH/SMB)
                ]
                if any(
                    "sudo" in (e.get("action") or "").lower() or "privilege" in (e.get("event_type") or "").lower()
                    for e in execution_events
                ):
                    mitre_list.append(get_mitre_context("T1548.003"))
                if any((e.get("bytes_out") or 0) >= 10_000_000 for e in sorted_evs):
                    mitre_list.append(get_mitre_context("T1048"))

                alert = {
                    "id": alert_id,
                    "title": f"Authentication Breach & Internal Lateral Movement ({user_label})",
                    "severity": "Critical",
                    "risk_score": final_score,
                    "rule_id": rule_pivot.rule_id,
                    "first_seen": sorted_evs[0]["timestamp"],
                    "last_seen": sorted_evs[-1]["timestamp"],
                    "primary_user": user,
                    "primary_ip": source_ip,
                    "primary_host": primary_host,
                    "targeted_hosts": dest_hosts,
                    "what_happened": (
                        f"Targeted authentication activity was observed against identity '{user_label}'. "
                        f"From source address {ip_label} on {host_label}, {len(fails)} failed attempts were logged. "
                        f"Within the correlation window, a successful authentication occurred, followed by "
                        f"internal network connections targeting {targets_str}."
                    ),
                    "why_correlated": (
                        f"Correlated based on temporal proximity (events occurred within {rule_pivot.secondary_window_minutes} minutes), "
                        f"shared identity '{user_label}', observed endpoint {host_label}, and progression from authentication failure "
                        f"to successful session, endpoint execution, and internal service access to {targets_str}."
                    ),
                    "what_remains_uncertain": (
                        "HYPOTHESIS VALIDATION REQUIRED: 1) Could represent an authorized engineer who mistyped their password "
                        "before legitimate administration; 2) May be an automated credential rotation or service synchronization task; "
                        "3) Process provenance cannot be definitively confirmed without endpoint EDR process tree logs."
                    ),
                    "recommended_actions": [
                        f"Contact account holder ({user_label}) via out-of-band communication to verify active presence.",
                        "Inspect directory service logs for concurrent logins or unusual token issuance.",
                        f"Review activity on target system(s): {targets_str}.",
                        "Verify network flow between source and target hosts during the specified window."
                    ],
                    "mitre_tactics": mitre_list,
                    "status": "New",
                    "created_at": utc_now_iso(),
                    "supporting_event_ids": supporting_ids,
                    "metadata": {"risk_assessment": risk_data}
                }
                alerts.append((alert, supporting_ids))

            elif rule_bf.enabled:
                # Standalone repeated failed logins (fails preserves chronological order from auth_chain)
                sorted_evs = fails
                supporting_ids = [e["id"] for e in sorted_evs]

                alert_id = generate_alert_fingerprint(
                    rule_bf.rule_id, user or source_ip, sorted_evs[0]["timestamp"], supporting_ids
                )

                final_score, risk_data = calculate_transparent_risk(
                    rule_bf.base_risk, sorted_evs, rule_bf.rule_id,
                    has_lateral=False, missing_entities=missing_entities
                )

                user_label = user or "unspecified user"
                unique_ips = sorted({str(e.get("source_ip")) for e in sorted_evs if e.get("source_ip")})
                ip_cnt = len(unique_ips)
                ip_label = unique_ips[0] if ip_cnt else "unrecorded IP"
                if ip_cnt <= 1:
                    bf_expl = (
                        f"Authentication-only correlation under rule {rule_bf.rule_id}: matched {len(sorted_evs)} AUTHENTICATION "
                        f"event(s) for account '{user_label}' on host '{primary_host or 'unrecorded host'}' from {ip_label}. "
                        f"No NETWORK flow or SYSTEM/PROCESS events are present."
                    )
                    bf_uncertain = (
                        f"All {len(sorted_evs)} attempts originated from {ip_label}. "
                        "May reflect expired cached credentials on one device or targeted retry attempts."
                    )
                else:
                    bf_expl = (
                        f"Authentication-only correlation under rule {rule_bf.rule_id}: matched {len(sorted_evs)} AUTHENTICATION "
                        f"event(s) for account '{user_label}' on host '{primary_host or 'unrecorded host'}' across {ip_cnt} distinct "
                        f"source IP(s). Pattern: Distributed/Multi-source ({ip_cnt}/{len(sorted_evs)} unique IPs). "
                        f"No NETWORK flow or SYSTEM/PROCESS events are present."
                    )
                    bf_uncertain = (
                        f"Attempts originated from {ip_cnt} distinct source IPs ({', '.join(unique_ips[:5])}). "
                        "A single-device cached credential does NOT explain multiple distinct source IPs unless dynamic DHCP/NAT rotation occurred; "
                        "corroborate with DHCP/IPAM leases, NAT/VPN logs, or synthetic fixture provenance."
                    )

                alert = {
                    "id": alert_id,
                    "title": f"Repeated Authentication Failures ({len(fails)} Attempts - {user_label})",
                    "severity": "High",
                    "risk_score": final_score,
                    "rule_id": rule_bf.rule_id,
                    "first_seen": sorted_evs[0]["timestamp"],
                    "last_seen": sorted_evs[-1]["timestamp"],
                    "primary_user": user,
                    "primary_ip": source_ip,
                    "primary_host": primary_host,
                    "targeted_hosts": [],
                    "what_happened": (
                        f"Account '{user_label}' registered {len(fails)} authentication failures "
                        f"within {rule_bf.window_minutes} minutes across {ip_cnt} source IP(s)."
                    ),
                    "why_correlated": bf_expl,
                    "what_remains_uncertain": bf_uncertain,
                    "recommended_actions": [
                        "Verify whether user recently reset their domain password.",
                        "Inspect source IP to check if it originates from an internal workstation or external VPN gateway."
                    ],
                    "mitre_tactics": [get_mitre_context("T1110")],
                    "status": "New",
                    "created_at": utc_now_iso(),
                    "supporting_event_ids": supporting_ids,
                    "metadata": {"risk_assessment": risk_data}
                }
                alerts.append((alert, supporting_ids))

    return alerts


def evaluate_unusual_egress(
    events: List[Dict[str, Any]],
    consumed_event_ids: Optional[Set[str]] = None,
    dt_map: Optional[Dict[str, datetime]] = None
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """
    Evaluates Rule 3: High-Volume Egress Burst (RULE-SEC-003).
    Strictly scopes by (source_entity, destination) so routine internal traffic from unrelated users
    (e.g. DNS queries or web proxy traffic) is never merged with external high-volume transfers.
    """
    alerts = []
    rule = RULE_CONFIGS["RULE-SEC-003-DATA-EGRESS-BURST"]
    if not rule.enabled:
        return alerts
    if dt_map is None:
        dt_map = _build_dt_map(events)

    consumed = consumed_event_ids or set()
    by_entity_dest: Dict[Tuple[str, str], List[Tuple[datetime, Dict[str, Any]]]] = {}
    for e in events:
        eid = e.get("id")
        if eid in consumed or e.get("category") != "NETWORK":
            continue
        b = e.get("bytes_out", 0) or 0
        etype = (e.get("event_type") or "").lower()
        # Only inspect substantial outbound data transfers or explicit exfil/transfer telemetry
        if b < 10_000 and "exfil" not in etype and "data_transfer" not in etype:
            continue
        dt = dt_map.get(eid)
        if dt is not None:
            src_entity = e.get("host") or e.get("source_ip") or "NETWORK-EGRESS"
            dest_entity = e.get("dest_ip") or e.get("dest_host") or "external"
            by_entity_dest.setdefault((src_entity, dest_entity), []).append((dt, e))

    window_delta = timedelta(minutes=rule.window_minutes)

    for (entity_key, dest_key), net_events in by_entity_dest.items():
        net_events.sort(key=lambda x: x[0])

        start_idx = 0
        current_bytes = 0
        current_window: List[Dict[str, Any]] = []

        for end_idx in range(len(net_events)):
            dt, ev = net_events[end_idx]
            b = ev.get("bytes_out", 0) or 0
            current_bytes += b
            current_window.append(ev)

            while start_idx < end_idx and dt - net_events[start_idx][0] > window_delta:
                ev_old = net_events[start_idx][1]
                b_old = ev_old.get("bytes_out", 0) or 0
                current_bytes -= b_old
                if current_window and current_window[0]["id"] == ev_old["id"]:
                    current_window.pop(0)
                start_idx += 1

            if current_bytes >= rule.bytes_threshold and current_window:
                window_events = list(current_window)
                supporting_ids = [e["id"] for e in window_events]
                first_ev = window_events[0]
                last_ev = window_events[-1]

                mb_total = round(current_bytes / (1024 * 1024), 1)
                dest_ips = sorted(list(set([e.get("dest_ip") for e in window_events if e.get("dest_ip")])))
                dest_str = ", ".join(dest_ips) if dest_ips else (dest_key if dest_key != "external" else "external destination")

                primary_host = first_ev.get("host")
                primary_ip = first_ev.get("source_ip")

                # Only attribute primary_user if all contributing events agree on one account
                observed_users = [e.get("user") for e in window_events if e.get("user")]
                unique_users = set(observed_users)
                if len(unique_users) == 1:
                    user = observed_users[0]
                else:
                    user = None

                missing_entities = []
                if not dest_ips:
                    missing_entities.append("destination IP")
                if not user:
                    missing_entities.append("initiating user (unattributed or multiple accounts)" if len(unique_users) > 1 else "initiating user")

                alert_id = generate_alert_fingerprint(
                    rule.rule_id, entity_key, first_ev["timestamp"], supporting_ids
                )

                final_score, risk_data = calculate_transparent_risk(
                    rule.base_risk, window_events, rule.rule_id,
                    has_lateral=False, missing_entities=missing_entities
                )

                alert = {
                    "id": alert_id,
                    "title": f"Anomalous High-Volume Egress Burst ({mb_total} MB Transferred)",
                    "severity": rule.severity,
                    "risk_score": final_score,
                    "rule_id": rule.rule_id,
                    "first_seen": first_ev["timestamp"],
                    "last_seen": last_ev["timestamp"],
                    "primary_user": user,
                    "primary_ip": primary_ip,
                    "primary_host": primary_host,
                    "targeted_hosts": dest_ips,
                    "what_happened": (
                        f"Detected an anomalous outbound network transfer totaling {mb_total} MB from "
                        f"{primary_host or primary_ip or 'host'} towards {dest_str} within {rule.window_minutes} minutes."
                    ),
                    "why_correlated": f"Traffic volume from entity '{entity_key}' to '{dest_key}' exceeded {rule.bytes_threshold // (1024*1024)} MB threshold within sliding window.",
                    "what_remains_uncertain": "May represent an authorized database backup sync, cloud storage upload, or large file transfer; outbound volume alone does not establish unauthorized exfiltration.",
                    "recommended_actions": [
                        f"Inspect destination address reputation for {dest_str}.",
                        f"Identify the originating process ID on {primary_host or primary_ip or 'host'}.",
                        "Verify whether user had scheduled an approved data transfer ticket."
                    ],
                    "mitre_tactics": [get_mitre_context("T1048")],
                    "status": "New",
                    "created_at": utc_now_iso(),
                    "supporting_event_ids": supporting_ids,
                    "metadata": {"risk_assessment": risk_data}
                }
                alerts.append((alert, supporting_ids))
                # Reset sliding window cleanly after emitting burst alert so future independent bursts are still caught
                current_bytes = 0
                current_window = []
                start_idx = end_idx + 1

    return alerts


def evaluate_privilege_escalation(
    events: List[Dict[str, Any]],
    consumed_event_ids: Optional[Set[str]] = None,
    dt_map: Optional[Dict[str, datetime]] = None
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """
    Evaluates Rule 4: Elevated Privilege Execution / Sudo (RULE-SEC-004).
    Uses structured event fields (event_type / action) rather than broad generic word matches.
    Maps sudo activity to T1548.003 (Sudo and Sudo Caching), never unsubstantiated exploitation.
    """
    alerts = []
    rule = RULE_CONFIGS["RULE-SEC-004-PRIVILEGE-ESCALATION"]
    if not rule.enabled:
        return alerts
    if dt_map is None:
        dt_map = _build_dt_map(events)

    consumed = consumed_event_ids or set()
    priv_events_by_entity: Dict[str, List[Dict[str, Any]]] = {}

    for e in events:
        eid = e.get("id")
        if eid in consumed or e.get("category") != "SYSTEM":
            continue
        etype = (e.get("event_type") or "").lower()
        action = (e.get("action") or "").lower()
        raw = (e.get("raw_log") or "").lower()

        is_priv = (
            "sudo" in etype or "privilege" in etype or "elevation" in etype or
            "sudo" in action or "privilege_change" in etype or
            ("sudo" in raw and ("command=" in raw or "user=root" in raw or "pam_unix(sudo" in raw or "sudo[" in raw or "sudo:" in raw))
        )
        if is_priv and dt_map.get(eid) is not None:
            entity = f"{e.get('user') or 'unknown'}@{e.get('host') or ''}"
            priv_events_by_entity.setdefault(entity, []).append(e)

    for entity_key, evs in priv_events_by_entity.items():
        supporting_ids = [e["id"] for e in evs]
        p0 = evs[0]
        user = p0.get("user")
        host = p0.get("host")

        missing_entities = []
        if not user:
            missing_entities.append("user account")
        if not host:
            missing_entities.append("host name")

        alert_id = generate_alert_fingerprint(
            rule.rule_id, user or host, p0["timestamp"], supporting_ids
        )

        final_score, risk_data = calculate_transparent_risk(
            rule.base_risk, evs, rule.rule_id,
            has_lateral=False, missing_entities=missing_entities
        )

        user_label = user or "unspecified user"
        host_label = host or "unspecified endpoint"

        alert = {
            "id": alert_id,
            "title": f"Elevated Privilege Execution / Sudo Invocation ({user_label})",
            "severity": rule.severity,
            "risk_score": final_score,
            "rule_id": rule.rule_id,
            "first_seen": evs[0]["timestamp"],
            "last_seen": evs[-1]["timestamp"],
            "primary_user": user,
            "primary_ip": p0.get("source_ip"),
            "primary_host": host,
            "targeted_hosts": [],
            "what_happened": f"User '{user_label}' invoked administrative privileges or elevated security context on {host_label}.",
            "why_correlated": "Operating system security logging recorded privilege elevation / sudo invocation requiring verification against change tickets.",
            "what_remains_uncertain": "May represent routine IT DevOps operations, authorized database backup, or scheduled maintenance. Sudo execution alone does not indicate software exploitation.",
            "recommended_actions": [
                "Cross-reference user against active maintenance windows or Change Management tickets.",
                f"Verify command arguments executed under elevated context on {host_label}."
            ],
            "mitre_tactics": [get_mitre_context("T1548.003")],
            "status": "New",
            "created_at": utc_now_iso(),
            "supporting_event_ids": supporting_ids,
            "metadata": {"risk_assessment": risk_data}
        }
        alerts.append((alert, supporting_ids))

    return alerts


def evaluate_off_hours_activity(
    events: List[Dict[str, Any]],
    consumed_event_ids: Optional[Set[str]] = None,
    dt_map: Optional[Dict[str, datetime]] = None
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """
    Evaluates Rule 5: Off-Hours Activity Cluster (RULE-SEC-005).
    Enforces bounded window_minutes (60 min) per user so events days apart are never grouped,
    emitting a single consolidated alert per user's highest-density off-hours window cluster.
    """
    alerts = []
    rule = RULE_CONFIGS["RULE-SEC-005-OFF-HOURS-ACCESS"]
    if not rule.enabled:
        return alerts
    if dt_map is None:
        dt_map = _build_dt_map(events)

    consumed = consumed_event_ids or set()
    by_user: Dict[str, List[Tuple[datetime, Dict[str, Any]]]] = {}
    for e in events:
        eid = e.get("id")
        if eid in consumed or e.get("category") not in ("AUTHENTICATION", "SYSTEM"):
            continue
        dt = dt_map.get(eid)
        if dt is not None and (dt.hour >= 23 or dt.hour < 5):
            user = e.get("user") or "unspecified"
            by_user.setdefault(user, []).append((dt, e))

    window_delta = timedelta(minutes=rule.window_minutes)

    for user, off_chain in by_user.items():
        if len(off_chain) < rule.threshold:
            continue
        off_chain.sort(key=lambda x: x[0])

        # Bounded sliding window clustering
        clusters: List[List[Tuple[datetime, Dict[str, Any]]]] = []
        curr = [off_chain[0]]
        for item in off_chain[1:]:
            if item[0] - curr[0][0] <= window_delta:
                curr.append(item)
            else:
                if len(curr) >= rule.threshold:
                    clusters.append(curr)
                curr = [item]
        if len(curr) >= rule.threshold:
            clusters.append(curr)

        if not clusters:
            continue

        # Emit one alert anchored on the primary contiguous 60-min cluster per user
        primary_cluster = max(clusters, key=len)
        for cluster in (primary_cluster,):
            evs = [item[1] for item in cluster[:10]]
            supporting_ids = [e["id"] for e in evs]
            u0 = evs[0]
            host = u0.get("host")

            missing_entities = []
            if not u0.get("source_ip"):
                missing_entities.append("source IP")
            if not host:
                missing_entities.append("endpoint host")

            alert_id = generate_alert_fingerprint(
                rule.rule_id, user, evs[0]["timestamp"], supporting_ids
            )

            final_score, risk_data = calculate_transparent_risk(
                rule.base_risk, evs, rule.rule_id,
                has_lateral=False, missing_entities=missing_entities
            )

            alert = {
                "id": alert_id,
                "title": f"Anomalous Off-Hours Activity Cluster ({user})",
                "severity": rule.severity,
                "risk_score": final_score,
                "rule_id": rule.rule_id,
                "first_seen": evs[0]["timestamp"],
                "last_seen": evs[-1]["timestamp"],
                "primary_user": None if user == "unspecified" else user,
                "primary_ip": u0.get("source_ip"),
                "primary_host": host,
                "targeted_hosts": [],
                "what_happened": (
                    f"Cluster of {len(evs)} events recorded between 23:00 and 05:00 UTC "
                    f"within {rule.window_minutes} minutes for identity '{user}' on endpoint {host or 'unrecorded'}."
                ),
                "why_correlated": f"Multiple authentication/system actions executed within {rule.window_minutes} minutes outside standard hours (UTC schedule) for account '{user}'.",
                "what_remains_uncertain": "NOTE: Timestamps evaluated in UTC. Employee could be working remotely in another timezone or responding to an emergency.",
                "recommended_actions": [
                    "Verify user's normal timezone and work schedule.",
                    "Check source IP for VPN gateway usage and geographic consistency."
                ],
                "mitre_tactics": [get_mitre_context("T1078")],
                "status": "New",
                "created_at": utc_now_iso(),
                "supporting_event_ids": supporting_ids,
                "metadata": {"risk_assessment": risk_data}
            }
            alerts.append((alert, supporting_ids))

    return alerts


def _enrich_alert_intelligence(
    alert: Dict[str, Any],
    supporting_events: List[Dict[str, Any]],
    risk_data: Dict[str, Any],
    stix_model: Optional[Dict[str, Any]] = None,
    mitre_cache: Optional[Dict[Tuple[str, Tuple[str, ...], FrozenSet[str]], List[Dict[str, Any]]]] = None,
    dc_sig_cache: Optional[Dict[Tuple[Any, ...], Set[str]]] = None,
) -> Dict[str, Any]:
    """Attaches separated Severity/Confidence/Priority fields and STIX evidence-grounded MITRE mappings."""
    alert["severity_score"] = risk_data.get("severity_score", alert["risk_score"])
    alert["confidence"] = risk_data.get("confidence", "Medium")
    alert["confidence_score"] = risk_data.get("confidence_score", 70)
    alert["priority"] = risk_data.get("priority", "P2")
    alert["priority_score"] = risk_data.get("priority_score", alert["risk_score"])
    alert["priority_breakdown"] = risk_data.get("priority_breakdown", {})

    raw_mitre_ids = tuple(m.get("id") for m in (alert.get("mitre_tactics") or []) if m.get("id"))
    dc_by_ext = (stix_model or {}).get("dc_by_ext")
    if raw_mitre_ids:
        supp_ids = [e["id"] for e in supporting_events[:30] if e.get("id")]
        rule_id = alert.get("rule_id", "RULE")
        # Fast O(1) DC signature classification without redundant per-event hashing on bulk brute-force clusters
        obs_dcs = frozenset(
            collect_available_data_components(
                supporting_events[:5] if len(supporting_events) > 5 else supporting_events,
                dc_by_ext=dc_by_ext,
                sig_cache=dc_sig_cache,
            ).keys()
        )
        cache_key = (rule_id, raw_mitre_ids, obs_dcs)
        if mitre_cache is not None and cache_key in mitre_cache and len(supporting_events) >= 2:
            grounded = [{**entry, "supporting_event_ids": supp_ids} for entry in mitre_cache[cache_key]]
        else:
            grounded = map_detection_to_mitre(
                technique_candidates=list(raw_mitre_ids),
                supporting_events=supporting_events,
                rule_id=rule_id,
                min_events_for_validation=min(2, max(1, len(supporting_events))),
                stix_model=stix_model,
            )
            if mitre_cache is not None and len(supporting_events) >= 2:
                mitre_cache[cache_key] = grounded
        alert["mitre_tactics"] = grounded
        alert["mitre_mappings"] = grounded
        alert["mitre_version"] = (stix_model or {}).get("version") or (grounded[0].get("mitre_version") if grounded else "20.1")
    else:
        alert["mitre_mappings"] = []
        alert["mitre_version"] = (stix_model or {}).get("version", "20.1")
    return alert


# ─── Main Correlation Engine Entry Point ─────────────────────────────────────

_STIX_MODEL_MEMO: Dict[str, Any] = {}


def run_correlation_engine(events: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any], List[str]]]:
    """
    Executes modular + declarative detection rules over normalized events in a single O(N) scan.
    Pre-parses timestamps and builds entity buckets in one pass, filtering unreliable timestamps.
    Enriches every alert with separated Severity/Confidence/Priority and STIX DET/AN/DC MITRE mappings.
    Returns deduplicated, evidence-linked alert records ranked by priority/risk score.
    """
    global LAST_CORRELATION_DIAGNOSTICS
    if not events:
        LAST_CORRELATION_DIAGNOSTICS = {"events": 0, "novelty": {"status": "no_events"}}
        return []

    # Load rule registry & active STIX model cleanly
    try:
        rules_list = get_all_rules()
        rules_by_id = {r["rule_id"]: r for r in rules_list}
    except Exception:
        rules_list = []
        rules_by_id = {}

    saved_enabled: Dict[str, bool] = {}
    for rid, rc in RULE_CONFIGS.items():
        saved_enabled[rid] = rc.enabled
        if rid in rules_by_id:
            rc.enabled = bool(rules_by_id[rid].get("enabled", True))

    try:
        stix_model = load_stix_model()
    except Exception:
        stix_model = None

    gc_was_enabled = gc.isenabled()
    bulk_gc_paused = gc_was_enabled and len(events) >= 10000
    if bulk_gc_paused:
        # Reference counting frees dead objects immediately; pausing cyclic GC avoids O(N) gen2 sweeps over 145k tuple allocations.
        gc.disable()

    try:
        bad_statuses = ("ambiguous", "unparsed", "missing")
        _fromiso = datetime.fromisoformat
        _utc = timezone.utc
        parse_fn = parse_time_strict

        dt_map: Dict[str, datetime] = {}
        by_target: Dict[Tuple[str, str], List[Tuple[datetime, Dict[str, Any]]]] = {}
        net_by_host: Dict[str, List[Tuple[datetime, Dict[str, Any]]]] = {}
        sys_by_host: Dict[str, List[Tuple[datetime, Dict[str, Any]]]] = {}

        auth_events: List[Dict[str, Any]] = []
        failed_auth_events: List[Dict[str, Any]] = []
        net_events: List[Dict[str, Any]] = []
        egress_events: List[Dict[str, Any]] = []
        priv_events: List[Dict[str, Any]] = []
        offhrs_events: List[Dict[str, Any]] = []
        exec_candidates: List[Dict[str, Any]] = []

        ports_by_net_origin: Dict[str, Set[Any]] = {}
        dests_by_net_origin: Dict[str, Set[str]] = {}
        ts_cache: Dict[str, Optional[datetime]] = {}
        ts_cache_get = ts_cache.get

        # Single O(N) pass: timestamp normalization check + category bucketing + pre-indexing
        for e in events:
            eid = e.get("id")
            if not eid:
                continue
            meta = e.get("metadata")
            if meta is not None and isinstance(meta, dict):
                if meta.get("_timestamp_status") in bad_statuses:
                    continue
            ts_str = e.get("timestamp")
            if not ts_str:
                continue

            dt = ts_cache_get(ts_str)
            if dt is None and ts_str not in ts_cache:
                if isinstance(ts_str, str):
                    try:
                        iso_s = ts_str[:-1] if ts_str.endswith("+00:00Z") else ts_str
                        dt = _fromiso(iso_s)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=_utc)
                        elif dt.utcoffset():
                            dt = dt.astimezone(_utc)
                    except ValueError:
                        dt = parse_fn(ts_str)
                else:
                    dt = parse_fn(ts_str)
                if len(ts_cache) < 100000:
                    ts_cache[ts_str] = dt
            if dt is None:
                continue

            dt_map[eid] = dt
            cat = e.get("category")
            if cat == "AUTHENTICATION":
                auth_events.append(e)
                usr = e.get("user") or e.get("source_ip") or "unknown"
                hst = e.get("host") or e.get("dest_host") or ""
                key = (usr, hst)
                lst = by_target.get(key)
                if lst is None:
                    by_target[key] = [(dt, e)]
                else:
                    lst.append((dt, e))
                if e.get("status") == "failure" or "fail" in (e.get("action") or "").lower() or "fail" in (e.get("event_type") or "").lower():
                    failed_auth_events.append(e)
                if dt.hour >= 23 or dt.hour < 5:
                    offhrs_events.append(e)
            elif cat == "NETWORK":
                net_events.append(e)
                h_n = e.get("host") or e.get("source_ip")
                if h_n:
                    nlst = net_by_host.get(h_n)
                    if nlst is None:
                        net_by_host[h_n] = [(dt, e)]
                    else:
                        nlst.append((dt, e))
                    p_val = e.get("port")
                    if p_val is not None:
                        ps = ports_by_net_origin.get(h_n)
                        if ps is None:
                            ports_by_net_origin[h_n] = {p_val}
                        else:
                            ps.add(p_val)
                    d_val = e.get("dest_host") or e.get("dest_ip")
                    if d_val:
                        ds = dests_by_net_origin.get(h_n)
                        if ds is None:
                            dests_by_net_origin[h_n] = {d_val}
                        else:
                            ds.add(d_val)
                b = e.get("bytes_out") or 0
                if b >= 10_000:
                    egress_events.append(e)
                else:
                    et_val = e.get("event_type") or ""
                    if "exfil" in et_val or "data_transfer" in et_val:
                        egress_events.append(e)
            elif cat in ("SYSTEM", "PROCESS"):
                h_s = e.get("host")
                if h_s:
                    slst = sys_by_host.get(h_s)
                    if slst is None:
                        sys_by_host[h_s] = [(dt, e)]
                    else:
                        slst.append((dt, e))
                raw_val = e.get("raw_log") or ""
                if "powershell" in raw_val or "PowerShell" in raw_val or "POWERSHELL" in raw_val:
                    exec_candidates.append(e)
                if cat == "SYSTEM":
                    if dt.hour >= 23 or dt.hour < 5:
                        offhrs_events.append(e)
                    etype_l = (e.get("event_type") or "").lower()
                    act_l = (e.get("action") or "").lower()
                    if (
                        "sudo" in etype_l or "privilege" in etype_l or "elevation" in etype_l
                        or "sudo" in act_l or "sudo" in raw_val.lower()
                    ):
                        priv_events.append(e)

        if not dt_map:
            LAST_CORRELATION_DIAGNOSTICS = {"events": len(events), "novelty": {"status": "no_valid_timestamps"}}
            return []

        generated_alerts: List[Tuple[Dict[str, Any], List[str]]] = []

        # 1. Core high-speed canonical evaluators
        pivot_and_bf = evaluate_brute_force_and_pivot(events, dt_map=dt_map, preindexed=(by_target, net_by_host, sys_by_host))
        generated_alerts.extend(pivot_and_bf)
        consumed_by_pivot: Set[str] = set()
        for al, ids in pivot_and_bf:
            if al.get("rule_id") == "RULE-SEC-001-CANONICAL-PIVOT":
                consumed_by_pivot.update(ids)

        if egress_events:
            generated_alerts.extend(evaluate_unusual_egress(egress_events, dt_map=dt_map))
        if priv_events:
            generated_alerts.extend(evaluate_privilege_escalation(priv_events, dt_map=dt_map))
        if offhrs_events:
            generated_alerts.extend(evaluate_off_hours_activity(offhrs_events, dt_map=dt_map))

        # Only map IDs needed for alert enrichment (avoids 145k dict map construction)
        needed_eids: Set[str] = set()
        for _, ids in generated_alerts:
            needed_eids.update(ids[:30])
        ev_lookup: Dict[str, Dict[str, Any]] = {}
        if needed_eids:
            for e in events:
                eid = e.get("id")
                if eid in needed_eids:
                    ev_lookup[eid] = e

        mitre_cache: Dict[Tuple[str, Tuple[str, ...], FrozenSet[str]], List[Dict[str, Any]]] = {}
        dc_sig_cache: Dict[Tuple[Any, ...], Set[str]] = {}
        for al, ids in generated_alerts:
            supp_evs = [ev_lookup[eid] for eid in ids[:30] if eid in ev_lookup]
            risk_data = (al.get("metadata") or {}).get("risk_assessment") or {}
            _enrich_alert_intelligence(
                al,
                supp_evs,
                risk_data,
                stix_model=stix_model,
                mitre_cache=mitre_cache,
                dc_sig_cache=dc_sig_cache,
            )

        # 2. Port discovery: run ONLY if at least one single origin touched >= 5 unique ports or >= 5 unique dests!
        if "RULE-DISC-001-PORT-SCAN" in rules_by_id and net_events:
            min_u = int(rules_by_id["RULE-DISC-001-PORT-SCAN"].get("min_unique", 5))
            has_port_candidate = any(len(v) >= min_u for v in ports_by_net_origin.values()) or any(
                len(v) >= min_u for v in dests_by_net_origin.values()
            )
            if has_port_candidate:
                generated_alerts.extend(
                    evaluate_port_discovery_rule(net_events, dt_map, rules_by_id["RULE-DISC-001-PORT-SCAN"], stix_model=stix_model)
                )

        if "RULE-CRED-002-PASSWORD-SPRAY" in rules_by_id and len(failed_auth_events) >= 5:
            generated_alerts.extend(
                evaluate_password_spray_rule(failed_auth_events, dt_map, rules_by_id["RULE-CRED-002-PASSWORD-SPRAY"], stix_model=stix_model)
            )
        if "RULE-EXEC-001-POWERSHELL-ENCODED" in rules_by_id and exec_candidates:
            generated_alerts.extend(
                evaluate_sequence_execution_rule(
                    exec_candidates + net_events,
                    dt_map,
                    rules_by_id["RULE-EXEC-001-POWERSHELL-ENCODED"],
                    stix_model=stix_model,
                    consumed_event_ids=consumed_by_pivot,
                )
            )

        novelty_diag: Dict[str, Any] = {"status": "not_configured"}
        if "RULE-NOV-001-FIRST-SEEN-ENTITY" in rules_by_id:
            nov_alerts, novelty_diag = evaluate_novelty_detection(
                auth_events, dt_map, rules_by_id["RULE-NOV-001-FIRST-SEEN-ENTITY"], stix_model=stix_model, _pre_filtered_auth=True
            )
            generated_alerts.extend(nov_alerts)

        sigma_rules = [r for r in rules_list if r.get("sigma_spec")]
        if sigma_rules:
            generated_alerts.extend(evaluate_sigma_rules(events, dt_map, sigma_rules, stix_model=stix_model))

        LAST_CORRELATION_DIAGNOSTICS = {
            "events": len(events),
            "valid_timestamps": len(dt_map),
            "mitre_version": (stix_model or {}).get("version", "20.1"),
            "novelty": novelty_diag,
        }

        # Deduplicate alerts by deterministic ID
        unique_alerts: Dict[str, Tuple[Dict[str, Any], List[str]]] = {}
        for alert, event_ids in generated_alerts:
            aid = alert["id"]
            if aid not in unique_alerts:
                unique_alerts[aid] = (alert, event_ids)
            else:
                existing_alert, existing_ids = unique_alerts[aid]
                merged_ids = sorted(list(set(existing_ids + event_ids)))
                existing_alert["supporting_event_ids"] = merged_ids
                unique_alerts[aid] = (existing_alert, merged_ids)

        return sorted(
            list(unique_alerts.values()),
            key=lambda x: (x[0].get("risk_score", 0), x[0].get("priority_score", 0), x[0].get("first_seen", "")),
            reverse=True,
        )
    finally:
        if bulk_gc_paused:
            gc.enable()
        for rid, orig in saved_enabled.items():
            RULE_CONFIGS[rid].enabled = orig
