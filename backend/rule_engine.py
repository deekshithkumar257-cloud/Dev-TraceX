"""
TraceX Hybrid SOC Rule Engine.

Supports:
1. Declarative YAML/JSON detection rules stored cleanly in SQLite + `rules/default_rules.yaml`.
2. Supported subset of Sigma rules (selections, `|contains`, `|startswith`, `|endswith`, `|re`, `|all`,
   basic boolean conditions `selection`, `selection and not filter`, `timeframe`, `count() by ... > N`),
   with explicit validation errors for any unsupported Sigma construct (never silently ignored).
3. Evaluators for:
   - Unique-value threshold bursts (e.g., T1046 port/host scan, T1110.003 multi-user spray)
   - Ordered temporal sequences with optional and absent-event conditions
   - Historical baseline novelty / first-seen detection (strictly suppressed or explicitly marked
     `baseline_unavailable` when sufficient baseline history does not exist; never labeled malicious)
"""

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from database import get_db
from mitre_stix import map_detection_to_mitre
from prioritizer import evaluate_alert_prioritization


RULES_YAML_PATH = os.path.join(os.path.dirname(__file__), "rules", "default_rules.yaml")

SUPPORTED_SIGMA_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}
UNSUPPORTED_SIGMA_KEYWORDS = ("near", "avg(", "sum(", "min(", "max(", "|base64", "|windash", "|cidr", "|utf16")


class RuleValidationError(ValueError):
    """Raised when a rule definition or Sigma rule uses invalid or unsupported syntax."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_timeframe_minutes(tf: Any) -> int:
    if tf is None:
        return 15
    if isinstance(tf, (int, float)):
        return max(1, int(tf))
    s = str(tf).strip().lower()
    m = re.match(r"^(\d+)\s*(s|m|h|d)$", s)
    if not m:
        raise RuleValidationError(f"Unsupported timeframe '{tf}'. Expected '<int>(s|m|h|d)', e.g. '15m' or '1h'.")
    val = int(m.group(1))
    unit = m.group(2)
    if unit == "s":
        return max(1, (val + 59) // 60)
    if unit == "m":
        return max(1, val)
    if unit == "h":
        return max(1, val * 60)
    return max(1, val * 1440)


def validate_rule_definition(rule_dict: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates either a TraceX native rule dict or a supported Sigma-format rule dict.
    Raises RuleValidationError for missing required keys or unsupported Sigma features.
    """
    if not isinstance(rule_dict, dict):
        raise RuleValidationError("Rule definition must be a YAML/JSON object.")

    # Detect Sigma format (`detection` key present)
    if "detection" in rule_dict:
        return _convert_and_validate_sigma_rule(rule_dict)

    for req in ("rule_id", "name", "rule_type"):
        if not rule_dict.get(req):
            raise RuleValidationError(f"Rule missing required field '{req}'.")

    allowed_types = {"threshold", "unique_threshold", "sequence", "sliding_window", "novelty", "sigma_match"}
    rtype = str(rule_dict["rule_type"])
    if rtype not in allowed_types:
        raise RuleValidationError(f"Unsupported rule_type '{rtype}'. Supported: {sorted(allowed_types)}.")

    if rtype == "sequence" and rule_dict.get("sequence"):
        seq = rule_dict["sequence"]
        steps = seq.get("steps") or []
        if not isinstance(steps, list) or not steps:
            raise RuleValidationError("Sequence rule must specify non-empty 'sequence.steps'.")
        for idx, st in enumerate(steps):
            if not isinstance(st, dict) or not st.get("name"):
                raise RuleValidationError(f"Sequence step #{idx} missing 'name'.")

    norm = dict(rule_dict)
    norm.setdefault("enabled", True)
    norm.setdefault("severity", "Medium")
    norm.setdefault("base_risk", 60)
    norm.setdefault("confidence_reliability", 0.78)
    norm.setdefault("time_window_minutes", 15)
    norm.setdefault("mitre_techniques", [])
    norm.setdefault("required_fields", ["timestamp"])
    norm.setdefault("evidence_requirements", [])
    norm.setdefault("test_scenarios", [])
    return norm


def _convert_and_validate_sigma_rule(sigma: Dict[str, Any]) -> Dict[str, Any]:
    """
    Converts a supported Sigma YAML rule into a TraceX `sigma_match` / `unique_threshold` rule.
    Explicitly rejects unsupported Sigma operators rather than silently ignoring them.
    """
    title = str(sigma.get("title") or "").strip()
    if not title:
        raise RuleValidationError("Sigma rule missing required 'title'.")

    det = sigma.get("detection")
    if not isinstance(det, dict) or not det:
        raise RuleValidationError("Sigma rule missing required 'detection' mapping.")

    condition = det.get("condition")
    if not condition or not isinstance(condition, str):
        raise RuleValidationError("Sigma rule detection block missing string 'condition'.")

    cond_l = condition.lower().strip()
    for bad in UNSUPPORTED_SIGMA_KEYWORDS:
        if bad in cond_l:
            raise RuleValidationError(
                f"Unsupported Sigma condition construct '{bad}' in '{condition}'. "
                "Supported conditions: 'selection', 'selection and not filter', and 'selection | count(...) by <field> > N'."
            )

    # Reject correlation plugins or correlation block
    if "correlation" in sigma:
        raise RuleValidationError("Unsupported Sigma 'correlation' plugin block; use TraceX native 'sequence' rules instead.")

    # Validate all selection/filter field modifiers
    selections: Dict[str, Dict[str, Any]] = {}
    for sel_key, sel_body in det.items():
        if sel_key in ("condition", "timeframe"):
            continue
        if isinstance(sel_body, list):
            raise RuleValidationError(f"Unsupported list-of-maps OR syntax in Sigma '{sel_key}'. Use field value lists instead.")
        if not isinstance(sel_body, dict):
            raise RuleValidationError(f"Unsupported Sigma selection structure for '{sel_key}'.")

        for field_expr, expected in sel_body.items():
            if "|" in field_expr:
                parts = field_expr.split("|")
                mods = parts[1:]
                for m in mods:
                    if m not in SUPPORTED_SIGMA_MODIFIERS:
                        raise RuleValidationError(
                            f"Unsupported Sigma modifier '|{m}' in '{field_expr}'. "
                            f"Supported modifiers: {sorted(SUPPORTED_SIGMA_MODIFIERS)}."
                        )
                    if m == "re":
                        vals = expected if isinstance(expected, list) else [expected]
                        for v in vals:
                            try:
                                re.compile(str(v))
                            except re.error as exc:
                                raise RuleValidationError(f"Invalid regex '{v}' in '{field_expr}': {exc}") from exc
        selections[sel_key] = sel_body

    # Parse aggregation if present: `<sel> | count(<field>?) by <group> (>|>=) <N>`
    threshold_count = 1
    unique_field = None
    group_by = "host"
    rule_type = "sigma_match"

    base_cond = cond_l
    if "|" in cond_l:
        parts = [p.strip() for p in cond_l.split("|", 1)]
        base_cond = parts[0]
        agg_expr = parts[1]
        m_agg = re.match(
            r"^count\(\s*([a-z0-9_]*)\s*\)\s+by\s+([a-z0-9_]+)\s*(>=|>)\s*(\d+)$",
            agg_expr,
        )
        if not m_agg:
            raise RuleValidationError(
                f"Unsupported Sigma aggregation pipe '{agg_expr}'. "
                "Supported form: '| count([field]) by <group_field> > <N>'."
            )
        cnt_field, grp, op, num_str = m_agg.groups()
        num = int(num_str)
        threshold_count = num if op == ">=" else (num + 1)
        group_by = grp
        unique_field = cnt_field or None
        rule_type = "unique_threshold" if unique_field else "threshold"

    # Validate boolean references in base_cond
    m_not = re.match(r"^([a-z0-9_]+)(?:\s+and\s+not\s+([a-z0-9_]+))?$", base_cond)
    if not m_not:
        raise RuleValidationError(
            f"Unsupported boolean condition '{condition}'. "
            "Supported forms: '<selection>' or '<selection> and not <filter>'."
        )
    primary_sel, filter_sel = m_not.group(1), m_not.group(2)
    if primary_sel not in selections:
        raise RuleValidationError(f"Sigma condition references unknown selection '{primary_sel}'.")
    if filter_sel and filter_sel not in selections:
        raise RuleValidationError(f"Sigma condition references unknown filter '{filter_sel}'.")

    level_map = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "informational": "Low"}
    sev = level_map.get(str(sigma.get("level") or "medium").lower(), "Medium")
    base_risk_map = {"Critical": 88, "High": 75, "Medium": 60, "Low": 38}

    mitre_techs: List[str] = []
    for tag in (sigma.get("tags") or []):
        m_tag = re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", str(tag).strip().lower())
        if m_tag:
            mitre_techs.append(m_tag.group(1).upper())

    tf_min = _parse_timeframe_minutes(det.get("timeframe"))
    rid = str(sigma.get("id") or f"SIGMA-{hashlib.sha256(title.encode('utf-8')).hexdigest()[:8].upper()}")

    return {
        "rule_id": rid,
        "name": title,
        "description": str(sigma.get("description") or title),
        "rule_type": rule_type,
        "enabled": sigma.get("status", "enabled") not in ("disabled", "deprecated"),
        "severity": sev,
        "base_risk": base_risk_map.get(sev, 60),
        "confidence_reliability": 0.80,
        "category": "SIGMA",
        "required_fields": ["timestamp"],
        "time_window_minutes": tf_min,
        "threshold": threshold_count,
        "min_unique": threshold_count,
        "group_by": [group_by],
        "unique_field": unique_field,
        "sigma_spec": {
            "primary_selection": selections[primary_sel],
            "filter_selection": selections[filter_sel] if filter_sel else None,
        },
        "mitre_techniques": mitre_techs,
        "evidence_requirements": [f"Sigma selection '{primary_sel}' matched within {tf_min}m timeframe"],
        "test_scenarios": ["sigma_rule_validation"],
    }


def _match_field_expr(event: Dict[str, Any], expr: str, expected: Any) -> bool:
    parts = expr.split("|")
    field = parts[0]
    mods = set(parts[1:])

    # Field lookup on top-level event OR metadata dictionary
    val = event.get(field)
    if val is None and isinstance(event.get("metadata"), dict):
        val = event["metadata"].get(field)
    if val is None:
        return False

    val_s = str(val)
    val_l = val_s.lower()
    targets = expected if isinstance(expected, list) else [expected]

    def _single_match(t: Any) -> bool:
        ts = str(t)
        tl = ts.lower()
        if "re" in mods:
            return bool(re.search(ts, val_s, re.IGNORECASE))
        if "contains" in mods:
            return tl in val_l
        if "startswith" in mods:
            return val_l.startswith(tl)
        if "endswith" in mods:
            return val_l.endswith(tl)
        return val_l == tl

    if "all" in mods:
        return all(_single_match(t) for t in targets)
    return any(_single_match(t) for t in targets)


def event_matches_selection(event: Dict[str, Any], selection: Dict[str, Any]) -> bool:
    return all(_match_field_expr(event, expr, expected) for expr, expected in selection.items())


# ─── Rule Persistence & Registry ──────────────────────────────────────────────

_DEFAULT_RULES_CACHE: Optional[List[Dict[str, Any]]] = None


def load_default_rules_from_yaml() -> List[Dict[str, Any]]:
    global _DEFAULT_RULES_CACHE
    if _DEFAULT_RULES_CACHE is not None:
        return [json.loads(json.dumps(r)) for r in _DEFAULT_RULES_CACHE]
    if not os.path.exists(RULES_YAML_PATH):
        return []
    with open(RULES_YAML_PATH, "r", encoding="utf-8") as f:
        doc = yaml.safe_load(f) or {}
    out = []
    for raw_rule in doc.get("rules") or []:
        out.append(validate_rule_definition(raw_rule))
    _DEFAULT_RULES_CACHE = out
    return [json.loads(json.dumps(r)) for r in _DEFAULT_RULES_CACHE]


def ensure_rules_initialized():
    """Seeds `detection_rules` table from YAML only when rules do not yet exist (non-destructive)."""
    conn = get_db()
    try:
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='detection_rules'"
        ).fetchone()
        if not has_table:
            return
        defaults = load_default_rules_from_yaml()
        cnt_row = conn.execute("SELECT COUNT(*) FROM detection_rules").fetchone()
        if cnt_row and cnt_row[0] >= len(defaults):
            return
        now = _utc_now_iso()
        for r in defaults:
            existing = conn.execute(
                "SELECT rule_id FROM detection_rules WHERE rule_id = ?", (r["rule_id"],)
            ).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO detection_rules (
                        rule_id, name, description, rule_type, category, severity, enabled,
                        time_window_minutes, definition_json, mitre_techniques_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["rule_id"],
                        r["name"],
                        r["description"],
                        r["rule_type"],
                        r.get("category", "GENERAL"),
                        r.get("severity", "Medium"),
                        1 if r.get("enabled", True) else 0,
                        int(r.get("time_window_minutes", 15)),
                        json.dumps(r),
                        json.dumps(r.get("mitre_techniques", [])),
                        now,
                        now,
                    ),
                )
        conn.commit()
    finally:
        conn.close()


def get_all_rules() -> List[Dict[str, Any]]:
    try:
        ensure_rules_initialized()
        conn = get_db()
        try:
            rows = conn.execute("SELECT * FROM detection_rules ORDER BY rule_id ASC").fetchall()
            rules = []
            for row in rows:
                d = json.loads(row["definition_json"])
                d["enabled"] = bool(row["enabled"])
                d["updated_at"] = row["updated_at"]
                rules.append(d)
            return rules
        finally:
            conn.close()
    except Exception:
        return load_default_rules_from_yaml()


def save_rule(rule_or_sigma: Dict[str, Any]) -> Dict[str, Any]:
    validated = validate_rule_definition(rule_or_sigma)
    ensure_rules_initialized()
    now = _utc_now_iso()
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO detection_rules (
                rule_id, name, description, rule_type, category, severity, enabled,
                time_window_minutes, definition_json, mitre_techniques_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(rule_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                rule_type = excluded.rule_type,
                category = excluded.category,
                severity = excluded.severity,
                enabled = excluded.enabled,
                time_window_minutes = excluded.time_window_minutes,
                definition_json = excluded.definition_json,
                mitre_techniques_json = excluded.mitre_techniques_json,
                updated_at = excluded.updated_at
            """,
            (
                validated["rule_id"],
                validated["name"],
                validated["description"],
                validated["rule_type"],
                validated.get("category", "SIGMA"),
                validated.get("severity", "Medium"),
                1 if validated.get("enabled", True) else 0,
                int(validated.get("time_window_minutes", 15)),
                json.dumps(validated),
                json.dumps(validated.get("mitre_techniques", [])),
                now,
                now,
            ),
        )
        conn.commit()
        return validated
    finally:
        conn.close()


def toggle_rule(rule_id: str, enabled: bool) -> Optional[Dict[str, Any]]:
    conn = get_db()
    try:
        row = conn.execute("SELECT definition_json FROM detection_rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        d = json.loads(row["definition_json"])
        d["enabled"] = bool(enabled)
        now = _utc_now_iso()
        conn.execute(
            "UPDATE detection_rules SET enabled = ?, definition_json = ?, updated_at = ? WHERE rule_id = ?",
            (1 if enabled else 0, json.dumps(d), now, rule_id),
        )
        conn.commit()
        return d
    finally:
        conn.close()


# ─── Advanced Rule Evaluators (Threshold, Unique, Sequence, Novelty, Sigma) ─

def _alert_id_from_ids(rule_id: str, entity: str, supporting_ids: List[str]) -> str:
    sorted_ids = sorted(supporting_ids)
    ids_hash = hashlib.sha256(",".join(sorted_ids).encode("utf-8")).hexdigest()[:8]
    ent = (entity or "SYSTEM").upper().replace(" ", "_")[:12]
    rshort = rule_id.split("-")[-1][:8]
    return f"ALT-{rshort}-{ent}-{ids_hash}".upper()


def _build_upgraded_alert(
    rule: Dict[str, Any],
    primary_entity: str,
    supporting_events: List[Dict[str, Any]],
    title: str,
    what_happened: str,
    why_correlated: str,
    what_remains_uncertain: str,
    recommended_actions: List[str],
    primary_user: Optional[str] = None,
    primary_ip: Optional[str] = None,
    primary_host: Optional[str] = None,
    targeted_hosts: Optional[List[str]] = None,
    extra_meta: Optional[Dict[str, Any]] = None,
    stix_model: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    supporting_ids = [e["id"] for e in supporting_events]
    alert_id = _alert_id_from_ids(rule["rule_id"], primary_entity, supporting_ids)
    missing: List[str] = []
    if not primary_user:
        missing.append("user account")
    if not primary_ip:
        missing.append("source IP")
    if not primary_host:
        missing.append("primary host")

    prio = evaluate_alert_prioritization(
        rule_severity=rule.get("severity", "Medium"),
        base_risk=int(rule.get("base_risk", 60)),
        supporting_events=supporting_events,
        rule_id=rule["rule_id"],
        has_lateral=bool(targeted_hosts),
        missing_entities=missing,
        primary_host=primary_host,
        targeted_hosts=targeted_hosts,
        rule_reliability=float(rule.get("confidence_reliability", 0.80)),
    )
    mitre_list = map_detection_to_mitre(
        technique_candidates=rule.get("mitre_techniques") or [],
        supporting_events=supporting_events,
        rule_id=rule["rule_id"],
        min_events_for_validation=min(2, max(1, len(supporting_events))),
        stix_model=stix_model,
    )
    mitre_ver = (stix_model or {}).get("version") or (mitre_list[0].get("mitre_version") if mitre_list else "20.1")

    meta = {"risk_assessment": prio["risk_assessment"], "rule_type": rule.get("rule_type")}
    if extra_meta:
        meta.update(extra_meta)

    alert = {
        "id": alert_id,
        "title": title,
        "severity": prio["severity"],
        "severity_score": prio["severity_score"],
        "confidence": prio["confidence"],
        "confidence_score": prio["confidence_score"],
        "priority": prio["priority"],
        "priority_score": prio["priority_score"],
        "priority_breakdown": prio["priority_breakdown"],
        "risk_score": prio["risk_score"],
        "rule_id": rule["rule_id"],
        "first_seen": supporting_events[0]["timestamp"],
        "last_seen": supporting_events[-1]["timestamp"],
        "primary_user": primary_user,
        "primary_ip": primary_ip,
        "primary_host": primary_host,
        "targeted_hosts": targeted_hosts or [],
        "what_happened": what_happened,
        "why_correlated": why_correlated,
        "what_remains_uncertain": what_remains_uncertain,
        "recommended_actions": recommended_actions,
        "mitre_tactics": mitre_list,
        "mitre_mappings": mitre_list,
        "mitre_version": mitre_ver,
        "status": "New",
        "assigned_to": "Unassigned",
        "created_at": _utc_now_iso(),
        "supporting_event_ids": supporting_ids,
        "metadata": meta,
    }
    return alert, supporting_ids


def evaluate_port_discovery_rule(
    events: List[Dict[str, Any]],
    dt_map: Dict[str, datetime],
    rule: Dict[str, Any],
    stix_model: Optional[Dict[str, Any]] = None,
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """O(N) sliding-window unique-port / unique-host discovery detector."""
    if not rule.get("enabled", True):
        return []
    min_unique = int(rule.get("min_unique", 5))
    win = timedelta(minutes=int(rule.get("time_window_minutes", 10)))

    # Group events by origin without allocating tuples unless diversity threshold is met
    by_origin_evs: Dict[str, List[Dict[str, Any]]] = {}
    ports_by_origin: Dict[str, Set[Any]] = {}
    dests_by_origin: Dict[str, Set[str]] = {}
    for e in events:
        if e.get("category") != "NETWORK":
            continue
        eid = e.get("id")
        if eid not in dt_map:
            continue
        origin = e.get("host") or e.get("source_ip")
        if not origin:
            continue
        by_origin_evs.setdefault(origin, []).append(e)
        p = e.get("port")
        if p is not None:
            ports_by_origin.setdefault(origin, set()).add(p)
        d = e.get("dest_host") or e.get("dest_ip")
        if d:
            dests_by_origin.setdefault(origin, set()).add(d)

    alerts: List[Tuple[Dict[str, Any], List[str]]] = []
    for origin, raw_evs in by_origin_evs.items():
        if len(raw_evs) < min_unique:
            continue
        if len(ports_by_origin.get(origin, ())) < min_unique and len(dests_by_origin.get(origin, ())) < min_unique:
            continue
        items = [(dt_map[e["id"]], e) for e in raw_evs]

        if any(items[i][0] > items[i + 1][0] for i in range(len(items) - 1)):
            items.sort(key=lambda x: x[0])

        port_counts: Dict[Any, int] = {}
        dest_counts: Dict[str, int] = {}
        target_counts: Dict[Tuple[str, Any], int] = {}
        left = 0

        for right in range(len(items)):
            dt_r, ev_r = items[right]
            p_r = ev_r.get("port")
            d_r = ev_r.get("dest_host") or ev_r.get("dest_ip") or ""
            if p_r is not None:
                port_counts[p_r] = port_counts.get(p_r, 0) + 1
            if d_r:
                dest_counts[d_r] = dest_counts.get(d_r, 0) + 1
            if p_r is not None or d_r:
                t_r = (d_r, p_r)
                target_counts[t_r] = target_counts.get(t_r, 0) + 1

            while left < right and dt_r - items[left][0] > win:
                _, ev_l = items[left]
                p_l = ev_l.get("port")
                d_l = ev_l.get("dest_host") or ev_l.get("dest_ip") or ""
                if p_l is not None:
                    c = port_counts[p_l] - 1
                    if c <= 0:
                        port_counts.pop(p_l, None)
                    else:
                        port_counts[p_l] = c
                if d_l:
                    c = dest_counts[d_l] - 1
                    if c <= 0:
                        dest_counts.pop(d_l, None)
                    else:
                        dest_counts[d_l] = c
                if p_l is not None or d_l:
                    t_l = (d_l, p_l)
                    c = target_counts[t_l] - 1
                    if c <= 0:
                        target_counts.pop(t_l, None)
                    else:
                        target_counts[t_l] = c
                left += 1

            if len(target_counts) >= min_unique and (len(port_counts) >= min_unique or len(dest_counts) >= min_unique):
                ev_slice = [x[1] for x in items[left : right + 1]][:20]
                unique_ports = sorted(port_counts.keys())
                unique_dests = sorted(dest_counts.keys())
                u_set = {e.get("user") for e in ev_slice if e.get("user")}
                user_val = next(iter(u_set)) if len(u_set) == 1 else None
                al, ids = _build_upgraded_alert(
                    rule=rule,
                    primary_entity=origin,
                    supporting_events=ev_slice,
                    title=f"Network Service Discovery Sweep from {origin} ({len(unique_ports)} Ports / {len(unique_dests)} Targets)",
                    what_happened=(
                        f"Origin '{origin}' initiated {right - left + 1} network connections touching {len(unique_ports)} distinct port(s) "
                        f"and {len(unique_dests)} destination target(s) within {rule.get('time_window_minutes', 10)} minutes."
                    ),
                    why_correlated=(
                        f"Unique-value threshold exceeded ({len(target_counts)} >= {min_unique}) within {win.seconds // 60}m window scoped to {origin}."
                    ),
                    what_remains_uncertain="Could reflect authorized vulnerability scanning, Nagios/Zabbix monitoring, or service discovery.",
                    recommended_actions=[
                        f"Verify whether '{origin}' is an authorized scanner or monitoring appliance.",
                        "Inspect destination ports for non-standard enumeration beyond expected baseline.",
                    ],
                    primary_user=user_val,
                    primary_ip=ev_slice[0].get("source_ip"),
                    primary_host=ev_slice[0].get("host"),
                    targeted_hosts=unique_dests[:10],
                    stix_model=stix_model,
                )
                alerts.append((al, ids))
                break
    return alerts


def evaluate_password_spray_rule(
    events: List[Dict[str, Any]],
    dt_map: Dict[str, datetime],
    rule: Dict[str, Any],
    stix_model: Optional[Dict[str, Any]] = None,
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """Detects >= min_unique distinct usernames failing auth from a single source_ip without conflating users elsewhere."""
    if not rule.get("enabled", True):
        return []
    min_unique = int(rule.get("min_unique", 5))
    win = timedelta(minutes=int(rule.get("time_window_minutes", 15)))

    by_ip: Dict[str, List[Tuple[datetime, Dict[str, Any]]]] = {}
    for e in events:
        if e.get("category") != "AUTHENTICATION":
            continue
        act = (e.get("action") or "").lower()
        et = (e.get("event_type") or "").lower()
        st = (e.get("status") or "").lower()
        if not ("fail" in act or "fail" in et or st == "failure"):
            continue
        sip = e.get("source_ip")
        usr = e.get("user")
        dt = dt_map.get(e.get("id"))
        if sip and usr and dt is not None:
            by_ip.setdefault(sip, []).append((dt, e))

    alerts: List[Tuple[Dict[str, Any], List[str]]] = []
    for sip, items in by_ip.items():
        if len(items) < min_unique:
            continue
        if len({e.get("user") for _, e in items}) < min_unique:
            continue
        if any(items[i][0] > items[i + 1][0] for i in range(len(items) - 1)):
            items.sort(key=lambda x: x[0])
        left = 0
        for right in range(len(items)):
            while left < right and items[right][0] - items[left][0] > win:
                left += 1
            win_evs = [x[1] for x in items[left : right + 1]]
            distinct_users = sorted({e["user"] for e in win_evs if e.get("user")})
            if len(distinct_users) >= min_unique:
                ev_slice = win_evs[:20]
                al, ids = _build_upgraded_alert(
                    rule=rule,
                    primary_entity=sip,
                    supporting_events=ev_slice,
                    title=f"Multi-Account Authentication Failures from {sip} ({len(distinct_users)} Accounts)",
                    what_happened=(
                        f"Source IP {sip} generated failed authentication attempts across {len(distinct_users)} distinct user accounts "
                        f"({', '.join(distinct_users[:5])}) within {rule.get('time_window_minutes', 15)} minutes."
                    ),
                    why_correlated=(
                        f"Grouped by origin IP {sip} ONLY for distinct-user threshold verification ({len(distinct_users)} >= {min_unique}); "
                        "individual account sessions remain isolated."
                    ),
                    what_remains_uncertain=(
                        "Multiple users behind a shared NAT/VPN egress gateway can trigger simultaneous credential failures without a spray attack."
                    ),
                    recommended_actions=[
                        f"Determine whether {sip} is a shared corporate VPN/NAT concentrator or an untrusted external IP.",
                        "Confirm whether affected users recently received password-expiration prompts.",
                    ],
                    primary_user=None,
                    primary_ip=sip,
                    primary_host=None,
                    targeted_hosts=sorted({e["host"] for e in ev_slice if e.get("host")})[:10],
                    extra_meta={"distinct_target_users": distinct_users},
                    stix_model=stix_model,
                )
                alerts.append((al, ids))
                break
    return alerts


def evaluate_sequence_execution_rule(
    events: List[Dict[str, Any]],
    dt_map: Dict[str, datetime],
    rule: Dict[str, Any],
    stix_model: Optional[Dict[str, Any]] = None,
    consumed_event_ids: Optional[Set[str]] = None,
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """O(N) execution sequence detector: finds execution candidates first before scanning follow-up telemetry."""
    if not rule.get("enabled", True):
        return []
    consumed = consumed_event_ids or set()
    win = timedelta(minutes=int(rule.get("time_window_minutes", 20)))
    seq_cfg = rule.get("sequence") or {}
    absent_cfg = seq_cfg.get("absent_event") or {}
    absent_etype = (absent_cfg.get("event_type") or "").lower()

    # Pass 1: find execution matches ONLY (virtually 0 on routine datasets -> instant early exit!)
    exec_by_key: Dict[Tuple[str, str], List[Tuple[datetime, Dict[str, Any]]]] = {}
    for e in events:
        cat = e.get("category")
        if cat not in ("SYSTEM", "PROCESS"):
            continue
        eid = e.get("id")
        if eid in consumed:
            continue
        dt = dt_map.get(eid)
        if dt is None:
            continue
        host = e.get("host") or ""
        if not host:
            continue
        raw_l = (e.get("raw_log") or "").lower()
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        proc_l = str(meta.get("process_name") or "").lower()
        if ("powershell" in raw_l or "powershell" in proc_l) and any(
            tok in raw_l for tok in ("-exec bypass", "-enc", "encodedcommand", "-w hidden", "hidden")
        ):
            exec_by_key.setdefault((e.get("user") or "", host), []).append((dt, e))

    if not exec_by_key:
        return []

    # Pass 2: collect follow-up network & absent_event only for matching (user, host) keys
    net_by_key: Dict[Tuple[str, str], List[Tuple[datetime, Dict[str, Any]]]] = {}
    suppressed_keys: Set[Tuple[str, str]] = set()
    for e in events:
        dt = dt_map.get(e.get("id"))
        if dt is None:
            continue
        key = (e.get("user") or "", e.get("host") or "")
        if key not in exec_by_key:
            continue
        if absent_etype and (e.get("event_type") or "").lower() == absent_etype:
            suppressed_keys.add(key)
        elif e.get("category") == "NETWORK":
            net_by_key.setdefault(key, []).append((dt, e))

    alerts: List[Tuple[Dict[str, Any], List[str]]] = []
    for key, exec_matches in exec_by_key.items():
        if key in suppressed_keys:
            continue
        usr, host = key
        exec_matches.sort(key=lambda x: x[0])
        dt_exec, ev_exec = exec_matches[0]
        follow = [
            e for dt_f, e in net_by_key.get(key, [])
            if dt_exec <= dt_f <= dt_exec + win and e.get("id") != ev_exec.get("id")
        ]
        supp = [ev_exec] + follow[:5]
        al, ids = _build_upgraded_alert(
            rule=rule,
            primary_entity=f"{usr or host}_{host}",
            supporting_events=supp,
            title=f"Suspicious Command Interpreter Invocation on {host} ({usr or 'unspecified user'})",
            what_happened=(
                f"Command interpreter telemetry matching execution flags observed on {host} "
                + (f"followed by {len(follow)} network event(s) within {win.seconds // 60}m." if follow else "within active log stream.")
            ),
            why_correlated=f"Matched ordered execution rule {rule['rule_id']} on entity ({usr or 'N/A'}, {host}) with no suppressing maintenance record.",
            what_remains_uncertain="DevOps scripts and endpoint management agents frequently launch PowerShell with execution bypass policies.",
            recommended_actions=[
                f"Inspect full parent-child process tree on {host}.",
                "Confirm script hash/origin with system owner.",
            ],
            primary_user=usr or None,
            primary_ip=ev_exec.get("source_ip"),
            primary_host=host,
            targeted_hosts=sorted({e.get("dest_host") or e.get("dest_ip") for e in follow if (e.get("dest_host") or e.get("dest_ip"))})[:5],
            stix_model=stix_model,
        )
        alerts.append((al, ids))
    return alerts


def evaluate_novelty_detection(
    events: List[Dict[str, Any]],
    dt_map: Dict[str, datetime],
    rule: Dict[str, Any],
    stix_model: Optional[Dict[str, Any]] = None,
    _pre_filtered_auth: bool = False,
) -> Tuple[List[Tuple[Dict[str, Any], List[str]]], Dict[str, Any]]:
    """
    First-Seen / Novelty Detection comparing active window against an earlier historical baseline slice.
    If total verified events < `baseline_min_events` (default 20), returns NO alerts and explicitly reports
    `baseline_status = "insufficient"` so incomplete history never produces bogus novelty alarms.
    Never marks novel behavior as malicious automatically.
    """
    baseline_min = int(rule.get("baseline_min_events", 20))
    baseline_min_auth = int(rule.get("baseline_min_auth_events", 20))
    split_ratio = float(rule.get("baseline_split_ratio", 0.70))

    if not rule.get("enabled", True):
        return [], {"status": "disabled", "baseline_events": 0, "minimum_required": baseline_min}

    auth_evs = events if _pre_filtered_auth else [e for e in events if e.get("category") == "AUTHENTICATION" and e.get("id") in dt_map]
    if len(auth_evs) < baseline_min_auth + 1:
        return [], {
            "status": "baseline_unavailable",
            "reason": (
                f"Insufficient historical authentication baseline ({len(auth_evs)} AUTH events "
                f"< minimum {baseline_min_auth} required before novelty evaluation)."
            ),
            "baseline_events": len(auth_evs),
            "minimum_required": baseline_min_auth,
        }

    # Only sort if out-of-order (avoids tuple allocation on monotonic streams)
    is_sorted = True
    prev_dt = dt_map[auth_evs[0]["id"]]
    for e in auth_evs[1:]:
        cur_dt = dt_map[e["id"]]
        if cur_dt < prev_dt:
            is_sorted = False
            break
        prev_dt = cur_dt

    if not is_sorted:
        auth_evs = sorted(auth_evs, key=lambda x: dt_map[x["id"]])

    split_idx = max(baseline_min, int(len(auth_evs) * split_ratio))
    if split_idx >= len(auth_evs):
        return [], {
            "status": "baseline_unavailable",
            "reason": "All authentication events fall inside baseline window; no active evaluation slice remained.",
            "baseline_events": len(auth_evs),
            "minimum_required": baseline_min_auth,
        }

    baseline = auth_evs[:split_idx]
    active = auth_evs[split_idx:]

    known_users: Set[str] = set()
    known_ips: Set[str] = set()
    known_hosts: Set[str] = set()
    known_pairs: Set[Tuple[str, str]] = set()
    seen_base_triples: Set[Tuple[Any, Any, Any]] = set()
    for e in baseline:
        u = e.get("user")
        sip = e.get("source_ip")
        h = e.get("host")
        tr = (u, sip, h)
        if tr in seen_base_triples:
            continue
        seen_base_triples.add(tr)
        if u:
            known_users.add(u)
        if sip:
            known_ips.add(sip)
        if h:
            known_hosts.add(h)
        if u and h:
            known_pairs.add((u, h))

    novel_hits: Dict[str, List[Dict[str, Any]]] = {}
    novel_reasons: Dict[str, List[str]] = {}

    for e in active:
        usr = e.get("user")
        sip = e.get("source_ip")
        hst = e.get("host")
        if (usr, sip, hst) in seen_base_triples:
            continue
        reasons: List[str] = []
        if usr and known_users and usr not in known_users:
            reasons.append(f"first-seen user '{usr}'")
        if sip and known_ips and sip not in known_ips:
            reasons.append(f"first-seen source IP '{sip}'")
        if hst and known_hosts and hst not in known_hosts:
            reasons.append(f"first-seen host '{hst}'")
        if usr and hst and known_pairs and (usr, hst) not in known_pairs:
            reasons.append(f"unusual user-device pair ({usr} @ {hst})")
        if reasons:
            key = f"{usr or 'unknown'}|{sip or ''}|{hst or ''}"
            novel_hits.setdefault(key, []).append(e)
            novel_reasons.setdefault(key, []).extend(reasons)

    alerts: List[Tuple[Dict[str, Any], List[str]]] = []
    # Cap novelty alerts so high-noise datasets don't explode alert volume
    for key, evs in list(novel_hits.items())[:10]:
        uniq_reasons = sorted(set(novel_reasons[key]))
        e0 = evs[0]
        al, ids = _build_upgraded_alert(
            rule=rule,
            primary_entity=e0.get("user") or e0.get("source_ip") or "NOVEL",
            supporting_events=evs[:10],
            title=f"First-Seen Authentication Baseline Anomaly ({e0.get('user') or e0.get('source_ip')})",
            what_happened=(
                f"Observed {', '.join(uniq_reasons)} compared against baseline of {len(baseline)} prior verified records."
            ),
            why_correlated=(
                f"Novelty detection compared active window ({len(active)} events) against historical baseline ({len(baseline)} events). "
                "New activity is informational only and NOT classified as malicious."
            ),
            what_remains_uncertain=(
                "New hires, newly provisioned workstations, VPN IP rotations, and travel legitimately generate first-seen telemetry."
            ),
            recommended_actions=[
                "Confirm user onboarding, hardware replacement, or corporate VPN lease changes.",
                "Do not escalate on novelty alone without corroborating anomalous actions.",
            ],
            primary_user=e0.get("user"),
            primary_ip=e0.get("source_ip"),
            primary_host=e0.get("host"),
            targeted_hosts=[e0["dest_host"]] if e0.get("dest_host") else [],
            extra_meta={
                "novelty_evaluation": {
                    "status": "evaluated",
                    "baseline_events": len(baseline),
                    "active_events": len(active),
                    "findings": uniq_reasons,
                }
            },
            stix_model=stix_model,
        )
        alerts.append((al, ids))

    return alerts, {
        "status": "evaluated",
        "baseline_events": len(baseline),
        "active_events": len(active),
        "alerts_emitted": len(alerts),
    }


def evaluate_sigma_rules(
    events: List[Dict[str, Any]],
    dt_map: Dict[str, datetime],
    rules: List[Dict[str, Any]],
    stix_model: Optional[Dict[str, Any]] = None,
) -> List[Tuple[Dict[str, Any], List[str]]]:
    """Evaluates user-added Sigma-compatible rules stored in the rules registry."""
    alerts: List[Tuple[Dict[str, Any], List[str]]] = []
    for rule in rules:
        if not rule.get("enabled", True) or not rule.get("sigma_spec"):
            continue
        spec = rule["sigma_spec"]
        primary_sel = spec.get("primary_selection") or {}
        filter_sel = spec.get("filter_selection")

        matched = [
            (dt_map[e["id"]], e)
            for e in events
            if e.get("id") in dt_map
            and event_matches_selection(e, primary_sel)
            and (not filter_sel or not event_matches_selection(e, filter_sel))
        ]
        if not matched:
            continue

        group_fields = rule.get("group_by") or ["host"]
        grp_field = group_fields[0]
        threshold = int(rule.get("threshold", 1))
        unique_field = rule.get("unique_field")
        win = timedelta(minutes=int(rule.get("time_window_minutes", 15)))

        by_grp: Dict[str, List[Tuple[datetime, Dict[str, Any]]]] = {}
        for dt, e in matched:
            gval = str(e.get(grp_field) or "ALL")
            by_grp.setdefault(gval, []).append((dt, e))

        for gval, items in by_grp.items():
            items.sort(key=lambda x: x[0])
            left = 0
            for right in range(len(items)):
                while left < right and items[right][0] - items[left][0] > win:
                    left += 1
                win_evs = [x[1] for x in items[left : right + 1]]
                count_val = (
                    len({e.get(unique_field) for e in win_evs if e.get(unique_field) is not None})
                    if unique_field
                    else len(win_evs)
                )
                if count_val >= threshold:
                    ev_slice = win_evs[:20]
                    al, ids = _build_upgraded_alert(
                        rule=rule,
                        primary_entity=gval,
                        supporting_events=ev_slice,
                        title=f"{rule['name']} ({gval})",
                        what_happened=f"Sigma rule '{rule['name']}' matched {len(ev_slice)} event(s) grouped by {grp_field}={gval}.",
                        why_correlated=f"Matched condition within {rule.get('time_window_minutes', 15)}m timeframe (count={count_val} >= {threshold}).",
                        what_remains_uncertain="Heuristic Sigma rule match requires human confirmation of business context.",
                        recommended_actions=["Inspect matching telemetry fields and corroborate with owner/host logs."],
                        primary_user=ev_slice[0].get("user"),
                        primary_ip=ev_slice[0].get("source_ip"),
                        primary_host=ev_slice[0].get("host"),
                        stix_model=stix_model,
                    )
                    alerts.append((al, ids))
                    break
    return alerts
