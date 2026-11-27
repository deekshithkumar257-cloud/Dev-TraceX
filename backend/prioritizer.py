"""
Transparent SOC Prioritization Engine for TraceX.

Separates alert triage into three distinct, explainable heuristic dimensions:
1. Severity   - Potential operational impact of the detected activity (0-100).
2. Confidence - Strength and independence of supporting telemetry evidence (0-100
                heuristic index; NOT a statistically calibrated probability).
3. Priority   - Triage urgency combining severity, confidence, asset importance,
                recurrence, and multi-stage time sensitivity (P1-P4, 0-100).

Scores are triage indicators for human analysts — never proof of compromise.
"""

from functools import lru_cache
from typing import List, Dict, Any, Optional, Tuple


# Default configurable priority weights (strictly normalized to sum to 1.00)
DEFAULT_PRIORITY_WEIGHTS: Dict[str, float] = {
    "severity": 0.40,
    "confidence": 0.25,
    "asset_importance": 0.15,
    "recurrence": 0.10,
    "time_sensitivity": 0.10,
}

# Heuristic asset-tier keywords used ONLY when CMDB / verified inventory is unavailable
CRITICAL_ASSET_TOKENS = ("DB", "DC", "AD", "AUTH", "VAULT", "PROD", "KMS", "BACKUP", "EDGE", "FW")
HIGH_ASSET_TOKENS = ("SRV", "SERVER", "APP", "API", "SQL", "WEB", "FILE")

ASSET_CLASSIFICATION_VERIFIED = "Verified asset inventory"
ASSET_CLASSIFICATION_ESTIMATED = "Estimated from hostname"
ASSET_CLASSIFICATION_UNKNOWN = "Unknown"

SEVERITY_BASELINE_SCORE = {
    "Critical": 90.0,
    "High": 75.0,
    "Medium": 55.0,
    "Low": 30.0,
    "Informational": 15.0,
}


@lru_cache(maxsize=2048)
def _classify_hostname_tokens_cached(unique_upper: Tuple[str, ...]) -> Tuple[float, str, str, str]:
    """Cached hostname-token fallback heuristic (used only when CMDB inventory is absent)."""
    if not unique_upper:
        return (
            35.0,
            ASSET_CLASSIFICATION_UNKNOWN,
            "Unknown (35/100 default): no hostname or CMDB asset inventory present in telemetry.",
            "Unknown asset context applies conservative default 35/100 (+5.25 Priority pts; -8.25 vs 90/100 verified critical asset).",
        )
    matched_crit = [h for h in unique_upper if any(tok in h for tok in CRITICAL_ASSET_TOKENS)]
    if matched_crit:
        return (
            60.0,
            ASSET_CLASSIFICATION_ESTIMATED,
            (
                f"Estimated from hostname tokens ({', '.join(matched_crit[:3])}) -> 60/100; "
                "CMDB unavailable (discounted from 90/100 verified tier to avoid over-scoring unverified names)."
            ),
            "Unverified hostname estimate contributes +9.0 Priority pts instead of +13.5 for verified CMDB Tier-0 assets (-4.5 pts).",
        )
    matched_high = [h for h in unique_upper if any(tok in h for tok in HIGH_ASSET_TOKENS)]
    if matched_high:
        return (
            55.0,
            ASSET_CLASSIFICATION_ESTIMATED,
            f"Estimated from server naming tokens ({', '.join(matched_high[:3])}) -> 55/100; CMDB unavailable.",
            "Unverified server-token estimate contributes +8.25 Priority pts (CMDB unavailable).",
        )
    return (
        45.0,
        ASSET_CLASSIFICATION_ESTIMATED,
        f"Estimated standard endpoint scope ({', '.join(unique_upper[:2])}) -> 45/100; CMDB unavailable.",
        "Standard endpoint estimate contributes +6.75 Priority pts (CMDB unavailable).",
    )


def _estimate_asset_importance(
    primary_host: Optional[str],
    targeted_hosts: Optional[List[str]],
    supporting_events: List[Dict[str, Any]],
    asset_inventory: Optional[Dict[str, Dict[str, Any]]] = None,
    _precollected_hosts: Optional[set] = None,
    _precollected_verified: Optional[List[Tuple[str, float, str]]] = None,
) -> Dict[str, Any]:
    """
    Evaluates asset importance with explicit provenance classification:
      - 'Verified asset inventory': backed by authoritative CMDB / event metadata record.
      - 'Estimated from hostname': inferred solely from hostname naming tokens (conservatively
        discounted because CMDB inventory is unavailable — never silently treated as 90/100).
      - 'Unknown': no host identifier or asset inventory data available.
    """
    if _precollected_hosts is not None and _precollected_verified is not None:
        host_set = set(_precollected_hosts)
        if primary_host:
            host_set.add(str(primary_host))
        if targeted_hosts:
            for th in targeted_hosts:
                if th:
                    host_set.add(str(th))
        verified_entries = list(_precollected_verified)
    else:
        host_set = set()
        if primary_host:
            host_set.add(str(primary_host))
        if targeted_hosts:
            for th in targeted_hosts:
                if th:
                    host_set.add(str(th))
        verified_entries = []
        for e in supporting_events:
            meta = e.get("metadata")
            hv1 = e.get("dest_host")
            hv2 = e.get("host")
            if hv1:
                host_set.add(str(hv1))
            if hv2:
                host_set.add(str(hv2))
            if isinstance(meta, dict) and meta.get("asset_verified") is True and (hv2 or primary_host):
                crit_val = float(meta.get("asset_criticality") or 85.0)
                tier_lbl = str(meta.get("asset_tier") or "verified metadata")
                verified_entries.append((str(hv2 or primary_host), min(max(crit_val, 10.0), 100.0), tier_lbl))

    if asset_inventory and host_set:
        for h in sorted(host_set):
            entry = asset_inventory.get(h) or asset_inventory.get(h.upper())
            if isinstance(entry, dict) and entry.get("verified", True):
                crit_val = float(entry.get("criticality") or 85.0)
                tier_lbl = str(entry.get("tier") or "CMDB record")
                verified_entries.append((h, min(max(crit_val, 10.0), 100.0), tier_lbl))

    if verified_entries:
        best_host, best_score, best_tier = max(verified_entries, key=lambda x: x[1])
        return {
            "score": best_score,
            "classification": ASSET_CLASSIFICATION_VERIFIED,
            "is_verified": True,
            "rationale": f"Verified asset inventory match for {best_host} ({best_tier}: {best_score:.0f}/100).",
            "priority_effect": f"Verified CMDB criticality contributes +{round(best_score * 0.15, 2)} to Priority (0.15 weight).",
        }

    unique_upper = tuple(sorted({h.upper() for h in host_set}))
    score, classification, rationale, prio_eff = _classify_hostname_tokens_cached(unique_upper)
    return {
        "score": score,
        "classification": classification,
        "is_verified": False,
        "rationale": rationale,
        "priority_effect": prio_eff,
    }


def _extract_source_label(event: Dict[str, Any]) -> Optional[str]:
    meta = event.get("metadata")
    if isinstance(meta, dict) and meta.get("source_system"):
        return str(meta["source_system"]).strip().lower()
    src = event.get("source_system")
    if src:
        return str(src).strip().lower()
    return None


def evaluate_alert_prioritization(
    rule_severity: str,
    base_risk: int,
    supporting_events: List[Dict[str, Any]],
    rule_id: str,
    has_lateral: bool = False,
    missing_entities: Optional[List[str]] = None,
    primary_host: Optional[str] = None,
    targeted_hosts: Optional[List[str]] = None,
    rule_reliability: float = 0.85,
    weights: Optional[Dict[str, float]] = None,
    asset_inventory: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Computes independent Severity, Confidence, and Priority scores plus full factor breakdowns,
    while also returning legacy `risk_score` for backward compatibility with existing contracts.

    Confidence distinguishes repeated single-source observations (strictly bounded at 7 pts max)
    from independent evidence sources, independent telemetry categories, and verified asset/identity
    context. Scores are triage heuristics, NOT statistical probabilities.
    """
    w = dict(DEFAULT_PRIORITY_WEIGHTS)
    if weights:
        for k, v in weights.items():
            if k in w and isinstance(v, (int, float)) and v >= 0:
                w[k] = float(v)
    total_w = sum(w.values()) or 1.0
    w = {k: round(v / total_w, 4) for k, v in w.items()}

    missing = list(missing_entities or [])
    ev_count = len(supporting_events)
    max_ev_sev = 1.0
    max_bytes = 0
    distinct_types_set = set()
    distinct_cats_set = set()
    distinct_sources_set = set()
    reliable_ts = 0
    has_user = False
    has_ip = False
    has_host = False
    hosts_collected = set()
    verified_collected: List[Tuple[str, float, str]] = []

    for e in supporting_events:
        sv = float(e.get("severity_score") or 1.0)
        if sv > max_ev_sev:
            max_ev_sev = sv
        bo = e.get("bytes_out")
        if bo:
            boi = int(bo)
            if boi > max_bytes:
                max_bytes = boi
        et = e.get("event_type")
        if et:
            distinct_types_set.add(et)
        ct = e.get("category")
        if ct:
            distinct_cats_set.add(str(ct).upper())
        meta = e.get("metadata")
        meta_is_dict = isinstance(meta, dict)
        src_raw = (meta.get("source_system") if meta_is_dict else None) or e.get("source_system")
        if src_raw:
            distinct_sources_set.add(str(src_raw).strip().lower())
        if not meta_is_dict or meta.get("_timestamp_status", "ok") == "ok":
            reliable_ts += 1
        if not has_user and e.get("user"):
            has_user = True
        if not has_ip and e.get("source_ip"):
            has_ip = True
        hv = e.get("host")
        if hv:
            has_host = True
            hosts_collected.add(str(hv))
        dhv = e.get("dest_host")
        if dhv:
            hosts_collected.add(str(dhv))
        if meta_is_dict and meta.get("asset_verified") is True and (hv or primary_host):
            crit_val = float(meta.get("asset_criticality") or 85.0)
            tier_lbl = str(meta.get("asset_tier") or "verified metadata")
            verified_collected.append((str(hv or primary_host), min(max(crit_val, 10.0), 100.0), tier_lbl))

    distinct_types = len(distinct_types_set)
    distinct_cats = len(distinct_cats_set)
    distinct_sources = len(distinct_sources_set)

    # ── 1. SEVERITY (Potential Operational Impact: 0..100) ────────────────────
    sev_base = SEVERITY_BASELINE_SCORE.get(rule_severity, float(base_risk))
    sev_factors: List[str] = [f"Base rule impact tier '{rule_severity}' ({sev_base:.0f}/100)"]
    sev_score = sev_base

    if has_lateral and targeted_hosts:
        bump = min(8.0, len(targeted_hosts) * 4.0)
        sev_score += bump
        sev_factors.append(f"Cross-host scope involving {len(targeted_hosts)} target host(s) (+{bump:.0f})")

    if max_bytes >= 20_000_000:
        sev_score += 6.0
        sev_factors.append(f"High outbound transfer peak ({round(max_bytes / (1024 * 1024), 1)} MB) (+6)")

    if max_ev_sev >= 8.0:
        sev_score += 4.0
        sev_factors.append(f"Peak individual event severity {max_ev_sev:.1f}/10.0 (+4)")

    severity_score = int(min(max(round(sev_score), 10), 99))
    severity_label = (
        rule_severity
        if rule_severity in ("Critical", "High", "Medium", "Low", "Informational")
        else ("Critical" if severity_score >= 85 else "High" if severity_score >= 70 else "Medium" if severity_score >= 45 else "Low")
    )

    # ── 2. ASSET CONTEXT (Evaluate first so Confidence & Priority share provenance)
    asset_info = _estimate_asset_importance(
        primary_host,
        targeted_hosts,
        supporting_events,
        asset_inventory=asset_inventory,
        _precollected_hosts=hosts_collected,
        _precollected_verified=verified_collected,
    )
    asset_score = float(asset_info["score"])
    asset_classification = asset_info["classification"]
    asset_reason = asset_info["rationale"]

    # ── 3. CONFIDENCE (0..100 Evidence Strength Index — NOT a probability) ─────
    # Allocation (100 max):
    #   Rule baseline signal              : up to 35.0 pts (35.0 * rule_reliability)
    #   Repeated observations (capped)    : up to  7.0 pts (never counted as independent corroboration)
    #   Independent evidence sources (>=2): up to 15.0 pts (+7.5 per extra distinct source_system)
    #   Independent telemetry categories  : up to 15.0 pts (+11.0 for 2nd category, +15.0 for >=3)
    #   Verified UTC timestamp quality    : up to 12.0 pts
    #   Entity telemetry coverage         : up to 10.0 pts (user=4, source_ip=3, host=3)
    #   Verified CMDB / identity context  : up to  6.0 pts (0 when CMDB unverified)
    conf_factors: List[str] = []
    rule_pts = round(35.0 * min(max(rule_reliability, 0.3), 1.0), 2)
    conf_val = rule_pts
    conf_factors.append(f"Rule match heuristic baseline ({int(rule_reliability * 100)}% config weight -> +{rule_pts:.2f}/35)")

    rep_pts = min(7.0, ev_count * 1.0)
    conf_val += rep_pts
    conf_factors.append(
        f"Repeated observation volume: {ev_count} event(s), capped at +{rep_pts:.1f}/7 (not independent corroboration)"
    )

    src_pts = min(15.0, max(0, distinct_sources - 1) * 7.5)
    cat_pts = 0.0 if distinct_cats <= 1 else (11.0 if distinct_cats == 2 else 15.0)
    conf_val += src_pts + cat_pts
    if src_pts > 0 or cat_pts > 0:
        conf_factors.append(
            f"Independent corroboration: {distinct_sources} named collector source(s) (+{src_pts:.1f}/15) and "
            f"{distinct_cats} telemetry category(ies) (+{cat_pts:.1f}/15)"
        )
    else:
        conf_factors.append(
            f"Independent corroboration UNAVAILABLE (+0.0/30): only {max(1, distinct_sources)} source(s) "
            f"[{', '.join(sorted(distinct_sources_set)) or 'unspecified'}] and {max(1, distinct_cats)} category "
            f"[{', '.join(sorted(distinct_cats_set)) or 'unspecified'}]"
        )

    ts_ratio = (reliable_ts / ev_count) if ev_count else 0.0
    ts_pts = round(12.0 * ts_ratio, 2)
    conf_val += ts_pts
    conf_factors.append(f"Verified UTC timestamp completeness: {reliable_ts}/{ev_count} (+{ts_pts:.1f}/12)")

    entity_pts = (4.0 if has_user else 0.0) + (3.0 if has_ip else 0.0) + (3.0 if has_host else 0.0)
    conf_val += entity_pts
    conf_factors.append(
        f"Entity telemetry coverage (user={has_user}, source_ip={has_ip}, host={has_host}) (+{entity_pts:.0f}/10)"
    )

    context_pts = 6.0 if asset_info["is_verified"] else 0.0
    conf_val += context_pts
    conf_factors.append(
        f"Identity & asset verification: {asset_classification} (+{context_pts:.0f}/6)"
    )

    if missing:
        penalty = min(24.0, len(missing) * 6.0)
        conf_val -= penalty
        conf_factors.append(f"Missing telemetry fields ({', '.join(missing)}) (-{penalty:.0f})")

    confidence_score = int(min(max(round(conf_val), 10), 98))
    confidence_label = "High" if confidence_score >= 75 else ("Medium" if confidence_score >= 50 else "Low")

    # ── 4. PRIORITY (Analyst Triage Urgency: P1-P4 / 0..100) ─────────────────
    recurrence_score = float(min(100.0, 25.0 + ev_count * 8.0))
    time_sensitivity_score = 92.0 if (has_lateral and distinct_cats >= 2) else (78.0 if distinct_cats >= 2 else (60.0 if max_ev_sev >= 7.0 else 40.0))

    raw_inputs = {
        "severity": float(severity_score),
        "confidence": float(confidence_score),
        "asset_importance": float(asset_score),
        "recurrence": float(recurrence_score),
        "time_sensitivity": float(time_sensitivity_score),
    }
    contributions = {
        k: round(raw_inputs[k] * w[k], 2)
        for k in DEFAULT_PRIORITY_WEIGHTS
    }
    priority_score = int(min(max(round(sum(contributions.values())), 10), 99))
    priority_tier = (
        "P1" if priority_score >= 80 else
        "P2" if priority_score >= 65 else
        "P3" if priority_score >= 45 else
        "P4"
    )

    # ── 5. LEGACY COMPATIBLE `risk_score` (preserves canonical contract bounds)
    legacy_score = float(base_risk)
    legacy_factors: List[str] = []
    if ev_count >= 5:
        legacy_score += 6
        legacy_factors.append(f"Supporting event volume ({ev_count} records)")
    elif ev_count >= 3:
        legacy_score += 3
        legacy_factors.append(f"Multiple records ({ev_count} records)")
    else:
        legacy_factors.append(f"Initial event cluster ({ev_count} records)")

    if has_lateral:
        legacy_score += 8
        legacy_factors.append("Multi-stage correlation: Authentication pivot associated with internal remote service connections")

    if max_ev_sev >= 7.0:
        legacy_score += 4
        legacy_factors.append(f"Individual event severity peaked at {max_ev_sev:.1f}/10.0")

    if missing:
        penalty = len(missing) * 4
        legacy_score -= penalty
        legacy_factors.append(f"Epistemic uncertainty: Missing telemetry fields ({', '.join(missing)}), score reduced by {penalty}")

    final_risk_score = int(min(max(round(legacy_score), 10), 98))

    has_indep_corroboration = (distinct_sources >= 2) or (distinct_cats >= 2)
    evidence_quality = (
        "High" if (len(missing) == 0 and has_indep_corroboration and ev_count >= 3)
        else ("Medium" if len(missing) <= 1 and ev_count >= 3 else "Limited")
    )
    correlation_strength = (
        "Strong (Multi-Category)" if (has_lateral and distinct_cats >= 2)
        else ("Moderate (Multi-Source)" if has_indep_corroboration else "Single-Category Cluster")
    )

    confidence_breakdown = {
        "score": confidence_score,
        "label": confidence_label,
        "scale": "0-100 heuristic evidence index (not a calibrated statistical probability)",
        "repeated_observations": ev_count,
        "independent_source_count": distinct_sources,
        "independent_sources": sorted(distinct_sources_set),
        "independent_category_count": distinct_cats,
        "independent_categories": sorted(distinct_cats_set),
        "independent_corroboration_available": has_indep_corroboration,
        "verified_asset_context": asset_info["is_verified"],
        "formula": (
            "Confidence = RuleBaseline(35*rel) + RepeatedObsCap(<=7) + IndepSources(<=15) "
            "+ IndepCategories(<=15) + Timestamps(<=12) + Entities(<=10) + VerifiedContext(<=6) - MissingPenalty"
        ),
        "components": {
            "rule_baseline": rule_pts,
            "repeated_observations_capped": rep_pts,
            "independent_sources": src_pts,
            "independent_categories": cat_pts,
            "timestamp_completeness": ts_pts,
            "entity_coverage": entity_pts,
            "verified_context": context_pts,
        },
        "factors": conf_factors,
    }

    priority_breakdown = {
        "weights": w,
        "inputs": raw_inputs,
        "contributions": contributions,
        "asset_classification": asset_classification,
        "asset_verified": asset_info["is_verified"],
        "asset_rationale": asset_reason,
        "asset_priority_effect": asset_info["priority_effect"],
        "severity_factors": sev_factors,
        "confidence_factors": conf_factors,
        "confidence_breakdown": confidence_breakdown,
        "formula": "Priority = 0.40*Severity + 0.25*Confidence + 0.15*AssetImportance + 0.10*Recurrence + 0.10*TimeSensitivity",
        "epistemic_note": (
            "Severity, Confidence (0-100 index, NOT a probability), and Priority guide analyst triage order only; "
            "repeated single-source events do not constitute independent corroboration."
        ),
    }

    risk_assessment = {
        "score": final_risk_score,
        "indicator": severity_label,
        "severity": severity_label,
        "severity_score": severity_score,
        "confidence": confidence_label,
        "confidence_score": confidence_score,
        "confidence_breakdown": confidence_breakdown,
        "priority": priority_tier,
        "priority_score": priority_score,
        "asset_classification": asset_classification,
        "priority_breakdown": priority_breakdown,
        "contributing_factors": legacy_factors,
        "supporting_event_count": ev_count,
        "evidence_quality": evidence_quality,
        "correlation_strength": correlation_strength,
        "missing_information": missing,
        "uncertainty": "Heuristic assessment based solely on available telemetry; requires human analyst verification.",
        "score_explanation": (
            f"Severity={severity_score}/100 ({severity_label}), Confidence={confidence_score}/100 ({confidence_label}, heuristic index), "
            f"Priority={priority_tier} ({priority_score}/100), Asset={asset_classification} ({asset_score:.0f}/100)."
        ),
    }

    return {
        "risk_score": final_risk_score,
        "severity": severity_label,
        "severity_score": severity_score,
        "confidence": confidence_label,
        "confidence_score": confidence_score,
        "priority": priority_tier,
        "priority_score": priority_score,
        "asset_classification": asset_classification,
        "priority_breakdown": priority_breakdown,
        "risk_assessment": risk_assessment,
    }
