import io
import csv
import html
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.pdfgen import canvas

from mitre import ETHICAL_DISCLAIMER
from mitre_stix import (
    LATEST_OFFICIAL_ATTACK_VERSION,
    LATEST_OFFICIAL_RELEASE_DATE,
    OFFICIAL_ENTERPRISE_COUNTS_V20_1,
    check_mitre_version_status,
    is_valid_attack_version,
    load_stix_model,
    map_detection_to_mitre,
)
from prioritizer import evaluate_alert_prioritization
from report_validator import (
    SYNTHETIC_BANNER,
    build_evidence_grounded_correlation_explanation,
    build_network_and_host_context,
    detect_synthetic_telemetry,
    reconcile_report_counters,
    validate_report_integrity,
)


class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas for dynamic total page count (Page X of Y)
    and consistent running headers/footers across pages.
    """
    def __init__(self, *args, **kwargs):
        self._classification_label = kwargs.pop("classification_label", "TLP:AMBER  //  CONFIDENTIAL")
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, total_pages):
        page_w, _ = letter
        margin = 36

        if self._pageNumber > 1:
            self.setFont('Helvetica-Bold', 7.5)
            self.setFillColor(colors.HexColor('#0F172A'))
            self.drawString(margin, 766, "TRACEX")

            self.setFont('Helvetica', 7)
            self.setFillColor(colors.HexColor('#64748B'))
            self.drawString(margin + 46, 766, "•  SOC Forensic Incident Dossier")

            self.setFont('Helvetica-Bold', 6.5)
            self.setFillColor(colors.HexColor('#B45309' if "SYNTHETIC" in self._classification_label else '#94A3B8'))
            self.drawRightString(page_w - margin, 766, self._classification_label)

            self.setStrokeColor(colors.HexColor('#E2E8F0'))
            self.setLineWidth(0.5)
            self.line(margin, 760, page_w - margin, 760)

        self.setStrokeColor(colors.HexColor('#E2E8F0'))
        self.setLineWidth(0.5)
        self.line(margin, 26, page_w - margin, 26)

        self.setFont('Helvetica-Bold', 7)
        self.setFillColor(colors.HexColor('#0D9488'))
        self.drawString(margin, 16, "TRACEX")

        self.setFont('Helvetica', 6.5)
        self.setFillColor(colors.HexColor('#64748B'))
        self.drawString(margin + 44, 16, "•  Defensive Telemetry Correlation Platform  •  Preserved Log Telemetry")

        page_text = f"Page {self._pageNumber} of {total_pages}"
        self.setFont('Helvetica', 7)
        self.setFillColor(colors.HexColor('#64748B'))
        self.drawRightString(page_w - margin, 16, page_text)


def _format_timestamp_for_export(ts_str: Optional[str], date_format: str = "YYYY-MM-DD", time_format: str = "24h") -> str:
    """Apply user-selected date/time formatting to a normalized UTC timestamp."""
    if not ts_str:
        return "Not recorded"
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return ts_str

    if date_format == "DD-MM-YYYY":
        date_part = dt.strftime("%d-%m-%Y")
    elif date_format == "MM-DD-YYYY":
        date_part = dt.strftime("%m-%d-%Y")
    elif date_format == "DD/MM/YYYY":
        date_part = dt.strftime("%d/%m/%Y")
    else:
        date_part = dt.strftime("%Y-%m-%d")

    if time_format == "12h":
        time_part = dt.strftime("%I:%M:%S %p")
    else:
        time_part = dt.strftime("%H:%M:%S")

    return f"{date_part} {time_part} UTC"


def format_ts_utc(ts: Optional[str], date_format: str = "YYYY-MM-DD", time_format: str = "24h") -> str:
    if not ts:
        return "Not recorded"
    return _format_timestamp_for_export(ts, date_format, time_format)


def _wrap_raw_record_html(raw_msg: str, line_len: int = 86) -> str:
    """
    Formats a complete raw telemetry record for ReportLab Paragraph wrapping WITHOUT
    silently dropping or truncating a single character.
    Uses explicit <br/> breaks so extracted PDF text preserves all characters modulo whitespace.
    """
    text = str(raw_msg or "")
    lines: List[str] = []
    # Split long lines cleanly along JSON key boundaries or fixed chunk limits
    for segment in text.splitlines() or [text]:
        cur = segment
        while len(cur) > line_len:
            # Prefer breaking right after ', ' or ' ' within [40, line_len]
            split_at = cur.rfind(", ", 30, line_len + 1)
            if split_at != -1:
                split_at += 2
            else:
                split_at = cur.rfind(" ", 30, line_len + 1)
                if split_at != -1:
                    split_at += 1
                else:
                    split_at = line_len
            lines.append(html.escape(cur[:split_at]))
            cur = cur[split_at:]
        if cur:
            lines.append(html.escape(cur))
    return "<br/>".join(lines) if lines else "Not recorded"


def _resolve_score_info(primary_alert: Dict[str, Any], chronological_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Verifies or computes Severity, Confidence, and Priority scores using the backend prioritizer,
    returning full calculation methodology, contributing factors, missing telemetry, and asset context.
    """
    rule_id = str(primary_alert.get("rule_id") or "RULE-SEC-002-BRUTE-FORCE")
    has_lateral = bool(primary_alert.get("targeted_hosts")) or any(
        str(e.get("category") or "").upper() == "NETWORK" and e.get("port") in (22, 445, 3389, 5985, 5986)
        for e in chronological_events
    )
    primary_user = primary_alert.get("primary_user")
    primary_ip = primary_alert.get("primary_ip")
    primary_host = primary_alert.get("primary_host")
    targeted_hosts = primary_alert.get("targeted_hosts") or []

    missing_entities: List[str] = []
    if not primary_user:
        missing_entities.append("primary user account")
    if not primary_ip:
        missing_entities.append("source IP")
    if not primary_host:
        missing_entities.append("primary host")

    # Estimate default rule parameters consistent with RULE_CONFIGS / rule_engine
    base_risk_map = {"Critical": 90, "High": 75, "Medium": 60, "Low": 35}
    rule_sev = str(primary_alert.get("severity") or "Medium")
    base_risk = base_risk_map.get(rule_sev, 60)
    if "BRUTE-FORCE" in rule_id:
        base_risk = 72
    elif "PIVOT" in rule_id:
        base_risk = 90
    elif "EGRESS" in rule_id:
        base_risk = 80
    elif "PRIVILEGE" in rule_id:
        base_risk = 65

    prio_reliability = 0.92 if "PIVOT" in rule_id else (0.85 if "BRUTE-FORCE" in rule_id else 0.80)

    computed = evaluate_alert_prioritization(
        rule_severity=rule_sev,
        base_risk=base_risk,
        supporting_events=chronological_events,
        rule_id=rule_id,
        has_lateral=has_lateral,
        missing_entities=missing_entities if not primary_alert.get("priority_breakdown") else [],
        primary_host=primary_host,
        targeted_hosts=targeted_hosts,
        rule_reliability=prio_reliability,
    )

    stored_bd = primary_alert.get("priority_breakdown") or {}
    has_new_schema_bd = bool(
        stored_bd
        and stored_bd.get("inputs")
        and stored_bd.get("contributions")
        and stored_bd.get("confidence_breakdown")
        and stored_bd.get("asset_classification")
    )
    historical_recalibrated = False
    legacy_stored_note = None

    if has_new_schema_bd:
        sev_score = int(primary_alert.get("severity_score") or computed["severity_score"])
        conf_score = int(primary_alert.get("confidence_score") or computed["confidence_score"])
        prio_score = int(primary_alert.get("priority_score") or computed["priority_score"])
        conf_label = str(primary_alert.get("confidence") or computed["confidence"])
        prio_label = str(primary_alert.get("priority") or computed["priority"])
        sev_label = str(primary_alert.get("severity") or computed["severity"])
        risk_score = int(primary_alert.get("risk_score") or computed["risk_score"])
        bd = stored_bd

        contribs = bd.get("contributions") or {}
        formula_sum = round(sum(float(v) for v in contribs.values()))
        formula_ok = abs(formula_sum - prio_score) <= 1 if contribs else True
        sev_diff_ok = abs(sev_score - int(round(float((bd.get("inputs") or {}).get("severity", sev_score))))) <= 1
        conf_diff_ok = abs(conf_score - int(round(float((bd.get("inputs") or {}).get("confidence", conf_score))))) <= 1
        matches_prioritizer = formula_ok and sev_diff_ok and conf_diff_ok
        consistency_note = (
            "Verified against stored backend prioritizer breakdown"
            if matches_prioritizer
            else f"Score mismatch: stored priority={prio_score} vs formula sum={formula_sum}"
        )
    else:
        # Either no breakdown stored or legacy pre-refinement breakdown (which counted repeated events as corroboration):
        # Always recalculate using refined prioritizer without altering stored DB rows.
        old_conf = primary_alert.get("confidence_score")
        old_prio = primary_alert.get("priority_score")
        sev_score = computed["severity_score"]
        conf_score = computed["confidence_score"]
        prio_score = computed["priority_score"]
        conf_label = computed["confidence"]
        prio_label = computed["priority"]
        sev_label = computed["severity"]
        risk_score = int(primary_alert.get("risk_score") or computed["risk_score"])
        bd = computed["priority_breakdown"]
        matches_prioritizer = True

        if stored_bd and (old_conf != conf_score or old_prio != prio_score):
            historical_recalibrated = True
            legacy_stored_note = (
                f"Historical DB row retained legacy uncalibrated scores (Conf={old_conf}, Pri={old_prio}); "
                f"recalibrated live to Conf={conf_score}/100 ({conf_label}), Asset={bd.get('asset_classification')}, "
                f"Pri={prio_label} ({prio_score}/100)."
            )
            consistency_note = legacy_stored_note
        elif not stored_bd and primary_alert.get("priority_score") is not None and abs(int(primary_alert["priority_score"]) - computed["priority_score"]) > 3:
            matches_prioritizer = False
            consistency_note = f"Mismatch: alert priority_score={primary_alert['priority_score']} vs prioritizer={computed['priority_score']}"
        else:
            consistency_note = "Computed cleanly from calibrated backend prioritizer"

    # Build explicit missing-information & unavailable asset context disclosures
    missing_notes = list(missing_entities)
    if not bd.get("asset_verified"):
        missing_notes.append("Verified CMDB / asset inventory mapping unavailable")
    if not (bd.get("confidence_breakdown") or {}).get("independent_corroboration_available"):
        missing_notes.append("Independent secondary telemetry source or cross-category corroboration unavailable")
    if not any("mfa" in str(e.get("raw_log") or "").lower() for e in chronological_events):
        missing_notes.append("MFA verification / identity provider session status unavailable")
    if not any((e.get("category") or "").upper() in ("SYSTEM", "PROCESS") for e in chronological_events):
        missing_notes.append("Endpoint EDR process tree telemetry unavailable in incident scope")
    unavailable_asset_context = (
        f"Asset Classification: {bd.get('asset_classification', 'Unknown')}. "
        f"{bd.get('asset_rationale', '')} {bd.get('asset_priority_effect', '')}"
    ).strip()

    return {
        "severity": sev_label,
        "severity_score": sev_score,
        "confidence": conf_label,
        "confidence_score": conf_score,
        "priority": prio_label,
        "priority_score": prio_score,
        "risk_score": risk_score,
        "asset_classification": bd.get("asset_classification", "Unknown"),
        "priority_breakdown": bd,
        "historical_recalibrated": historical_recalibrated,
        "legacy_stored_note": legacy_stored_note,
        "missing_information": missing_notes,
        "unavailable_asset_context": unavailable_asset_context,
        "matches_prioritizer": matches_prioritizer,
        "consistency_note": consistency_note,
    }


def _resolve_mitre_mappings(
    primary_alert: Dict[str, Any],
    chronological_events: List[Dict[str, Any]],
    alert_version: str,
) -> List[Dict[str, Any]]:
    """
    Ensures every MITRE ATT&CK mapping separates Rule, Analytic, Evidence Sufficiency,
    and Incident Mapping statuses cleanly and never labels a technique Validated without evidence.
    """
    raw_items = primary_alert.get("mitre_mappings") or primary_alert.get("mitre_tactics") or []
    if not raw_items:
        return []

    rule_id = str(primary_alert.get("rule_id") or "RULE-UNKNOWN")
    needs_reground = any(
        not (
            m.get("rule_validation_status")
            and m.get("analytic_validation_status")
            and m.get("evidence_sufficiency")
            and (m.get("mapping_status") or m.get("validation_status"))
        )
        for m in raw_items
    )

    if needs_reground and chronological_events:
        cand_ids = [m["id"] for m in raw_items if m.get("id")]
        stix_model = None
        if is_valid_attack_version(alert_version):
            try:
                loaded = load_stix_model(alert_version)
                if loaded.get("techniques"):
                    stix_model = loaded
            except Exception:
                stix_model = None
        if stix_model is None:
            stix_model = load_stix_model()
        return map_detection_to_mitre(
            technique_candidates=cand_ids,
            supporting_events=chronological_events,
            rule_id=rule_id,
            min_events_for_validation=min(2, max(1, len(chronological_events))),
            stix_model=stix_model,
        )

    # Normalize aliases cleanly when already evaluated
    normalized: List[Dict[str, Any]] = []
    for m in raw_items:
        item = dict(m)
        vstat = item.get("mapping_status") or item.get("validation_status") or "Candidate"
        item["validation_status"] = vstat
        item["mapping_status"] = vstat
        item.setdefault("rule_validation_status", f"Rule Triggered ({rule_id})")
        item.setdefault("analytic_validation_status", "Candidate")
        item.setdefault("evidence_sufficiency", "Sufficient" if vstat == "Validated" else ("Partial" if vstat == "Candidate" else "Insufficient"))
        item.setdefault("evidence_sufficiency_detail", item.get("reasoning") or "See supporting Data Components.")
        item.setdefault(
            "validation_evidence",
            f"Rule: {item['rule_validation_status']} | Analytics: {item['analytic_validation_status']} | "
            f"Available DCs: {', '.join(item.get('available_telemetry') or []) or 'None'} | "
            f"Events: {', '.join((item.get('supporting_event_ids') or [])[:10]) or 'None'}",
        )
        normalized.append(item)
    return normalized


def prepare_pdf_report_context(
    alert: Optional[Dict[str, Any]] = None,
    case: Optional[Dict[str, Any]] = None,
    notes: Optional[List[Dict[str, Any]]] = None,
    all_events: Optional[List[Dict[str, Any]]] = None,
    all_alerts: Optional[List[Dict[str, Any]]] = None,
    stats: Optional[Dict[str, Any]] = None,
    date_format: str = "YYYY-MM-DD",
    time_format: str = "24h",
    is_general_report: bool = False,
) -> Dict[str, Any]:
    """Builds the deterministic, validated data context consumed by the PDF renderer & validator."""
    events_list = list(all_events or (alert.get("supporting_events", []) if alert else []))
    alerts_list = list(all_alerts or ([alert] if alert else []))
    total_records = len(events_list) if stats is None else stats.get("total_records", stats.get("total_events", len(events_list)))

    if total_records == 0 and not alert:
        return {
            "is_empty_state": True,
            "total_records": 0,
            "events_list": [],
            "alerts_list": [],
        }

    primary_alert = dict(alert or (alerts_list[0] if alerts_list else {}))
    is_general_summary_no_alert = (not alert) and (len(alerts_list) == 0)

    # Merge incident-linked events completely so NO supporting event is omitted by DB sampling caps
    events_by_id = {e["id"]: e for e in events_list if e.get("id")}
    supporting_map: Dict[str, Dict[str, Any]] = {}
    for e in (primary_alert.get("supporting_events") or []):
        if e.get("id"):
            supporting_map[e["id"]] = e
    for eid in (primary_alert.get("supporting_event_ids") or []):
        if eid not in supporting_map and eid in events_by_id:
            supporting_map[eid] = events_by_id[eid]

    if supporting_map:
        supporting_events = list(supporting_map.values())
    elif is_general_summary_no_alert:
        supporting_events = events_list
    else:
        supporting_events = list(primary_alert.get("supporting_events") or events_list)

    chronological_events = sorted(supporting_events, key=lambda x: (x.get("timestamp") or "", str(x.get("id") or "")))
    timeline_events = list(chronological_events)
    raw_evidence_events = list(chronological_events)

    counters = reconcile_report_counters(
        primary_alert=primary_alert,
        supporting_events=chronological_events,
        events_list=events_list,
        alerts_list=alerts_list,
        stats=stats,
    )
    synthetic_info = detect_synthetic_telemetry(
        chronological_events or events_list,
        alert=primary_alert,
        stats=stats,
    )
    alert_mitre_ver = primary_alert.get("mitre_version")
    mitre_version_status = check_mitre_version_status(alert_mitre_ver)
    mitre_items = _resolve_mitre_mappings(
        primary_alert,
        chronological_events,
        alert_mitre_ver or mitre_version_status["active_version"],
    )
    try:
        active_stix = load_stix_model()
        imp_counts = {
            "techniques": len(active_stix.get("techniques") or {}),
            "detection_strategies": len(active_stix.get("detection_strategies") or []),
            "analytics": len(active_stix.get("analytics") or []),
            "data_components": len(active_stix.get("data_components") or []),
        }
        mitre_coverage_scope = {
            "active_version": active_stix.get("version") or mitre_version_status["active_version"],
            "is_partial": imp_counts["techniques"] < OFFICIAL_ENTERPRISE_COUNTS_V20_1["techniques"],
            "imported": imp_counts,
            "official_reference": OFFICIAL_ENTERPRISE_COUNTS_V20_1,
        }
    except Exception:
        mitre_coverage_scope = None
    network_ctx = build_network_and_host_context(primary_alert, chronological_events)
    correlation_info = build_evidence_grounded_correlation_explanation(primary_alert, chronological_events)
    score_info = _resolve_score_info(primary_alert, chronological_events)

    return {
        "is_empty_state": False,
        "is_general_report": is_general_report,
        "is_general_summary_no_alert": is_general_summary_no_alert,
        "primary_alert": primary_alert,
        "case": case,
        "notes": notes or [],
        "events_pool": events_list,
        "alerts_list": alerts_list,
        "chronological_events": chronological_events,
        "timeline_events": timeline_events,
        "raw_evidence_events": raw_evidence_events,
        "counters": counters,
        "synthetic_info": synthetic_info,
        "mitre_version_status": mitre_version_status,
        "mitre_coverage_scope": mitre_coverage_scope,
        "mitre_items": mitre_items,
        "network_context": network_ctx,
        "correlation_info": correlation_info,
        "score_info": score_info,
        "date_format": date_format,
        "time_format": time_format,
    }


def generate_pdf_report(
    alert: Optional[Dict[str, Any]] = None,
    case: Optional[Dict[str, Any]] = None,
    notes: Optional[List[Dict[str, Any]]] = None,
    all_events: Optional[List[Dict[str, Any]]] = None,
    all_alerts: Optional[List[Dict[str, Any]]] = None,
    stats: Optional[Dict[str, Any]] = None,
    date_format: str = "YYYY-MM-DD",
    time_format: str = "24h",
    is_general_report: bool = False,
    validate: bool = True,
) -> bytes:
    ctx = prepare_pdf_report_context(
        alert=alert,
        case=case,
        notes=notes,
        all_events=all_events,
        all_alerts=all_alerts,
        stats=stats,
        date_format=date_format,
        time_format=time_format,
        is_general_report=is_general_report,
    )

    if validate:
        validate_report_integrity(ctx, pdf_bytes=None, strict=True)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=38,
        bottomMargin=34,
        pageCompression=0,
    )

    styles = getSampleStyleSheet()
    h1_style = ParagraphStyle('DocH1', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=13, leading=16, textColor=colors.HexColor('#0F172A'), spaceAfter=0)
    subtitle_style = ParagraphStyle('DocSub', parent=styles['Normal'], fontName='Helvetica', fontSize=6.8, leading=9, textColor=colors.HexColor('#64748B'))
    h2_style = ParagraphStyle('DocH2', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=8.5, leading=11, textColor=colors.HexColor('#0F172A'), spaceBefore=5, spaceAfter=2.5)
    h3_style = ParagraphStyle('DocH3', parent=styles['Heading3'], fontName='Helvetica-Bold', fontSize=7.5, leading=9.5, textColor=colors.HexColor('#1E293B'), spaceBefore=3, spaceAfter=1.5)
    body_style = ParagraphStyle('DocBody', parent=styles['Normal'], fontName='Helvetica', fontSize=7, leading=9.2, textColor=colors.HexColor('#334155'))
    mono_style = ParagraphStyle('DocMono', parent=styles['Normal'], fontName='Courier', fontSize=5.7, leading=7.2, textColor=colors.HexColor('#0F172A'))
    meta_label = ParagraphStyle('DocMetaLabel', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=6.4, leading=8.0, textColor=colors.HexColor('#475569'))
    meta_val = ParagraphStyle('DocMetaVal', parent=styles['Normal'], fontName='Helvetica', fontSize=6.9, leading=8.6, textColor=colors.HexColor('#0F172A'))
    th_style = ParagraphStyle('DocTH', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=6.5, leading=8.2, textColor=colors.HexColor('#1E293B'))
    td_style = ParagraphStyle('DocTD', parent=styles['Normal'], fontName='Helvetica', fontSize=6.4, leading=8.2, textColor=colors.HexColor('#1E293B'))
    disclaimer_style = ParagraphStyle('DocDisclaimer', parent=styles['Normal'], fontName='Helvetica-Oblique', fontSize=6.0, leading=7.8, textColor=colors.HexColor('#64748B'))
    callout_style = ParagraphStyle('DocCallout', parent=styles['Normal'], fontName='Helvetica', fontSize=6.7, leading=8.6, textColor=colors.HexColor('#1E293B'))

    elements = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # =========================================================================
    # EMPTY STATE REPORT
    # =========================================================================
    if ctx["is_empty_state"]:
        hdr_data = [[
            Paragraph("<b>TRACEX</b><br/><font size=6.5 color='#0D9488'><b>CYBERSECURITY INVESTIGATION ENGINE • FORENSIC AUDIT</b></font>", h1_style),
            Paragraph(f"<b>REPORT:</b> TraceX Empty Investigation State<br/><b>GENERATED:</b> {now_str}<br/><b>CLASSIFICATION:</b> TLP:AMBER — INTERNAL SOC USE ONLY", subtitle_style),
        ]]
        hdr_tbl = Table(hdr_data, colWidths=[310, 230])
        hdr_tbl.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 0)]))
        elements.append(hdr_tbl)
        elements.append(Spacer(1, 3))
        elements.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor('#0D9488'), spaceBefore=2, spaceAfter=8))

        elements.append(Paragraph("<b>Investigation Engine Status: Ready (Clean State)</b>", h2_style))
        elements.append(Paragraph(
            "No telemetry logs or attack datasets have been ingested into the TraceX correlation pipeline during this session. "
            "All detection counters, correlation graph topologies, and forensic timelines remain at zero. "
            "No synthetic anomalies or speculative incident records have been fabricated.",
            body_style,
        ))
        elements.append(Spacer(1, 8))

        zero_tbl = Table([
            [Paragraph("<b>PROCESSED RECORDS</b>", meta_label), Paragraph("<b>DETECTION ALERTS (&gt;=8.0)</b>", meta_label), Paragraph("<b>CORRELATED ALERTS</b>", meta_label), Paragraph("<b>VALIDATION ERRORS</b>", meta_label)],
            [Paragraph("<font size=10 color='#0F172A'><b>0</b></font>", meta_val), Paragraph("<font size=10 color='#0F172A'><b>0</b></font>", meta_val), Paragraph("<font size=10 color='#0F172A'><b>0</b></font>", meta_val), Paragraph("<font size=10 color='#0F172A'><b>0</b></font>", meta_val)],
        ], colWidths=[135, 135, 135, 135])
        zero_tbl.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')), ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')), ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')), ('PADDING', (0, 0), (-1, -1), 4)]))
        elements.append(zero_tbl)
        elements.append(Spacer(1, 14))
        elements.append(Paragraph(f"<i>{html.escape(ETHICAL_DISCLAIMER)}</i>", disclaimer_style))
        elements.append(Spacer(1, 4))
        elements.append(Paragraph("<b>AUDIT NOTICE:</b> Generated from local SQLite telemetry records. Findings represent correlation hypotheses requiring human analyst corroboration.", disclaimer_style))

        doc.build(elements, canvasmaker=NumberedCanvas)
        buffer.seek(0)
        return buffer.getvalue()

    # =========================================================================
    # POPULATED INCIDENT INVESTIGATION DOSSIER
    # =========================================================================
    primary_alert = ctx["primary_alert"]
    chronological_events = ctx["chronological_events"]
    counters = ctx["counters"]
    synth = ctx["synthetic_info"]
    m_ver = ctx["mitre_version_status"]
    mitre_items = ctx["mitre_items"]
    net_ctx = ctx["network_context"]
    corr_info = ctx["correlation_info"]
    score_info = ctx["score_info"]
    events_list = ctx["events_pool"]

    first_seen_str = format_ts_utc(primary_alert.get("first_seen") or (chronological_events[0].get("timestamp") if chronological_events else None), date_format, time_format)
    last_seen_str = format_ts_utc(primary_alert.get("last_seen") or (chronological_events[-1].get("timestamp") if chronological_events else None), date_format, time_format)

    alert_id = html.escape(str(primary_alert.get("id") or ("GENERAL-SUMMARY" if ctx["is_general_summary_no_alert"] else "ALT-UNASSIGNED")))
    case_id = html.escape(str((case.get("id") if case else primary_alert.get("case_id")) or "Unassigned"))
    actual_status = html.escape(str((case.get("status") if case else primary_alert.get("status")) or "New").upper())
    classification_hdr = "SYNTHETIC TEST DATA  //  TLP:CLEAR" if synth["is_synthetic"] else "TLP:AMBER  //  CONFIDENTIAL"

    # 1. Header Banner
    header_table = Table([[
        Paragraph("<b>TRACEX</b><br/><font size=6.5 color='#0D9488'><b>CYBERSECURITY INCIDENT INVESTIGATION DOSSIER</b></font>", h1_style),
        Paragraph(
            f"<b>STATUS:</b> {actual_status}  |  <b>DATA:</b> {'SYNTHETIC TEST' if synth['is_synthetic'] else 'TLP:AMBER'}<br/>"
            f"<b>ALERT:</b> {alert_id}  |  <b>CASE:</b> {case_id}<br/>"
            f"<b>GENERATED:</b> {html.escape(now_str)}",
            subtitle_style,
        ),
    ]], colWidths=[295, 245])
    header_table.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 0)]))
    elements.append(header_table)
    elements.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor('#0D9488'), spaceBefore=2, spaceAfter=4))

    # Mandatory Synthetic Test Data Disclosure Banner (Req #7)
    if synth["is_synthetic"]:
        synth_tbl = Table([[
            Paragraph(
                f"<b>{html.escape(SYNTHETIC_BANNER)}</b><br/>"
                f"<font size='6.2'>Synthetic Indicators Detected: {html.escape('; '.join(synth['indicators']))}. "
                "Do not interpret or present these events as a verified live production compromise.</font>",
                callout_style,
            )
        ]], colWidths=[540])
        synth_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#FEF2F2')),
            ('BOX', (0, 0), (-1, -1), 0.9, colors.HexColor('#DC2626')),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))
        elements.append(synth_tbl)
        elements.append(Spacer(1, 4))

    # 2. Separated Incident-Scope vs Global-Database Metrics Ribbon (Req #1)
    db_tr = counters["db_time_range"]
    db_window = (
        f"{format_ts_utc(db_tr.get('first_seen'), date_format, time_format)} to "
        f"{format_ts_utc(db_tr.get('last_seen'), date_format, time_format)}"
        if db_tr.get("first_seen") else "Active DB Scope"
    )
    metric_cards = [
        [
            Paragraph("<b>INCIDENT EVENTS</b>", meta_label),
            Paragraph("<b>INCIDENT TRIGGERS (&gt;=8.0)</b>", meta_label),
            Paragraph("<b>GLOBAL DB RECORDS</b>", meta_label),
            Paragraph(f"<b>DB DETECTIONS (&gt;={counters['det_threshold']:.1f}) / CORR. ALERTS</b>", meta_label),
        ],
        [
            Paragraph(
                f"<font size=8.5 color='#0F172A'><b>{counters['incident_event_count']:,}</b></font> "
                f"<font size=6.2 color='#475569'>({counters['incident_elevated_or_failed']} fail/elevated)</font>",
                meta_val,
            ),
            Paragraph(
                f"<font size=8.5 color='#0F172A'><b>{counters['incident_high_sev_triggers']:,}</b></font> "
                f"<font size=6.2 color='#475569'>(max {counters['incident_max_severity_score']:.1f}/10)</font>",
                meta_val,
            ),
            Paragraph(
                f"<font size=8.5 color='#0F172A'><b>{counters['global_total_records']:,}</b></font> "
                f"<font size=6.2 color='#475569'>({counters['global_elevated_or_failed']:,} elevated/fail)</font>",
                meta_val,
            ),
            Paragraph(
                f"<font size=8.5 color='#B91C1C'><b>{counters['global_detection_alerts']:,}</b></font> det / "
                f"<font size=8.5 color='#B45309'><b>{counters['global_correlated_alerts']:,}</b></font> corr",
                meta_val,
            ),
        ],
    ]
    summary_table = Table(metric_cards, colWidths=[125, 130, 140, 145])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 3),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 2))

    # Counter Reconciliation & Sampling Disclosure (Req #1 & #4)
    loaded_count = len(events_list)
    g_total = counters["global_total_records"]
    if (is_general_report or not alert) and g_total > loaded_count:
        scope_note = (
            f"<b>EXPORT SCOPE (TRUNCATED GENERAL SAMPLE / INCIDENT COMPLETE):</b> General database view sampled "
            f"{loaded_count:,} of {g_total:,} records (5,000-row query cap, DB window {html.escape(db_window)}); "
            f"100% of {len(chronological_events):,} incident-linked supporting event(s) are preserved below without sampling loss."
        )
    elif g_total > loaded_count:
        scope_note = (
            f"<b>EXPORT SCOPE (INCIDENT COMPLETE / GLOBAL SUMMARY):</b> All {len(chronological_events):,} incident-linked "
            f"supporting event(s) are preserved; global DB sample cap is 5,000 of {g_total:,} records ({html.escape(db_window)})."
        )
    else:
        scope_note = (
            f"<b>EXPORT SCOPE (COMPLETE):</b> All {len(chronological_events):,} incident-linked event(s) and "
            f"{g_total:,} total DB records ({html.escape(db_window)}) are included."
        )
    elements.append(Paragraph(f"{html.escape(counters['reconciliation_note'])}", disclaimer_style))
    elements.append(Paragraph(scope_note, disclaimer_style))
    elements.append(Spacer(1, 3))

    # 3. Entity Attribution, IP/Host Context & MITRE Version Metadata (Req #5 & #8)
    risk_score = score_info["risk_score"]
    risk_color = '#B91C1C' if risk_score >= 70 else ('#B45309' if risk_score >= 40 else '#0D9488')
    safe_title = html.escape(str(primary_alert.get('title') or 'TraceX Telemetry Investigation Summary'))
    safe_user = html.escape(str(primary_alert.get("primary_user") or "Not specified"))

    src_ip_lines = [html.escape(info["label"]) for info in net_ctx["source_ips"][:5]]
    if len(net_ctx["source_ips"]) > 5:
        src_ip_lines.append(f"... (+{len(net_ctx['source_ips']) - 5} additional distinct IPs)")
    src_ip_display = f"{len(net_ctx['source_ips'])} unique IP(s): " + "; ".join(src_ip_lines) if src_ip_lines else "Not recorded"

    involved_host_display = "; ".join(
        f"{html.escape(h['host'])} [{html.escape(h['classification'])}]"
        for h in net_ctx["involved_hosts"] if h.get("host")
    ) or "Not specified"

    if net_ctx["remote_targeted_hosts"]:
        targets_display = "; ".join(
            f"{html.escape(h['host'])} [{html.escape(h['classification'])}]"
            for h in net_ctx["remote_targeted_hosts"] if h.get("host")
        )
    elif net_ctx["local_endpoint_hosts"]:
        targets_display = (
            f"Self-targeted reporting host only ({html.escape(', '.join(net_ctx['local_endpoint_hosts']))}); "
            "0 distinct remote hosts targeted"
        )
    else:
        targets_display = "None identified"

    dst_ips_display = (
        f"{len(net_ctx['dest_ips'])} IP(s): "
        + "; ".join(html.escape(d["label"]) for d in net_ctx["dest_ips"][:4])
        + (f" (+{len(net_ctx['dest_ips']) - 4} more)" if len(net_ctx["dest_ips"]) > 4 else "")
    ) if net_ctx["dest_ips"] else "None recorded"

    att_ver_str = (
        f"Mapped: v{html.escape(m_ver['alert_version'])} | Active Engine: v{html.escape(m_ver['active_version'])} "
        f"(Latest Official: v{html.escape(LATEST_OFFICIAL_ATTACK_VERSION)}, {LATEST_OFFICIAL_RELEASE_DATE})"
    )
    if m_ver["is_alert_outdated"]:
        att_ver_str += " — <b>OUTDATED MAPPING NOTICE</b>"

    alert_meta_data = [
        [
            Paragraph("<b>Incident Title:</b>", meta_label),
            Paragraph(f"<b>{safe_title}</b>", meta_val),
            Paragraph("<b>Triage Matrix:</b>", meta_label),
            Paragraph(
                f"<font color='{risk_color}'><b>{html.escape(score_info['severity'].upper())} ({score_info['severity_score']}/100)</b></font> • "
                f"Conf: <b>{html.escape(score_info['confidence'])} ({score_info['confidence_score']}/100 heuristic)</b> • "
                f"Pri: <b>{html.escape(score_info['priority'])} ({score_info['priority_score']}/100)</b>",
                meta_val,
            ),
        ],
        [
            Paragraph("<b>Target Account:</b>", meta_label),
            Paragraph(safe_user, meta_val),
            Paragraph("<b>Observed Source IP(s):</b>", meta_label),
            Paragraph(src_ip_display, meta_val),
        ],
        [
            Paragraph("<b>Involved Host(s):</b>", meta_label),
            Paragraph(involved_host_display, meta_val),
            Paragraph("<b>Targeted Endpoints:</b>", meta_label),
            Paragraph(targets_display, meta_val),
        ],
        [
            Paragraph("<b>Destination IP(s):</b>", meta_label),
            Paragraph(dst_ips_display, meta_val),
            Paragraph("<b>VPN / NAT Gateway:</b>", meta_label),
            Paragraph(
                "Verified in telemetry" if net_ctx["vpn_or_nat_verified"] else "Not verified (no gateway/NAT indicator in logs)",
                meta_val,
            ),
        ],
        [
            Paragraph("<b>Observed Window:</b>", meta_label),
            Paragraph(f"{html.escape(first_seen_str)} to {html.escape(last_seen_str)}", meta_val),
            Paragraph("<b>ATT&amp;CK Version:</b>", meta_label),
            Paragraph(att_ver_str, meta_val),
        ],
    ]
    meta_table = Table(alert_meta_data, colWidths=[85, 185, 92, 178])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 2.4),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 2))
    elements.append(Paragraph(f"<b>Network Attribution Boundary:</b> {html.escape(net_ctx['ip_attribution_note'])}", disclaimer_style))
    if m_ver["notices"]:
        prefix = "OUTDATED MAPPING NOTICE — ATT&amp;CK Version Notice:" if m_ver["is_alert_outdated"] else "ATT&amp;CK Version Notice:"
        elements.append(Paragraph(f"<b>{prefix}</b> {html.escape(' '.join(m_ver['notices']))}", disclaimer_style))
    elements.append(Spacer(1, 3))

    # 4. Section 1: Executive Summary & Evidence-Grounded Correlation Rationale (Req #3)
    elements.append(Paragraph("<b>1. Incident Executive Summary &amp; Evidence-Grounded Detection Rationale</b>", h2_style))
    safe_what = html.escape(str(primary_alert.get('what_happened') or corr_info["explanation"]))
    elements.append(Paragraph(safe_what, body_style))
    elements.append(Spacer(1, 2))

    why_table = Table([[
        Paragraph(f"<b>CORRELATION RATIONALE (EVENT-VERIFIED):</b> {html.escape(corr_info['explanation'])}", callout_style)
    ]], colWidths=[540])
    why_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#EFF6FF')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#BFDBFE')),
        ('PADDING', (0, 0), (-1, -1), 3),
    ]))
    elements.append(why_table)
    elements.append(Spacer(1, 2))
    for obs in corr_info["observations"]:
        elements.append(Paragraph(f"• {html.escape(obs)}", body_style))
    elements.append(Spacer(1, 3))

    # 5. Section 2: MITRE ATT&CK Evidence-Grounded Mapping (Req #2, #4, #8)
    elements.append(Paragraph("<b>2. MITRE ATT&amp;CK Framework Mapping, Coverage Scope &amp; Validation Evidence</b>", h2_style))
    cov_scope = ctx.get("mitre_coverage_scope")
    if cov_scope:
        imp = cov_scope["imported"]
        off = cov_scope["official_reference"]
        scope_banner = (
            f"<b>ATT&amp;CK Coverage Scope (v{html.escape(str(cov_scope['active_version']))} — "
            f"{'Partial Enterprise Subgraph' if cov_scope['is_partial'] else 'Complete'}):</b> "
            f"Imported Techniques: <b>{imp['techniques']}/{off['techniques']}</b> | "
            f"Detection Strategies (DET): <b>{imp['detection_strategies']}/{off['detection_strategies']}</b> | "
            f"Analytics (AN): <b>{imp['analytics']}/{off['analytics']}</b> | "
            f"Data Components (DC): <b>{imp['data_components']}/{off['data_components']}</b>. "
            f"{imp['techniques']} technique(s) evaluated locally; {max(0, off['techniques'] - imp['techniques'])} remaining Enterprise techniques are unimported/unassessed."
        )
        elements.append(Paragraph(scope_banner, disclaimer_style))
        elements.append(Spacer(1, 2))
    if not mitre_items:
        mitre_tbl = Table([
            [Paragraph("<b>Technique</b>", th_style), Paragraph("<b>Tactic</b>", th_style), Paragraph("<b>DET / Analytics / Required DCs</b>", th_style), Paragraph("<b>Telemetry &amp; Validation</b>", th_style), Paragraph("<b>Statuses</b>", th_style)],
            [Paragraph("N/A", td_style), Paragraph("N/A", td_style), Paragraph("No ATT&amp;CK technique linked", td_style), Paragraph("Review raw telemetry below", td_style), Paragraph("Not Mapped", td_style)],
        ], colWidths=[72, 72, 146, 155, 95])
        mitre_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('PADDING', (0, 0), (-1, -1), 2.5),
        ]))
        elements.append(mitre_tbl)
    else:
        mitre_tbl_data = [[
            Paragraph("<b>Technique &amp; Tactic</b>", th_style),
            Paragraph("<b>Detection Strategy &amp; Analytics</b>", th_style),
            Paragraph("<b>Required DCs vs Available Telemetry</b>", th_style),
            Paragraph("<b>Supporting IDs &amp; Validation Evidence</b>", th_style),
            Paragraph("<b>Separated Validation Statuses</b>", th_style),
        ]]
        for m in mitre_items:
            tid = html.escape(str(m.get("id", "N/A")))
            tname = html.escape(str(m.get("name", "N/A")))
            tactic = html.escape(str(m.get("tactic", "N/A")))
            dets = m.get("detection_strategies") or []
            det_str = ", ".join(f"{d.get('id')} ({d.get('name', '')})" for d in dets if d.get("id")) or "None in bundle"
            ans = m.get("analytics") or []
            an_lines = [f"{a.get('id')} [{', '.join(a.get('platforms') or ['Any'])}]: {a.get('analytic_status', 'Assessed')}" for a in ans[:5]]
            if len(ans) > 5:
                an_lines.append(f"+{len(ans) - 5} more analytics")
            an_str = "<br/>".join(html.escape(x) for x in an_lines) if an_lines else "None linked"

            req_dc_str = ", ".join(f"{d.get('id')} ({d.get('name')})" for d in (m.get("required_data_components") or [])) or "None"
            avail_str = ", ".join(str(x) for x in (m.get("available_telemetry") or [])) or "None"
            miss_str = ", ".join(str(x) for x in (m.get("missing_telemetry") or [])) or "None"

            supp_ids = m.get("supporting_event_ids") or []
            supp_str = ", ".join(str(eid) for eid in supp_ids) if supp_ids else "None"
            val_ev_str = str(m.get("validation_evidence") or m.get("reasoning") or "")

            mstat = str(m.get("mapping_status") or m.get("validation_status") or "Candidate")
            vcolor = "#15803D" if mstat == "Validated" else ("#B45309" if mstat == "Candidate" else "#B91C1C")
            status_block = (
                f"<b>Mapping Status:</b> <font color='{vcolor}'><b>{html.escape(mstat)}</b></font><br/>"
                f"<b>Rule:</b> {html.escape(str(m.get('rule_validation_status') or ''))}<br/>"
                f"<b>Analytic:</b> {html.escape(str(m.get('analytic_validation_status') or ''))}<br/>"
                f"<b>Sufficiency:</b> {html.escape(str(m.get('evidence_sufficiency') or ''))}"
            )
            mitre_tbl_data.append([
                Paragraph(f"<b>{tid}</b> — {tname}<br/><font color='#475569'>Tactic: {tactic}</font>", td_style),
                Paragraph(f"<b>DET:</b> {html.escape(det_str)}<br/><b>Analytics:</b><br/>{an_str}", td_style),
                Paragraph(
                    f"<b>Required:</b> {html.escape(req_dc_str)}<br/>"
                    f"<b>Available:</b> {html.escape(avail_str)}<br/>"
                    f"<b>Missing:</b> {html.escape(miss_str)}",
                    td_style,
                ),
                Paragraph(
                    f"<b>Event IDs ({len(supp_ids)}):</b> {html.escape(supp_str)}<br/>"
                    f"<b>Evidence:</b> {html.escape(val_ev_str)}<br/>"
                    f"<b>Gap Detail:</b> {html.escape(str(m.get('evidence_sufficiency_detail') or ''))}",
                    td_style,
                ),
                Paragraph(status_block, td_style),
            ])

        mitre_table = Table(mitre_tbl_data, colWidths=[85, 118, 112, 130, 95], repeatRows=1)
        mitre_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#CBD5E1')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
            ('PADDING', (0, 0), (-1, -1), 2.2),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(mitre_table)
    elements.append(Spacer(1, 3))

    # 6. Section 3: Severity, Confidence & Priority Score Methodology (Req #6)
    elements.append(Paragraph("<b>3. Risk, Confidence &amp; Priority Score Breakdown &amp; Methodology</b>", h2_style))
    bd = score_info["priority_breakdown"]
    inputs = bd.get("inputs") or {}
    contribs = bd.get("contributions") or {}
    weights = bd.get("weights") or {}
    sev_factors = "; ".join(bd.get("severity_factors") or []) or "Standard baseline"
    conf_factors = "; ".join(bd.get("confidence_factors") or []) or "Standard baseline"
    formula_str = bd.get("formula") or "Priority = 0.40*Severity + 0.25*Confidence + 0.15*AssetImportance + 0.10*Recurrence + 0.10*TimeSensitivity"
    contrib_str = ", ".join(
        f"{k}={inputs.get(k, 0)}×{weights.get(k, 0)}->{contribs.get(k, 0)}"
        for k in ("severity", "confidence", "asset_importance", "recurrence", "time_sensitivity")
        if k in contribs
    )
    conf_bd = bd.get("confidence_breakdown") or {}
    conf_formula_str = conf_bd.get("formula") or "RuleBaseline + RepeatedObsCap + IndepSources + IndepCategories + Timestamps + Entities + VerifiedContext"
    conf_scale_str = conf_bd.get("scale") or "0-100 heuristic evidence index (not a calibrated statistical probability)"
    asset_cls = bd.get("asset_classification", "Unknown")
    asset_effect = bd.get("asset_priority_effect", "")
    recal_note = f"<br/><b>Historical Recalibration:</b> {html.escape(score_info['legacy_stored_note'])}" if score_info.get("legacy_stored_note") else ""
    score_tbl = Table([
        [Paragraph("<b>Dimension</b>", th_style), Paragraph("<b>Final Score</b>", th_style), Paragraph("<b>Calculation Method &amp; Contributing Factors</b>", th_style)],
        [Paragraph("<b>Severity (Impact)</b>", td_style), Paragraph(f"<b>{score_info['severity_score']}/100 ({html.escape(score_info['severity'])})</b>", td_style), Paragraph(html.escape(sev_factors), td_style)],
        [
            Paragraph("<b>Confidence (Evidence Index)</b>", td_style),
            Paragraph(f"<b>{score_info['confidence_score']}/100 ({html.escape(score_info['confidence'])})</b><br/><font size='5.5' color='#475569'>Heuristic index (NOT % prob.)</font>", td_style),
            Paragraph(
                f"<b>Scale:</b> {html.escape(conf_scale_str)}<br/>"
                f"<b>Formula:</b> {html.escape(conf_formula_str)}<br/>"
                f"<b>Factors:</b> {html.escape(conf_factors)}",
                td_style,
            ),
        ],
        [
            Paragraph("<b>Asset Importance</b>", td_style),
            Paragraph(f"<b>{inputs.get('asset_importance', 35):.0f}/100</b><br/><font size='5.5' color='#B45309'><b>{html.escape(asset_cls)}</b></font>", td_style),
            Paragraph(
                f"{html.escape(bd.get('asset_rationale', ''))} "
                f"{html.escape(asset_effect)}",
                td_style,
            ),
        ],
        [Paragraph("<b>Priority (Triage)</b>", td_style), Paragraph(f"<b>{score_info['priority']} ({score_info['priority_score']}/100)</b>", td_style), Paragraph(f"{html.escape(formula_str)}<br/>Contributions: {html.escape(contrib_str or 'Standard')}{recal_note}", td_style)],
        [Paragraph("<b>Missing Information &amp; Asset Context</b>", td_style), Paragraph("<i>Gaps Disclosed</i>", td_style), Paragraph(
            f"<b>Missing Telemetry:</b> {html.escape('; '.join(score_info['missing_information']))}<br/>"
            f"<b>Unavailable Asset Context:</b> {html.escape(score_info['unavailable_asset_context'])}",
            td_style,
        )],
    ], colWidths=[95, 95, 350])
    score_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 2.3),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(score_tbl)
    elements.append(Spacer(1, 3))

    # 7. Section 4: Recommended Containment & Remediation Actions
    elements.append(Paragraph("<b>4. Recommended Containment &amp; Response Actions</b>", h2_style))
    recs = primary_alert.get("recommended_actions") or [
        f"Contact account holder ({primary_alert.get('primary_user', 'user')}) out-of-band to verify active presence.",
        "Review identity provider / MFA challenge records for concurrent sessions.",
        f"Inspect host logs on {primary_alert.get('primary_host', 'involved host')}.",
    ]
    recs_tbl_data = [[
        Paragraph("<b>Pri</b>", th_style),
        Paragraph("<b>Recommended Action</b>", th_style),
        Paragraph("<b>Target Entity</b>", th_style),
        Paragraph("<b>Status</b>", th_style),
    ]]
    for idx, r in enumerate(recs, start=1):
        status_label = "Simulated Playbook" if "simulated" in str(r).lower() else "Recommended"
        status_color = "#0284C7" if "simulated" in str(r).lower() else "#B45309"
        target_ent = primary_alert.get("primary_user") if idx <= 2 else (primary_alert.get("primary_host") or "Network")
        recs_tbl_data.append([
            Paragraph(f"<b>P{idx}</b>", td_style),
            Paragraph(html.escape(str(r)), td_style),
            Paragraph(html.escape(str(target_ent or "Endpoint")), td_style),
            Paragraph(f"<font color='{status_color}'><b>{status_label}</b></font>", td_style),
        ])
    recs_table = Table(recs_tbl_data, colWidths=[35, 335, 90, 80], repeatRows=1)
    recs_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#CBD5E1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 2.2),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    elements.append(recs_table)
    elements.append(Spacer(1, 2))

    caution_table = Table([[
        Paragraph(
            "<b>ANALYTICAL BOUNDARY:</b> Findings document telemetry correlation hypotheses, "
            "not definitive proof of compromise. SOC analyst verification and corroboration required.",
            disclaimer_style,
        )
    ]], colWidths=[540])
    caution_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#FFFBEB')), ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#FDE68A')), ('PADDING', (0, 0), (-1, -1), 2.5)]))
    elements.append(caution_table)

    elements.append(PageBreak())

    # =========================================================================
    # PAGE 2+: COMPLETE CHRONOLOGICAL TIMELINE, SYNTHESIS & UNTRUNCATED RAW EVIDENCE
    # =========================================================================
    elements.append(Paragraph(f"<b>5. Chronological Forensic Investigation Timeline ({len(chronological_events)} of {len(chronological_events)} Incident Events)</b>", h2_style))

    timeline_tbl_data = [[
        Paragraph("<b>Event ID</b>", th_style),
        Paragraph("<b>Time (UTC)</b>", th_style),
        Paragraph("<b>Category</b>", th_style),
        Paragraph("<b>Identity</b>", th_style),
        Paragraph("<b>Host / Endpoint</b>", th_style),
        Paragraph("<b>Action / Status</b>", th_style),
        Paragraph("<b>Risk</b>", th_style),
        Paragraph("<b>Event Type &amp; Source</b>", th_style),
    ]]

    for ev in ctx["timeline_events"]:
        eid_raw = str(ev.get("id") or "-")
        ts_fmt = _format_timestamp_for_export(ev.get("timestamp"), date_format, time_format)
        user_raw = str(ev.get("user") or "-")
        host_raw = str(ev.get("host") or "-")
        if ev.get("dest_host") and ev.get("dest_host") != ev.get("host"):
            host_raw = f"{host_raw} -> {ev.get('dest_host')}"
        act_raw = str(ev.get("action") or ev.get("status") or "-")
        score = float(ev.get("severity_score") or 1.0)
        score_color = '#B91C1C' if score >= 7.0 else ('#B45309' if score >= 4.5 else '#0D9488')
        cat_raw = str((ev.get("category") or "SECURITY").upper())
        etype_raw = str((ev.get("event_type") or "").replace("_", " "))
        sip_raw = ev.get("source_ip")
        if sip_raw:
            etype_raw = f"{etype_raw} (src={sip_raw})"

        timeline_tbl_data.append([
            Paragraph(f"<b>{html.escape(eid_raw)}</b>", td_style),
            Paragraph(html.escape(ts_fmt), td_style),
            Paragraph(html.escape(cat_raw), td_style),
            Paragraph(html.escape(user_raw), td_style),
            Paragraph(html.escape(host_raw), td_style),
            Paragraph(html.escape(act_raw), td_style),
            Paragraph(f"<font color='{score_color}'><b>{score:.1f}</b></font>", td_style),
            Paragraph(html.escape(etype_raw), td_style),
        ])

    timeline_table = Table(timeline_tbl_data, colWidths=[62, 70, 78, 44, 76, 52, 30, 128], repeatRows=1)
    timeline_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#CBD5E1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 2.0),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(timeline_table)
    elements.append(Spacer(1, 4))

    # Section 6: Epistemic Distinctions & Synthesis (Strictly Category-Grounded & Source-IP Aware)
    elements.append(Paragraph("<b>6. Correlation Synthesis &amp; Epistemic Distinctions</b>", h2_style))
    safe_rule_id = html.escape(str(primary_alert.get('rule_id') or 'N/A'))
    ip_pat = net_ctx.get("source_ip_pattern") or {}
    if ip_pat.get("unique_ip_count", 0) >= 2:
        uncertain_str = ip_pat.get("uncertainty_note") or str(primary_alert.get('what_remains_uncertain') or '')
    else:
        uncertain_str = str(primary_alert.get('what_remains_uncertain') or ip_pat.get("uncertainty_note") or 'Pending host memory analysis and user presence verification.')
    safe_uncertain = html.escape(uncertain_str)
    hyp_list = ip_pat.get("hypotheses") or []
    needed_list = ip_pat.get("needed_telemetry") or []
    safe_user = html.escape(str(primary_alert.get("primary_user") or "Not specified"))
    facts_and_inferences = (
        f"• <b>Observed Facts:</b> Telemetry covers {counters['incident_event_count']} incident event(s) for '{safe_user}' "
        f"involving host(s) [{html.escape(', '.join(h['host'] for h in net_ctx['involved_hosts'] if h.get('host')) or 'unspecified')}] "
        f"and {len(net_ctx['source_ips'])} distinct source IP(s) ({html.escape(first_seen_str)} – {html.escape(last_seen_str)}). "
        f"Source pattern: <i>{html.escape(str(ip_pat.get('summary') or 'Assessed'))}</i>.<br/>"
        f"• <b>Correlation Inference:</b> Triggered under rule <code>{safe_rule_id}</code> (Priority: <b>{html.escape(score_info['priority'])} {score_info['priority_score']}/100</b>, "
        f"Severity: <b>{score_info['severity_score']}/100</b>, Confidence: <b>{score_info['confidence_score']}/100 heuristic index</b>). {html.escape(corr_info['explanation'])}<br/>"
        f"• <b>Remaining Uncertainties &amp; Plausible Hypotheses:</b> {safe_uncertain}"
        + (f" Hypotheses: {html.escape(' | '.join(hyp_list))}." if hyp_list else "")
        + (f"<br/>• <b>Distinguishing Telemetry Required:</b> {html.escape('; '.join(needed_list))}." if needed_list else "")
    )
    elements.append(Paragraph(facts_and_inferences, body_style))
    elements.append(Spacer(1, 3))

    if ctx["notes"]:
        elements.append(Paragraph("<b>Case Notes &amp; Analyst Log:</b>", h3_style))
        for n in ctx["notes"]:
            author = html.escape(str(n.get("author", "Analyst")))
            created = html.escape(str(n.get("created_at", ""))[:19])
            content_safe = html.escape(str(n.get("content", "")))
            elements.append(Paragraph(f"• <b>{author}</b> ({created}): {content_safe}", body_style))
        elements.append(Spacer(1, 2))

    # Section 7: Preserved Raw Telemetry Audit Evidence (1-to-1 Match with Timeline, Untruncated)
    elements.append(Paragraph(f"<b>7. Preserved Raw Telemetry Audit Evidence ({len(ctx['raw_evidence_events'])} of {len(ctx['raw_evidence_events'])} Incident Records)</b>", h2_style))
    raw_tbl_data = [[
        Paragraph("<b>Event ID</b>", th_style),
        Paragraph("<b>Timestamp (UTC)</b>", th_style),
        Paragraph("<b>Complete Preserved Telemetry Record (Untruncated)</b>", th_style),
    ]]

    for ev in ctx["raw_evidence_events"]:
        eid_str = str(ev.get("id") or "EVT")
        ts_full = format_ts_utc(ev.get("timestamp"), date_format, time_format)
        raw_msg = ev.get("raw_log") or f"Event: {ev.get('event_type')}, User: {ev.get('user')}, Host: {ev.get('host')}"
        raw_str = str(raw_msg)
        # Split giant payloads (>3500 chars) into continuation rows so ReportLab never hits single-cell height overflow
        chunk_limit = 3200
        if len(raw_str) <= chunk_limit:
            raw_tbl_data.append([
                Paragraph(f"<b>{html.escape(eid_str)}</b>", td_style),
                Paragraph(html.escape(ts_full), td_style),
                Paragraph(_wrap_raw_record_html(raw_str, line_len=82), mono_style),
            ])
        else:
            offset = 0
            part_idx = 1
            while offset < len(raw_str):
                piece = raw_str[offset:offset + chunk_limit]
                lbl = eid_str if part_idx == 1 else f"{eid_str} (part {part_idx})"
                raw_tbl_data.append([
                    Paragraph(f"<b>{html.escape(lbl)}</b>", td_style),
                    Paragraph(html.escape(ts_full), td_style),
                    Paragraph(_wrap_raw_record_html(piece, line_len=82), mono_style),
                ])
                offset += chunk_limit
                part_idx += 1

    raw_table = Table(raw_tbl_data, colWidths=[68, 82, 390], repeatRows=1)
    raw_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#CBD5E1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 2.0),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(raw_table)
    elements.append(Spacer(1, 4))

    cert_tbl = Table([[
        Paragraph(
            f"<i>{html.escape(ETHICAL_DISCLAIMER)}</i><br/>"
            "<b>AUDIT NOTICE:</b> Report generated from local SQLite telemetry records. "
            "Findings represent correlation hypotheses requiring human analyst corroboration. Authorized SOC evaluation use only.",
            disclaimer_style,
        )
    ]], colWidths=[540])
    cert_tbl.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')), ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')), ('PADDING', (0, 0), (-1, -1), 3)]))
    elements.append(cert_tbl)

    doc.build(
        elements,
        canvasmaker=lambda *args, **kwargs: NumberedCanvas(*args, classification_label=classification_hdr, **kwargs),
    )
    buffer.seek(0)
    pdf_bytes = buffer.getvalue()

    if validate:
        validate_report_integrity(ctx, pdf_bytes=pdf_bytes, strict=True)

    return pdf_bytes


def generate_csv_export(events: List[Dict[str, Any]], date_format: str = "YYYY-MM-DD", time_format: str = "24h") -> str:
    """
    Generates a CSV export of event telemetry.

    Security: Every cell that could contain analyst or ingested text is sanitised to prevent
    spreadsheet formula-injection attacks.  Values whose first character is one of
    = + - @ TAB CR are prefixed with a single apostrophe so that Microsoft Excel,
    LibreOffice Calc, and Google Sheets do not interpret them as formula starters.
    The apostrophe is documented here as a sanitisation transformation; it is NOT
    part of the original evidence value.  The original value is preserved in the DB.
    """
    _FORMULA_TRIGGERS = ('=', '+', '-', '@', '\t', '\r')

    def _csv_safe(value) -> str:
        """Return a spreadsheet-safe string representation of a cell value."""
        if value is None:
            return ""
        s = str(value)
        if s and s[0] in _FORMULA_TRIGGERS:
            return "'" + s
        return s

    output = io.StringIO()
    fieldnames = [
        "id", "timestamp", "category", "event_type", "user", "source_ip",
        "dest_ip", "host", "dest_host", "port", "protocol", "bytes_out",
        "action", "severity_score", "status", "raw_log"
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    for ev in events:
        row = {}
        for k in fieldnames:
            val = ev.get(k)
            if k == "timestamp" and val:
                val = _format_timestamp_for_export(str(val), date_format, time_format)
            row[k] = _csv_safe(val)
        writer.writerow(row)
    return output.getvalue()
