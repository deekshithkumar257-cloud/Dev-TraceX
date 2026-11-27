# TraceX — Final Accuracy & Epistemic Calibration Refinement Report

**Date:** 2026-11-26  
**Scope:** Focused accuracy refinement on `ALT-FORCE-J.CHEN-1562024C` dossier (`TraceX_Cybersecurity_Investigation_Report.pdf`), scoring methodology (`prioritizer.py`), source IP diversity analysis (`report_validator.py`, `detector.py`), ATT&CK v20.1 subgraph disclosure & safe historical remapping (`mitre_stix.py`, `database.py`, `main.py`, `MitreMatrix.jsx`), and validation check reconciliation (`report_validator.py`).  
**Preserved Live State:** `backend/eventlens.db` retains `145,011` event rows and `4,194` alert rows untouched.

---

## 1. Confidence Scoring Formula, Recalibration & Notation (`backend/prioritizer.py`, `backend/exporter.py`)

### Root Cause Found
- The earlier confidence score (`83%`) blended weighted rule match (`38.2`) with repeated observation volume (`+15` max across `9` same-source authentication rows), `15` timestamp points, and `15` entity points, while formatting the output as `%`, which implied a statistical probability rather than a heuristic evidence index.
- Repeated failed login records from one telemetry source (`synthetic-endpoint`) and one category (`AUTHENTICATION`) were over-weighted as if multiple observations constituted independent corroboration.

### Refined Formula & Exact Breakdown
Confidence is now computed and disclosed as a **0–100 heuristic evidence index** (never `%` probability):

```text
Confidence = RuleBaseline(35 * rule_reliability)
           + RepeatedObsCap(<= 7)
           + IndepSources(<= 15)
           + IndepCategories(<= 15)
           + Timestamps(<= 12)
           + Entities(<= 10)
           + VerifiedContext(<= 6)
           - MissingPenalty
```

On the active incident **`ALT-FORCE-J.CHEN-1562024C`** (`9` `AUTHENTICATION` failures on `PROD-DB01`, `RULE-SEC-002-BRUTE-FORCE`, no verified CMDB record):

| Component | Max Pts | Live `j.chen` Contribution | Rationale |
|---|---:|---:|---|
| Rule match heuristic baseline | 35.0 | `+29.75` | `85%` rule reliability weight (`0.85 * 35.0`) |
| Repeated observation volume | 7.0 | `+7.00` | `9` event(s) capped at `+7.0` (not independent corroboration) |
| Independent evidence sources | 15.0 | `+0.00` | Only `1` collector source (`synthetic-endpoint`) |
| Independent telemetry categories | 15.0 | `+0.00` | Only `1` category (`AUTHENTICATION`) |
| Verified UTC timestamp completeness | 12.0 | `+12.00` | `9/9` verified timestamps |
| Entity telemetry coverage | 10.0 | `+10.00` | `user=True`, `source_ip=True`, `host=True` |
| Identity & asset verification | 6.0 | `+0.00` | `Estimated from hostname` (CMDB unavailable) |
| **Total Confidence (Evidence Index)** | **100** | **`59/100 (Medium)`** | Scale: `0–100` heuristic evidence index (NOT `%` probability) |

- `_resolve_score_info()` in `backend/exporter.py` automatically detects legacy uncalibrated DB rows lacking `heuristic evidence index` / `Repeated observation volume` factors and recalibrates them live via `evaluate_alert_prioritization()`, explicitly noting the historical row values (`Conf=83, Pri=78`) alongside the recalibrated live values (`Conf=59/100 (Medium), Asset=Estimated from hostname, Pri=P2 (67/100)`).

---

## 2. Asset Importance Provenance & Priority Recalculation (`backend/prioritizer.py`, `backend/exporter.py`)

- Added explicit provenance classifications returned on every alert:
  1. `Verified asset inventory` — backed by CMDB / `asset_inventory` or `metadata.asset_verified=True`.
  2. `Estimated from hostname` — inferred solely from hostname naming tokens (`CRITICAL_ASSET_TOKENS` / `HIGH_ASSET_TOKENS`) when CMDB is unavailable, conservatively capped at **`60/100`** (discounted from `90/100`).
  3. `Unknown` — `35/100` when host and inventory context are absent.
- Priority weights: `Priority = 0.40*Severity + 0.25*Confidence + 0.15*AssetImportance + 0.10*Recurrence + 0.10*TimeSensitivity`.
- For `PROD-DB01` without CMDB:
  - **Asset Importance:** `60/100` (`Estimated from hostname`), contributing `+9.0` Priority points instead of `+13.5` (`-4.5 pts` `asset_priority_effect`).
  - **Priority Recalculation:** `75.0×0.4 (30.0) + 59.0×0.25 (14.75) + 60.0×0.15 (9.0) + 97.0×0.1 (9.7) + 40.0×0.1 (4.0) = 67.45` -> **`P2 (67/100)`** (down from legacy `78`).
  - With a verified CMDB Tier-0 entry (`criticality=95`), regression tests confirm Confidence increases (`+6` verified context) and Priority increases accordingly (`67 -> 74`).

---

## 3. Source IP Diversity Analysis (`backend/report_validator.py`, `backend/detector.py`, `backend/exporter.py`)

- Added `classify_source_ip_pattern()` classifying incident IP sets into `single_source_repeated`, `multi_source_repeated`, `distributed_source_pattern`, or `missing_source_ip`, plus shared RFC 1918 / proxy / NAT awareness.
- For `ALT-FORCE-J.CHEN-1562024C` (`9` distinct RFC 1918 `192.168.x.x` IPs across `9` events):
  - Classified as **`Distributed source pattern (9 distinct source IPs across 9 events)`**.
  - Explicitly rejects attributing 9 distinct IPs to a single-device cached credential absent dynamic DHCP/NAT rotation, and prohibits auto-inferring distributed hostile activity from internal IP diversity alone.
  - Enumerates four hypotheses (synthetic test generator randomization, dynamic DHCP/VDI/container NAT/load-balanced proxy, multiple internal hosts holding stale credentials, or unconfirmed distributed credential testing) and three required corroborating telemetry sources (DHCP/IPAM leases, NAT/VPN/proxy session tables, auth client metadata).

---

## 4. MITRE ATT&CK v20.1 Partial Subgraph Disclosure & Safe Historical Remapping

### Partial Subgraph Disclosure (`backend/mitre_stix.py`, `backend/exporter.py`, `frontend/src/components/MitreMatrix.jsx`)
- `compute_mitre_coverage()` now returns `coverage_scope` contrasting the loaded local STIX v20.1 subgraph against official full Enterprise ATT&CK v20.1 counts (`OFFICIAL_ENTERPRISE_COUNTS_V20_1`):
  - **Techniques:** `25 / 867` imported (`842` Enterprise techniques unimported/unassessed)
  - **Detection Strategies (DET):** `22 / 708`
  - **Analytics (AN):** `86 / 1773`
  - **Data Components (DC):** `26 / 109`
- Rendered explicitly in Section 2 of the PDF dossier and as a disclosure banner in `frontend/src/components/MitreMatrix.jsx` (also updated UI fallback version `'16.1' -> '20.1'`).

### Non-Destructive Historical Remapping (`backend/mitre_stix.py`, `backend/database.py`, `backend/main.py`)
- Implemented `remap_alert_mitre_safe(alert, supporting_events, target_stix_model)`: preserves original `alert_id`, `case_id`, original `mitre_version`, and original `mitre_mappings`, while evaluating candidate current-version mappings and computing exact diffs (`added`, `removed`, `retained`).
- Persisted sidecar assessments in `alert_mitre_assessments` table (index `idx_alert_mitre_assessments_alert`) via `save_alert_mitre_assessment()` / `get_alert_mitre_assessments()` (`0` duplicate rows created in `alerts`), exposed via `POST /api/alerts/{alert_id}/remap-mitre` and attached to `get_alert_by_id()` responses.

---

## 5. Validator Stage & Check Count Reconciliation (`backend/report_validator.py`)

Separated validation stages with explicit named registries:
- **`PRE_RENDER_CHECK_NAMES` (10 checks):** `referenced_event_ids_exist`, `timeline_evidence_count_agreement`, `alert_id_valid`, `detection_counter_consistency`, `correlation_explanation_matches_events`, `mitre_validation_semantics_supported`, `attack_version_valid`, `all_incident_evidence_included`, `scores_consistent_with_prioritizer`, `synthetic_telemetry_detected_for_labeling`.
- **`POST_RENDER_PDF_CHECK_NAMES` (3 checks):** `pdf_binary_valid`, `pdf_no_required_field_truncation`, `pdf_mandatory_disclosures_rendered`.
- Total combined checks when `pdf_bytes` is supplied (`GET /api/reports/validate`): **13** (`pre_render_checks_count=10`, `post_render_checks_count=3`, `total_checks=13`).

---

## 6. Post-Final-Edit Verification Summary

Executed after all final code edits (`backend/prioritizer.py`, `backend/detector.py`, `backend/rule_engine.py`, `backend/mitre_stix.py`, `backend/database.py`, `backend/report_validator.py`, `backend/exporter.py`, `backend/main.py`, `frontend/src/components/MitreMatrix.jsx`, `backend/test_report_integrity.py`):

| Check | Result | Measured Details |
|---|---|---|
| Live PDF Validation (`GET /api/reports/validate`) | **PASSED (13/13)** | `pre=10`, `post=3`, `severity=75`, `confidence=59`, `priority=67`, `asset=Estimated from hostname` |
| Regenerated Dossier (`TraceX_Cybersecurity_Investigation_Report.pdf`) | **PASSED** | HTTP `200`, `59,200` bytes (written to root and `output/`) |
| Full Pytest Regression Suite (7 files) | **PASSED (122/122)** | `122 passed in 30.82s` (includes `16` tests in `test_report_integrity.py` & `test_145k_scale_linear_execution`) |
| Demo Acceptance (`backend/run_demo_acceptance.py`) | **PASSED (15/15)** | All demo readiness checks passed |
| Pilot Acceptance (`backend/run_acceptance_pilot.py`) | **PASSED (20/20)** | Completed in `1.69s` |
| 30 MB Scale Acceptance (`backend/run_30mb_acceptance.py`) | **PASSED (19/19)** | `145,011` ingested, correlated in `1.192s`, primary user `m.vasquez` |
| Live SQLite Database Preservation (`backend/eventlens.db`) | **VERIFIED** | `145,011` events, `4,194` alerts intact |
| Frontend Build (`frontend`: `npm.cmd run build`) | **PASSED** | Built cleanly in `17.22s` (`vite v5.4.21`) |
