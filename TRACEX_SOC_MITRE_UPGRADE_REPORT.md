# TraceX — Advanced SOC Correlation & MITRE ATT&CK Intelligence Upgrade Report

**Baseline Integrity:** `backend/eventlens.db` verified preserved (`186,339,328` bytes, unchanged before and after all tests and benchmarks). All automated verification suites executed against isolated temporary SQLite databases.

---

## 1. Original Architecture & Phase 1 Gap Analysis

Before this upgrade, TraceX operated cleanly as a single-instance SOC triage workspace (FastAPI + SQLite backend, React + Vite + React Flow frontend) with strong evidence-first normalization and frozen canonical/30 MB contracts, but had five structural limitations:

| Component | Original Implementation | Identified Weakness | Implemented Improvement | Affected Files |
|---|---|---|---|---|
| **Detection Rules & Correlation** | `backend/detector.py` (`RULE-SEC-001`..`005` hardcoded in Python functions) | No declarative rule catalog, no unique-value burst detection (`T1046` port discovery / `T1110.003` spray), no historical novelty baseline check, no Sigma validation | Added `backend/rule_engine.py`, `backend/rules/default_rules.yaml`, unique-threshold, temporal-sequence, baseline-gated novelty (`>= 20` AUTH baseline required), and validated Sigma YAML subset | `backend/rule_engine.py`, `backend/rules/default_rules.yaml`, `backend/detector.py` |
| **MITRE ATT&CK Integration** | Static 7-entry dict (`backend/mitre.py`) + hardcoded 5-column `"Enterprise Matrix v14"` UI (`MitreMatrix.jsx`) | No STIX 2.1 bundle storage or versioning; no `DET -> AN -> DC` chain; no revoked/deprecated handling; keyword-style static mappings; no coverage states or Navigator export | Built STIX 2.1 store & importer (`v16.1` bundled snapshot + dynamic bundle upload/versioning), `DET -> AN -> DC` mapping with telemetry verification, `Validated` vs `Candidate` vs `Insufficient Evidence`, 5 coverage states, and ATT&CK Navigator v4.5 JSON export | `datasets/mitre_attack_stix_v16_1.json`, `backend/mitre_stix.py`, `frontend/src/components/MitreMatrix.jsx` |
| **Alert Prioritization** | `calculate_transparent_risk()` in `backend/detector.py` returning a single `risk_score` | Severity, evidence confidence, and triage priority urgency were conflated into one integer without asset/recurrence/time-sensitivity separation | Separated `Severity` (`0–100`), `Confidence` (`0–100`), and `Priority` (`P1–P4`, `0–100`) using an explicit additive model (`0.40/0.25/0.15/0.10/0.10`), preserving `risk_score` for contract compatibility | `backend/prioritizer.py`, `backend/detector.py`, `frontend/src/components/AlertDetailModal.jsx`, `frontend/src/components/AlertsList.jsx` |
| **Entity Relationship Graph** | Fixed 4-tier `build_traceback_graph()` in `backend/main.py` | Only modeled IP -> User -> Host -> Dest Host; lacked Sessions, Events, Alerts, Cases, `inferred` edges, evidence strength, and interactive node/edge inspection UI | Extracted `backend/graph_builder.py` preserving legacy traceback compatibility while adding full 8-entity `build_entity_graph()` (`observed` / `correlated` / `inferred`) and interactive **Entity Graph** tab | `backend/graph_builder.py`, `backend/main.py`, `frontend/src/components/TracebackGraph.jsx` |
| **Investigation Workflow** | Static `status = 'New'` on alerts; case-only notes/audit | No alert lifecycle transitions (`New -> Triaged -> Investigating -> Resolved -> Closed`), no alert assignee, alert notes, alert audit chain, or related-alert grouping | Added `alert_notes`, `alert_audit_logs`, `PUT /api/alerts/{id}/workflow`, `GET /api/alerts/{id}/related`, PDF metadata enrichment, and UI lifecycle controls | `backend/database.py`, `backend/main.py`, `backend/models.py`, `backend/exporter.py`, `frontend/src/components/AlertDetailModal.jsx` |

---

## 2. Files Modified & Added

### New Backend Modules, Rules & Datasets
- `backend/prioritizer.py` — Independent Severity, Confidence, and Priority (`P1`–`P4`) engine with transparent weight breakdown.
- `backend/mitre_stix.py` — Versioned STIX 2.1 ingestion (`DET`, `AN`, `DC`, `attack-pattern`, `x-mitre-tactic`, `relationship`), evidence-based telemetry validator, 5-state coverage evaluator, and ATT&CK Navigator v4.5 layer exporter.
- `backend/rule_engine.py` — Declarative YAML/JSON rule loader & SQLite registry, Sigma YAML subset validator (`RuleValidationError` on unsupported syntax), O(N) unique-value counters, ordered sequence evaluator, and baseline-gated novelty evaluator.
- `backend/graph_builder.py` — Backward-compatible `build_traceback_graph()` plus full 8-entity `build_entity_graph()`.
- `backend/rules/default_rules.yaml` — Canonical + new declarative rules (`RULE-SEC-001`..`005`, `RULE-DISC-001`, `RULE-CRED-002`, `RULE-EXEC-001`, `RULE-NOV-001`).
- `datasets/mitre_attack_stix_v16_1.json` — Bundled Enterprise ATT&CK v16.1 STIX 2.1 snapshot (including Tactics, `DC0002`–`DC0095`, `AN1001`–`AN1012`, `DET0001`–`DET0009`, 14 active techniques, 1 revoked technique `T1064` -> `T1059`, and 1 deprecated technique `T1108`).
- `backend/test_soc_mitre_upgrade.py` — Ground-truth precision/recall/F1, novelty gate, Sigma rejection, STIX DET/AN/DC, 5 coverage states, Entity Graph, Alert Workflow, and 50k benchmark tests.

### Updated Backend Files
- `backend/database.py` — Added `alert_notes`, `alert_audit_logs`, `detection_rules`, `mitre_stix_versions`, `mitre_stix_objects`, `mitre_stix_relationships`, safe `ALTER TABLE alerts` column migrations, and composite indexes (`idx_events_cat_ts`, `idx_events_user_host_ts`, `idx_alerts_prio_sev`, `idx_alerts_status`, `idx_stix_obj_ext`, `idx_stix_rel_refs`).
- `backend/detector.py` — Integrated single-pass O(N) timestamp parsing + entity bucketing, `prioritizer.py`, `mitre_stix.py` (with O(1) DC signature memoization), and `rule_engine.py` evaluators.
- `backend/models.py` — Added Pydantic models `AlertWorkflowUpdateRequest`, `RuleValidateRequest`, `RuleToggleRequest`, `MitreStixImportRequest`.
- `backend/main.py` — Added `/api/alerts/{id}/workflow`, `/api/alerts/{id}/related`, `/api/alerts/{id}/entity-graph`, `/api/rules`, `/api/rules/validate`, `/api/rules/{rule_id}/toggle`, `/api/correlate`, `/api/mitre/versions`, `/api/mitre/import`, `/api/mitre/versions/{version}/activate`, `/api/mitre/coverage`, `/api/mitre/navigator`.
- `backend/exporter.py` — Added Severity/Confidence/Priority triage breakdown and MITRE STIX validation status (`DET`/`AN`) + ATT&CK version in PDF dossiers.

### Updated Frontend Files & Docs
- `frontend/src/api/client.js` — Client bindings for workflow, entity graph, rules validation/toggle, STIX coverage/import/version activation, and Navigator export.
- `frontend/src/components/MitreMatrix.jsx` — Upgraded to live STIX 2.1 coverage dashboard with 5 coverage state cards, tactic/technique/DC/DET/coverage/validation filters, revoked/deprecated toggle, STIX bundle import modal, `DET -> AN -> DC` detail panel, and Navigator JSON download.
- `frontend/src/components/AlertDetailModal.jsx` — Added Severity/Confidence/Priority pills, expandable formula breakdown, `New -> Triaged -> Investigating -> Resolved -> Closed` workflow bar + notes + audit log, related alerts list, and evidence-grounded MITRE STIX cards.
- `frontend/src/components/AlertsList.jsx` — Displays separated Severity, Priority (`P1`–`P4`), and Confidence badges on alert cards.
- `frontend/src/components/TracebackGraph.jsx` — Added interactive **Entity Graph** (`entity_graph`) tab rendering all 8 entity types and `observed` / `correlated` / `inferred` edge classifications with click-to-inspect node/edge evidence.
- `frontend/src/App.jsx` & `README.md` — Wired alert workflow refresh callback and documented new modules, APIs, and `110`-case suite.

---

## 3. Core Algorithms & Detection Rule Examples

### Single-Pass O(N) Bucketing & Sliding Time-Window Correlation
`detector.run_correlation_engine()` performs **one single O(N) pass** over normalized events:
1. Parses timestamps using Python 3.11's C `datetime.fromisoformat()` fast path (`YYYY-MM-DDTHH:MM:SSZ` and `+00:00Z`) and skips rows flagged `_timestamp_status in ("ambiguous", "unparsed", "missing")`.
2. Simultaneously constructs `by_target[(user, host)]`, `net_by_host`, `sys_by_host`, `failed_auth_events`, `egress_events`, `priv_events`, `offhrs_events`, `exec_candidates`, `ports_by_net_origin`, and `dests_by_net_origin`.
3. Runs sliding-window evaluators strictly scoped per entity `(user, host)` or `(source, destination)` — never merging unrelated users solely because they share a `source_ip` (e.g., VPN/NAT gateways).
4. Enriches alerts using signature-memoized STIX Data Component matching so 145k-scale runs avoid repetitive STIX graph traversals.

### Detection Rule Examples (Declarative & Sigma Subset)
- **Unique-Value Port Scan (`RULE-DISC-001-PORT-SCAN`):** O(N) sliding window over `10` minutes using incremental frequency counters (`port_counts`, `dest_counts`, `target_counts`); pre-filters out any origin whose total distinct ports and destinations are `< 5`.
- **Multi-Account Spray (`RULE-CRED-002-PASSWORD-SPRAY`):** Triggers only when `>= 5` distinct usernames fail authentication from one `source_ip` within `15` minutes, keeping individual user sessions isolated and preserving `primary_user = None`.
- **Baseline-Gated Novelty (`RULE-NOV-001-FIRST-SEEN-ENTITY`):** Requires `>= 20` prior verified `AUTHENTICATION` events before splitting baseline vs active slice (`0.70`); explicitly records `status: "baseline_unavailable"` with `0` alerts when history is insufficient, and emits strictly `severity: "Low"` informational alerts when evaluated.
- **Supported Sigma YAML Subset (`POST /api/rules/validate`):** Supports `title`, `id`, `level`, `tags` (`attack.tXXXX`), `detection` (`selection`, `filter`, `|contains`, `|startswith`, `|endswith`, `|re`, `|all`, `condition`, `timeframe`, `count(field) by group > N`), while **explicitly rejecting** unsupported Sigma constructs (`near`, `avg()`, `|base64offset`, `correlation` blocks, invalid regex) with HTTP `400`.

---

## 4. Modern MITRE ATT&CK STIX 2.1 Integration Details

- **Model Hierarchy:** `attack-pattern` (Technique) `<-detects--` `x-mitre-detection-strategy` (`DET*`) `--x_mitre_analytic_refs-->` `x-mitre-analytic` (`AN*`) `--x_mitre_data_component_refs-->` `x-mitre-data-component` (`DC*`).
- **Lifecycle Handling:** `mitre_stix.py` tracks version snapshots in `mitre_stix_versions`, resolves `revoked` techniques via `revoked-by` relationships (`T1064 -> T1059`), surfaces `x_mitre_deprecated` flags (`T1108`) without allowing `'Validated'` status, and supports live bundle updates (`v16.1` -> `v16.2` import tested).
- **Evidence Validation Rule:** Observed events are mapped to Data Components (`DC0002` Process Creation, `DC0016` Logon Session Creation, `DC0019` File/Share Access, `DC0026` User Account Authentication, `DC0032` OS API/Privilege Execution, `DC0064` Network Connection Creation, `DC0082` Network Traffic Flow, `DC0095` Scheduled Job Creation). Techniques are marked **`Validated`** only when all required Data Components are observed across sufficient events, **`Candidate`** on partial telemetry, and **`Insufficient Evidence`** when required Data Components are absent (e.g., mapping `T1068` using only `AUTHENTICATION` telemetry).
- **Five Coverage States:** `Not assessed`, `Telemetry unavailable`, `Telemetry available, no detection implemented`, `Detection implemented, not validated`, and `Detection validated`, exportable to **MITRE ATT&CK Navigator v4.5 JSON**.

---

## 5. Transparent SOC Prioritization & Lifecycle

- **Separated Dimensions:**
  - **Severity (`0–100`):** Rule impact tier adjusted for cross-host scope, egress volume (`>= 20 MB`), and peak individual event score.
  - **Confidence (`0–100`):** Rule reliability baseline (`0.30–1.00`), distinct event-type/category corroboration, verified UTC timestamp ratio, entity coverage (`user`, `source_ip`, `host`), minus missing-field uncertainty penalties.
  - **Priority (`P1`–`P4`, `0–100`):** `0.40 * Severity + 0.25 * Confidence + 0.15 * AssetImportance + 0.10 * Recurrence + 0.10 * TimeSensitivity`.
- **Workflow & Simulation Boundary:** Alerts transition cleanly through `New -> Triaged -> Investigating -> Resolved -> Closed` (`PUT /api/alerts/{id}/workflow`) with assignee updates, analyst notes, SHA-256 hash-chained `alert_audit_logs`, and related-alert correlation. All playbook executions remain strictly `[SIMULATION]` only.

---

## 6. Test Datasets, Validation Metrics & Performance Benchmarks

### Ground-Truth Detection & Correlation Evaluation (`test_soc_mitre_upgrade.py`)
Measured across synthetic labeled scenarios covering normal auth, repeated failures, failures -> success -> internal pivot, out-of-order timestamps, multi-port discovery (`T1046`), 5-user spray (`T1110.003`), shared corporate NAT IP isolation, out-of-window failures, ambiguous dates, and duplicate submissions:
- **Precision:** `1.00` (`TP=3`, `FP=0`)
- **Recall:** `1.00` (`TP=3`, `FN=0`)
- **F1 Score:** `1.00`
- **False Positive Rate (benign controls):** `0.00` (`FP=0`, `TN=4`)
- **Benign Shared-IP Cross-Attribution / Background Noise Merging:** `0` background events merged across both ground-truth and 30 MB tests.

### Executed Verification & Benchmark Summary (Post-Final Code Edits)
| Suite / Check | Scope | Result | Measured Performance / Output |
|---|---|---|---|
| **Full Backend `pytest` Suite** (`7` test modules) | `test_soc_mitre_upgrade.py`, `test_audit_regressions.py`, `test_demo_regression.py`, `test_verification_integration.py`, `test_comprehensive_engineering.py`, `test_synthetic_scale_precision.py`, `test_suite.py` | **110 / 110 PASSED** | Total `21.72s`; `test_145k_scale_linear_execution` passed `< 2.0s` |
| **50,000-Event Scale & Memory Benchmark** | 50,000 routine NETWORK + AUTH events | **PASSED** (`0` FP alerts) | Latency: **`0.251s`** (`251 ms`); Peak Memory (`tracemalloc`): **`6.40 MB`** |
| **30 MB / 145,011-Event Acceptance Suite** (`run_30mb_acceptance.py`) | 28.1 MB fixture, isolated DB, m.vasquez pivot + 145,000 background rows | **19 / 19 PASSED** | Parse: `5.60s`; SQLite Insert: `6.79s`; Correlation: **`1.442s`**; `5` detection / `9` correlated alerts; `0` background events merged; PDF `33,668` bytes |
| **Frozen Demo Acceptance** (`run_demo_acceptance.py`) | Canonical 16-event contract | **15 / 15 PASSED** | `5/5` expected alerts; `[SIMULATION]` banner & ethical notices intact |
| **Controlled Pilot Acceptance** (`run_acceptance_pilot.py`) | Scenarios `SCN-A`..`SCN-K`, recovery, backup/restore, CSV/PDF safety | **20 / 20 PASSED** | Total `0.91s` |
| **Live Headless Chrome E2E** (`scratch/test_upgraded_ui.py` on `8006`/`5176`) | Alert cards (`Priority`/`Conf`), `AlertDetailModal` breakdown & workflow (`New -> Investigating`), Traceback `Entity Graph` (`Observed`/`Correlated`), STIX `MitreMatrix` (`v16.1`, `DET`/`AN`/`DC`, 5 states, revoked/deprecated toggle, Navigator JSON) | **13 / 13 PASSED** | `0` `[SEVERE]` browser console errors |
| **Frontend Production Build** (`vite build`) | React bundle verification after final UI edit | **PASSED** (`exit 0`) | `3120 modules transformed` in `26.88s` |
| **DB Integrity Check** (`backend/eventlens.db`) | Pre/post verification of existing SQLite datastore | **INTACT** | `186,339,328` bytes unchanged |

---

## 7. Known Limitations & Remaining Improvements

1. **Snapshot STIX Coverage Scope:** The bundled `datasets/mitre_attack_stix_v16_1.json` provides a self-contained offline STIX 2.1 Enterprise v16.1 catalog focused on endpoint, authentication, lateral movement, privilege escalation, execution, discovery, and exfiltration techniques; importing the full upstream MITRE CTI `enterprise-attack.json` (~15 MB+, 600+ techniques) via `POST /api/mitre/import` is supported for broader matrix breadth.
2. **Sigma Rule Subset Boundaries:** Complex multi-rule Sigma `correlation` blocks, `near` proximity operators, and esoteric encoding modifiers (`|base64offset`, `|utf16`, `|cidr`) are intentionally rejected with explicit HTTP `400` validation errors rather than approximated.
3. **CMDB Asset Criticality:** Asset importance (`0.15` priority weight) currently derives criticality from host naming conventions (`DB`, `DC`, `AUTH`, `PROD`, `SRV`, etc.) because no live CMDB/asset inventory feed is connected in this local sandbox.
4. **Statistical Novelty Warmup:** Novelty detection uses an in-batch historical baseline split when `>= 20` verified `AUTHENTICATION` records exist; connecting a dedicated multi-day persisted entity baseline table across separate log uploads is a straightforward future enhancement.
