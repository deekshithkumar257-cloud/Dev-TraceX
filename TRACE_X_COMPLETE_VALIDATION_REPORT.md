# TRACE X — COMPLETE PROJECT AUDIT, VALIDATION & QUALITY ASSURANCE REPORT

**Audit Target:** `c:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5`  
**Audit Scope:** Full-stack repository inspection, pre-fix defect identification on isolated datastores, targeted backend/frontend/documentation remediation, regression testing, 30 MB scale validation, planted-incident traceability, live Chrome E2E verification, and final demonstration-readiness assessment.  
**Data Safety Attestation:** All schema, write, upload, reset, clear, case-mutation, and 30 MB tests ran exclusively against isolated temporary SQLite databases (`TRACEX_DB_PATH` / `database.DB_PATH` overrides). The pre-existing workspace database `backend/eventlens.db` (`186,339,328` bytes, `LastWriteTimeUtc: 25-11-2026 10:32:58`) and `backend/eventlens_backup.db` (`270,336` bytes) remained completely unmodified.

---

## 1. Repository Architecture Summary

TraceX (legacy project identifiers retain `eventlens.db`, `start_eventlens.bat`, and npm package name `eventlens-soc-frontend` per workspace constraints) is a local-first, synthetic-telemetry SOC investigation and correlation application built on FastAPI + SQLite + React/Vite.

| Layer | Technology & Key Files | Primary Responsibilities |
| :--- | :--- | :--- |
| **API Server** | FastAPI + Uvicorn ([backend/main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py)) | Lifespan startup/readiness checks (`/api/health`, `/api/ready`), CSV/JSON ingestion (`/api/upload`), explicit demo loading (`/api/reset-demo`, `/api/load-sample/{scenario_name}`), paginated events & scatter endpoints, alert detail + traceback builder (`/api/alerts/{id}`), case/note CRUD, simulated playbooks, PDF/CSV/JSON exports |
| **Schemas** | Pydantic v2 ([backend/models.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/models.py)) | Request validation models (`CaseCreateRequest`, `CaseUpdateRequest`, `CaseNoteCreate`, `PlaybookSimulateRequest`) and normalized event/alert contracts (`EventNormalized`, `AlertModel`) |
| **Persistence** | SQLite + WAL / FK ([backend/database.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/database.py)) | 7 tables (`events`, `alerts`, `alert_events`, `cases`, `case_notes`, `case_audit_logs`, `playbook_executions`), 18 indexes, `PRAGMA foreign_keys = ON`, non-destructive initialization, SHA-256 hash-chained case audit logs, batched duplicate detection (`filter_new_events`) |
| **Normalization** | Python stdlib parser ([backend/normalizer.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/normalizer.py)) | CSV/JSON ingestion, automatic timestamp normalization (ISO-8601, epoch sec/ms, syslog with year rollover, Apache CLF with/without offset), strict tagging of `ok` / `ambiguous` / `unparsed` / `missing` timestamps without fabricating timestamps |
| **Detection & Correlation** | Modular rule engine ([backend/detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py), [backend/mitre.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/mitre.py)) | 5 configurable correlation rules (`RULE-SEC-001` through `RULE-SEC-005`), O(N log N) bisect lookups, deterministic alert SHA-256 fingerprinting, transparent factor-based risk scoring, heuristic MITRE ATT&CK references |
| **Exporters** | ReportLab Platypus + CSV writer ([backend/exporter.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/exporter.py)) | Server-side PDF incident dossiers (`NumberedCanvas`), XML-escaped table rendering, CSV formula-injection neutralization (`'`), JSON package export with truncation indicators |
| **Frontend UI** | React 18, Vite 5, Tailwind CSS, Recharts, React Flow ([frontend/src/App.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/App.jsx)) | Proxy `/api` -> `127.0.0.1:${VITE_BACKEND_PORT\|8000}` ([frontend/vite.config.js](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/vite.config.js)), Dashboard, Log Explorer scatter plot, paginated Correlated Alerts, Investigation Timeline, Traceback Graph (React Flow), Evidence Inspector, dynamic MITRE Matrix, Case Management, SOC Simulator, Upload/Export/Graph/Alert/Playbooks modals |
| **Datasets & Tests** | Fixtures & QA harnesses ([datasets/](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/datasets/demo_safe_fixture.json), [backend/test_audit_regressions.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/test_audit_regressions.py)) | `demo_safe_fixture.json`, `scenario_pack` (SCN-A..SCN-K), `output/trace_x_test_30mb.csv`, 102 pytest cases across 6 test files, 3 standalone acceptance runners |

---

## 2. Complete Feature Inventory

| Feature | Expected Functionality | Actual Implementation | Relevant Source Files | Complete? | Tested? | Pre-Fix Defects Found | Corrective Action Taken | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Non-Destructive Startup & DB Persistence** | Restart preserves events, alerts, cases, notes, audit logs; FK active | FastAPI `lifespan` calls idempotent `init_db()`; `PRAGMA foreign_keys = ON`; WAL/timeout | [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py#L40-L60), [database.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/database.py) | Yes | Yes (pytest + live uvicorn restart in E2E) | None on startup; missing `rollback()`/`finally` in single-row inserts and lock timeouts | Added `TRACEX_DB_PATH` support, `timeout=15.0`, `try/except/rollback/finally` | **VERIFIED** |
| **Log Ingestion & Normalization** | Parse CSV/JSON safely, handle ISO/epoch/syslog/CLF, never fabricate invalid dates | Normalizes CSV/JSON up to 50 MB; preserves `raw_log` and `_timestamp_status` | [normalizer.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/normalizer.py), [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py#L448-L550) | Yes (CSV/JSON) | Yes (pytest + 30MB HTTP) | Apache CLF `+0000` unparsed; N+1 dedup in `append` mode; `append` failed to re-correlate cross-file chunks | Added `%d/%b/%Y:%H:%M:%S %z`; added batched `filter_new_events()`; `append` re-correlates combined DB events | **VERIFIED** |
| **Correlation & Detection Rules** | Scoped rules (brute force, pivot, egress, sudo, off-hours), O(N)/O(N log N) scale | 5 modular rules with sliding windows, entity scoping, deterministic fingerprints, honest uncertainty | [detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py) | Yes | Yes (102 pytest + 30MB) | `NameError: downstream_events`; Rule 3 merged DNS noise/blamed `j.doe`; Rule 5 ignored window; `ambiguous` dates correlated; 145k O(N^2) scan (>2s); `endpoint` host invented | Fixed crash, removed invented `"endpoint"` host, filtered reliable timestamps, scoped Rule 3 by `(src, dest)` and >=10 KB, enforced Rule 5 60-min cluster, added `bisect` O(log N) indexing | **VERIFIED** |
| **Alert Deduplication** | Repeat uploads produce stable alert IDs without duplicate rows | SHA-256 fingerprint from rule, entity, supporting IDs; `ON CONFLICT DO UPDATE` | [detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py#L200-L220), [database.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/database.py#L342-L390) | Yes | Yes (pytest + HTTP 2k append) | Batched `alert_events` lacked fast lookup | Batched `alert_events` lookup in `get_all_alerts()`, `filter_new_events` dedup | **VERIFIED** |
| **Traceback Graph & Scoping** | Only verified evidence nodes/edges, edge timestamps & IDs, zero phantom entities | Backend `build_traceback_graph` + React Flow UI in `TracebackGraph.jsx` | [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py#L264-L482), [TracebackGraph.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/TracebackGraph.jsx) | Yes | Yes (pytest + Chrome 9 nodes) | Backend emitted empty-evidence edges & missing edge timestamps; UI OR-matched 218 nodes & fell back to `m.vasquez` | Enforced non-empty evidence + timestamps on all backend edges; UI fetches `getAlertById`, scopes strictly to `supporting_events`, removed hardcoded entity fallbacks | **VERIFIED** |
| **Dashboard & Log Explorer** | Real stats, donut/bar charts, scatter plot, empty states | KPI ribbon, Recharts charts, Recent Suspicious Activity, Scatter Plot | [Dashboard.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/Dashboard.jsx), [IncidentScatterPlot.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/IncidentScatterPlot.jsx) | Yes | Yes (Chrome E2E + 145k DB) | 2k-point scatter endpoint works; slow full-table `/api/alerts` load if 4k+ historical alerts exist | Preserved API contract, verified live KPI parity (`16` demo / `145,011` 30MB) | **VERIFIED** |
| **Correlated Alerts List & Pagination** | Browse/filter/sort alerts cleanly even on large alert counts | Search/severity filters, card expansion, 24/page pagination bar, Graph/Trace/Case/PDF | [AlertsList.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/AlertsList.jsx) | Yes | Yes (Chrome Page 1/175 -> Page 2) | Unpaginated rendering froze DOM on 4,192 historical alerts | Added 24-card pagination bar (`Showing 1–24 of 4192`, `Page 1 / 175`) | **VERIFIED** |
| **Event Timeline & Evidence Inspector** | Chronological timeline + side-by-side raw/normalized inspection | Clustered timeline view + full raw/normalized Inspector | [EventTimeline.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/EventTimeline.jsx), [EvidenceInspector.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/EvidenceInspector.jsx) | Yes | Yes (Chrome E2E) | Timeline missed alert events outside first 1,000 rows; wording said `"immutable raw"` | Added `getAlertById` fetch when filtering by alert; updated to `"preserved raw telemetry logs"` | **VERIFIED** |
| **Case Management & Hash-Chained Audit** | Persistent cases, status updates, notes, hash-chained audit logs | Full CRUD + SHA-256 `prev_hash`/`record_hash` chain | [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py#L610-L725), [CaseManagement.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/CaseManagement.jsx) | Yes | Yes (pytest + Chrome restart test) | Missing case ID raised HTTP 500 `IntegrityError`; N+1 notes query; wording said `"immutable"` | Added 404 guards, `LEFT JOIN` query, `try/finally`; changed wording to `"hash-chained audit trail"` | **VERIFIED** |
| **MITRE ATT&CK Matrix** | Valid ATT&CK mapping tied strictly to observed detections | Dynamic matching across alerts + benign alternates | [MitreMatrix.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/MitreMatrix.jsx), [mitre.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/mitre.py) | Yes | Yes (pytest + Chrome E2E) | Mapped `sudo` to `T1068` Exploitation; UI hardcoded `m.vasquez`/`84MB`/`Triggered` regardless of DB | Mapped `sudo` to `T1548.003`; wired `alerts` prop so counts reflect real telemetry (`Observed (N Alert(s))` vs `Reference Only`) | **VERIFIED** |
| **Simulated Response Playbooks** | Strictly sandboxed `[SIMULATION]` actions + execution audit log | `SOC Simulator` view + `PlaybooksModal`; backend `/api/playbooks/simulate` | [SocSimulator.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/SocSimulator.jsx), [PlaybooksModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/PlaybooksModal.jsx), [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py#L728-L775) | Yes | Partial (API + `SocSimulator` UI tested; `PlaybooksModal` DOM click not executed) | `PlaybooksModal` called hooks after `if (!isOpen) return null;`; hardcoded `'m.vasquez'` fallback | Fixed hook order & removed hardcoded fallback; verified `vite build` & `/api/playbooks/*` | **PARTIALLY VERIFIED** |
| **Alert Detail Modal** | Modal opens linked alert explainability & actions | `AlertDetailModal.jsx` | [AlertDetailModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/AlertDetailModal.jsx) | Yes | Partial (Hook fix + build verified; DOM click skipped) | Called `useState` after `if (!alert) return null;` | Moved `useState` above guard; built cleanly in Vite (`0` errors) | **PARTIALLY VERIFIED** |
| **PDF / CSV / JSON Reports** | Reconciled evidence dossiers, safe escaping, no false claims, safe CSV formulas | ReportLab PDF + formula-safe CSV + JSON metadata | [exporter.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/exporter.py), [ExportModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/ExportModal.jsx) | Yes | Yes (pytest + 30MB exports + Chrome) | XML chars (`SCN-K`) crashed PDF; SSH login events counted 6 extra times; `CERTIFICATION:` claim; hardcoded `ACTIVE`; general PDF truncated support events on >5k DB; `ExportModal` hook bug | `html.escape()` applied safely prior to truncation; excluded `AUTHENTICATION` from lateral port count; replaced `CERTIFICATION:` with `AUDIT NOTICE:`; dynamic status; truncation headers; `ExportModal` hook fix | **VERIFIED** |
| **Windows Startup Scripts & Docs** | Consistent ports, accurate walkthrough, launcher scripts | Batch/PowerShell launchers + `README.md` + `TECHNICAL_WALKTHROUGH.md` | [README.md](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/README.md), [TECHNICAL_WALKTHROUGH.md](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/TECHNICAL_WALKTHROUGH.md), [backend/.env.example](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/.env.example) | Yes | Docs updated; `.bat` not executed | Docs/env cited stale ports (`8001`/`5174`), `dark navy`, `legal chain-of-custody`, `Python 3.12`, `94/100` | Updated docs & `.env.example` to `8000`/`5173`, `Python 3.11+`, `#F8FAFC` theme, honest storage wording | **PARTIALLY VERIFIED** |

---

## 3. Verified Features

The following capabilities were directly executed against live code/databases and passed all assertions after the final edit:

1. **Database Persistence & Integrity:** Non-destructive lifespan boot, foreign-key enforcement (`PRAGMA foreign_keys = 1`), transaction rollback on failure, restart survival across full FastAPI process termination/relaunch verified both in `pytest` and live headless Chrome E2E (`QA Persistence Test Case`, notes, and `Resolved` status survived restart).
2. **Timestamp & Log Normalization:** ISO-8601 UTC/offsets (`+05:30`, `+00:00Z`), epoch seconds/milliseconds, syslog dates (with year-rollover check), Apache CLF (`13/Oct/2026:02:14:10 +0000`), ambiguous date flagging (`04/05/2026` excluded from correlation), and missing/unparsed timestamp preservation without fabrication.
3. **Detection Rules & Linear Scalability:** All 5 rules (`RULE-SEC-001`..`005`) verified across unit/integration tests, Scenario Pack `SCN-A`..`SCN-K`, `demo_safe_fixture.json`, and the 30 MB (`145,011` event) synthetic dataset in `1.080s`–`1.091s` correlation runtime.
4. **Correlation & Benign Isolation:** Multi-user/multi-host isolation verified: benign `system` cron jobs, `k.patel`, `j.doe` DNS queries (`PROD-DB01`), and `r.silva` web/auth noise were never merged into `m.vasquez` pivot or egress alerts. Cross-file `append` uploads deduplicated cleanly (`2,000` duplicates skipped) and correlated multi-file attack chains.
5. **Traceback Evidence Graph:** Backend `build_traceback_graph` produces strictly backed nodes/edges with non-empty `supporting_event_ids` and `timestamp`s; UI `TracebackGraph.jsx` renders compact React Flow topologies (`9` nodes on both demo and 30 MB datasets, eliminating the 218-node bug).
6. **Frontend Core Workflows:** `vite build` (`0` errors), initial empty render, live UI CSV/JSON upload (`demo_safe_fixture.json`), Dashboard KPI metrics, Log Explorer scatter plot, paginated Correlated Alerts (`Page 1 / 175` -> `Page 2`), `IncidentGraphModal`, Investigation Timeline, Evidence Inspector, dynamic `MitreMatrix` (`T1548.003`), `CaseManagement`, `SocSimulator`, `ExportModal`, and `LogUploadModal` all executed in Chrome with `0` `[SEVERE]` console errors.
7. **PDF / CSV / JSON Export Generation & Safety:** XML/XSS character safety (`<img src=x onerror=alert(1)>`), formula-injection escaping in CSV, accurate SSH/SMB connection counts, truncation reporting (`X-Export-Truncated`, `metadata.truncated`), and factual `AUDIT NOTICE` disclaimer verified directly in generated binaries/payloads.

---

## 4. Partially Verified Features

1. **`AlertDetailModal` & `PlaybooksModal` Interactive Browser Triggering:** Both components had their React Hook ordering violations fixed (`useState`/`useEffect` hoisted above early `return null`), compiled cleanly in `vite build`, and have verified backend API endpoints (`/api/alerts/{id}`, `/api/playbooks/simulate`, `/api/playbooks/history`), plus `SocSimulator` passed interactive browser checks. However, clicking directly from a linked alert card -> `AlertDetailModal` -> `PlaybooksModal` in Chrome was not executed end-to-end (the pre-existing production top case checked on port `5173` had `LINKED_ALERTS_FOUND: 0`, and earlier Chrome E2E routed through `AlertsList` -> `IncidentGraphModal` + `SocSimulator`).
2. **Windows `.bat` & PowerShell Launcher Execution:** File paths and port documentation (`8000`/`5173`) were checked and `uvicorn` + `vite` startup was verified directly via command line, while double-click `.bat` batch launcher scripts (`start_eventlens.bat`, `TraceX.bat`, `stop_servers.bat`, `install_dependencies.bat`) were not launched in interactive cmd windows.
3. **`chrome_devtools` MCP Attachment:** Direct MCP DevTools attachment failed because Chrome had not been launched with an active `DevToolsActivePort`; all browser E2E checks were instead executed directly through `selenium` + headless Google Chrome (`--headless=new`).

---

## 5. Failed Features

**None** remaining after defect remediation across the automated test suites (`102/102` pytest, `15/15` demo acceptance, `20/20` pilot acceptance, `19/19` 30 MB acceptance, `test_full_suite.py` exit `0`, and `20/20` live Chrome E2E checks). Pre-fix failures discovered during the audit (5 backend defects, 4 frontend critical/high defects, and doc mismatches) are documented chronologically in **Section 15 (Defects Corrected)**.

---

## 6. Missing Features (By Design or Scope)

- **Raw Plain-Text `.log` Parser (Unstructured Syslog Files):** `normalize_csv_payload` and `normalize_json_payload` parse CSV and JSON payloads only (syslog timestamps *within* JSON/CSV fields parse automatically). Uploading unstructured plain `.log` text returns HTTP `400`. `LogUploadModal.jsx` UI text was updated to accurately communicate CSV/JSON input requirements.
- **Unbounded Full-Dataset Export:** `/api/reports/csv` and `/api/reports/json` cap exported `events` at `5,000` rows per request for memory safety, explicitly signaling truncation via `X-Export-Truncated: true` and `metadata.truncated: true`.
- **Authentication / Multi-Tenant RBAC:** Not implemented; intended strictly for local single-analyst controlled demonstrations.
- **Real Endpoint Containment Integration:** Playbooks are intentionally restricted to safe sandbox simulation (`[SIMULATION]`).

---

## 7. Database Persistence Test Results

| Verification Check | Method & Isolation | Result | Observed Evidence |
| :--- | :--- | :--- | :--- |
| **Pre-existing DB Non-Modification** | Metadata & row-count check before/after all runs | **PASS** | `backend/eventlens.db` remained untouched at `186,339,328` bytes (`25-11-2026 10:32:58 UTC`; `145,011` events, `4,192` alerts, `42` cases) |
| **Foreign Key & Indexes** | Direct SQLite `PRAGMA` & `sqlite_master` inspection on isolated DB | **PASS** | `PRAGMA foreign_keys = 1`, `18` SQLite indexes verified |
| **Startup Preservation** | `test_startup_preserves_existing_records` + live `run_full_live_e2e.py` | **PASS** | FastAPI `lifespan` startup preserves all tables; `clear_active_telemetry()` clears telemetry while preserving `cases` |
| **Live Server Kill & Restart Persistence** | Terminated Uvicorn on port `8005`, relaunched against same `e2e_isolated.db`, refreshed Chrome | **PASS** | `16` events, `QA Persistence Test Case`, `QA E2E Persistence Note Verified`, and `Resolved` status survived restart intact |
| **Missing Case Error Handling** | `PUT /api/cases/CASE-DOES-NOT-EXIST` & `POST .../notes` | **PASS** | Returns HTTP `404` (`test_missing_case_returns_404_and_health_timestamps_valid`) instead of `500 IntegrityError` |
| **Transaction Rollback & Hash Chain** | `test_transaction_rollback_on_batch_failure` & `test_audit_log_hash_chaining` | **PASS** | Partial batch failure rolls back cleanly; `case_audit_logs` SHA-256 `prev_hash`/`record_hash` verified |

---

## 8. Detection Accuracy Test Results

| Rule / Check | Pre-Fix Finding | Post-Fix Validation Result |
| :--- | :--- | :--- |
| **Rule 1 (`RULE-SEC-001-CANONICAL-PIVOT`) + `sudo`** | Crashed with `NameError: downstream_events` whenever `sudo`/process activity occurred on primary host | **PASS** (`test_pivot_plus_sudo_no_nameerror`): captures `e-sudo` + maps `T1548.003` (never `T1068`) |
| **Rule 2 (`RULE-SEC-002-BRUTE-FORCE`)** | Correct cluster grouping; slow O(M*C) auth scan at 145k scale | **PASS** (`test_audit_regressions.py` + `test_synthetic_scale_precision.py`): `bisect` lookup executes cleanly; outside-window logins excluded |
| **Rule 3 (`RULE-SEC-003-DATA-EGRESS-BURST`)** | Merged 64 unrelated `BGN-DNS`/`BGN-WEB` events (`j.doe`, `r.silva`) on `PROD-DB01` and misattributed `m.vasquez` 88.4 MB egress (`E-S-0011`) to `j.doe` | **PASS** (`test_egress_isolation_from_background_dns` + 30 MB HTTP check): attributed solely to `m.vasquez` with `supporting_event_ids == ["E-S-0011"]`, risk `84` |
| **Rule 4 (`RULE-SEC-004-PRIVILEGE-ESCALATION`)** | Mapped `sudo` ungroundedly to `T1068` ("Exploitation for Privilege Escalation") | **PASS** (`test_pivot_plus_sudo_no_nameerror` + 30 MB): captures `E-S-0010` (`m.vasquez`, `PROD-DB01`, risk `69`), mapped to `T1548.003` |
| **Rule 5 (`RULE-SEC-005-OFF-HOURS-ACCESS`)** | Ignored `window_minutes=60` (events 44 days apart correlated); naive window split exploded 30 MB off-hours alerts to 736 | **PASS** (`test_off_hours_enforces_sliding_window` + `run_demo_acceptance.py`): events days apart yield 0 alerts; bounded 60-min contiguous clustering yields `5/5` demo contract alerts and `9` total 30 MB alerts |
| **Ambiguous Timestamps (`04/05/2026`)** | Tagged `ambiguous` by normalizer but silently correlated by `detector.py` | **PASS** (`test_ambiguous_timestamps_excluded_from_correlation`): 0 alerts generated from ambiguous timestamps |

---

## 9. Correlation Test Results

- **Scenario Pack Reconciliation (`run_acceptance_pilot.py`):** **20/20 PASSED** (`0.41s`), covering scenarios `SCN-A-BENIGN-RETRIES` through `SCN-K-UNSAFE-INPUT`, transaction rollback, re-import idempotency (`ON CONFLICT DO UPDATE`), backup/restore row parity, PDF/CSV security.
- **Frozen Demo Contract (`run_demo_acceptance.py`):** **15/15 PASSED**, validating `16/16` events ingested, `5/5` exact alerts (`Critical Pivot m.vasquez` + `Egress` + `Privilege Escalation` + `2 Off-Hours`), `evt-demo-012` benign `BACKUP-SRV` isolation, and zero fabricated traceback nodes.
- **Cross-File `append` Correlation (`test_append_upload_deduplicates_and_correlates_across_files`):** Splitting brute force (Part 1) and login + lateral hop + 1 duplicate event (Part 2, `mode="append"`) skipped `1` duplicate, inserted `2` new events (`5` DB total), and detected the cross-file `RULE-SEC-001-CANONICAL-PIVOT` alert.

---

## 10. Traceback Evidence Validation

- **SCN-G Missing Host (`test_scng_missing_host_no_invented_endpoint_or_empty_edges`):** `primary_host` remains `None`. Backend `build_traceback_graph` no longer invents `"Target: endpoint"` or emits empty-evidence `"Session Established"` edges (`supporting_event_ids == []`). Every emitted edge contains non-empty `supporting_event_ids` and a valid `timestamp`.
- **Planted Sequence Grounding (30 MB `ALT-PIVOT-M.VASQUEZ-1E4E5DDB`):**
  - `E-S-0001`..`E-S-0005`: 5 failed logins (`m.vasquez`, `192.168.1.105` -> `WORKSTATION-04`)
  - `E-S-0006`: Successful login (`m.vasquez`, `WORKSTATION-04`)
  - `E-S-0007`: Process execution (`m.vasquez`, `WORKSTATION-04`)
  - `E-S-0008`: Lateral SMB connection (`WORKSTATION-04` -> `FILE-SRV02`, Port `445`)
  - `E-S-0009`: Lateral SSH connection (`WORKSTATION-04` -> `PROD-DB01`, Port `22`)
  - `E-S-0010`: Privilege elevation (`m.vasquez`, `PROD-DB01`) captured in `ALT-ESCALATI-M.VASQUEZ-CE15C9F3` & `ALT-ACCESS-M.VASQUEZ-253FFD54`
  - `E-S-0011`: Outbound 88.4 MB transfer (`m.vasquez`, `PROD-DB01` -> `203.0.113.88`) captured cleanly in `ALT-BURST-PROD-DB01-9FF49E01` with zero background DNS/web merging.
- **Frontend Graph Isolation:** `TracebackGraph.jsx` previously expanded 1 alert into `218` React Flow nodes (`217` edges) via global OR matching across unrelated users. Post-fix Chrome verification observed exactly **`9` scoped React Flow nodes** on both the demo pivot alert and the 30 MB `m.vasquez` pivot alert.

---

## 11. Large Dataset Benchmark (`output/trace_x_test_30mb.csv`)

Measured against isolated temporary SQLite DBs after final edits (`measure_final_metrics.py`, `run_30mb_acceptance.py`, and live HTTP upload via `run_full_live_e2e.py` on port `8005`):

| Benchmark Metric | Observed Post-Fix Measurement | Notes / Pre-Fix Baseline Comparison |
| :--- | :--- | :--- |
| **Input Fixture & Size** | `output/trace_x_test_30mb.csv` (`29,417,872` bytes / `28.1` MiB) | Original fixture verified present on disk |
| **Total Records / Parse Errors** | `145,011` parsed, `0` unexplained parse errors | Exact match (`AUTHENTICATION: 36,256`, `SYSTEM: 36,252`, `NETWORK: 72,503`) |
| **Offline Parse + DB Insert + Correlate (`run_30mb_acceptance.py`)** | Parse `3.23s`, Batch Insert `2.99s`, Correlate **`1.080s`** | Correlation speedup & bounded alert volume verified (`19/19` passed) |
| **Live HTTP `POST /api/upload` (`mode=clear`, `run_full_live_e2e.py`)** | **`9.06s`** end-to-end (down from `79.20s` pre-fix) | `8.7x` end-to-end HTTP speedup |
| **Live HTTP `POST /api/upload` (`mode=append`, 2,000 rows)** | **`5.25s`** (`2,000` duplicates skipped via batched `filter_new_events`, plus full 145k DB reload/re-correlation) | Pre-fix N+1 `event_exists()` took `6.47s` for 2k insert alone (~469s extrapolated at 145k) |
| **Peak Traced Python Memory (`tracemalloc` active)** | `475.05 MB` (`parse 41.599s`, `corr 9.872s`, `db 10.902s` under `tracemalloc`) | Improved from `531.94 MB` pre-fix (`tracemalloc` disabled during normal HTTP execution) |
| **145k Synthetic Scale Test (`test_145k_scale_linear_execution`)** | **Passed `< 2.0s`** (`0.826s` standalone profile; full 102-test pytest suite finished in `7.68s`) | Previously failed at `3.768s` (> 2.0s budget) |
| **Alert Precision (30 MB Fixture)** | `5` high-severity detection alerts; **`9` correlated review alerts** (`1 Critical, 1 High, 7 Medium`) | Primary `#1` = `ALT-PIVOT-M.VASQUEZ-1E4E5DDB` (`98/100`), `0` background events merged |
| **API Latencies (30 MB DB via `TestClient`)** | `/api/alerts`: `7.8 ms` · `/api/stats`: `193.3 ms` · `/api/reports/pdf/{id}`: `348.9 ms` · `/api/reports/csv`: `398.5 ms` · `/api/reports/json`: `491.6 ms` | Responsive single-user query performance |
| **Dashboard & Alert UI at Scale** | Chrome rendered `145,011` stats, `9` traceback nodes, and `24`/page alert pagination (`Page 1 / 175` on `4,192`-alert prod view) | Zero UI DOM freeze on alert cards |

---

## 12. Frontend Test Results

- **Production Bundle (`npm.cmd run build` in `frontend/`):** `✓ 3120 modules transformed`, `dist/index.html` + chunked React Flow / Recharts / Lucide bundles built in **`45.51s`**, exit code `0`.
- **Headless Chrome E2E (`run_full_live_e2e.py` against isolated `127.0.0.1:8005` + `127.0.0.1:5175`):** `20/20` checks passed, **`0` `[SEVERE]` browser console errors** (`severe_console_errors: []`), including:
  - Modal lifecycle without React Hook violations (`LogUploadModal`, `ExportModal`, `IncidentGraphModal`).
  - Live upload of `demo_safe_fixture.json`, Dashboard stats (`16`), Log Explorer, Correlated Alerts (`m.vasquez`), Traceback React Flow (`9` nodes), MITRE Matrix (`T1548.003` present, `T1068` absent, `"Observed ("` dynamic matching), Investigation Timeline, Evidence Inspector (`"preserved raw telemetry logs"`), SOC Simulator, Case Creation/Note/Resolved + server-restart persistence.
  - 30 MB Dashboard (`145,011`) + Traceback (`9` nodes).
- **Live Port `8000` + `5173` Verification (`verify_modals_and_pagination.py` & `Invoke-RestMethod`):** Verified `TITLE: TraceX – Cybersecurity Incident Correlation & Visualization System`, `ALERTS_PAGINATION: True ['Showing 1–24 of 4192 correlated alerts', 'Page 1 / 175']`, `ALERTS_PAGE_2: True`, and `SEVERE_CONSOLE_ERRORS: []`.

---

## 13. PDF / CSV / JSON Export Validation

Verified via `test_audit_regressions.py` and `measure_final_metrics.py` (`ALT-PIVOT-M.VASQUEZ-1E4E5DDB` from 30 MB fixture & `SCN-K` XSS probes):

- **PDF Binary & Structure:** Valid `%PDF-` dossier (`32,978` bytes on 30 MB pivot alert, `348.9 ms`), decompressed stream verification confirmed:
  - Contains neutral `Involved Host`, `1 connection(s) via SSH (22)`, `1 connection(s) via SMB (445)` (fixed from pre-fix erroneous `7 connection(s) via SSH (22)` caused by counting failed SSH logins as lateral movement).
  - Removed unsupported `CERTIFICATION:` banner and `Foothold Host` label; replaced with `AUDIT NOTICE: Report generated from local SQLite telemetry records. Findings represent correlation hypotheses requiring human analyst corroboration.`
  - Actual case/alert status rendered dynamically rather than hardcoded `ACTIVE` / `TRIAGED / ACTIVE`.
  - XML/HTML escaping (`html.escape()` applied before truncation) safely handles `<img src=x onerror=alert(1)>` and `&` in alert titles, users, hosts, notes, and `raw_log` without ReportLab `paraparser` crashes.
- **CSV Export (`1,189,861` bytes on 30 MB DB):** Neutralizes spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) and returns explicit truncation headers (`X-Export-Truncated: true`, `X-Exported-Records: 5000`, `X-Total-Database-Records: 145011`; `X-Export-Truncated: false` on small datasets).
- **JSON Export (`3,973,238` bytes on 30 MB DB):** Includes `metadata.truncated: true`, `metadata.total_records: 5000`, `metadata.total_database_records: 145011`, and valid `Z`-terminated `exported_at`.

---

## 14. Security and Reliability Findings

1. **Positive Controls Verified:** Explicit CORS allowlist (`ALLOWED_ORIGINS`), 50 MB upload cap, foreign-key constraint enforcement (`PRAGMA foreign_keys = 1`), SQLite parameterized queries across routes, CSV formula-injection neutralization, ReportLab XML/HTML escaping, sandbox-only `[SIMULATION]` playbook execution, and SHA-256 hash chaining on local `case_audit_logs`.
2. **Boundary / Reliability Posture:** Single-process local deployment without authentication/TLS (bound to `127.0.0.1` intentionally); case audit chaining provides local tamper-evidence in SQLite rather than external cryptographic HSM/WORM immutability (documentation and UI wording corrected to reflect this accurately); large `/api/alerts` responses (~8.8 MB if thousands of unpurged alerts accumulate in DB) remain synchronous.

---

## 15. Defects Corrected

| Sev | Defect Description | Files Modified | Verification Outcome |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | `NameError: name 'downstream_events' is not defined` crashed correlation when pivot involved `sudo`/process activity on `primary_host` | [detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py) | `test_pivot_plus_sudo_no_nameerror` **PASSED** |
| **CRITICAL** | `evaluate_unusual_egress` merged 64 unrelated background DNS/web events (`j.doe`, `r.silva`) on `PROD-DB01` and misattributed `m.vasquez` 88.4 MB egress (`E-S-0011`) to `j.doe` | [detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py) | `test_egress_isolation_from_background_dns` + 30 MB HTTP **PASSED** (`m.vasquez`, `["E-S-0011"]`) |
| **CRITICAL** | `TracebackGraph.jsx` ignored `supporting_event_ids` and OR-matched global events across unrelated users, producing `218` React Flow nodes (`217` edges) and fabricated `m.vasquez`/`WORKSTATION-04` defaults | [TracebackGraph.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/TracebackGraph.jsx) | Live Chrome observed **`9` nodes** on demo and 30 MB; hardcoded fallbacks removed |
| **CRITICAL** | React hook execution order violations (hooks invoked after early `if (!isOpen) return null;`) caused `[SEVERE]` `Expected static flag was missing` errors on opening `LogUploadModal` | [LogUploadModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/LogUploadModal.jsx), [ExportModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/ExportModal.jsx), [PlaybooksModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/PlaybooksModal.jsx), [AlertDetailModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/AlertDetailModal.jsx), [IncidentGraphModal.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/IncidentGraphModal.jsx) | `vite build` clean + `0` `[SEVERE]` Chrome errors in full E2E |
| **HIGH** | Rule 5 ignored `window_minutes=60` (correlating 44-day-apart events); `ambiguous` timestamps correlated silently; O(M*C) scan failed 145k `<2.0s` budget (`3.77s`) | [detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py) | `test_off_hours_enforces_sliding_window`, `test_ambiguous_timestamps_excluded_from_correlation`, `test_145k_scale_linear_execution` (`<2.0s`) **PASSED** |
| **HIGH** | `SCN-G` invented placeholder `primary_host='endpoint'` and empty-evidence/no-timestamp traceback edges; Rule 4 mapped `sudo` to `T1068` Exploitation | [detector.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/detector.py), [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py), [mitre.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/mitre.py) | `test_scng_missing_host_no_invented_endpoint_or_empty_edges` + `test_pivot_plus_sudo_no_nameerror` (`T1548.003`) **PASSED** |
| **HIGH** | `/api/upload` `append` did N+1 `event_exists()` queries (`6.47s` per 2k rows) & failed to re-correlate cross-file chunks when all incoming rows were new | [database.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/database.py), [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py) | `test_append_upload_deduplicates_and_correlates_across_files` **PASSED**; 30 MB HTTP upload reduced from `79.20s` -> **`9.06s`** |
| **HIGH** | `exporter.py` crashed on XML chars (`SCN-K`), double-counted SSH login events as 7 SSH connections, printed unsupported `CERTIFICATION:` & hardcoded `ACTIVE` status, and general PDF truncated alert support events | [exporter.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/exporter.py), [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py) | `test_pdf_escapes_xml_and_reports_accurate_ssh_count` + `measure_final_metrics.py` **PASSED** |
| **HIGH** | `MitreMatrix.jsx` rendered hardcoded `T1068` / `m.vasquez` / `84MB` irrespective of DB state | [MitreMatrix.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/MitreMatrix.jsx), [App.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/App.jsx) | Live Chrome confirmed `T1548.003` + dynamic `Observed (...)` counts |
| **MEDIUM** | `PUT/POST /api/cases/{missing}` raised 500 `IntegrityError`; N+1 `list_cases` query; `/api/health` returned malformed `+00:00Z`; Apache CLF `+tz` unparsed; exports hid 5k truncation | [main.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/main.py), [normalizer.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/normalizer.py), [database.py](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/database.py) | `test_missing_case_returns_404_and_health_timestamps_valid`, `test_apache_clf_with_tz_parses_cleanly`, `test_exports_include_truncation_metadata` **PASSED** |
| **MEDIUM** | Unpaginated `AlertsList` hung DOM on 4,192 historical alerts; `EventTimeline` & `IncidentGraphModal` missed alert events past 1,000-row cap; `CaseManagement` `activeCaseId` went stale on refresh; docs cited stale `8001`/`5174` & dark theme | [AlertsList.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/AlertsList.jsx), [EventTimeline.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/EventTimeline.jsx), [CaseManagement.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/CaseManagement.jsx), [EvidenceInspector.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/EvidenceInspector.jsx), [SocSimulator.jsx](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/frontend/src/components/SocSimulator.jsx), [README.md](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/README.md), [TECHNICAL_WALKTHROUGH.md](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/TECHNICAL_WALKTHROUGH.md), [backend/.env.example](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20%281%29/v5/backend/.env.example) | Pagination live (`Page 1 / 175`); Chrome + Vite verified |

---

## 16. Remaining Limitations

1. **Modal End-to-End Click Coverage:** `AlertDetailModal` and `PlaybooksModal` had their hook ordering fixed and compiled in `vite build` (`0` errors) alongside verified API/simulator execution, but interactive click-through opening of `PlaybooksModal` from inside `AlertDetailModal` was not exercised in the automated Chrome run.
2. **Batch Launcher Execution:** `start_eventlens.bat` and `TraceX.bat` were not launched directly from Explorer/cmd during this audit (both services were started cleanly via `uvicorn` and `vite`).
3. **Unstructured Text `.log` Files:** Direct upload of raw unstructured `.log` syslog text (not wrapped in CSV/JSON columns) returns HTTP `400`; telemetry must be supplied as CSV or JSON.
4. **Operational Scope Ceiling:** Single-file uploads are bounded at 50 MB, `append` mode loads up to 250,000 events into Python memory for cross-file correlation (`~5.25s` at 145k DB size), CSV/JSON exports are capped at `5,000` events per export (`X-Export-Truncated: true`), and Rule 5 evaluates off-hours strictly in `23:00–05:00 UTC`.
5. **Epistemic Boundary:** Heuristic correlation rules and risk scores (`0–100`) highlight patterns for human triage and do not establish definitive compromise or legal chain-of-custody; all playbooks remain `[SIMULATION]` only.

---

## 17. Exact Commands Used (Post-Final-Edit Verification)

```powershell
# 1. Backend Pytest Suite (102 tests, isolated via backend/conftest.py)
Set-Location "c:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\backend"
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" -m pytest test_audit_regressions.py test_demo_regression.py test_verification_integration.py test_comprehensive_engineering.py test_synthetic_scale_precision.py test_suite.py -v

# 2. Standalone Acceptance Runners (isolated temp DBs)
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" run_demo_acceptance.py
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" run_acceptance_pilot.py
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" run_30mb_acceptance.py

# 3. 30 MB Export, Planted Sequence & Peak Memory Metrics (isolated temp DB)
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" "C:\Users\DEEKSHITH KUMAR\.gemini\antigravity\brain\2ccadf48-a475-4110-910b-000a4083896e\scratch\measure_final_metrics.py"

# 4. Frontend Production Build
Set-Location "c:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\frontend"
npm.cmd run build

# 5. Live Isolated Full-Stack Chrome E2E, Restart Persistence & HTTP Benchmark (ports 8005 / 5175)
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" "C:\Users\DEEKSHITH KUMAR\.gemini\antigravity\brain\2ccadf48-a475-4110-910b-000a4083896e\scratch\run_full_live_e2e.py"

# 6. Production Daemon Verification (non-destructive GET + Chrome check on 8000 / 5173)
Invoke-RestMethod "http://127.0.0.1:8000/api/health"
Invoke-RestMethod "http://127.0.0.1:8000/api/ready"
Invoke-RestMethod "http://127.0.0.1:8000/api/stats"
& "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe" "C:\Users\DEEKSHITH KUMAR\.gemini\antigravity\brain\2ccadf48-a475-4110-910b-000a4083896e\scratch\verify_modals_and_pagination.py"
```

---

## 18. Actual Test Results Summary

| Suite / Runner | Outcome | Exact Recorded Numbers |
| :--- | :--- | :--- |
| **Pytest Suite (6 files incl. new regressions)** | **PASS (`102/102`)** | `102 passed in 7.68s` (`test_audit_regressions.py` `10/10`, `test_145k_scale_linear_execution < 2.0s`) |
| **Demo Acceptance (`run_demo_acceptance.py`)** | **PASS (`15/15`)** | `16/16` events ingested, `5/5` alerts, `0` benign merges into pivot, valid PDF/CSV, `[SIMULATION]` |
| **Pilot Acceptance (`run_acceptance_pilot.py`)** | **PASS (`20/20`)** | `0.41s`, Scenarios `SCN-A`..`SCN-K` reconciled, rollback/backup/restore/CSV injection verified |
| **30 MB Acceptance (`run_30mb_acceptance.py`)** | **PASS (`19/19`)** | `145,011` records parsed `3.23s`, inserted `2.99s`, correlated `1.080s`; `5` detection / `9` correlated alerts; PDF `32,978` bytes |
| **Root Live HTTP Suite (`test_full_suite.py` @ `8005`)** | **PASS (`rc=0`)** | Clean exit `0` against isolated server |
| **Frontend Vite Production Build** | **PASS (`rc=0`)** | `3120` modules transformed, built in `45.51s` |
| **Isolated Live Chrome E2E (`run_full_live_e2e.py`)** | **PASS (`20/20`)** | `http_30mb_upload_clear_sec: 9.06s`, `http_2k_append_dedup_sec: 5.25s`, `traceback_nodes_demo: 9`, `traceback_nodes_30mb: 9`, `severe_console_errors: []` |
| **Live Daemon `8000`/`5173` Pagination & Health** | **PASS** | `/api/health` & `/api/ready` HTTP 200; `Showing 1–24 of 4192 correlated alerts`, `Page 1 / 175`, `Page 2: True`, `SEVERE_CONSOLE_ERRORS: []` |

---

## 19. Final Demonstration-Readiness Assessment

### Final Status: **READY FOR CONTROLLED LOCAL DEMONSTRATION**

TraceX is **READY FOR CONTROLLED LOCAL DEMONSTRATION** within its documented operating boundaries (synthetic/authorized CSV & JSON telemetry `<= 50 MB`, single-workstation localhost ports `8000`/`5173`, sandbox `[SIMULATION]` playbooks, and UTC-normalized heuristic correlation requiring human analyst corroboration). All critical backend crashes, 30 MB correlation misattributions, 218-node React Flow graph sprawl, React hook modal crashes, XML PDF export crashes, and inaccurate report wording identified during the audit were corrected and verified against isolated tests without altering existing production database data.
