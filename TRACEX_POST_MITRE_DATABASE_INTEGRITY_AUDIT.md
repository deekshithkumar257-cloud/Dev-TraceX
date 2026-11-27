# TraceX — Post-MITRE Upgrade Database Integrity Audit

**Audit Timestamp:** 2026-11-26T21:45:00+05:30  
**Mode:** Strictly Read-Only (`sqlite3` URI `?mode=ro`; zero writes, resets, copies, or migrations performed)

---

## 1. Executive Summary & Root Cause of Discrepancy

1. **The MITRE ATT&CK v20.1 upgrade did NOT delete, reset, or overwrite the `145,011`-event / `4,194`-alert dataset.**
2. **Root Cause:** `backend/eventlens.db` (`206.24 MB`) **is** the original database file, as proven by its `36,616` SQLite freelist pages (`143.03 MB` of un-vacuumed freed B-tree space) and its `42` preserved `cases` / `49` `case_audit_logs` / `47` `playbook_executions`.
3. **Timeline Proof:**
   - **`2026-11-26T15:38:08Z` (`21:08:08 IST`):** `TRACEX_FINAL_ACCURACY_REFINEMENT_REPORT.md` recorded `145,011` events and `4,194` alerts in `backend/eventlens.db`.
   - **`2026-11-26T15:44:31Z` (`21:14:31 IST`):** **10 minutes before** the MITRE v20.1 upgrade session started (`21:24:17 IST`), `clear_active_telemetry()` followed by the 16-event canonical demo fixture (`evt-auth-001`, etc., producing `5` alerts with `created_at = 2026-11-26T15:44:31Z`) was executed against `backend/eventlens.db` (e.g., via `POST /api/load-demo` or a live UI/API demo reload). `clear_active_telemetry()` deletes `events`, `alerts`, `alert_events`, `alert_notes`, and `alert_audit_logs` while preserving `cases`, `case_notes`, `case_audit_logs`, `playbook_executions`, `detection_rules`, and `mitre_stix_*` tables.
   - **`2026-11-26T16:03:42Z` (`21:33:42 IST`):** The MITRE v20.1 upgrade imported `26,699` official STIX objects into `mitre_stix_*` tables in `backend/eventlens.db`, leaving `events=16`, `alerts=5`, and `cases=42` untouched.
4. **No separate `145,011`-event `.db` snapshot exists on disk.** However, the exact `29,417,872`-byte (`145,011`-event) CSV source fixture (`output/trace_x_test_30mb.csv`) is still intact on disk.

---

## 2. Database Path Configuration & Isolation Verification

- **Configured Backend DB Path (`backend/database.py:7`):**  
  `DB_PATH = os.environ.get("TRACEX_DB_PATH") or os.path.join(os.path.dirname(__file__), "eventlens.db")`  
  Resolves to: `C:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\backend\eventlens.db`
- **Pytest Isolation (`backend/conftest.py`):**  
  Automated pytest runs override `database.DB_PATH` and `TRACEX_DB_PATH` with an isolated temporary SQLite file per session, and `test_mitre_full_import.py` uses `tmp_path / "staging_mitre.db"`.
- **Acceptance Runners (`run_demo_acceptance.py`, `run_acceptance_pilot.py`, `run_30mb_acceptance.py`):**  
  Each creates an isolated temporary DB in `%TEMP%` or `data/test_30mb_isolated.db` (subsequently cleaned up) and restores `database.DB_PATH`.

---

## 3. Discovered Databases & Read-Only Row-Count Comparison

Search across `C:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)` and `%TEMP%` found two workspace SQLite databases (plus temporary pytest/acceptance DBs in `%TEMP%`):

| Property | Production DB (`backend/eventlens.db`) | Legacy Backup (`backend/eventlens_backup.db`) |
|---|---|---|
| **Absolute Path** | `C:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\backend\eventlens.db` | `C:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\backend\eventlens_backup.db` |
| **File Size** | `216,260,608` bytes (`206.24 MB`) | `270,336` bytes (`0.26 MB`) |
| **Last Modified** | `2026-11-26 21:33:43` | `2026-11-21 22:18:08` |
| **SQLite Pages** | `52,798` total (`4096` B/page), **`36,616` freelist (`143.03 MB` freed)** | `66` total (`4096` B/page), `43` freelist (`0.17 MB` freed) |
| **`events`** | `16` (16-event demo fixture, created `2026-11-26T15:44:31Z`) | `18` |
| **`alerts`** | `5` (all `created_at = 2026-11-26T15:44:31Z`) | `8` (`created_at = 2026-11-21T16:48:08Z`) |
| **`alert_events`** | `21` | `48` |
| **`cases`** | `42` | `1` |
| **`case_audit_logs`** | `49` | `1` |
| **`case_notes`** | `13` | `1` |
| **`playbook_executions`** | `47` | `0` |
| **`detection_rules`** | `9` | *(table absent)* |
| **`mitre_stix_versions`** | `2` (`20.1` active, `16.1` inactive) | *(table absent)* |
| **Active MITRE Version** | `20.1` (`26,699` objects in bundle; `4,932` non-rel objects + `21,842` rels across `16.1` & `20.1`) | None |

*(Note: `%TEMP%` also contains isolated pytest/acceptance artifacts `staging_mitre.db` and `acceptance_test.db` from automated test runs.)*

---

## 4. Preservation Verdict

- **Original Database File:** Present at `C:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\backend\eventlens.db` (`206.24 MB`), with all `42` cases, `49` case audit logs, `13` case notes, `47` playbook executions, and `9` detection rules intact.
- **145,011 Events & 4,194 Alerts:** **No longer present in `backend/eventlens.db`** (replaced at `2026-11-26T15:44:31Z` via `clear_active_telemetry()` + demo fixture load, leaving `143.03 MB` of freelist pages). No `.db` backup containing the `145,011` rows exists on disk.
- **MITRE Upgrade Impact:** Zero impact on `events`, `alerts`, or `cases` — the MITRE upgrade only updated `mitre_stix_*` tables at `2026-11-26T16:03:42Z`.

---

## 5. Recovery Options & Recommended Safe Next Steps

1. **Source Fixture Available for Clean Re-Ingestion:**  
   The exact `145,011`-event CSV fixture (`29,417,872` bytes) is present on disk at:  
   `C:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5\output\trace_x_test_30mb.csv`
2. **Recommended Safe Next Steps (Awaiting Explicit User Approval):**
   - **Step A:** Take a cold file copy backup of `backend/eventlens.db` before any write.
   - **Step B:** If you want the `145,011`-event / `4,194`-alert dataset restored as the active telemetry in `backend/eventlens.db`, approve re-ingesting `output/trace_x_test_30mb.csv` and running `run_correlation_engine()` (which will repopulate `145,011` events and `4,194` alerts while keeping `cases`, `case_audit_logs`, `detection_rules`, and the new `26,699`-object MITRE v20.1 catalogue intact).
   - **Step C (Optional):** Run `VACUUM` only after backing up and confirming final dataset state if you wish to reclaim the `143.03 MB` freelist.
