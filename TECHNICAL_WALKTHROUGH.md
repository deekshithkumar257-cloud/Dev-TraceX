# Trace X / EventLens — Technical Evaluator Walkthrough & Demo Guide

---

## 1. System Overview & Core Philosophy
Trace X is an **evidence-first defensive cybersecurity incident correlation and visual investigation platform**.

### What Trace X Does:
- **Strict Evidence Association:** Ingests heterogeneous structured security telemetry logs (JSON/CSV), normalizes timestamps to UTC ISO 8601, and maps attributes into a consistent canonical event model.
- **Explainable Correlation Engine:** Groups events along sliding temporal windows (15, 30, and 60 minutes) to identify multi-stage attack patterns (e.g. authentication brute force transitioning to internal lateral movement).
- **Epistemic Modesty:** Clearly distinguishes directly observed facts from rule-derived correlations and analyst hypotheses. If an IP or hostname was not recorded in the telemetry, it is explicitly shown as `None` or `Not recorded` rather than fabricated.
- **Traceback Graph:** Dynamically derives nodes and edges strictly from supporting events.
- **Forensic PDF / CSV Dossiers:** Generates verifiable, export-ready investigation reports featuring cryptographic hash chaining and spreadsheet formula-injection protection.

### What Trace X Does NOT Claim:
- **Does not claim mathematical proof of compromise:** An alert indicates an anomaly pattern matching detection rules; it requires human analyst validation.
- **Absence of an alert does not prove absence of intrusion:** Sophisticated low-and-slow attackers operating below rule thresholds will not trigger threshold-based alarms.
- **Playbooks are simulated:** Remediations (e.g. token revocation, host quarantine) operate in simulation mode (`[SIMULATION]`) and do not modify live production directory services.

---

## 2. Architecture & Data Flow

```text
[Telemetry Upload] (CSV / JSON)
       │
       ▼
[Normalizer Engine] ───► Strict UTC ISO 8601 normalization
       │                Epistemic metadata tracking (_timestamp_status)
       ▼
[SQLite Storage]    ───► Atomically writes events via UPSERT (ON CONFLICT DO UPDATE)
       │                Foreign-key constraints enforced (PRAGMA foreign_keys = ON)
       ▼
[Detection Engine]  ───► Sliding time-window evaluation (15 / 30 / 60 min)
       │                Deterministic SHA-256 fingerprinting (ALT-{rule}-{entity}-{hash})
       ▼
[Visual Triage UI]  ───► React Flow Graph (Nodes/edges derived solely from evidence)
       │                Recharts scatter timeline
       ▼
[Forensic Export]   ───► NumberedCanvas PDF Dossier + Anti-injection CSV
```

---

## 3. Step-by-Step Live Demonstration Script

### Setup:
1. Double-click `start_eventlens.bat` (or run `./TraceX.bat`).
2. Verify:
   - Backend online at `http://127.0.0.1:8000/api/ready`
   - Frontend online at `http://localhost:5173/`

---

### Walkthrough Sequence:

#### Step 1: Open Dashboard & Ingest Canonical Demo Dataset
- Open [http://localhost:5173](http://localhost:5173).
- Click **Ingest Telemetry / Upload Logs**.
- Select [datasets/demo_safe_fixture.json](file:///c:/Users/DEEKSHITH%20KUMAR/Downloads/Error-404-4%20(1)/v5/datasets/demo_safe_fixture.json) with Mode set to **Replace**.
- Observe the upload summary card: `16 records parsed`, `16 normalized`, `0 errors`.

#### Step 2: Examine Correlated Alerts
- Navigate to the **Alerts** tab.
- Observe the generated alerts. Note the top Critical alert:
  - **Title:** `Authentication Breach & Internal Lateral Movement (m.vasquez)`
  - **Risk Score:** Transparently computed score (e.g. `98/100`).
  - **Entity Attribution:** Target Identity `m.vasquez`, Origin Host `WORKSTATION-04`, Origin IP `192.168.1.105`.
  - **Target Endpoints:** `FILE-SRV02`, `PROD-DB01`.

#### Step 3: Verify Epistemic Explanation Cards
- Click the Critical alert to open the details view.
- Note the three structured sections:
  1. **What Happened:** Plain-language chronological summary of failed attempts followed by session acceptance.
  2. **Why Correlated:** Sliding window rationale (events within 60 minutes matching entity and lateral transition).
  3. **What Remains Uncertain:** Explicit hypotheses requiring verification (e.g. potential password typo, maintenance window, or automated script).

#### Step 4: Traceback Graph Inspection
- Click the **Traceback Graph** tab.
- Observe the visual topology rendered in React Flow:
  - `Origin IP: 192.168.1.105` ➔ `User: m.vasquez` ➔ `Host: WORKSTATION-04`
  - Branches out to `Target: FILE-SRV02` (SMB Port 445) and `Target: PROD-DB01` (SSH Port 22).
- **Key Evidence Invariant:** No phantom nodes (such as `"HOST-PRIMARY"`) exist. Every node directly reflects a logged record.

#### Step 5: Benign Lookalike Isolation
- Review the event timeline for `evt-demo-012` (`BACKUP-SRV`, `system` user).
- Confirm that the routine backup traffic is **not** included in `m.vasquez`'s alert or graph.

#### Step 6: Case Management & Tamper-Evident Audit Trail
- Click **Create Case from Alert** (or open **Case Management**).
- Add an analyst note: `"Verified credentials rotated out-of-band; isolating workstation."`
- Observe the **Audit Trail**: Every update is signed with a SHA-256 hash chained to the previous record (`prev_hash ➔ record_hash`).

#### Step 7: Forensic Dossier Export
- Click **Export Report** ➔ **Export PDF Report**.
- Open the resulting PDF:
  - Header: `TRACEX FORENSIC INVESTIGATION DOSSIER`
  - Classification: `TLP:AMBER // CONFIDENTIAL`
  - Dynamic page numbering: `Page X of Y`
  - Event counts, MITRE ATT&CK mappings, and raw log table match the UI state.
- Click **Export CSV**: Open in a text editor to confirm formula protection (cells beginning with `=`, `+`, `-`, or `@` are safely prefixed with an apostrophe).

#### Step 8: Simulated Playbook Action
- Open the **Response Playbooks** modal.
- Click **Simulate Revocation** for `m.vasquez`.
- Confirm response modal displays:
  - `[SIMULATION] Session revocation payload dispatched to IdP/Okta API...`
  - Notice: `SIMULATION ONLY: No destructive or unapproved network changes were committed.`

---

## 4. Evaluator Q&A

**Q: Can database records be wiped accidentally when the server restarts?**
> **A:** No. `backend/main.py` uses an idempotent `@asynccontextmanager lifespan` handler that calls `init_db()` (using `CREATE TABLE IF NOT EXISTS`), strictly preserving existing events, cases, notes, and audit chains across restarts.

**Q: How does Traceback prevent hallucinated graph nodes?**
> **A:** `build_traceback_graph()` queries the alert's supporting events directly. Fallback strings (like `"HOST-PRIMARY"`) have been removed from the normalizer and graph generator. If a host or destination is absent in the log, no node is rendered for it.

**Q: How are spreadsheets protected during CSV evidence export?**
> **A:** `generate_csv_export()` inspects every exported cell. If the first character is an executable spreadsheet trigger (`=`, `+`, `-`, `@`, `\t`, `\r`), it is prefixed with a single quote (`'`), neutralizing CSV formula injection attacks in Microsoft Excel, LibreOffice, and Google Sheets.

---

## 5. Automated Verification Commands
```powershell
# 1. Complete test suite (81 tests)
cd backend
python -m pytest test_verification_integration.py test_comprehensive_engineering.py test_suite.py test_backend.py -v

# 2. Fast demo regression suite (7 tests)
python -m pytest test_demo_regression.py -v

# 3. Pilot acceptance suite (20 tests)
python run_acceptance_pilot.py

# 4. Frozen demo acceptance runner (15 assertions)
python run_demo_acceptance.py
```
