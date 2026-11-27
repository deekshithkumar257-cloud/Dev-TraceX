# EventLens – Cybersecurity Incident Correlation & Visualization System

> **Tagline:** *"EventLens — Evidence First. Human Guided. Defensive by Design."*

EventLens is a modern, defensive Security Operations Center (SOC) intelligence and incident correlation platform. It synthesizes multi-source authentication, host process, and network telemetry to identify suspicious activity, correlate related events into explainable incident dossiers, and empower human analysts with epistemic clarity and automated visualization.

---

## 🛡️ Core Philosophy: Defensive by Design & Epistemic Modesty

EventLens adheres strictly to defensive blue-team principles:
1. **Preserve Raw Log Telemetry:** Every normalized event retains its original raw log string in local SQLite storage for analyst review and verification.
2. **Epistemic Modesty:** Correlation rules and risk scores generate **working investigative hypotheses**, never absolute proof of hostile intent. Legitimate administrative tasks, DevOps automation, and network glitches frequently mimic malicious activity.
3. **Simulated Response Actions:** All containment playbooks (host quarantine, session token revocation, null-route IP blocking) operate in **safe sandbox mode**, producing verified simulation audits without making destructive changes to live networks.
4. **Authorized & Synthetic Telemetry:** Operates exclusively on synthetic, sanitized, or authorized security log streams.

---

## 🏗️ Architecture & Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend UI** | **React 18**, **Tailwind CSS**, **Lucide React** (SOC light slate palette `#F8FAFC` with emerald/sky accents) |
| **Relationship Graph** | **React Flow (`reactflow`)** with custom nodes, animated threat vectors, and minimap |
| **Charts & Visualizations** | **Recharts** (Single Scatter Plot, categorical bar charts, severity distributions) |
| **Backend API** | **Python 3.11+**, **FastAPI**, **Uvicorn** |
| **Database** | **SQLite** (`eventlens.db`) with tables for events, correlated alerts, cases, notes, audit trail, playbooks |
| **Report Generation** | **ReportLab Platypus** (Server-side PDF generation) + **jsPDF** (Client-side fallback) |
| **Data Formats** | **JSON** and **CSV** ingestion and export |

---

## ⚡ Main Features

### 1. SOC Dashboard
- Real-time operational metrics: **Total Events**, **Alerts Requiring Review**, **High-Concern Patterns**, and **Normal Telemetry**.
- Domain breakdown charts for **Authentication**, **System**, and **Network** streams.
- Incident severity distribution and immediate triage shortcuts.

### 2. Log Upload & Parser
- Ingests **CSV** and **JSON** logs with schema auto-detection and validation.
- Displays line-by-line parsing errors or format warnings.
- Quick-loaders for pre-built synthetic incident datasets.

### 3. Log Normalization Engine
- Unifies disparate log formats (Windows Event IDs 4624/4625/4688, Linux `/var/log/auth.log`, SSH, Sysmon, Zeek conn.log, Firewall traffic) into a common schema.
- Calculates numeric severity ratings on a **1.0 to 10.0 scale**.
- Preserves verbatim `raw_log` strings.

### 4. Detection & Correlation Engine
- Detects multi-stage attack patterns:
  - **Repeated Failed Logins** (Brute Force threshold $\ge 3$)
  - **Compromised Credential Access** (Successful login following failure spikes)
  - **Internal Lateral Movement** (Sequential remote connections across multiple internal hosts via SMB port 445 / SSH port 22)
  - **Unusual Access Times** (Off-hours logins between 23:00 and 05:00)
  - **Privilege Changes** (Sudo elevation and administrative rights changes)
  - **Anomalous Egress Transfers** (High-volume data spikes exceeding 20 MB)

### 5. Evidence-First Explainable Alerts
Every alert is structured across 6 clear dimensions:
1. **What Happened:** Technical and executive incident summary.
2. **Why Correlated:** Exact correlation criteria, temporal proximity, shared identity, and host pivot points.
3. **What Remains Uncertain:** Explicit false-positive hypotheses and benign alternative explanations.
4. **Supporting Evidence:** Clickable list of exact supporting logs linking directly into the Evidence Inspector.
5. **MITRE ATT&CK Context:** Associated tactics and techniques with detection rationale.
6. **Recommended Analyst Actions:** Actionable step-by-step SOC triage checklist.

### 6. Interactive Chronological Timeline
- Visual sequence of all related events with millisecond-accurate timestamps.
- Color-coded event category badges (Authentication in cyan, System in amber, Network in purple).
- Filterable by specific Correlated Alert or across the entire event stream.

### 7. Single Event Correlation Scatter Plot
- Displays **all ingested telemetry events in one interactive scatter plot**.
- **X-Axis:** Formatted chronological sequence/timestamp.
- **Y-Axis:** Numeric severity indicator (1.0 to 10.0 scale).
- **Categories:**
  - 🔵 **Authentication:** Cyan circles
  - 🟡 **System:** Amber squares
  - 🟣 **Network:** Purple triangles
- **Controls:** Minimum severity slider, category filter buttons, search input, and interactive tooltips.
- **Clickable:** Clicking any scatter point opens the event in the Evidence Inspector!

### 8. Relationship Traceback Graph
- Built with **React Flow**: visualizes the incident topology with strict parallel branch routing:
  $$\text{Observed Source IP } (192.168.1.105) \longrightarrow \text{Initial Login Host } (WORKSTATION-04) \begin{cases} \longrightarrow \text{Lateral Target A } (FILE-SRV02 \text{ [SMB]}) \\ \longrightarrow \text{Lateral Target B } (PROD-DB01 \text{ [SSH]}) \end{cases}$$
- Explicit edge relationship categorization: `"observed"` (network traffic, process parentage) vs `"correlated"` (heuristic attribution).
- Interactive nodes: Click any entity to inspect attributes, network role, and associated supporting evidence.

### 9. Forensic Evidence Inspector
- Side-by-side view:
  - **Left:** Normalized unified event schema (Category, Action, User, IPs, Host, Port, Protocol, Bytes, Metadata).
  - **Right:** Original Raw Log (verbatim text in monospace terminal with **Copy Raw** button).

### 10. MITRE ATT&CK Matrix & Context
- Interactive matrix mapping: **T1110 (Brute Force)**, **T1078 (Valid Accounts)**, **T1021 (Remote Services)**, **T1548.003 (Sudo and Sudo Caching)**, and **T1048 (Exfiltration via Alternative Protocol)**.
- Detailed breakdown of detection context, plausible benign explanations, and analyst verification checklists.

### 11. Case Management & Tamper-Evident Audit Logging
- Create investigation cases from alerts or manual entry.
- Update status: `Active`, `In Progress`, `Contained`, `False Positive`, `Resolved`.
- Add analyst investigation notes with persistent SQLite storage.
- Tamper-evident audit log with SHA-256 hash chaining tracking case creations, status transitions, and note submissions (under stated local-datastore assumptions).

### 12. Response Playbooks (Simulated Actions Only)
- Recommended containment steps:
  - *[Simulate] Revoke Active Session Tokens*
  - *[Simulate] EDR Endpoint Network Isolation*
  - *[Simulate] Enforce Out-of-Band Password Reset*
  - *[Simulate] Perimeter Null-Route IP Block*
  - *[Simulate] Volatile RAM Forensic Capture*
- Live simulation console logging dispatched actions with complete safety confirmation.

### 13. Investigation Reports & Data Exports
- **PDF Investigation Dossier:** Professional multi-page report generated via ReportLab Platypus.
- **CSV Evidence Export:** Complete download of normalized fields and raw logs for third-party SIEM analysis.

---

## 🎯 Canonical Demo Scenario

The application includes the canonical hackathon demonstration scenario:
1. **Oct 13 02:14:10 – 02:16:48:** Five consecutive authentication failures for user `m.vasquez` from `192.168.1.105` against `WORKSTATION-04` (Attempt 1 to 5).
2. **Oct 13 02:18:15:** Successful authentication accepted via password/PAM session.
3. **Oct 13 02:19:30:** PowerShell network connection discovery on `WORKSTATION-04`.
4. **Oct 13 02:22:10:** Lateral connection via SMB (port 445) to internal server `FILE-SRV02`.
5. **Oct 13 02:25:40:** Lateral connection via SSH (port 22) to internal database server `PROD-DB01`.
6. **Oct 13 02:28:12:** Privilege escalation via `sudo mysqldump` on `PROD-DB01`.
7. **Oct 13 02:34:00:** High-volume outbound data transfer (84 MB) to external IP `203.0.113.88`.
8. **Concurrent:** Normal baseline background traffic (nightly cron, DNS health check, routine engineer login).

**Result:** The correlation engine automatically synthesizes this sequence into a **Critical Correlated Alert** (`ALT-PIVOT-...`, Risk Score: 98/100) with complete traceback graphs, timeline stages, and explainability records.

---

## 🚀 Setup & Execution Instructions

### Prerequisites
- Node.js (v18+)
- Python (v3.11+)

### Running the Application

You can start both servers automatically with the robust Windows launcher:
```cmd
start_eventlens.bat
```
*(or `TraceX.bat`)*

#### Standalone Helper Scripts
- **Start Backend Only:** `start_backend.bat` (launches FastAPI on port 8000)
- **Start Frontend Only:** `start_frontend.bat` (launches React Vite on port 5173)
- **Install Dependencies:** `install_dependencies.bat` (verifies and installs pip & npm packages)
- **Safely Stop Servers:** `stop_servers.bat` (surgically terminates only PIDs listening on ports 8000, 8001, 5173, 5174)

#### Manual Execution in Two Terminals:

##### Terminal 1: Backend (Port 8000)
```powershell
cd backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```
*(or with uv: `uv run uvicorn main:app --host 127.0.0.1 --port 8000`)*

##### Terminal 2: Frontend (Port 5173)
```powershell
cd frontend
npm.cmd run dev -- --host 127.0.0.1 --port 5173
```

- **Frontend SOC Dashboard:** `http://localhost:5173/`
- **Backend API & Health:** `http://127.0.0.1:8000/api/health`
- **Swagger Documentation:** `http://127.0.0.1:8000/docs`

---

## 🔒 Configuration & Environment Variables

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `ALLOWED_ORIGINS` | `http://localhost:5174,http://127.0.0.1:5174,http://localhost:5173,http://127.0.0.1:5173` | Comma-separated list of allowed CORS origins for the API |
| `TRACEX_API_URL` | `http://127.0.0.1:8000` | Backend URL for verification test scripts |
| `TRACEX_DB_PATH` | `backend/eventlens.db` | Optional SQLite path override (used by isolated test suites) |
| `VITE_BACKEND_PORT` | `8000` | Vite dev proxy target port for `/api` requests |
| `VITE_PORT` | `5173` | Frontend Vite dev server listening port |
| `TRACEX_NO_BROWSER` | *(unset)* | Set to `1` to skip auto-opening the browser in `start_eventlens.bat` |

---

## 💾 Database Persistence, Backup & Recovery

The SQLite database (`backend/eventlens.db`) stores normalized events, correlated alerts, cases, analyst notes, and tamper-evident audit logs.

### Persistence Guarantee
- Application startup is strictly **non-destructive**. Normal boot never clears or overwrites existing events, alerts, cases, or audit records.
- SQLite connections enforce foreign-key integrity via `PRAGMA foreign_keys = ON;`.
- Case audit logs maintain **SHA-256 hash chaining in the local SQLite datastore** (`record_hash` / `prev_hash`).

### Manual Database Backup
To take a verified snapshot of the database at any time:
```powershell
Copy-Item backend/eventlens.db backend/eventlens_backup.db -Force
```

### Database Restoration
To restore from a backup:
```powershell
Copy-Item backend/eventlens_backup.db backend/eventlens.db -Force
```

---

## 🧪 Automated Testing & Verification

Run the test suites from the project root:

```powershell
# 1. Full Backend Test Suite (110 automated tests covering DB, normalization, rules, STIX MITRE, exports, and API)
pytest backend/test_soc_mitre_upgrade.py backend/test_audit_regressions.py backend/test_demo_regression.py backend/test_verification_integration.py backend/test_comprehensive_engineering.py backend/test_synthetic_scale_precision.py backend/test_suite.py

# 2. 30 MB / 145,011 Event Acceptance Suite (Isolated DB, benchmark & report verification)
python backend/run_30mb_acceptance.py

# 3. Demonstration Regression Suite (Frozen demo contract validation)
pytest backend/test_demo_regression.py

# 4. Live Demonstration Acceptance Verification
python backend/run_demo_acceptance.py
```

---

## 🧩 Upgraded SOC & MITRE ATT&CK Capabilities

- **Hybrid SOC Rule Engine (`backend/rule_engine.py`, `backend/rules/default_rules.yaml`):** Supports configurable sliding time-window correlation, unique-value burst detection (`RULE-DISC-001`, `RULE-CRED-002`), ordered temporal sequences (`RULE-EXEC-001`), baseline-gated first-seen novelty detection (`RULE-NOV-001`, explicitly suppressed when authentication history `< 20` events), and a validated Sigma YAML subset (`POST /api/rules/validate`, raising explicit `400` errors on unsupported constructs such as `near` or `|base64offset`).
- **Modern MITRE ATT&CK STIX 2.1 (`backend/mitre_stix.py`, `datasets/mitre_attack_stix_v16_1.json`):** Models `Technique → Detection Strategy (DET) → Analytics (AN) → Required Data Components (DC)`, tracks STIX dataset versions (`/api/mitre/versions`, `/api/mitre/import`), resolves revoked (`revoked-by`) and deprecated objects, maps evidence (`Validated` vs `Candidate` vs `Insufficient Evidence`), evaluates all five coverage states (`/api/mitre/coverage`), and exports MITRE ATT&CK Navigator v4.5 layers (`/api/mitre/navigator`).
- **Transparent Prioritization & Investigation Lifecycle (`backend/prioritizer.py`):** Separates Severity, Confidence, and Priority (`P1`–`P4`) with documented factor weights (`0.40/0.25/0.15/0.10/0.10`), plus alert workflow transitions (`New → Triaged → Investigating → Resolved → Closed`), assignments, notes, and SHA-256 hash-chained alert audit logs (`PUT /api/alerts/{id}/workflow`).
- **Evidence-Driven Entity Graph (`backend/graph_builder.py`, `TracebackGraph.jsx`):** Visualizes `user`, `host`, `source_ip`, `dest_ip`, `session`, `event`, `alert`, and `case` entities with `observed`, `correlated`, and `inferred` edge classifications and click-through evidence inspection.
