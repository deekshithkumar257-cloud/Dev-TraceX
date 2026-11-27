# TraceX — Safe Repository Cleanup & GitHub Size Optimization Report

**Date:** 2026-11-27  
**Git Remote:** `dk -> https://github.com/deekshithkumar257-cloud/Trace-x.git`  
**Audit Report:** `TRACEX_REPOSITORY_CLEANUP_AUDIT.md`  

---

## 1. Root Cause of the >50 MB GitHub Size Problem

The repository exceeded GitHub's 50 MB threshold (`70.49 MiB` packed `.git` size; `436.12 MB` tracked working tree) because **no `.gitignore` existed** and commit `bfcc415` (`V5 upload`) tracked:
1. **`backend/eventlens.db`** (`216,260,608` B / `206.24 MB`) — live local SQLite database.
2. **`datasets/enterprise-attack-official.json`** (`55,277,605` B / `52.72 MB`) — official MITRE ATT&CK v20.1 Enterprise STIX 2.1 bundle (>50 MB single-file threshold).
3. **`output/trace_x_test_30mb.csv`** (`29,417,872` B / `28.05 MB`) — generated 145,011-event scale fixture.
4. **`frontend/node_modules/`** (~`143 MB`, ~`16,000+` files), **`frontend/dist/`**, **`backend/__pycache__/`**, and **`.pytest_cache/`**.

---

## 2. Before vs. After Size Comparison

| Metric | Before Cleanup | After Cleanup |
|---|---:|---:|
| **Git-Tracked File Count** | `16,576` | **`108`** |
| **Git-Tracked Uncompressed Size** | `457,304,580` B (`436.12 MB`) | **`8,979,445` B (`8.56 MB`)** |
| **Tracked Files Removed from Index (`git rm --cached`)** | — | **`16,468`** (local copies preserved!) |
| **Local Files Deleted** | — | **`0`** (all runtime DBs, datasets, and fixtures preserved locally) |
| **Tracked Files > 50 MB in `HEAD`** | `2` (`eventlens.db`, `enterprise-attack-official.json`) | **`0`** |
| **Largest Tracked File in `HEAD`** | `backend/eventlens.db` (`206.24 MB`) | `datasets/mitre_attack_stix_v20_1.json` (`4.88 MiB`) |
| **Git History Pack Size (`.git/objects/pack`)** | `70.49 MiB` (`bfcc415`) | `70.49 MiB` *(history NOT rewritten; see Section 4)* |

---

## 3. Changes Applied (Safe & Non-Destructive)

1. **Created `.gitignore`:**
   - Excludes Python caches/venvs (`__pycache__/`, `*.py[cod]`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.venv/`, `venv/`, `coverage/`, `htmlcov/`).
   - Excludes Frontend dependencies & builds (`frontend/node_modules/`, `frontend/dist/`, `frontend/build/`).
   - Excludes local secrets/temp files (`.env`, `.env.*`, `!.env.example`, `*.log`, `*.tmp`, `*.bak`).
   - Excludes local runtime DBs (`backend/eventlens.db`, `backend/eventlens_backup.db`, `data/*.db`) and oversized reproducible files (`datasets/enterprise-attack-official.json`, `output/trace_x_test_30mb.csv`, `output/*.pdf`) without globally ignoring small test fixtures, CSVs, JSONs, or docs.
2. **Added Reproducible MITRE STIX Downloader (`backend/download_mitre_stix.py`):**
   - Allows any developer cloning from GitHub to download `datasets/enterprise-attack-official.json` directly from `mitre-attack/attack-stix-data` and verify its SHA-256 checksum.
3. **Cleaned Git Index (`git rm --cached`):**
   - Untracked `16,468` generated/runtime/oversized files (`frontend/node_modules/`, `frontend/dist/`, `__pycache__/`, `.pytest_cache/`, `backend/eventlens.db`, `backend/eventlens_backup.db`, `datasets/enterprise-attack-official.json`, `output/trace_x_test_30mb.csv`, `output/TraceX_Cybersecurity_Investigation_Report.pdf`) **without deleting any local runtime data**.

---

## 4. Git History Warning & Push Readiness

- **`HEAD` Working Tree / Next Commit:** Only `108` source/config/test/doc files (`8.56 MB` uncompressed, ~`2–3 MB` compressed). Zero files > 50 MB.
- **Previous Commit `bfcc415` (`V5 upload`):** Still contains the `70.49 MiB` pack (`backend/eventlens.db` 206.24 MB and `datasets/enterprise-attack-official.json` 52.72 MB) in Git history.
- **Why History Was NOT Rewritten:** Per policy, `git filter-repo` and `git push --force` were **not** executed automatically.
- **Recommended Next Steps Before Pushing to GitHub:**
  1. Commit the `.gitignore`, `backend/download_mitre_stix.py`, and untracking changes (`git add .gitignore backend/download_mitre_stix.py ... && git commit -m "Clean tracked artifacts and add .gitignore"`).
  2. Because commit `bfcc415` already holds the `206 MB` DB blob and `52.7 MB` STIX blob in history, pushing `bfcc415` as an ancestor to GitHub will still push the `70.49 MiB` pack (and GitHub will reject any blob > 100 MB — note `backend/eventlens.db` is `206 MB` uncompressed in commit `bfcc415`!). **With your explicit approval**, you can either:
     - Reset/squash into a clean initial commit on a fresh orphan branch (`git checkout --orphan clean-main && git commit -m "TraceX v5 clean"`), **or**
     - Run `git filter-repo --invert-paths --path backend/eventlens.db --path datasets/enterprise-attack-official.json --path frontend/node_modules --path output/trace_x_test_30mb.csv` to strip the large blobs from history before pushing.

---

## 5. Post-Cleanup Verification Results (Phase 7)

All checks passed after cleanup:
- **Frontend Dependencies & Build:** `npm.cmd install` + `npm.cmd run build` succeeded (`vite v5.4.21`, built in `15.64s`).
- **Backend Pytest & MITRE Integrity Suite:** `python -m pytest backend/ --ignore=backend/test_backend.py -v --tb=short` — **`129 passed in 43.87s`** (includes `test_mitre_full_import.py`, `test_report_integrity.py`, `test_verification_integration.py`, `test_comprehensive_engineering.py`, `test_audit_regressions.py`).
- **Demo Acceptance Suite (`backend/run_demo_acceptance.py`):** **`15/15` checks passed**.
- **Pilot Acceptance Suite (`backend/run_acceptance_pilot.py`):** **`20/20` tests passed in `5.25s`**.
- **Local Data Preservation:** `backend/eventlens.db` (`216,260,608` B), `datasets/enterprise-attack-official.json` (`55,277,605` B), and `output/trace_x_test_30mb.csv` (`29,417,872` B) all remain intact locally.
