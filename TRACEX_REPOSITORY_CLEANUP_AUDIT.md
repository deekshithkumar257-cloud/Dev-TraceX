# TraceX — Repository Cleanup & GitHub Size Audit (Phase 1)

**Audit Date:** 2026-11-27  
**Mode:** Read-Only Inspection (zero deletions performed in Phase 1)  
**Git Remote:** `dk -> https://github.com/deekshithkumar257-cloud/Trace-x.git`  
**Latest Commit:** `bfcc415 V5 upload`  

---

## 1. Repository Size & Git Pack Summary

| Metric | Measured Value |
|---|---|
| **Total Working Tree Size (excluding `.git`)** | `457,327,923` bytes (`436.14 MB`) across `16,547` files |
| **Total Git-Tracked File Size** | `457,304,580` bytes (`436.12 MB`) across `16,576` tracked entries |
| **`.git` Directory Size** | `76,655,685` bytes (`73.10 MB`) |
| **`.git` Pack Size (`git count-objects -vH`)** | `70.49 MiB` (`15,951` objects in 1 pack) |
| **Existing `.gitignore`** | **None (missing)** |

### Largest Top-Level Folders (Working Tree)
1. `backend/`: `218,847,554` B (`208.71 MB`) — dominated by `backend/eventlens.db` (`216,260,608` B)
2. `frontend/`: `147,807,884` B (`140.96 MB`) — dominated by `frontend/node_modules/` and `frontend/dist/`
3. `datasets/`: `60,528,316` B (`57.72 MB`) — dominated by `enterprise-attack-official.json` (`55,277,605` B) and `mitre_attack_stix_v20_1.json` (`5,119,666` B)
4. `output/`: `29,477,072` B (`28.11 MB`) — dominated by `output/trace_x_test_30mb.csv` (`29,417,872` B)
5. `(root)`: `654,014` B (`0.62 MB`)
6. `.pytest_cache/`: `13,083` B (`0.01 MB`)

---

## 2. Root Cause of the >50 MB GitHub Size Problem

The `70.49 MiB` compressed Git pack exceeds GitHub's 50 MB recommended repository/file threshold due to **four combined causes** stemming from a missing `.gitignore`:
1. **`backend/eventlens.db` (`216,260,608` B / `206.24 MB`)** is committed to Git (blob `fa552022f8986bca9d3aa29161da50507a3366ed`).
2. **`datasets/enterprise-attack-official.json` (`55,277,605` B / `52.72 MB`)** is committed to Git (blob `4acfc94abd56693ca590ccab493c087deaa7cfb5`), exceeding GitHub's 50 MB per-file warning threshold.
3. **`frontend/node_modules/` (~`143 MB`, ~`16,000+` files)** and **`frontend/dist/`** are committed to Git instead of being installed via `npm ci` / built via `npm run build`.
4. **`output/trace_x_test_30mb.csv` (`29,417,872` B / `28.05 MB`)** is a generated test fixture from `run_30mb_acceptance.py` committed to Git.

---

## 3. Cleanup Candidates & Risk Classification

| Relative Path | Size | Purpose | Duplicated? | Generated? | App Depends On It? | Recommended Action | Risk |
|---|---:|---|---|---|---|---|---|
| `frontend/node_modules/` | ~143 MB | Installed npm packages & `.vite` cache | Yes (internal binaries) | Yes (`package-lock.json`) | Build/dev only (recreatable via `npm ci`) | Remove from Git tracking (`git rm -r --cached`); keep local or reinstall via `npm ci`; add to `.gitignore` | Low |
| `frontend/dist/` | ~2.7 MB | Vite production build output | Copies `public/` assets | Yes (`npm run build`) | Prod static build (recreatable) | Remove from Git tracking; add to `.gitignore` | Low |
| `backend/__pycache__/`, `.pytest_cache/`, `backend/.pytest_cache/` | ~0.5 MB | Python bytecode & pytest caches | Yes (`.pytest_cache` tags) | Yes | No (auto-regenerated) | Delete local caches & untrack from Git; add to `.gitignore` | Low |
| `backend/eventlens.db` | 206.24 MB | Live local SQLite DB (42 cases, MITRE v20.1, demo data) | No | Runtime state | **Yes (local runtime)** | **DO NOT DELETE.** Untrack from Git (`git rm --cached`); add `*.db` / `backend/eventlens.db` to `.gitignore` | Low (data preserved) |
| `backend/eventlens_backup.db` | 0.26 MB | Legacy Nov 21 snapshot | No (older version) | Backup | No | Untrack from Git; add `*.db` / `*.bak` to `.gitignore` | Low |
| `datasets/enterprise-attack-official.json` | 52.72 MB | Official MITRE ATT&CK v20.1 Enterprise STIX 2.1 bundle | No | Downloaded from MITRE | **Yes (local runtime & tests)** | **DO NOT DELETE local copy.** Untrack from Git (`git rm --cached`); add to `.gitignore`; provide `backend/download_mitre_stix.py` for reproducible fetch | Low |
| `output/trace_x_test_30mb.csv` | 28.05 MB | 145,011-event 30 MB synthetic CSV fixture | No | Yes (`run_30mb_acceptance.py`) | Scale tests regenerate it if missing | Untrack from Git (`git rm --cached`); keep local copy; add `output/*.csv` / `output/*.pdf` to `.gitignore` | Low |
| `output/TraceX_Cybersecurity_Investigation_Report.pdf` & `TraceX_Cybersecurity_Investigation_Report.pdf` | 59,200 B each | Generated PDF investigation dossier | **Exact SHA-256 duplicate** (`9d76556be7fd09dd...`) | Yes (`exporter.py`) | No (regenerated on export) | Untrack generated `output/*.pdf`; keep root sample or ignore generated PDFs | Low |
| `SS.png` (root) vs `frontend/public/SS.png` vs `frontend/src/assets/SS.png` vs `frontend/dist/SS.png` | 428,101 B each | Screenshot / UI asset | **Exact SHA-256 duplicate** (`54c37a7776adc33b...`) | `dist/` is generated | Check references before removing | Untrack `dist/`; keep `public/`/`src/assets/` | Low |
| `datasets/mitre_attack_stix_v20_1.json` | 4.88 MB | Legacy 210-object partial v20.1 subset | Version/subset of `enterprise-attack-official.json` | Curated subset | Fallback in `mitre_stix.py` | Keep in repo (4.88 MB) as lightweight fallback when official 52.7 MB bundle is not yet downloaded | Low |

---

## 4. Git History Impact Note

Commit `bfcc415` (`V5 upload`) already contains `backend/eventlens.db` (`206.24 MB`), `datasets/enterprise-attack-official.json` (`52.72 MB`), `output/trace_x_test_30mb.csv` (`28.05 MB`), and `frontend/node_modules/` in its tree, producing a `70.49 MiB` pack.  
- Untracking via `git rm --cached` cleans `HEAD` for future commits, **but does not rewrite past commit `bfcc415`**.  
- Per policy, **no automatic history rewrite (`git filter-repo` or `git push --force`) will be performed without explicit user approval.**
