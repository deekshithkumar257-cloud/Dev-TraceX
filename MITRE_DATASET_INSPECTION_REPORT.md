# MITRE ATT&CK Enterprise STIX 2.1 — Dataset Inspection Report

**Generated:** 2026-11-26  
**Target File:** `datasets/enterprise-attack-official.json`  
**File Size:** 55,277,605 bytes (~52.7 MiB)  
**SHA-256 Checksum:** `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`  

---

## 1. Source Provenance & Specification Version

| Property | Observed Value |
|---|---|
| **Official Source URL** | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` |
| **STIX Bundle Type / Spec** | STIX 2.1 (`type: "bundle"`, `spec_version: "2.1"`) |
| **Collection Name** | `Enterprise ATT&CK` (`x-mitre-collection`) |
| **Release Version** | `20.1` (`x_mitre_version: "20.1"`) |
| **Collection Modified** | `2026-11-05T15:11:27.678Z` |
| **ATT&CK Spec Versions** | `3.3.0` (25,390 objects), `3.2.0` (1,308 objects) |
| **Total STIX Objects** | `26,699` |

---

## 2. Actual STIX Object Types & Counts

| STIX Object Type | Total Count | Revoked | Deprecated (`x_mitre_deprecated`) | Notes |
|---|---:|---:|---:|---|
| `relationship` | 21,822 | 0 | 0 | STIX relationship objects |
| `x-mitre-analytic` | 1,773 | 0 | 0 | Official ATT&CK v20.1 Analytic objects |
| `attack-pattern` | 867 | 149 | 12 | 706 active; 497 sub-techniques (479 active) |
| `malware` | 750 | 2 | 1 | Software (malware) |
| `x-mitre-detection-strategy` | 708 | 0 | 2 | Official ATT&CK v20.1 Detection Strategies |
| `course-of-action` | 268 | 0 | 224 | Mitigations |
| `intrusion-set` | 193 | 6 | 9 | Threat groups |
| `x-mitre-data-component` | 109 | 0 | 3 | Official Data Components |
| `tool` | 95 | 0 | 0 | Software (tools) |
| `campaign` | 57 | 0 | 0 | Campaigns |
| `x-mitre-data-source` | 38 | 0 | 38 | **Legacy Data Sources** (all 38 deprecated in v20.1) |
| `x-mitre-tactic` | 15 | 0 | 0 | Enterprise tactics |
| `x-mitre-collection` | 1 | 0 | 0 | Bundle collection metadata |
| `x-mitre-matrix` | 1 | 0 | 0 | Enterprise matrix definition |
| `identity` | 1 | 0 | 0 | MITRE ATT&CK identity |
| `marking-definition` | 1 | 0 | 0 | TLP/copyright marking |
| **Total** | **26,699** | **157** | **289** | |

---

## 3. Relationship Type Counts

| `relationship_type` | Count | Source → Target Pattern |
|---|---:|---|
| `uses` | 18,975 | Intrusion-set / Malware / Tool / Campaign → Technique / Software |
| `mitigates` | 1,477 | `course-of-action` → `attack-pattern` |
| `detects` | 706 | **100% `x-mitre-detection-strategy` → `attack-pattern`** |
| `subtechnique-of` | 481 | `attack-pattern` (sub-technique) → `attack-pattern` (parent) |
| `revoked-by` | 157 | Revoked STIX object → replacement STIX object |
| `attributed-to` | 26 | `campaign` → `intrusion-set` |
| **Total** | **21,822** | |

---

## 4. Detection Architecture & Embedded STIX References

The official ATT&CK v20.1 Enterprise bundle uses the **Detection Strategy → Analytic → Data Component** architecture natively:

1. **Detection Strategy → Technique (`relationship` with `relationship_type: "detects"`):**
   - `706` `detects` relationships, all `x-mitre-detection-strategy` → `attack-pattern`.
   - `2` deprecated `x-mitre-detection-strategy` objects are not linked via `detects`.
2. **Detection Strategy → Analytic (`x_mitre_analytic_refs` embedded property):**
   - `1,771` embedded STIX references from `x-mitre-detection-strategy.x_mitre_analytic_refs` → `x-mitre-analytic`.
   - `2` `x-mitre-analytic` objects are not referenced by any `x-mitre-detection-strategy`.
   - `0` unresolved `x_mitre_analytic_refs`.
3. **Analytic → Data Component (`x_mitre_log_source_references[].x_mitre_data_component_ref`):**
   - `4,209` embedded references inside `x-mitre-analytic.x_mitre_log_source_references[].x_mitre_data_component_ref` → `x-mitre-data-component`.
   - `0` `x_mitre_data_component_refs` (v20.1 uses `x_mitre_log_source_references` instead).
   - `0` unresolved Data Component references.
   - Each `x-mitre-data-component` also carries `x_mitre_log_sources` (e.g. `WinEventLog:Security`, `EventCode=4768`).
4. **Legacy Data Sources (`x-mitre-data-source`):**
   - `38` `x-mitre-data-source` objects exist in the bundle, all `38` marked `x_mitre_deprecated: true`.
   - `0` `x_mitre_data_source_ref` properties on `x-mitre-data-component` in v20.1, and `0` `x-mitre-data-component` → `attack-pattern` `detects` relationships in v20.1 (legacy bundles such as older v14–v17 may still use `x-mitre-data-component` → `detects` → `attack-pattern` and `x_mitre_data_source_ref`).

---

## 5. Reference Integrity Summary

| Reference Type | Total Checked | Unresolved |
|---|---:|---:|
| `relationship.source_ref` | 21,822 | **0** |
| `relationship.target_ref` | 21,822 | **0** |
| `x-mitre-detection-strategy.x_mitre_analytic_refs` | 1,771 | **0** |
| `x-mitre-analytic.x_mitre_data_component_refs` | 0 | **0** |
| `x-mitre-analytic.x_mitre_log_source_references[].x_mitre_data_component_ref` | 4,209 | **0** |
| `x-mitre-data-component.x_mitre_data_source_ref` | 0 | **0** |

**Conclusion:** Zero unresolved references across all relationships and embedded STIX references. The official dataset is structurally complete and consistent.

---

## 6. Architectural Implications for TraceX Importer

1. **Official Source of Truth:** `x-mitre-detection-strategy`, `x-mitre-analytic`, and `x-mitre-data-component` are **official MITRE ATT&CK v20.1 STIX objects** (not custom objects).
2. **Preserve Original Identifiers & Provenance:** Import all official STIX objects with their original `stix_id`, `external_id`, `source_namespace = "mitre-official"`, and `spec_version`.
3. **Custom / Curated Extensions Separation:** Any non-official or TraceX-curated objects/mappings must be tagged in a separate namespace (e.g., `source_namespace = "tracex-custom"` or `x_tracex_custom: true`) and never merged as official MITRE objects.
4. **Dual Compatibility:**
   - **Current model (v18+/v20.1):** `x-mitre-detection-strategy` →(`detects`)→ `attack-pattern`, `x_mitre_analytic_refs` → `x-mitre-analytic`, `x_mitre_log_source_references[].x_mitre_data_component_ref` (and `x_mitre_data_component_refs`) → `x-mitre-data-component`.
   - **Legacy model (older STIX bundles):** `x-mitre-data-component` →(`detects`)→ `attack-pattern` and `x-mitre-data-component.x_mitre_data_source_ref` → `x-mitre-data-source` remain readable without fabricating DET/AN objects.
5. **Staging First:** Validate full import, object counts, relationship integrity, and non-destructive remapping in a staging SQLite database before touching `backend/eventlens.db`.
