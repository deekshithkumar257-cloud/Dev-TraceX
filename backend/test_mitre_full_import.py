import json
import os
import sys
import time
import sqlite3
import tempfile
import pytest

BACKEND_DIR = os.path.dirname(__file__)
ROOT_DIR = os.path.dirname(BACKEND_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import database
import mitre_stix

OFFICIAL_JSON_PATH = os.path.join(ROOT_DIR, "datasets", "enterprise-attack-official.json")
LEGACY_V16_JSON_PATH = os.path.join(ROOT_DIR, "datasets", "mitre_attack_stix_v16_1.json")


@pytest.fixture()
def staging_db(tmp_path, monkeypatch):
    db_file = str(tmp_path / "staging_mitre.db")
    monkeypatch.setattr(database, "DB_PATH", db_file)
    mitre_stix._MODEL_CACHE.clear()
    database.init_db()
    yield db_file
    mitre_stix._MODEL_CACHE.clear()


def test_official_enterprise_staging_import_and_integrity(staging_db):
    assert os.path.exists(OFFICIAL_JSON_PATH), "Official STIX bundle must exist in datasets/"
    with open(OFFICIAL_JSON_PATH, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    t0 = time.perf_counter()
    res = mitre_stix.import_stix_bundle(
        bundle,
        source_name=mitre_stix.LATEST_OFFICIAL_SOURCE,
        source_url=mitre_stix.OFFICIAL_STIX_URL,
        activate=True,
    )
    import_elapsed = time.perf_counter() - t0

    assert res["version"] == "20.1"
    assert res["total_objects"] == 26699
    assert res["relationships"] == 21822
    assert res["source_namespace"] == "mitre-official"
    assert import_elapsed < 10.0

    # Verify exact DB counts and namespace
    conn = database.get_db()
    type_counts = {
        r["object_type"]: r["c"]
        for r in conn.execute(
            "SELECT object_type, COUNT(*) as c FROM mitre_stix_objects WHERE version='20.1' GROUP BY object_type"
        ).fetchall()
    }
    ns_counts = {
        r["source_namespace"]: r["c"]
        for r in conn.execute(
            "SELECT source_namespace, COUNT(*) as c FROM mitre_stix_objects WHERE version='20.1' GROUP BY source_namespace"
        ).fetchall()
    }
    conn.close()

    assert type_counts["attack-pattern"] == 867
    assert type_counts["x-mitre-detection-strategy"] == 708
    assert type_counts["x-mitre-analytic"] == 1773
    assert type_counts["x-mitre-data-component"] == 109
    assert type_counts["x-mitre-data-source"] == 38
    assert type_counts["x-mitre-tactic"] == 15
    assert ns_counts.get("mitre-official", 0) == 26699 - 21822
    assert ns_counts.get("tracex-custom", 0) == 0

    # Idempotent re-import
    res2 = mitre_stix.import_stix_bundle(
        bundle,
        source_name=mitre_stix.LATEST_OFFICIAL_SOURCE,
        activate=True,
    )
    assert res2["added_objects"] == 0
    assert res2["updated_objects"] == 0
    assert res2.get("idempotent_skip") is True

    # Load model & traverse DET -> AN -> DC
    t1 = time.perf_counter()
    model = mitre_stix.load_stix_model("20.1")
    load_elapsed = time.perf_counter() - t1
    assert load_elapsed < 5.0
    assert len(model["techniques"]) == 867
    assert len(model["detection_strategies"]) == 708
    assert len(model["analytics"]) == 1773
    assert len(model["data_components"]) == 109
    assert len(model["data_sources"]) == 38

    t1110 = model["techniques"].get("T1110")
    assert t1110 is not None
    assert len(t1110["detection_strategies"]) >= 1
    assert len(t1110["analytics"]) >= 1
    assert len(t1110["required_data_components"]) >= 1

    # Catalogue vs detection coverage separation (no events -> 0 detected)
    cov = mitre_stix.compute_mitre_coverage(events=[], alerts=[], rules=[], version="20.1")
    assert cov["coverage_scope"]["is_partial_subgraph"] is False
    assert cov["catalogue_stats"]["total_techniques"] == 867
    assert cov["catalogue_stats"]["active_techniques"] == 706
    assert cov["catalogue_stats"]["subtechniques"] == 497
    assert cov["catalogue_stats"]["legacy_data_sources"] == 38
    assert cov["detection_stats"]["detection_validated"] == 0
    assert cov["detection_stats"]["unassessed_techniques"] == 706


def test_legacy_data_source_and_custom_namespace_isolation(staging_db):
    # 1. Legacy bundle with x-mitre-data-source and DC -> detects -> attack-pattern (no DET/AN)
    legacy_bundle = {
        "type": "bundle",
        "id": "bundle--legacy-test",
        "x_mitre_version": "15.1",
        "objects": [
            {
                "type": "x-mitre-data-source",
                "id": "x-mitre-data-source--legacy-1",
                "name": "Process",
                "external_references": [{"source_name": "mitre-attack", "external_id": "DS0009"}],
            },
            {
                "type": "x-mitre-data-component",
                "id": "x-mitre-data-component--legacy-1",
                "name": "Process Creation",
                "x_mitre_data_source_ref": "x-mitre-data-source--legacy-1",
                "external_references": [{"source_name": "mitre-attack", "external_id": "DC0032"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--legacy-1",
                "name": "Command and Scripting Interpreter",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            {
                "type": "relationship",
                "id": "relationship--legacy-1",
                "relationship_type": "detects",
                "source_ref": "x-mitre-data-component--legacy-1",
                "target_ref": "attack-pattern--legacy-1",
            },
        ],
    }
    res = mitre_stix.import_stix_bundle(legacy_bundle, source_name="Legacy Test", activate=True)
    assert res["source_namespace"] == "tracex-custom"

    model = mitre_stix.load_stix_model("15.1")
    t1059 = model["techniques"]["T1059"]
    # Must NOT fabricate DET/AN objects for legacy DC->Tech relationships
    assert t1059["detection_strategies"] == []
    assert t1059["analytics"] == []
    assert len(t1059["required_data_components"]) == 1
    assert t1059["required_data_components"][0]["legacy_direct_detects"] is True
    assert len(t1059["legacy_data_sources"]) == 1
    assert t1059["legacy_data_sources"][0]["id"] == "DS0009"


def test_version_comparison_and_rollback_safety(staging_db):
    with open(LEGACY_V16_JSON_PATH, "r", encoding="utf-8") as f:
        v16_bundle = json.load(f)
    with open(OFFICIAL_JSON_PATH, "r", encoding="utf-8") as f:
        v20_bundle = json.load(f)

    mitre_stix.import_stix_bundle(v16_bundle, source_name="v16.1 Snapshot", activate=False)
    mitre_stix.import_stix_bundle(v20_bundle, source_name=mitre_stix.LATEST_OFFICIAL_SOURCE, activate=True)

    diff = mitre_stix.compare_stix_versions("16.1", "20.1")
    assert diff["counts"]["version_a_objects"] < diff["counts"]["version_b_objects"]
    assert diff["counts"]["added"] > 4000

    # Rollback test: inject failure during DB write
    bad_bundle = {
        "type": "bundle",
        "id": "bundle--bad",
        "x_mitre_version": "99.0",
        "objects": [
            {"type": "attack-pattern", "id": "attack-pattern--bad", "name": object()}  # not JSON serializable
        ],
    }
    with pytest.raises(TypeError):
        mitre_stix.import_stix_bundle(bad_bundle, activate=True)

    versions = mitre_stix.list_stix_versions()
    assert versions["active_version"] == "20.1"
    assert "99.0" not in {v["version"] for v in versions["versions"]}
