"""
Pytest session fixture ensuring automated tests NEVER mutate production backend/eventlens.db.
"""
import os
import shutil
import tempfile
import pytest

import database


@pytest.fixture(scope="session", autouse=True)
def isolate_test_database():
    """Route all pytest database access to an isolated temporary SQLite file."""
    temp_dir = tempfile.mkdtemp(prefix="tracex_pytest_session_")
    iso_db_path = os.path.join(temp_dir, "pytest_isolated.db")
    original_db_path = database.DB_PATH

    database.DB_PATH = iso_db_path
    os.environ["TRACEX_DB_PATH"] = iso_db_path
    database.init_db()

    yield iso_db_path

    database.DB_PATH = original_db_path
    os.environ.pop("TRACEX_DB_PATH", None)
    shutil.rmtree(temp_dir, ignore_errors=True)
