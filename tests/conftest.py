import atexit
import os
import secrets
import shutil
import sys
import tempfile

# Create a unique temporary directory per pytest process (and per xdist worker)
# at import time, before synapse_shield is imported, so concurrent pytest runs
# never share SYNAPSE_DB_PATH or SYNAPSE_DATASET_PATH.
_XDIST_WORKER = os.environ.get("PYTEST_XDIST_WORKER", "").strip()
_TEMP_PREFIX = (
    f"synapse_pytest_{os.getpid()}_{_XDIST_WORKER}_"
    if _XDIST_WORKER
    else f"synapse_pytest_{os.getpid()}_"
)
_TEST_STATE_DIR = tempfile.mkdtemp(prefix=_TEMP_PREFIX)
atexit.register(shutil.rmtree, _TEST_STATE_DIR, ignore_errors=True)


def _configure_isolated_test_paths() -> None:
    """Isolate per-process DB and dataset paths unless explicitly opted in via SYNAPSE_TEST_DB_PATH."""
    opt_in = os.environ.get("SYNAPSE_TEST_DB_PATH", "").strip()
    opt_in_lower = opt_in.lower()
    false_vals = ("", "0", "false", "no", "off")
    true_vals = ("1", "true", "yes", "on")

    if opt_in_lower in false_vals:
        opted_in = False
        os.environ["SYNAPSE_DB_PATH"] = os.path.join(_TEST_STATE_DIR, "synapse_pytest.db")
    elif opt_in_lower in true_vals:
        opted_in = True
        if not os.environ.get("SYNAPSE_DB_PATH", "").strip():
            os.environ["SYNAPSE_DB_PATH"] = os.path.join(_TEST_STATE_DIR, "synapse_pytest.db")
    else:
        opted_in = True
        os.environ["SYNAPSE_DB_PATH"] = opt_in

    if not (opted_in and os.environ.get("SYNAPSE_DATASET_PATH", "").strip()):
        os.environ["SYNAPSE_DATASET_PATH"] = os.path.join(_TEST_STATE_DIR, "synapse_dataset_pytest.db")

    # Prevent concurrent runs without SYNAPSE_SECRET_KEY from racing on ~/.synapse_shield/secret.key.
    os.environ.setdefault("SYNAPSE_SECRET_KEY", secrets.token_hex(32))


_configure_isolated_test_paths()

# Testleri hızlandırmak için zaman manipülasyon beklemesini kapatıyoruz (test_adversarial_bot.py haricinde)
os.environ["SYNAPSE_MIN_ELAPSED_MS"] = "0"
os.environ["SYNAPSE_ADMIN_SECRET"] = "pytest-secret"

# Add src folder to PYTHONPATH for test discovery
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def pytest_sessionfinish(session, exitstatus):
    """Remove the process-local test directory at session end (ignore Windows file locks)."""
    main_mod = sys.modules.get("synapse_shield.main")
    if main_mod is not None and hasattr(main_mod, "_cleanup_connections"):
        try:
            main_mod._cleanup_connections()
        except Exception:
            pass
    storage_mod = sys.modules.get("synapse_shield.storage")
    if storage_mod is not None:
        inst = getattr(storage_mod, "_storage_instance", None)
        if inst is not None and hasattr(inst, "close"):
            try:
                inst.close()
            except Exception:
                pass
    shutil.rmtree(_TEST_STATE_DIR, ignore_errors=True)


@pytest.fixture(autouse=True)
def clear_db_before_test():
    """Her testten önce veritabanındaki logları ve IP banlarını temizler, test izolasyonu sağlar."""
    from synapse_shield.main import app

    client = TestClient(app)
    client.post("/api/clear", headers={"X-Admin-Secret": "pytest-secret"})
