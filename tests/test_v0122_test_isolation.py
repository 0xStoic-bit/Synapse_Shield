"""Isolation tests for per-process / per-xdist-worker test database directories (v0.12.2)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_TESTS_DIR = Path(__file__).resolve().parent
REPO_CONFTEST = REPO_TESTS_DIR / "conftest.py"


def _clean_subprocess_env(extra: dict[str, str] | None = None, *, strip_db_vars: bool = True) -> dict[str, str]:
    env = os.environ.copy()
    for key in ("PYTEST_CURRENT_TEST", "COV_CORE_SOURCE", "COV_CORE_CONFIG", "COV_CORE_DATAFILE"):
        env.pop(key, None)
    if strip_db_vars:
        for key in ("SYNAPSE_DB_PATH", "SYNAPSE_TEST_DB_PATH", "SYNAPSE_DATASET_PATH", "PYTEST_XDIST_WORKER"):
            env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def _write_conftest_proxy(target_dir: Path) -> None:
    proxy = (
        "import importlib.util\n"
        f"_spec = importlib.util.spec_from_file_location('repo_tests_conftest', {str(REPO_CONFTEST)!r})\n"
        "_mod = importlib.util.module_from_spec(_spec)\n"
        "_spec.loader.exec_module(_mod)\n"
        "globals().update({k: v for k, v in vars(_mod).items() if not k.startswith('__')})\n"
    )
    (target_dir / "conftest.py").write_text(proxy, encoding="utf-8")


def _write_nonce_worker(work_dir: Path, tag: str, other_tag: str, barrier_dir: Path, iterations: int = 25) -> Path:
    _write_conftest_proxy(work_dir)
    test_file = work_dir / "test_nonce_loop.py"
    test_file.write_text(
        f"""
import sqlite3
import time
from pathlib import Path

from synapse_shield import storage as storage_mod
from synapse_shield.storage import NonceResult


def test_nonce_write_read_loop():
    barrier = Path({str(barrier_dir)!r})
    (barrier / "ready_{tag}").write_text("1", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while not (barrier / "ready_{other_tag}").exists():
        if time.monotonic() > deadline:
            raise TimeoutError("Peer pytest worker did not reach barrier")
        time.sleep(0.01)

    backend = storage_mod.get_storage()
    for i in range({iterations}):
        shared_nonce = f"shared_nonce_{{i}}"
        own_nonce = f"{tag}_{{i}}"
        assert backend.consume_nonce(shared_nonce, ttl_sec=120) == NonceResult.FRESH
        assert backend.consume_nonce(shared_nonce, ttl_sec=120) == NonceResult.REPLAY
        assert backend.consume_nonce(own_nonce, ttl_sec=120) == NonceResult.FRESH

        with sqlite3.connect(storage_mod.DB_FILE, timeout=10.0) as conn:
            rows = {{row[0] for row in conn.execute("SELECT nonce FROM used_nonces").fetchall()}}

        assert own_nonce in rows, f"Own nonce {{own_nonce}} missing (clobbered by concurrent run?)"
        foreign = [r for r in rows if r.startswith("{other_tag}_")]
        assert not foreign, f"Saw foreign rows from concurrent pytest process: {{foreign[:5]}}"
        time.sleep(0.005)
""",
        encoding="utf-8",
    )
    return test_file


def _run_pytest(test_file: Path, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", str(test_file)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _run_pytest_parallel(jobs: list[tuple[Path, dict[str, str], Path]]) -> list[tuple[int, str, str]]:
    procs = [
        subprocess.Popen(
            [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", str(test_file)],
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for test_file, env, cwd in jobs
    ]
    results = []
    for proc in procs:
        out, err = proc.communicate(timeout=20)
        results.append((proc.returncode, out, err))
    return results


def test_concurrent_pytest_subprocesses_isolate_nonces(tmp_path):
    """Two concurrent pytest processes writing/reading identical and tagged nonces never see each other's rows."""
    barrier_dir = tmp_path / "barrier"
    barrier_dir.mkdir()
    dir_a = tmp_path / "worker_a"
    dir_b = tmp_path / "worker_b"
    dir_a.mkdir()
    dir_b.mkdir()

    test_a = _write_nonce_worker(dir_a, tag="procA", other_tag="procB", barrier_dir=barrier_dir)
    test_b = _write_nonce_worker(dir_b, tag="procB", other_tag="procA", barrier_dir=barrier_dir)

    results = _run_pytest_parallel(
        [
            (test_a, _clean_subprocess_env(), dir_a),
            (test_b, _clean_subprocess_env(), dir_b),
        ]
    )
    for idx, (rc, out, err) in enumerate(results):
        assert rc == 0, f"worker {idx} failed:\n{out}\n{err}"


def test_conftest_isolates_by_default_and_cleans_up_session_dir(tmp_path):
    """By default conftest ignores pre-set SYNAPSE_DB_PATH/SYNAPSE_DATASET_PATH and removes its temp dir on exit."""
    work_dir = tmp_path / "iso_check"
    work_dir.mkdir()
    _write_conftest_proxy(work_dir)

    external_db = tmp_path / "external_should_be_ignored.db"
    external_ds = tmp_path / "external_dataset_ignored.db"
    recorded_path = tmp_path / "recorded_db_path.txt"

    test_file = work_dir / "test_probe.py"
    test_file.write_text(
        f"""
import os
from pathlib import Path
from synapse_shield import main as main_mod, storage as storage_mod, tokens as tokens_mod

def test_paths():
    db = os.environ["SYNAPSE_DB_PATH"]
    ds = os.environ["SYNAPSE_DATASET_PATH"]
    assert db != {str(external_db)!r}
    assert ds != {str(external_ds)!r}
    assert storage_mod.DB_FILE == db
    assert tokens_mod.DB_FILE == db
    assert main_mod.DB_FILE == db
    assert main_mod.DATASET_DB_FILE == ds
    assert Path(db).parent == Path(ds).parent
    Path({str(recorded_path)!r}).write_text(str(Path(db).parent), encoding="utf-8")
""",
        encoding="utf-8",
    )

    env = _clean_subprocess_env(
        {
            "SYNAPSE_DB_PATH": str(external_db),
            "SYNAPSE_DATASET_PATH": str(external_ds),
        },
        strip_db_vars=True,
    )
    res = _run_pytest(test_file, env=env, cwd=work_dir)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"

    created_dir = Path(recorded_path.read_text(encoding="utf-8").strip())
    assert not created_dir.exists(), f"Session temp dir was not removed: {created_dir}"
    assert not external_db.exists()
    assert not external_ds.exists()


def test_conftest_respects_synapse_test_db_path_opt_in(tmp_path):
    """SYNAPSE_TEST_DB_PATH=1 honours SYNAPSE_DB_PATH, and SYNAPSE_TEST_DB_PATH=<path> selects it directly."""
    jobs = []
    for name in ("via_flag", "via_direct"):
        work_dir = tmp_path / name
        work_dir.mkdir()
        _write_conftest_proxy(work_dir)
        test_file = work_dir / "test_opt_in.py"
        test_file.write_text(
            """
import os
from synapse_shield import storage as storage_mod

def test_expected_path():
    expected = os.environ["EXPECTED_DB_PATH"]
    assert os.environ["SYNAPSE_DB_PATH"] == expected
    assert storage_mod.DB_FILE == expected
""",
            encoding="utf-8",
        )
        db_target = str(tmp_path / f"{name}.db")
        extra = (
            {"SYNAPSE_TEST_DB_PATH": "1", "SYNAPSE_DB_PATH": db_target, "EXPECTED_DB_PATH": db_target}
            if name == "via_flag"
            else {"SYNAPSE_TEST_DB_PATH": db_target, "EXPECTED_DB_PATH": db_target}
        )
        jobs.append((test_file, _clean_subprocess_env(extra), work_dir))

    for rc, out, err in _run_pytest_parallel(jobs):
        assert rc == 0, f"{out}\n{err}"


def test_conftest_xdist_workers_use_distinct_temp_dirs(tmp_path):
    """Simulated pytest-xdist workers (PYTEST_XDIST_WORKER=gw0/gw1) get separate directories."""
    jobs = []
    out_files = {}
    for worker in ("gw0", "gw1"):
        work_dir = tmp_path / worker
        work_dir.mkdir()
        _write_conftest_proxy(work_dir)
        out_file = tmp_path / f"{worker}_db.txt"
        out_files[worker] = out_file
        test_file = work_dir / "test_worker.py"
        test_file.write_text(
            f"""
import os
from pathlib import Path
import synapse_shield.storage  # ensure import works

def test_record():
    Path({str(out_file)!r}).write_text(os.environ["SYNAPSE_DB_PATH"], encoding="utf-8")
""",
            encoding="utf-8",
        )
        jobs.append((test_file, _clean_subprocess_env({"PYTEST_XDIST_WORKER": worker}), work_dir))

    for rc, out, err in _run_pytest_parallel(jobs):
        assert rc == 0, f"{out}\n{err}"

    p0 = Path(out_files["gw0"].read_text(encoding="utf-8").strip())
    p1 = Path(out_files["gw1"].read_text(encoding="utf-8").strip())
    assert p0.parent != p1.parent
    assert "gw0" in p0.parent.name
    assert "gw1" in p1.parent.name
