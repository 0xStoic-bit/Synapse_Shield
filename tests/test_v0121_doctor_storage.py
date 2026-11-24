"""Tests for `synapse-shield doctor` storage & WAL replay defense check (v0.12.1: the check compares NonceResult, not booleans)."""

import sqlite3
import sys

import pytest

from synapse_shield import cli, doctor, main as main_mod, storage as storage_mod
from synapse_shield.storage import NonceResult, SQLiteStorageBackend


def _point_main_db(monkeypatch, db_path):
    """Point main.DB_FILE and main.get_connection at an isolated temp SQLite file."""
    db_str = str(db_path)
    monkeypatch.setattr(main_mod, "DB_FILE", db_str)
    monkeypatch.setattr(
        main_mod,
        "get_connection",
        lambda: sqlite3.connect(db_str, check_same_thread=False, timeout=10.0),
    )


def test_doctor_storage_healthy_passes(tmp_path, monkeypatch):
    """Healthy SQLiteStorageBackend returns FRESH then REPLAY, so storage check passes."""
    db_path = tmp_path / "healthy.db"
    _point_main_db(monkeypatch, db_path)
    backend = SQLiteStorageBackend(db_path=str(db_path))
    monkeypatch.setattr(storage_mod, "get_storage", lambda: backend)

    res = doctor.check_storage_wal()
    assert res["name"] == "Storage & WAL Replay Defense"
    assert res["passed"] is True
    assert "atomic nonce: ok" in res["message"]


def test_doctor_storage_replay_on_first_call_fails(tmp_path, monkeypatch):
    """If consume_nonce returns REPLAY on the first call, the storage check must fail."""
    db_path = tmp_path / "replay_first.db"
    _point_main_db(monkeypatch, db_path)

    class AlwaysReplayBackend:
        def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> NonceResult:
            return NonceResult.REPLAY

    monkeypatch.setattr(storage_mod, "get_storage", lambda: AlwaysReplayBackend())

    res = doctor.check_storage_wal()
    assert res["passed"] is False


@pytest.mark.parametrize(
    "sequence",
    [
        [NonceResult.UNAVAILABLE, NonceResult.UNAVAILABLE],
        [NonceResult.FRESH, NonceResult.UNAVAILABLE],
    ],
)
def test_doctor_storage_unavailable_fails_with_clear_message(tmp_path, monkeypatch, sequence):
    """If either consume_nonce call returns UNAVAILABLE, check fails and says nonce store is unavailable."""
    db_path = tmp_path / "store.db"
    _point_main_db(monkeypatch, db_path)
    results = iter(sequence)

    class UnavailableBackend:
        def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> NonceResult:
            return next(results)

    monkeypatch.setattr(storage_mod, "get_storage", lambda: UnavailableBackend())

    res = doctor.check_storage_wal()
    assert res["passed"] is False
    assert "nonce store unavailable" in res["message"].lower()
    assert "replay defense broken" not in res["message"].lower()
    assert "SQLite DB ok" not in res["message"]


def test_doctor_storage_legacy_bool_backend_passes(tmp_path, monkeypatch):
    """Legacy custom backend returning bool (True then False) passes via normalize_nonce_result."""
    db_path = tmp_path / "legacy_bool.db"
    _point_main_db(monkeypatch, db_path)
    seen = set()

    class LegacyBoolBackend:
        def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> bool:
            if nonce in seen:
                return False
            seen.add(nonce)
            return True

    monkeypatch.setattr(storage_mod, "get_storage", lambda: LegacyBoolBackend())

    res = doctor.check_storage_wal()
    assert res["passed"] is True
    assert "atomic nonce: ok" in res["message"]


def test_doctor_cli_end_to_end_healthy_temp_db(tmp_path, monkeypatch, capsys):
    """End-to-end: console script entry `cli.main()` with `doctor` passes on a healthy temp DB."""
    db_path = tmp_path / "e2e_doctor.db"
    _point_main_db(monkeypatch, db_path)
    backend = SQLiteStorageBackend(db_path=str(db_path))
    monkeypatch.setattr(storage_mod, "get_storage", lambda: backend)
    monkeypatch.setattr(sys, "argv", ["synapse-shield", "doctor"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    out = capsys.readouterr().out
    storage_lines = [line for line in out.splitlines() if "Storage & WAL Replay Defense" in line]
    assert len(storage_lines) == 1
    assert "PASS" in storage_lines[0] or "WARN" in storage_lines[0]
    assert "FAIL" not in storage_lines[0]
    assert exc.value.code == 0
