"""v0.12.2: token verification, Zero-PII guard, and storage durability/equality tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import time

import pytest

from synapse_shield import privacy, tokens
from synapse_shield.storage import NonceResult, SQLiteStorageBackend, get_storage, set_storage


@pytest.fixture
def isolated_sqlite(tmp_path):
    orig = get_storage()
    db_path = str(tmp_path / "w3_perf_test.db")
    backend = SQLiteStorageBackend(db_path=db_path)
    set_storage(backend)
    try:
        yield backend, db_path
    finally:
        backend.close()
        set_storage(orig)


def _encode_envelope(challenge: str, telemetry: dict) -> str:
    return base64.b64encode(json.dumps({"challenge": challenge, "telemetry": telemetry}).encode("utf-8")).decode("ascii")


def _mint_challenge(ts_ms: int, client_ip: str | None = None, user_agent: str | None = None, nonce: str = "n" * 32) -> str:
    bind_hash = tokens.compute_client_binding_hash(client_ip, user_agent)
    if bind_hash:
        sig = hmac.HMAC(tokens.SECRET_KEY, f"{nonce}:{ts_ms}:{bind_hash}".encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{nonce}.{ts_ms}.{bind_hash}.{sig}"
    sig = hmac.HMAC(tokens.SECRET_KEY, f"{nonce}:{ts_ms}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{nonce}.{ts_ms}.{sig}"


def _sample_trace(n_points: int = 300) -> dict:
    moves = [{"x": 100.0 + i * 2.5, "y": 150.0 + i * 1.3, "t": 100.0 + i * 16.0} for i in range(n_points)]
    return {
        "mouse_movements": moves,
        "keystrokes": [],
        "clicks": [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 40.0}],
        "scrolls": [{"t": 50.0, "dy": 120}],
    }


def test_subnet_and_client_binding_equality():
    assert tokens.get_client_subnet(None) == "unknown_subnet"
    assert tokens.get_client_subnet("") == "unknown_subnet"
    assert tokens.get_client_subnet("192.168.1.50") == "192.168.1.0"
    assert tokens.get_client_subnet(" 10.20.30.40 ") == "10.20.30.0"
    assert tokens.get_client_subnet("::ffff:10.1.2.99") == "10.1.2.0"
    assert tokens.get_client_subnet("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::"
    assert tokens.get_client_subnet("invalid-ip") == "invalid-ip"

    h1 = tokens.compute_client_binding_hash("203.0.113.5", "Mozilla/5.0")
    h2 = tokens.compute_client_binding_hash("203.0.113.244", "mozilla/5.0 ")
    assert len(h1) == 16 and h1 == h2
    assert tokens.compute_client_binding_hash(None, None) == ""


def test_verify_token_verdicts_and_reasons_equality(isolated_sqlite, monkeypatch):
    _, _ = isolated_sqlite
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "1500")
    monkeypatch.delenv("SYNAPSE_TOKEN_BINDING", raising=False)

    ip = "198.51.100.42"
    ua = "SynapseTestUA/1.0"
    now_ms = int(time.time() * 1000)

    # 1. Valid 300-point bound token
    ch_valid = _mint_challenge(now_ms - 10_000, ip, ua, nonce="valid_300_" + "a" * 22)
    tel_valid = _sample_trace(300)
    ok, reason, out_tel = tokens.verify_and_consume_token(
        _encode_envelope(ch_valid, tel_valid), client_ip="198.51.100.99", user_agent=ua.lower()
    )
    assert ok is True
    assert reason == "Geçerli"
    assert out_tel == tel_valid

    # 2. Replayed token
    ok_rep, reason_rep, out_rep = tokens.verify_and_consume_token(
        _encode_envelope(ch_valid, tel_valid), client_ip="198.51.100.99", user_agent=ua
    )
    assert ok_rep is False
    assert reason_rep == tokens.REPLAY_DETECTED_REASON
    assert out_rep == {}

    # 3. Forged signature (4-part and 3-part)
    ok_f4, reason_f4, _ = tokens.verify_and_consume_token(
        _encode_envelope(f"forged1.{now_ms - 5000}.deadbeefdeadbeef.{'0' * 64}", {}), client_ip=ip, user_agent=ua
    )
    assert ok_f4 is False and reason_f4 == "Sahte challenge imzası (Forged Signature)"

    ok_f3, reason_f3, _ = tokens.verify_and_consume_token(
        _encode_envelope(f"forged2.{now_ms - 5000}.{'0' * 64}", {}), client_ip=ip, user_agent=ua
    )
    assert ok_f3 is False and reason_f3 == "Sahte challenge imzası (Forged Signature)"

    # 4. Wrong client binding
    ch_bind = _mint_challenge(now_ms - 5000, ip, ua, nonce="wrongbind_" + "b" * 22)
    ok_wb, reason_wb, _ = tokens.verify_and_consume_token(
        _encode_envelope(ch_bind, {}), client_ip="203.0.113.10", user_agent=ua
    )
    assert ok_wb is False and "Token Relay" in reason_wb and "Token Client Binding Mismatch" in reason_wb

    # 5. Expired token (> 60s)
    ch_exp = _mint_challenge(now_ms - 61_000, ip, ua, nonce="expired_" + "c" * 24)
    ok_exp, reason_exp, _ = tokens.verify_and_consume_token(_encode_envelope(ch_exp, {}), client_ip=ip, user_agent=ua)
    assert ok_exp is False and reason_exp == "TOKEN_EXPIRED"

    # 6. Too-young token (< 1.5s)
    ch_young = _mint_challenge(now_ms - 200, ip, ua, nonce="young_" + "d" * 26)
    ok_y, reason_y, _ = tokens.verify_and_consume_token(_encode_envelope(ch_young, {}), client_ip=ip, user_agent=ua)
    assert ok_y is False and "Humanly Impossible Speed" in reason_y

    # 7. Future timestamp (> 5s ahead)
    ch_fut = _mint_challenge(now_ms + 20_000, ip, ua, nonce="future_" + "e" * 25)
    ok_fut, reason_fut, _ = tokens.verify_and_consume_token(_encode_envelope(ch_fut, {}), client_ip=ip, user_agent=ua)
    assert ok_fut is False and "Gelecek zaman damgası" in reason_fut


def test_verify_token_timestamp_field_edges(isolated_sqlite, monkeypatch):
    _, _ = isolated_sqlite
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "1500")
    now_ms = int(time.time() * 1000)
    base = now_ms - 5000

    # Valid down/up/time fields
    ch_ok = _mint_challenge(base, nonce="fields_ok_" + "f" * 22)
    tel_ok = {
        "mouse_movements": [{"x": 1, "y": 2, "t": 100}],
        "keystrokes": [{"key": "masked", "down": 200, "up": 280}],
        "clicks": [{"x": 1, "y": 2, "time": 350}],
        "scrolls": [],
    }
    ok, reason, _ = tokens.verify_and_consume_token(_encode_envelope(ch_ok, tel_ok))
    assert ok is True and reason == "Geçerli"

    # Invalid type in non-'t' field ('up': True) must still be caught
    ch_bad = _mint_challenge(base, nonce="fields_bad_" + "g" * 21)
    tel_bad = {
        "mouse_movements": [{"x": 1, "y": 2, "t": 100}],
        "keystrokes": [{"key": "masked", "down": 200, "up": True}],
        "clicks": [],
        "scrolls": [],
    }
    ok_b, reason_b, _ = tokens.verify_and_consume_token(_encode_envelope(ch_bad, tel_bad))
    assert ok_b is False and "TypeError" in reason_b

    # Non-finite float (NaN / Inf) in 't' must be rejected
    ch_nan = _mint_challenge(base, nonce="fields_nan_" + "h" * 21)
    raw_nan = json.dumps({"challenge": ch_nan, "telemetry": {"mouse_movements": [{"x": 0, "y": 0, "t": 0}]}})
    raw_nan = raw_nan.replace('"t": 0', '"t": NaN')
    ok_n, reason_n, _ = tokens.verify_and_consume_token(base64.b64encode(raw_nan.encode("utf-8")).decode("ascii"))
    assert ok_n is False and "TypeError" in reason_n


def test_privacy_zero_pii_equality():
    raw_ks = [
        {"type": "down", "key": "t", "t": 100.0},
        {"type": "up", "key": "t", "t": 160.0},
        {"type": "down", "key": "h", "t": 210.0},
        {"type": "up", "key": "h", "t": 275.0},
        {"type": "down", "key": "Enter", "t": 320.0},
        {"type": "down", "key": "", "t": 350.0},
        {"type": "down", "key": None, "t": 370.0},
    ]
    before = json.dumps(raw_ks)
    cleaned = privacy.sanitize_telemetry({"mouse_movements": [], "keystrokes": raw_ks})
    assert json.dumps(raw_ks) == before
    ks_out = cleaned["keystrokes"]
    assert [k["key"] for k in ks_out] == ["masked", "masked", "masked", "masked", "Enter", "unknown", "unknown"]
    assert [k["is_freq_digraph"] for k in ks_out[:4]] == [False, False, True, True]

    # Already-masked SDK list must pass through unchanged by identity
    masked_ks = [
        {"type": "down", "key": "masked", "t": 10.0, "is_freq_digraph": True},
        {"type": "up", "key": "enter", "t": 50.0, "is_freq_digraph": False},
    ]
    tel_masked = {"mouse_movements": [], "keystrokes": masked_ks}
    assert privacy.sanitize_telemetry(tel_masked) is tel_masked


def test_nonce_fresh_is_immediately_durable_on_second_connection(isolated_sqlite):
    backend, db_path = isolated_sqlite
    nonce = "durable_nonce_" + "z" * 18

    res = backend.consume_nonce(nonce, ttl_sec=120)
    assert res == NonceResult.FRESH

    # A completely separate SQLite connection must immediately see the committed row.
    with sqlite3.connect(db_path, timeout=5.0) as conn2:
        row = conn2.execute("SELECT nonce, expires_at FROM used_nonces WHERE nonce = ?", (nonce,)).fetchone()
        assert row is not None and row[0] == nonce

    # And a second backend instance (simulating another worker process) must reject replay.
    backend2 = SQLiteStorageBackend(db_path=db_path)
    try:
        assert backend2.consume_nonce(nonce, ttl_sec=120) == NonceResult.REPLAY
    finally:
        backend2.close()


def test_trajectory_fp_and_session_telemetry_durability(isolated_sqlite):
    backend, db_path = isolated_sqlite

    # Trajectory fingerprint: fresh -> True, replay -> False, second worker -> False
    assert backend.consume_trajectory_fp("fp_durable_1", ttl_sec=3600) is True
    assert backend.consume_trajectory_fp("fp_durable_1", ttl_sec=3600) is False

    # Expired row is overwritten cleanly as fresh
    with sqlite3.connect(db_path) as conn:
        conn.execute("INSERT INTO trajectory_fps (fp, expires_at) VALUES (?, ?)", ("fp_expired_1", time.time() - 10.0))
        conn.commit()
    assert backend.consume_trajectory_fp("fp_expired_1", ttl_sec=3600) is True
    assert backend.consume_trajectory_fp("fp_expired_1", ttl_sec=3600) is False

    # Session telemetry durable across backend instances
    backend.record_session_telemetry("sess_1", {"avg_jerk": 0.1, "ok": True}, max_history=10, window_sec=300)
    backend.record_session_telemetry("sess_1", {"avg_jerk": 0.2, "ok": True}, max_history=10, window_sec=300)

    backend2 = SQLiteStorageBackend(db_path=db_path)
    try:
        assert backend2.consume_trajectory_fp("fp_durable_1", ttl_sec=3600) is False
        hist = backend2.get_session_telemetries("sess_1", window_sec=300)
        assert len(hist) == 2
        assert [h["avg_jerk"] for h in hist] == [0.1, 0.2]
    finally:
        backend2.close()
