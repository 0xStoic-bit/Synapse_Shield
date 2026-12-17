"""
v0.12.1: nonce-store outage handling (L1 replay confirmation, proof-of-work 503, request counting).

Verifies:
- A1: L1 marks nonce during outage -> _unavailable_nonces flooded past 10k -> retry is not REPLAY and gets no strike.
- A2: A nonce present in SQLite always returns REPLAY across L1 hit, L1 miss, and after-outage paths.
- A3: Confirming SELECT failure returns UNAVAILABLE, never FRESH.
- A4: Redis outage fallback to SQLite preserves A1/A2 guarantees.
- B1/B2: PoW nonce store UNAVAILABLE returns 503 + Retry-After + NONCE_STORE_UNAVAILABLE + no strike (core & /api/score).
- B3: Public verify_and_consume_pow keeps returning plain bool for FRESH/REPLAY/invalid.
- C1/C2: 150 requests ending in 503 within 10s trigger the DoS IP ban (core & /api/score).
- C3: Normal requests and PoW-503 requests are counted exactly once (no double counting).
- C4: Exceptions in record_and_get_request_count during a 503 outage still return 503 (never 500, never allow).
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from synapse_shield import core, main
from synapse_shield.storage import (
    MAX_UNAVAILABLE_NONCES,
    NonceResult,
    RedisStorageBackend,
    SQLiteStorageBackend,
    get_storage,
    set_storage,
    synapse_core_rs,
)
from synapse_shield.tokens import (
    generate_challenge,
    generate_pow_salt,
    verify_and_consume_pow,
)


@pytest.fixture(autouse=True)
def _restore_storage():
    orig = get_storage()
    try:
        yield
    finally:
        set_storage(orig)


HUMAN_TELEMETRY = {
    "browser": {"webdriver": False, "plugins_length": 3, "screen_width": 1920, "screen_height": 1080},
    "mouse_movements": [{"x": 100 + i, "y": 100 + i, "t": i * 20 + (i * 7) % 5} for i in range(20)],
}


def _make_token(ip: str = "198.51.100.10", ua: str = "test-agent") -> tuple[str, str]:
    chal = generate_challenge(client_ip=ip, user_agent=ua)
    nonce = chal["challenge"].split(".")[0]
    envelope = {
        "challenge": chal["challenge"],
        "telemetry": HUMAN_TELEMETRY,
    }
    return base64.b64encode(json.dumps(envelope).encode()).decode(), nonce


def _solve_pow(salt: str, diff: int = 1) -> str:
    prefix = "0" * diff
    n = 0
    while True:
        if hashlib.sha256(f"{salt}{n}".encode()).hexdigest().startswith(prefix):
            return str(n)
        n += 1


class _LockedConn:
    def execute(self, *a, **k):
        raise sqlite3.OperationalError("database is locked")

    def commit(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


class _BrokenRedis:
    def set(self, *a, **k):
        raise RuntimeError("Redis connection refused")

    def zremrangebyscore(self, *a, **k):
        raise RuntimeError("Redis connection refused")

    def pipeline(self):
        raise RuntimeError("Redis connection refused")


# --------------------------------------------------------------------------------------------
# L1 / SQLite synchronization during and after storage outages
# --------------------------------------------------------------------------------------------


def test_a1_unavailable_nonces_flood_does_not_turn_retry_into_replay_or_strike(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "a1.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    victim_ip = "198.51.100.50"
    victim_ua = "Mozilla/5.0 Victim"
    victim_tok, _ = _make_token(victim_ip, victim_ua)

    with patch.object(backend, "_get_connection", side_effect=lambda: _LockedConn()):
        dec1 = core.evaluate_synapse_request_sync(victim_ip, victim_ua, victim_tok)
        assert dec1.status_code == 503
        assert dec1.reasons == ["NONCE_STORE_UNAVAILABLE"]

        # Flood past MAX_UNAVAILABLE_NONCES to evict victim's nonce from _unavailable_nonces
        for i in range(MAX_UNAVAILABLE_NONCES + 25):
            assert backend.consume_nonce(f"flood_nonce_{i}", ttl_sec=120) == NonceResult.UNAVAILABLE

    # Storage recovered: legitimate retry must succeed (not REPLAY, no strike)
    dec_retry = core.evaluate_synapse_request_sync(victim_ip, victim_ua, victim_tok)
    assert dec_retry.allowed is True, f"Expected retry to succeed, got {dec_retry.status_code} {dec_retry.reasons}"
    assert dec_retry.status_code == 200
    assert backend.get_bot_strike_count(victim_ip) == 0

    # A second retry of the now-consumed token MUST be rejected as REPLAY + strike
    dec_replay = core.evaluate_synapse_request_sync(victim_ip, victim_ua, victim_tok)
    assert dec_replay.allowed is False
    assert dec_replay.status_code == 403
    assert any("REPLAY" in r or "Replay" in r for r in dec_replay.reasons)
    assert backend.get_bot_strike_count(victim_ip) == 1


def test_a2_nonce_present_in_sqlite_always_returns_replay_across_all_paths(tmp_path):
    db_path = str(tmp_path / "a2.db")
    backend = SQLiteStorageBackend(db_path=db_path)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    # Path 1: Normal consume -> L1 hit on second call -> REPLAY
    n1 = "nonce_a2_l1_hit"
    assert backend.consume_nonce(n1) == NonceResult.FRESH
    assert backend.consume_nonce(n1) == NonceResult.REPLAY

    # Path 2: L1 miss (e.g. second worker / cleared L1) while row exists in SQLite -> REPLAY
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()
    assert backend.consume_nonce(n1) == NonceResult.REPLAY

    # Path 3: Even if _unavailable_nonces claims this nonce was unavailable (L1 bypassed)
    # and the row actually exists in SQLite (e.g. another worker inserted it) -> REPLAY
    with backend._lock:
        import time

        backend._unavailable_nonces[n1] = time.time() + 120
    assert backend.consume_nonce(n1) == NonceResult.REPLAY


def test_a3_confirming_select_failure_returns_unavailable_never_fresh(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "a3.db"))
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    nonce = "nonce_a3_select_fail"
    # Mark L1 directly without inserting into SQLite and without adding to _unavailable_nonces
    if synapse_core_rs is not None:
        assert synapse_core_rs.consume_nonce_rs(nonce) is True

    # Confirming SELECT fails -> MUST return UNAVAILABLE, never FRESH and never REPLAY
    with patch.object(backend, "_get_connection", side_effect=lambda: _LockedConn()):
        res = backend.consume_nonce(nonce, ttl_sec=120)
        assert res == NonceResult.UNAVAILABLE


def test_a4_redis_fallback_outage_eviction_and_retry(tmp_path):
    fb = SQLiteStorageBackend(db_path=str(tmp_path / "a4_fb.db"))
    redis_b = RedisStorageBackend(redis_url="redis://fake:6379/0", client=_BrokenRedis(), fallback=fb)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    nonce = "nonce_a4_redis_fb"
    with patch.object(fb, "_get_connection", side_effect=lambda: _LockedConn()):
        assert redis_b.consume_nonce(nonce, ttl_sec=120) == NonceResult.UNAVAILABLE
        for i in range(MAX_UNAVAILABLE_NONCES + 10):
            assert redis_b.consume_nonce(f"fb_flood_{i}", ttl_sec=120) == NonceResult.UNAVAILABLE

    assert redis_b.consume_nonce(nonce, ttl_sec=120) == NonceResult.FRESH
    assert redis_b.consume_nonce(nonce, ttl_sec=120) == NonceResult.REPLAY


# --------------------------------------------------------------------------------------------
# PoW during storage outage returns 503 instead of 429; public bool API preserved
# --------------------------------------------------------------------------------------------


def test_b1_core_pow_nonce_outage_returns_503_no_strike(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "b1.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    ip = "198.51.100.77"
    ua = "Mozilla/5.0 GrayUser"
    tok, _ = _make_token(ip, ua)
    salt = generate_pow_salt(client_ip=ip, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)

    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )

    orig_consume = backend.consume_nonce

    def fail_on_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    with patch.object(backend, "consume_nonce", side_effect=fail_on_pow):
        dec = core.evaluate_synapse_request_sync(
            client_ip=ip,
            user_agent=ua,
            token=tok,
            pow_nonce=pow_nonce,
            pow_salt=salt,
            enable_pow=True,
        )

    assert dec.status_code == 503
    assert dec.allowed is False
    assert dec.reasons == ["NONCE_STORE_UNAVAILABLE"]
    assert dec.headers.get("Retry-After") == "1"
    assert backend.get_bot_strike_count(ip) == 0


def test_b2_api_score_pow_nonce_outage_returns_503_no_strike(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "b2.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    ip = "testclient"
    ua = "Mozilla/5.0 ScoreGray"
    tok, _ = _make_token(ip, ua)
    salt = generate_pow_salt(client_ip=ip, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)

    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )

    orig_consume = backend.consume_nonce

    def fail_on_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    client = TestClient(main.app)
    with patch.object(backend, "consume_nonce", side_effect=fail_on_pow):
        resp = client.post(
            "/api/score",
            json={"token": tok, "pow_salt": salt, "pow_nonce": pow_nonce},
            headers={"User-Agent": ua},
        )

    assert resp.status_code == 503
    data = resp.json()
    assert data["status"] == "error"
    assert data["decision"] == "error"
    assert data["code"] == "NONCE_STORE_UNAVAILABLE"
    assert resp.headers.get("Retry-After") == "1"
    assert backend.get_bot_strike_count(ip) == 0


def test_b3_verify_and_consume_pow_preserves_bool_contract(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "b3.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    ip = "198.51.100.80"
    salt = generate_pow_salt(client_ip=ip, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)

    # Invalid inputs -> plain False (pick a nonce guaranteed not to satisfy difficulty=1)
    bad_nonce = next(
        f"bad_{i}"
        for i in range(100)
        if not hashlib.sha256(f"{salt}:bad_{i}".encode()).hexdigest().startswith("0")
    )
    assert verify_and_consume_pow("", pow_nonce, client_ip=ip) is False
    assert verify_and_consume_pow(salt, bad_nonce, client_ip=ip) is False

    # Outage -> still plain False on public bool API
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        res_unavail = verify_and_consume_pow(salt, pow_nonce, client_ip=ip)
        assert type(res_unavail) is bool and res_unavail is False

    # Valid & fresh -> plain True
    res_fresh = verify_and_consume_pow(salt, pow_nonce, client_ip=ip)
    assert type(res_fresh) is bool and res_fresh is True

    # Replay -> plain False
    res_replay = verify_and_consume_pow(salt, pow_nonce, client_ip=ip)
    assert type(res_replay) is bool and res_replay is False


# --------------------------------------------------------------------------------------------
# 503 path increments 10-second DoS counter and handles counter failures safely
# --------------------------------------------------------------------------------------------


def test_c1_core_150_503_requests_counted_and_ip_banned(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "c1.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    dos_ip = "198.51.100.99"
    ua = "DoSBot"
    statuses = []
    with patch.object(backend, "_get_connection", side_effect=lambda: _LockedConn()):
        for _ in range(150):
            tok, _ = _make_token(dos_ip, ua)
            dec = core.evaluate_synapse_request_sync(dos_ip, ua, tok)
            statuses.append(dec.status_code)

    assert statuses[0] == 503
    assert backend.is_ip_banned(dos_ip) is True
    assert statuses[-1] == 403
    # One extra check confirms >= 100 requests were counted in the 10s window
    assert backend.record_and_get_request_count(dos_ip, window_sec=10) > 100


def test_c2_api_score_150_503_requests_counted_and_ip_banned(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "c2.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    ua = "DoSBotScore"
    client = TestClient(main.app)
    statuses = []
    with patch.object(backend, "_get_connection", side_effect=lambda: _LockedConn()):
        for _ in range(150):
            tok, _ = _make_token("testclient", ua)
            resp = client.post("/api/score", json={"token": tok}, headers={"User-Agent": ua})
            statuses.append(resp.status_code)

    assert statuses[0] == 503
    assert backend.is_ip_banned("testclient") is True
    assert statuses[-1] == 403


def test_c3_normal_and_pow_503_requests_counted_exactly_once(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "c3.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    ip = "198.51.100.120"
    ua = "NormalUser"
    calls = []
    orig_count = backend.record_and_get_request_count

    def spy_count(client_ip: str, window_sec: int = 10) -> int:
        calls.append((client_ip, window_sec))
        return orig_count(client_ip, window_sec=window_sec)

    monkeypatch.setattr(backend, "record_and_get_request_count", spy_count)

    # 1. Normal request through core -> counted once
    tok1, _ = _make_token(ip, ua)
    dec1 = core.evaluate_synapse_request_sync(ip, ua, tok1)
    assert dec1.status_code == 200
    assert len(calls) == 1

    # 2. PoW 503 request through core -> counted once (step 4.5 ran once before step 6)
    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    tok2, _ = _make_token(ip, ua)
    salt = generate_pow_salt(client_ip=ip, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)
    orig_consume = backend.consume_nonce

    def fail_on_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    with patch.object(backend, "consume_nonce", side_effect=fail_on_pow):
        dec2 = core.evaluate_synapse_request_sync(ip, ua, tok2, pow_nonce=pow_nonce, pow_salt=salt, enable_pow=True)
    assert dec2.status_code == 503
    assert len(calls) == 2

    # 3. Normal request through /api/score -> counted once
    client = TestClient(main.app)
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (5.0, "Human", [], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    tok3, _ = _make_token("testclient", ua)
    resp = client.post("/api/score", json={"token": tok3}, headers={"User-Agent": ua})
    assert resp.status_code == 200
    assert len(calls) == 3


def test_c4_request_counter_exception_during_503_still_returns_503(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "c4.db"))
    set_storage(backend)
    if synapse_core_rs is not None:
        synapse_core_rs.clear_state_engine_rs()

    ip = "198.51.100.130"
    ua = "OutageCounterFail"
    tok_core, _ = _make_token(ip, ua)
    tok_api, _ = _make_token("testclient", ua)

    with (
        patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE),
        patch.object(backend, "record_and_get_request_count", side_effect=RuntimeError("counter down")),
    ):
        dec = core.evaluate_synapse_request_sync(ip, ua, tok_core)
        assert dec.status_code == 503
        assert dec.allowed is False
        assert dec.reasons == ["NONCE_STORE_UNAVAILABLE"]

        client = TestClient(main.app)
        resp = client.post("/api/score", json={"token": tok_api}, headers={"User-Agent": ua})
        assert resp.status_code == 503
        assert resp.json()["code"] == "NONCE_STORE_UNAVAILABLE"

