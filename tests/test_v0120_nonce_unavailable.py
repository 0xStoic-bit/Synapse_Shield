"""
v0.12.0: Nonce Store Unavailable (HTTP 503 + Retry-After) Defense.

Verifies:
1. SQLite storage error ("database is locked") returns 503 NONCE_STORE_UNAVAILABLE with no strike.
2. Once the lock is released, retrying the same token succeeds (L1 mark undone).
3. A real double-spend (replay) remains 403 REPLAY_ATTACK + strike.
4. Redis outage where fallback also fails returns UNAVAILABLE (503).
5. Legacy storage backends returning bool remain backward-compatible (True -> FRESH, False -> REPLAY).
6. All 6 framework adapters propagate 503 + Retry-After header.
7. /api/score returns 503 with decision="error" on UNAVAILABLE and records no strike.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sqlite3
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import Request

from synapse_shield.core import (
    SynapseDecision,
    evaluate_synapse_request_sync,
)
from synapse_shield.storage import (
    NonceResult,
    RedisStorageBackend,
    SQLiteStorageBackend,
    StorageBackend,
    get_storage,
    set_storage,
)
from synapse_shield.tokens import generate_challenge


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


def make_token(ip: str = "198.51.100.10", ua: str = "test-agent") -> str:
    chal = generate_challenge(client_ip=ip, user_agent=ua)
    envelope = {
        "challenge": chal["challenge"],
        "telemetry": HUMAN_TELEMETRY,
    }
    return base64.b64encode(json.dumps(envelope).encode()).decode()


class _BrokenRedis:
    """Mock Redis client that always raises connection error."""

    def set(self, *a, **k):
        raise RuntimeError("Redis connection refused")

    def exists(self, *a, **k):
        raise RuntimeError("Redis connection refused")

    def delete(self, *a, **k):
        raise RuntimeError("Redis connection refused")


class _LegacyBoolBackend(StorageBackend):
    """Legacy 3rd-party backend returning raw bool."""

    def __init__(self):
        self.seen = set()
        self.bans = set()
        self.strikes = {}

    def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> bool:
        if nonce in self.seen:
            return False
        self.seen.add(nonce)
        return True

    def is_ip_banned(self, ip: str) -> bool:
        return ip in self.bans

    def ban_ip(self, ip: str, duration_sec: int = 60, reason: str = "4 ardışık bot kararı") -> None:
        self.bans.add(ip)

    def unban_ip(self, ip: str) -> None:
        self.bans.discard(ip)

    def record_bot_strike(self, ip: str, duration_sec: int = 60, threshold: int = 4) -> bool:
        self.strikes[ip] = self.strikes.get(ip, 0) + 1
        if self.strikes[ip] >= threshold:
            self.ban_ip(ip)
            return True
        return False

    def get_bot_strike_count(self, ip: str, window_sec: int = 60) -> int:
        return self.strikes.get(ip, 0)

    def record_client_strike(self, client_key: str, duration_sec: int = 60, threshold: int = 3) -> bool:
        return False

    def get_client_strike_count(self, client_key: str, window_sec: int = 60) -> int:
        return 0

    def consume_trajectory_fp(self, fp: str, ttl_sec: int = 3600) -> bool:
        return True

    def clear_all(self) -> None:
        self.seen.clear()
        self.bans.clear()
        self.strikes.clear()

    def record_session_telemetry(self, session_id: str, telemetry: dict, max_history: int = 10, **kwargs: Any) -> None:
        pass

    def get_session_telemetries(self, session_id: str, window_sec: int = 300) -> list[dict]:
        return []

    def record_and_get_request_count(self, key: str, window_sec: int = 10) -> int:
        return 1


# --------------------------------------------------------------------------------------------
# 1 & 2: Locked SQLite -> 503, retry succeeds once unlocked; real replay -> 403 + strike
# --------------------------------------------------------------------------------------------


def test_locked_sqlite_returns_503_no_strike_and_retry_succeeds(tmp_path):
    db_path = str(tmp_path / "locked_test.db")
    backend = SQLiteStorageBackend(db_path=db_path)
    set_storage(backend)

    ip = "198.51.100.42"
    ua = "Mozilla/5.0 TestBrowser"
    tok = make_token(ip=ip, ua=ua)

    real_get_conn = backend._get_connection

    class _LockedConn:
        def __init__(self, conn):
            self._conn = conn

        def execute(self, *a, **k):
            raise sqlite3.OperationalError("database is locked")

        def commit(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def __getattr__(self, name):
            return getattr(self._conn, name)

    # 1. While locked, consuming nonce must yield UNAVAILABLE -> 503
    with patch.object(backend, "_get_connection", side_effect=lambda: _LockedConn(real_get_conn())):
        dec = evaluate_synapse_request_sync(
            client_ip=ip,
            user_agent=ua,
            token=tok,
        )
        assert dec.status_code == 503, f"Expected 503 on locked DB, got {dec.status_code}"
        assert dec.allowed is False
        assert "NONCE_STORE_UNAVAILABLE" in dec.reasons
        assert dec.headers.get("Retry-After") == "1"
        assert backend.get_bot_strike_count(ip) == 0, "No strike should be recorded for storage error"
        assert backend.is_ip_banned(ip) is False

    # 2. Now that the lock is released, retrying with the EXACT same token must SUCCEED!
    dec_retry = evaluate_synapse_request_sync(
        client_ip=ip,
        user_agent=ua,
        token=tok,
    )
    assert dec_retry.allowed is True, f"Retry should succeed once unlocked, got reasons: {dec_retry.reasons}"
    assert dec_retry.status_code == 200

    # 3. Sending the same token a THIRD time is a REAL double-spend -> must be rejected as REPLAY with strike
    dec_replay = evaluate_synapse_request_sync(
        client_ip=ip,
        user_agent=ua,
        token=tok,
    )
    assert dec_replay.allowed is False
    assert dec_replay.status_code == 403
    assert any("Replay" in r or "REPLAY" in r or "Yeniden Oynatma" in r for r in dec_replay.reasons)
    assert backend.get_bot_strike_count(ip) == 1, "Real replay must record a bot strike"


# --------------------------------------------------------------------------------------------
# 3: Redis outage where fallback also fails -> UNAVAILABLE (503)
# --------------------------------------------------------------------------------------------


def test_redis_outage_with_failing_fallback_returns_unavailable(tmp_path):
    broken_fb = SQLiteStorageBackend(db_path=str(tmp_path / "broken_fb.db"))
    redis_b = RedisStorageBackend(
        redis_url="redis://fake:6379/0",
        client=_BrokenRedis(),
        fallback=broken_fb,
    )
    set_storage(redis_b)

    ip = "198.51.100.88"
    ua = "Mozilla/5.0 RedisOutage"
    tok = make_token(ip=ip, ua=ua)

    # Monkeypatch broken_fb to raise sqlite3.OperationalError on connect
    with patch.object(broken_fb, "_get_connection", side_effect=sqlite3.OperationalError("database is locked")):
        res = redis_b.consume_nonce("test-nonce-123")
        assert res == NonceResult.UNAVAILABLE

        dec = evaluate_synapse_request_sync(
            client_ip=ip,
            user_agent=ua,
            token=tok,
        )
        assert dec.status_code == 503
        assert dec.allowed is False
        assert "NONCE_STORE_UNAVAILABLE" in dec.reasons
        assert dec.headers.get("Retry-After") == "1"


# --------------------------------------------------------------------------------------------
# 4: Legacy bool backend backward compatibility
# --------------------------------------------------------------------------------------------


def test_legacy_bool_backend_compatibility():
    legacy = _LegacyBoolBackend()
    set_storage(legacy)

    ip = "198.51.100.99"
    ua = "Mozilla/5.0 LegacyTest"
    tok = make_token(ip=ip, ua=ua)

    # Fresh token -> legacy returns True -> accepted as FRESH (200)
    dec1 = evaluate_synapse_request_sync(
        client_ip=ip,
        user_agent=ua,
        token=tok,
    )
    assert dec1.allowed is True
    assert dec1.status_code == 200

    # Replayed token -> legacy returns False -> rejected as REPLAY (403 + strike)
    dec2 = evaluate_synapse_request_sync(
        client_ip=ip,
        user_agent=ua,
        token=tok,
    )
    assert dec2.allowed is False
    assert dec2.status_code == 403
    assert legacy.get_bot_strike_count(ip) == 1


# --------------------------------------------------------------------------------------------
# 5: All 6 adapters return 503 + Retry-After
# --------------------------------------------------------------------------------------------


def test_all_6_adapters_return_503_and_retry_after():
    """Every adapter must propagate status_code 503 and Retry-After header on storage unavailable."""
    unavailable_decision = SynapseDecision(
        allowed=False,
        status_code=503,
        error_message="[Synapse Shield] Nonce storage temporarily unavailable.",
        classification="Unknown",
        bot_score=0.0,
        reasons=["NONCE_STORE_UNAVAILABLE"],
        action="error",
        headers={"Retry-After": "1", "X-Synapse-Decision": "error"},
    )

    # 1. Flask (/deco and /mw/login)
    pytest.importorskip("flask")
    from flask import Flask, jsonify
    from synapse_shield.flask import SynapseFlaskMiddleware, shield_protect_flask

    fapp = Flask("flask_a5_test")

    @fapp.route("/deco", methods=["POST"])
    @shield_protect_flask()
    def f_deco():
        return jsonify({"ok": True})

    @fapp.route("/mw/login", methods=["POST"])
    def f_mw():
        return jsonify({"ok": True})

    SynapseFlaskMiddleware(fapp, protected_paths=["/mw"])
    fclient = fapp.test_client()

    with patch("synapse_shield.flask.evaluate_synapse_request_sync", return_value=unavailable_decision):
        for path in ["/deco", "/mw/login"]:
            r = fclient.post(path, json={"token": "dummy"})
            assert r.status_code == 503, f"Flask {path} failed: {r.status_code}"
            assert r.headers.get("Retry-After") == "1"

    # 2. FastAPI (/deco and /mw/login)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from synapse_shield.middleware import SynapseShieldMiddleware, shield_protect

    fapi_app = FastAPI()

    @fapi_app.post("/deco")
    @shield_protect()
    async def fapi_deco(request: Request):
        return {"ok": True}

    @fapi_app.post("/mw/login")
    async def fapi_mw():
        return {"ok": True}

    fapi_app.add_middleware(SynapseShieldMiddleware, protected_paths=["/mw"])
    fapi_client = TestClient(fapi_app)

    with patch("synapse_shield.middleware.evaluate_synapse_request", new=AsyncMock(return_value=unavailable_decision)):
        for path in ["/deco", "/mw/login"]:
            r = fapi_client.post(path, json={"token": "dummy"})
            assert r.status_code == 503, f"FastAPI {path} failed: {r.status_code}"
            assert r.headers.get("Retry-After") == "1"

    # 3. Sanic (/deco and /mw/login)
    pytest.importorskip("sanic")
    pytest.importorskip("sanic_testing")
    from sanic import Sanic, json as sanic_json
    from sanic_testing.testing import SanicASGITestClient
    from synapse_shield.sanic import SynapseSanicMiddleware, shield_protect_sanic

    sapp = Sanic("sanic_a5_test")

    @sapp.post("/deco")
    @shield_protect_sanic()
    async def s_deco(req):
        return sanic_json({"ok": True})

    @sapp.post("/mw/login")
    async def s_mw(req):
        return sanic_json({"ok": True})

    sapp.register_middleware(SynapseSanicMiddleware(protected_paths=["/mw"]), "request")
    sclient = SanicASGITestClient(sapp)

    def _sanic_post(path, **kw):
        async def go():
            _, resp = await sclient.post(path, **kw)
            return resp
        return asyncio.run(go())

    with patch("synapse_shield.sanic.evaluate_synapse_request", new=AsyncMock(return_value=unavailable_decision)):
        for path in ["/deco", "/mw/login"]:
            response = _sanic_post(path, json={"token": "dummy"})
            assert response.status == 503, f"Sanic {path} failed: {response.status}"
            assert response.headers.get("Retry-After") == "1"

    # 4. Litestar (/mw/login)
    pytest.importorskip("litestar")
    from litestar import Litestar, post as lite_post
    from litestar.middleware import DefineMiddleware
    from litestar.testing import TestClient as LitestarClient
    from synapse_shield.litestar import LitestarSynapseMiddleware

    @lite_post("/mw/login")
    async def lite_mw() -> dict:
        return {"ok": True}

    lapp = Litestar(
        route_handlers=[lite_mw],
        middleware=[DefineMiddleware(LitestarSynapseMiddleware, protected_paths=["/mw"])],
    )
    with LitestarClient(lapp) as lclient:
        with patch("synapse_shield.asgi.evaluate_synapse_request", new=AsyncMock(return_value=unavailable_decision)):
            r = lclient.post("/mw/login", json={"token": "dummy"})
            assert r.status_code == 503, f"Litestar mw failed: {r.status_code}"
            assert r.headers.get("Retry-After") == "1"

    # 5. Raw ASGI
    from synapse_shield.asgi import SynapseShieldASGIMiddleware

    raw_app = FastAPI()

    @raw_app.post("/test")
    async def raw_ep():
        return {"ok": True}

    raw_c = TestClient(SynapseShieldASGIMiddleware(raw_app, protected_paths=["/test"]))
    with patch("synapse_shield.asgi.evaluate_synapse_request", new=AsyncMock(return_value=unavailable_decision)):
        r = raw_c.post("/test", json={"token": "dummy"})
        assert r.status_code == 503, f"ASGI failed: {r.status_code}"
        assert r.headers.get("Retry-After") == "1"

    # 6. Django
    pytest.importorskip("django")
    from unittest.mock import MagicMock
    from django.conf import settings
    if not settings.configured:
        settings.configure(SYNAPSE_SHIELD_PROTECTED_PATHS=["/api/protected", "/test"], SYNAPSE_SHIELD_MAX_RISK=50.0)
    from synapse_shield.django import SynapseShieldMiddleware as DjangoMiddleware

    dmw = DjangoMiddleware(get_response=lambda req: "OK")
    dmw.protected_paths = ["/test"]
    req = MagicMock(
        path="/test",
        method="POST",
        body=json.dumps({"token": "dummy"}).encode(),
        META={"REMOTE_ADDR": "127.0.0.1", "CONTENT_TYPE": "application/json"},
    )
    with patch("synapse_shield.django.evaluate_synapse_request_sync", return_value=unavailable_decision):
        resp = dmw.process_request(req)
        assert resp.status_code == 503, f"Django failed: {resp.status_code}"
        assert resp["Retry-After"] == "1"


# --------------------------------------------------------------------------------------------
# 6: /api/score returns 503 with decision="error" on UNAVAILABLE and records no strike
# --------------------------------------------------------------------------------------------


def test_api_score_returns_503_on_nonce_store_unavailable(tmp_path):
    from fastapi.testclient import TestClient
    from synapse_shield.main import app

    db_path = str(tmp_path / "api_score_test.db")
    backend = SQLiteStorageBackend(db_path=db_path)
    set_storage(backend)

    client = TestClient(app)
    ip = "testclient"
    ua = "Mozilla/5.0 ScoreTest"
    tok = make_token(ip=ip, ua=ua)

    # Monkeypatch backend.consume_nonce to return NonceResult.UNAVAILABLE
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        resp = client.post(
            "/api/score",
            json={"token": tok},
            headers={"User-Agent": ua},
        )
        assert resp.status_code == 503
        data = resp.json()
        assert data["decision"] == "error"
        assert data["code"] == "NONCE_STORE_UNAVAILABLE"
        assert resp.headers.get("Retry-After") == "1"
        assert backend.get_bot_strike_count(ip) == 0, "No strike should be recorded on 503"


# --------------------------------------------------------------------------------------------
# 7: Bounded dict, pruning, retry lifecycle, normalize_nonce_result
# --------------------------------------------------------------------------------------------


def test_unavailable_nonces_dict_stays_capped_under_many_failures(tmp_path):
    """Verifies that _unavailable_nonces is strictly capped and drops oldest expiry entries."""
    from synapse_shield import storage

    db_path = str(tmp_path / "capped_test.db")
    backend = SQLiteStorageBackend(db_path=db_path)

    # Patch MAX_UNAVAILABLE_NONCES to 50 for fast, deterministic testing
    with patch.object(storage, "MAX_UNAVAILABLE_NONCES", 50):
        with patch.object(backend, "_get_connection", side_effect=sqlite3.OperationalError("database is locked")):
            for i in range(120):
                res = backend.consume_nonce(f"nonce_{i:03d}", ttl_sec=100 + i)
                assert res == NonceResult.UNAVAILABLE

        # Dict length must be capped at 50
        assert len(backend._unavailable_nonces) == 50
        # Oldest expiry items (nonce_000..nonce_069) must have been evicted first
        assert "nonce_000" not in backend._unavailable_nonces
        assert "nonce_069" not in backend._unavailable_nonces
        # Newest items (nonce_070..nonce_119) must be retained
        assert "nonce_070" in backend._unavailable_nonces
        assert "nonce_119" in backend._unavailable_nonces


def test_unavailable_nonces_expired_entries_pruned(tmp_path):
    """Verifies that expired entries in _unavailable_nonces are pruned opportunistically."""
    import time

    db_path = str(tmp_path / "pruned_test.db")
    backend = SQLiteStorageBackend(db_path=db_path)
    now = time.time()

    with backend._lock:
        backend._unavailable_nonces["expired_1"] = now - 100.0
        backend._unavailable_nonces["expired_2"] = now - 10.0
        backend._unavailable_nonces["active_1"] = now + 120.0

    backend._cleanup_expired_nonces()

    with backend._lock:
        assert "expired_1" not in backend._unavailable_nonces
        assert "expired_2" not in backend._unavailable_nonces
        assert "active_1" in backend._unavailable_nonces


def test_retry_after_outage_succeeds_once_and_second_use_is_replay(tmp_path):
    """Verifies that a nonce retried after outage succeeds once, and subsequent use is REPLAY."""
    db_path = str(tmp_path / "retry_lifecycle.db")
    backend = SQLiteStorageBackend(db_path=db_path)
    nonce = "outage_retry_nonce_lifecycle"

    # Step 1: Outage fails with UNAVAILABLE
    with patch.object(backend, "_get_connection", side_effect=sqlite3.OperationalError("database is locked")):
        res1 = backend.consume_nonce(nonce, ttl_sec=120)
        assert res1 == NonceResult.UNAVAILABLE

    # Step 2: Outage resolved, user retries -> MUST succeed (FRESH)
    res2 = backend.consume_nonce(nonce, ttl_sec=120)
    assert res2 == NonceResult.FRESH

    # Step 3: Double-spend / second use of same nonce -> MUST fail as REPLAY
    res3 = backend.consume_nonce(nonce, ttl_sec=120)
    assert res3 == NonceResult.REPLAY


def test_normalize_nonce_result_warning_and_fail_safe(caplog):
    """Verifies normalize_nonce_result logs warning once for invalid types and maps to UNAVAILABLE."""
    import logging
    from synapse_shield.storage import normalize_nonce_result, NonceResult

    assert normalize_nonce_result(True) == NonceResult.FRESH
    assert normalize_nonce_result(False) == NonceResult.REPLAY
    assert normalize_nonce_result(NonceResult.FRESH) == NonceResult.FRESH
    assert normalize_nonce_result(NonceResult.REPLAY) == NonceResult.REPLAY
    assert normalize_nonce_result(NonceResult.UNAVAILABLE) == NonceResult.UNAVAILABLE

    with caplog.at_level(logging.WARNING, logger="synapse_shield.storage"):
        # Unknown/invalid types must safely map to UNAVAILABLE (never FRESH)
        assert normalize_nonce_result(None) == NonceResult.UNAVAILABLE
        assert normalize_nonce_result(1) == NonceResult.UNAVAILABLE
        assert normalize_nonce_result("unknown_string") == NonceResult.UNAVAILABLE
        assert normalize_nonce_result({"foo": "bar"}) == NonceResult.UNAVAILABLE

