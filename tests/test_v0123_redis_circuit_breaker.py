"""
v0.12.3: RedisStorageBackend circuit breaker tests.

Verifies that repeated Redis failures open the circuit breaker so subsequent operations
bypass the hanging Redis client and hit the SQLite fallback directly, then probe Redis
again once cooldown expires and close the circuit on recovery.
"""

from __future__ import annotations

import pytest

from synapse_shield.storage import NonceResult, RedisStorageBackend, SQLiteStorageBackend


class _CountingRedis:
    """Stub Redis client that counts calls and can toggle outage on/off."""

    def __init__(self, fail: bool = True) -> None:
        self.fail = fail
        self.calls = 0
        self.store: dict[str, str] = {}

    def set(self, key: str, value: str, ex: int | None = None, nx: bool = False):
        self.calls += 1
        if self.fail:
            raise ConnectionError("Redis timeout")
        if nx and key in self.store:
            return False
        self.store[key] = value
        return True

    def exists(self, key: str) -> int:
        self.calls += 1
        if self.fail:
            raise ConnectionError("Redis timeout")
        return 1 if key in self.store else 0

    def delete(self, *keys: str) -> int:
        self.calls += 1
        if self.fail:
            raise ConnectionError("Redis timeout")
        removed = 0
        for k in keys:
            if self.store.pop(k, None) is not None:
                removed += 1
        return removed


def test_circuit_breaker_opens_after_threshold_and_skips_redis(tmp_path) -> None:
    fake_now = [100.0]
    fallback = SQLiteStorageBackend(db_path=str(tmp_path / "cb_open.db"))
    client = _CountingRedis(fail=True)
    backend = RedisStorageBackend(
        "redis://down",
        client=client,
        fallback=fallback,
        circuit_breaker_threshold=2,
        circuit_breaker_cooldown_sec=10.0,
    )
    backend._monotonic = lambda: fake_now[0]
    try:
        # First two failures hit Redis and open the circuit.
        assert backend.consume_nonce("n1") == NonceResult.FRESH
        assert backend.consume_nonce("n2") == NonceResult.FRESH
        assert client.calls == 2

        # Circuit is now open: subsequent calls must NOT touch Redis at all.
        assert backend.consume_nonce("n1") == NonceResult.REPLAY
        assert backend.is_ip_banned("1.2.3.4") is False
        backend.ban_ip("1.2.3.4", duration_sec=60)
        assert backend.is_ip_banned("1.2.3.4") is True
        assert client.calls == 2, "Open circuit must bypass Redis client completely"
    finally:
        fallback.close()


def test_circuit_breaker_recovers_after_cooldown(tmp_path) -> None:
    fake_now = [100.0]
    fallback = SQLiteStorageBackend(db_path=str(tmp_path / "cb_recover.db"))
    client = _CountingRedis(fail=True)
    backend = RedisStorageBackend(
        "redis://down",
        client=client,
        fallback=fallback,
        circuit_breaker_threshold=2,
        circuit_breaker_cooldown_sec=5.0,
    )
    backend._monotonic = lambda: fake_now[0]
    try:
        assert backend.consume_nonce("a") == NonceResult.FRESH
        assert backend.consume_nonce("b") == NonceResult.FRESH
        assert client.calls == 2

        # Still within cooldown: bypassed
        fake_now[0] = 104.9
        assert backend.consume_nonce("c") == NonceResult.FRESH
        assert client.calls == 2

        # Redis recovers and cooldown expires -> half-open probe succeeds, circuit closes
        client.fail = False
        fake_now[0] = 105.1
        assert backend.consume_nonce("d") == NonceResult.FRESH
        assert client.calls == 3
        assert backend.consume_nonce("d") == NonceResult.REPLAY
        assert client.calls == 4
    finally:
        fallback.close()


def test_circuit_breaker_open_still_returns_unavailable_when_fallback_fails(tmp_path) -> None:
    class _BrokenFallback(SQLiteStorageBackend):
        def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> NonceResult:
            raise RuntimeError("sqlite locked")

    fake_now = [100.0]
    fallback = _BrokenFallback(db_path=str(tmp_path / "cb_unavail.db"))
    client = _CountingRedis(fail=True)
    backend = RedisStorageBackend(
        "redis://down",
        client=client,
        fallback=fallback,
        circuit_breaker_threshold=1,
        circuit_breaker_cooldown_sec=10.0,
    )
    backend._monotonic = lambda: fake_now[0]
    try:
        assert backend.consume_nonce("x1") == NonceResult.UNAVAILABLE
        assert client.calls == 1
        # Open circuit + broken fallback still returns UNAVAILABLE without hitting Redis
        assert backend.consume_nonce("x2") == NonceResult.UNAVAILABLE
        assert client.calls == 1
    finally:
        fallback.close()


def test_circuit_breaker_env_configuration(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("SYNAPSE_REDIS_CB_THRESHOLD", "4")
    monkeypatch.setenv("SYNAPSE_REDIS_CB_COOLDOWN_SEC", "12.5")
    fallback = SQLiteStorageBackend(db_path=str(tmp_path / "cb_env.db"))
    try:
        backend = RedisStorageBackend("redis://down", client=_CountingRedis(fail=True), fallback=fallback)
        assert backend._cb_threshold == 4
        assert backend._cb_cooldown_sec == pytest.approx(12.5)
    finally:
        fallback.close()
