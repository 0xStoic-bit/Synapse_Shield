"""
v0.12.4 Hardening Tests:
1. RFC 7239 Forwarded strict unclosed-quote rejection & stop-on-unknown/obfuscated hop.
2. RedisStorageBackend single-flight half-open circuit breaker probe (anti-stampede).
3. LitestarSynapseMiddleware emits no AbstractMiddleware deprecation warning.
"""

from __future__ import annotations

import threading
import warnings

import pytest

from synapse_shield.core import parse_forwarded_header, resolve_client_ip
from synapse_shield.storage import NonceResult, RedisStorageBackend, SQLiteStorageBackend


# ---------------------------------------------------------------------------
# 1. Forwarded unclosed quotes & stop-on-unknown/obfuscated hop
# ---------------------------------------------------------------------------


def test_forwarded_unclosed_quote_rejects_whole_header(monkeypatch) -> None:
    """An unclosed quote in Forwarded must reject the header instead of swallowing proxy hops."""
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    # Client injects unclosed quote; trusted proxy appends real client IP to the right.
    header = 'by="unclosed, for=198.51.100.5'
    assert parse_forwarded_header(header) == []
    assert resolve_client_ip("127.0.0.1", {"forwarded": header}, trusted_proxies={"127.0.0.1"}) == "127.0.0.1"

    # Trailing unclosed quote after a valid hop also rejects the malformed header.
    header2 = 'for=198.51.100.5;by="unclosed;for=203.0.113.99'
    assert parse_forwarded_header(header2) == []
    assert resolve_client_ip("127.0.0.1", {"forwarded": header2}, trusted_proxies={"127.0.0.1"}) == "127.0.0.1"


def test_forwarded_dangling_escape_rejects_whole_header() -> None:
    assert parse_forwarded_header('for=198.51.100.5;by="trailing\\') == []


@pytest.mark.parametrize(
    "header",
    [
        "for=203.0.113.99, for=unknown, for=10.0.0.1",
        "for=203.0.113.99, for=_obf123, for=10.0.0.1",
        "for=203.0.113.99, for=UNKNOWN",
        "for=203.0.113.99, for=_hidden",
    ],
)
def test_forwarded_stops_walk_at_unknown_or_obfuscated_hop(monkeypatch, header: str) -> None:
    """Walking right-to-left must stop at unknown/_obfuscated and never trust client-prepended IPs to its left."""
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    trusted = {"127.0.0.1", "10.0.0.1"}
    ip = resolve_client_ip("127.0.0.1", {"forwarded": header}, trusted_proxies=trusted)
    assert ip == "127.0.0.1", f"Must not walk past unknown/obfuscated hop into client-supplied IP: got {ip}"


# ---------------------------------------------------------------------------
# 2. Redis single-flight half-open probe
# ---------------------------------------------------------------------------


def test_redis_circuit_breaker_half_open_probe_is_single_flight(tmp_path) -> None:
    """When cooldown expires under concurrency, only one thread probes Redis; others stay on SQLite."""
    probe_entered = threading.Event()
    release_probe = threading.Event()

    class _SlowProbeRedis:
        def __init__(self) -> None:
            self.fail = True
            self.calls = 0
            self._lock = threading.Lock()
            self.block_next = False

        def set(self, key: str, value: str, ex: int | None = None, nx: bool = False):
            with self._lock:
                self.calls += 1
                should_block = self.block_next
                if should_block:
                    self.block_next = False
            if should_block:
                probe_entered.set()
                release_probe.wait(timeout=5.0)
            if self.fail:
                raise ConnectionError("Redis timeout")
            return True

    fake_now = [100.0]
    fallback = SQLiteStorageBackend(db_path=str(tmp_path / "sf_probe.db"))
    client = _SlowProbeRedis()
    backend = RedisStorageBackend(
        "redis://down",
        client=client,
        fallback=fallback,
        circuit_breaker_threshold=1,
        circuit_breaker_cooldown_sec=5.0,
    )
    backend._monotonic = lambda: fake_now[0]
    try:
        # 1. Trip the breaker.
        assert backend.consume_nonce("trip") == NonceResult.FRESH
        assert client.calls == 1

        # 2. Cooldown expires -> next call becomes the single half-open probe.
        fake_now[0] = 106.0
        client.fail = False
        client.block_next = True

        results: list[NonceResult] = []
        t_probe = threading.Thread(target=lambda: results.append(backend.consume_nonce("probe-nonce")))
        t_probe.start()
        assert probe_entered.wait(timeout=2.0), "First thread should enter half-open probe"

        # 3. Concurrent callers while probe is in flight must bypass Redis (go to SQLite) without blocking.
        assert backend.consume_nonce("concurrent-1") == NonceResult.FRESH
        assert backend.consume_nonce("concurrent-2") == NonceResult.FRESH
        assert client.calls == 2, "Concurrent requests during half-open probe must not stampede Redis"

        # 4. Release probe -> succeeds -> circuit closes and subsequent calls use Redis again.
        release_probe.set()
        t_probe.join(timeout=2.0)
        assert results == [NonceResult.FRESH]

        assert backend.consume_nonce("after-recovery") == NonceResult.FRESH
        assert client.calls == 3
    finally:
        release_probe.set()
        fallback.close()


# ---------------------------------------------------------------------------
# 3. Litestar middleware without AbstractMiddleware deprecation warning
# ---------------------------------------------------------------------------


def test_litestar_middleware_emits_no_abstract_middleware_deprecation() -> None:
    pytest.importorskip("litestar")
    from litestar import Litestar, post
    from litestar.middleware import DefineMiddleware
    from litestar.middleware.base import AbstractMiddleware
    from litestar.testing import TestClient
    from synapse_shield.litestar import LitestarSynapseMiddleware

    assert not issubclass(LitestarSynapseMiddleware, AbstractMiddleware)

    @post("/mw/ping", status_code=200)
    async def ping() -> dict:
        return {"ok": True}

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        app = Litestar(
            route_handlers=[ping],
            middleware=[DefineMiddleware(LitestarSynapseMiddleware, protected_paths=["/mw"])],
        )
        with TestClient(app) as client:
            r = client.post("/mw/ping", json={})
            assert r.status_code == 403

    abstract_warnings = [w for w in caught if "AbstractMiddleware" in str(w.message)]
    assert abstract_warnings == [], f"Unexpected AbstractMiddleware deprecation warning: {abstract_warnings}"
