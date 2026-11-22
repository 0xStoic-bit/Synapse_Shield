"""
v0.12.0: Nonce cache memory bounds & digest protection (v0.12.0).

Verifies:
1. SipHash-1-3 128-bit digest hashing (constant memory regardless of nonce length).
2. Hard cap on nonce bucket (DEFAULT_MAX_BUCKET_NONCES) and fail-safe fallback (returns True to fall through to disk).
3. Hard cap on IP bans (DEFAULT_MAX_IP_BANS), expired ban eviction on cap, and capacity_dropped_bans counter.
4. Retention of full backwards compatibility of get_state_engine_stats_rs keys and values.
5. End-to-end replay protection through SQLite even when L1 capacity is exhausted.
"""

import time
import pytest
from synapse_shield.storage import SQLiteStorageBackend, NonceResult

try:
    from synapse_shield import synapse_core_rs
    HAS_RUST_CORE = True
except ImportError:
    HAS_RUST_CORE = False

pytestmark = pytest.mark.skipif(not HAS_RUST_CORE, reason="Rust core not available")


@pytest.fixture(autouse=True)
def restore_default_limits():
    """Ensure tests restore default engine limits and clear state after execution."""
    yield
    if HAS_RUST_CORE:
        synapse_core_rs._set_state_engine_limits_for_tests_rs(1_000_000, 100_000)
        synapse_core_rs.clear_state_engine_rs()


def test_stats_keys_present():
    """get_state_engine_stats_rs must return all 5 required metrics without breaking existing 3 keys."""
    synapse_core_rs.clear_state_engine_rs()
    stats = synapse_core_rs.get_state_engine_stats_rs()
    
    assert "current_bucket_nonces" in stats
    assert "previous_bucket_nonces" in stats
    assert "active_ip_bans" in stats
    assert "capacity_dropped_nonces" in stats
    assert "capacity_dropped_bans" in stats

    assert stats["current_bucket_nonces"] == 0
    assert stats["previous_bucket_nonces"] == 0
    assert stats["active_ip_bans"] == 0
    assert stats["capacity_dropped_nonces"] == 0
    assert stats["capacity_dropped_bans"] == 0


def test_nonce_constant_memory_long_string():
    """Extreme length nonces (e.g. 50,000 chars) are digested into 128-bit values and handled correctly."""
    synapse_core_rs.clear_state_engine_rs()
    giant_nonce = "A" * 50_000

    # First consumption: fresh
    assert synapse_core_rs.consume_nonce_rs(giant_nonce) is True

    # Replay: detected immediately
    assert synapse_core_rs.consume_nonce_rs(giant_nonce) is False

    stats = synapse_core_rs.get_state_engine_stats_rs()
    assert stats["current_bucket_nonces"] == 1


def test_nonce_bucket_capacity_cap_and_drop_counter():
    """When current bucket reaches capacity, excess nonces are not inserted and counter increments."""
    synapse_core_rs.clear_state_engine_rs()
    synapse_core_rs._set_state_engine_limits_for_tests_rs(5, 10)

    # Insert 5 nonces up to capacity
    for i in range(5):
        nonce = f"nonce_{i}"
        assert synapse_core_rs.consume_nonce_rs(nonce) is True
        # Replay check for inserted nonces
        assert synapse_core_rs.consume_nonce_rs(nonce) is False

    stats = synapse_core_rs.get_state_engine_stats_rs()
    assert stats["current_bucket_nonces"] == 5
    assert stats["capacity_dropped_nonces"] == 0

    # 6th nonce exceeds capacity: should return True (fresh fail-safe) without inserting
    assert synapse_core_rs.consume_nonce_rs("nonce_overflow_1") is True
    stats1 = synapse_core_rs.get_state_engine_stats_rs()
    assert stats1["current_bucket_nonces"] == 5
    assert stats1["capacity_dropped_nonces"] == 1

    # 7th nonce also exceeds capacity
    assert synapse_core_rs.consume_nonce_rs("nonce_overflow_2") is True
    stats2 = synapse_core_rs.get_state_engine_stats_rs()
    assert stats2["current_bucket_nonces"] == 5
    assert stats2["capacity_dropped_nonces"] == 2


def test_sqlite_fallback_security_when_l1_drops(tmp_path):
    """End-to-end verification: when L1 drops a nonce due to capacity, SQLite still rejects replays."""
    synapse_core_rs.clear_state_engine_rs()
    # Limit L1 to only 2 nonces
    synapse_core_rs._set_state_engine_limits_for_tests_rs(2, 10)

    db_path = str(tmp_path / "test_shield.db")
    storage = SQLiteStorageBackend(db_path=db_path)

    # Fill L1 capacity
    res1 = storage.consume_nonce("n1", ttl_sec=60)
    assert res1 == NonceResult.FRESH

    res2 = storage.consume_nonce("n2", ttl_sec=60)
    assert res2 == NonceResult.FRESH

    stats = synapse_core_rs.get_state_engine_stats_rs()
    assert stats["current_bucket_nonces"] == 2
    assert stats["capacity_dropped_nonces"] == 0

    # n3 overflows L1: L1 consume_nonce_rs returns True (fresh) & increments dropped counter,
    # but SQLite inserts n3 and returns FRESH.
    res3 = storage.consume_nonce("n3", ttl_sec=60)
    assert res3 == NonceResult.FRESH
    stats_overflow = synapse_core_rs.get_state_engine_stats_rs()
    assert stats_overflow["capacity_dropped_nonces"] == 1

    # Replay of n3: L1 returns True (fresh) because n3 is not in L1, but SQLite raises
    # IntegrityError and returns REPLAY! Zero security degradation.
    res3_replay = storage.consume_nonce("n3", ttl_sec=60)
    assert res3_replay == NonceResult.REPLAY


def test_ip_bans_capacity_and_eviction():
    """IP ban cache evicts expired bans when capacity is reached; drops new bans if still full."""
    synapse_core_rs.clear_state_engine_rs()
    synapse_core_rs._set_state_engine_limits_for_tests_rs(10, 2)

    # Add 2 bans: IP1 with 1s ttl (expires soon), IP2 with 100s ttl
    synapse_core_rs.ban_ip_rs("192.168.1.1", 1)
    synapse_core_rs.ban_ip_rs("192.168.1.2", 100)

    stats = synapse_core_rs.get_state_engine_stats_rs()
    assert stats["active_ip_bans"] == 2
    assert stats["capacity_dropped_bans"] == 0

    # Wait for IP1 to expire
    time.sleep(1.1)

    # Ban IP3: capacity reached (2 items), but eviction cleans up expired IP1 and accepts IP3
    synapse_core_rs.ban_ip_rs("192.168.1.3", 100)
    stats2 = synapse_core_rs.get_state_engine_stats_rs()
    assert stats2["active_ip_bans"] == 2
    assert stats2["capacity_dropped_bans"] == 0
    assert synapse_core_rs.is_ip_banned_rs("192.168.1.1") is False
    assert synapse_core_rs.is_ip_banned_rs("192.168.1.2") is True
    assert synapse_core_rs.is_ip_banned_rs("192.168.1.3") is True

    # Now both IP2 and IP3 are active (ttl=100s). Try banning IP4: cannot evict, must drop
    synapse_core_rs.ban_ip_rs("192.168.1.4", 100)
    stats3 = synapse_core_rs.get_state_engine_stats_rs()
    assert stats3["capacity_dropped_bans"] == 1
    # IP4 is not in L1
    assert synapse_core_rs.is_ip_banned_rs("192.168.1.4") is False
