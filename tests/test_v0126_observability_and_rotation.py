"""v0.12.6 tests: outcome & stage latency metrics, Redis circuit breaker metrics,
zero-downtime SYNAPSE_SECRET_KEY_PREVIOUS rotation, Dockerfile hardening, and JS SDK hygiene.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from synapse_shield import core, doctor, main, metrics, tokens
from synapse_shield.fingerprint import trajectory_fingerprint
from synapse_shield.storage import (
    NonceResult,
    RedisStorageBackend,
    SQLiteStorageBackend,
    get_storage,
    set_storage,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _restore_storage():
    orig = get_storage()
    try:
        yield
    finally:
        set_storage(orig)


def _human_telemetry(shift_ms: int = 0) -> dict:
    t0 = int(time.time() * 1000) - 5000 + shift_ms
    moves = [
        {
            "x": 100.0 + i * 5.3 + ((i * 3) % 7),
            "y": 140.0 + i * 2.7 + ((i * 5) % 6),
            "t": t0 + i * 21.0 + (i % 4),
        }
        for i in range(32)
    ]
    return {
        "mouse_movements": moves,
        "clicks": [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 35.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {"webdriver": False, "plugins_length": 3, "screen_width": 1920, "screen_height": 1080},
    }


def _mint_signed_challenge(
    secret_key: bytes,
    ip: str | None = None,
    ua: str | None = None,
    ts_ms: int | None = None,
) -> str:
    nonce = secrets.token_hex(16)
    ts = ts_ms if ts_ms is not None else int(time.time() * 1000) - 3000
    if ip or ua:
        bind_hash = tokens.compute_client_binding_hash(ip, ua, secret_key=secret_key)
        sig = hmac.HMAC(secret_key, f"{nonce}:{ts}:{bind_hash}".encode("utf-8"), digestmod=hashlib.sha256).hexdigest()
        return f"{nonce}.{ts}.{bind_hash}.{sig}"
    sig = hmac.HMAC(secret_key, f"{nonce}:{ts}".encode("utf-8"), digestmod=hashlib.sha256).hexdigest()
    return f"{nonce}.{ts}.{sig}"


def _wrap_token(challenge: str, telemetry: dict | None = None) -> str:
    env = {
        "challenge": challenge,
        "telemetry": telemetry if telemetry is not None else _human_telemetry(),
        "created_at": int(time.time() * 1000),
    }
    return base64.b64encode(json.dumps(env).encode("utf-8")).decode("ascii")


def _hist_count(histogram, metric_name: str, **labels: str) -> float:
    total = 0.0
    for fam in histogram.collect():
        for sample in fam.samples:
            if sample.name == f"{metric_name}_count" and all(
                sample.labels.get(k) == v for k, v in labels.items()
            ):
                total += float(sample.value)
    return total


def _counter_value(counter, **labels: str) -> float:
    return float(counter.labels(**labels)._value.get())


# ---------------------------------------------------------------------------
# P0: outcome label & per-stage latency histograms
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_request_duration_outcome_labels_core(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "outcome_core.db"))
    set_storage(backend)
    ua = "pytest-v0126-outcome/1.0"

    # allow
    ip = "198.51.100.101"
    tok = _wrap_token(_mint_signed_challenge(tokens.SECRET_KEY, ip=ip, ua=ua))
    a0 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="allow")
    st_tv0 = _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="token_verify")
    st_ab0 = _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="analyze_behavior")
    st_fp0 = _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="fingerprint")
    st_sw0 = _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="storage_writes")

    dec = core.evaluate_synapse_request_sync(client_ip=ip, user_agent=ua, token=tok)
    assert dec.action == "allow"
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="allow") == a0 + 1.0
    assert _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="token_verify") == st_tv0 + 1.0
    assert _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="analyze_behavior") == st_ab0 + 1.0
    assert _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="fingerprint") == st_fp0 + 1.0
    assert _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="storage_writes") == st_sw0 + 1.0

    # challenge
    ip_c = "198.51.100.102"
    tok_c = _wrap_token(_mint_signed_challenge(tokens.SECRET_KEY, ip=ip_c, ua=ua))
    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    c0 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="challenge")
    dec_c = core.evaluate_synapse_request_sync(client_ip=ip_c, user_agent=ua, token=tok_c, enable_pow=True)
    assert dec_c.action == "challenge"
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="challenge") == c0 + 1.0

    # block (missing token)
    b0 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="block")
    dec_b = core.evaluate_synapse_request_sync(client_ip="198.51.100.103", user_agent=ua, token=None)
    assert dec_b.action == "block"
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="block") == b0 + 1.0

    # block (token error records storage_writes for IP strike)
    bad_tok = _wrap_token("badnonce.123.deadbeef")
    sw_tok0 = _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="storage_writes")
    dec_bad = core.evaluate_synapse_request_sync(client_ip="198.51.100.104", user_agent=ua, token=bad_tok)
    assert dec_bad.action == "block"
    assert _hist_count(metrics.synapse_stage_duration_seconds, "synapse_stage_duration_seconds", stage="storage_writes") == sw_tok0 + 1.0

    # error (503 nonce unavailable)
    ip_e = "198.51.100.105"
    tok_e = _wrap_token(_mint_signed_challenge(tokens.SECRET_KEY, ip=ip_e, ua=ua))
    e0 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error")
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        dec_e = core.evaluate_synapse_request_sync(client_ip=ip_e, user_agent=ua, token=tok_e)
    assert dec_e.action == "error" and dec_e.status_code == 503
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error") == e0 + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_request_duration_outcome_labels_api_score(tmp_path):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "outcome_api.db"))
    set_storage(backend)
    client = TestClient(main.app, client=("127.0.0.1", 50001))
    ua = "pytest-v0126-api/1.0"

    # 400 invalid JSON -> error
    e0 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error")
    r_json = client.post("/api/score", content="{not-json", headers={"Content-Type": "application/json", "User-Agent": ua})
    assert r_json.status_code == 400
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error") == e0 + 1.0

    # 413 oversized -> error
    e1 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error")
    r_big = client.post("/api/score", content="x" * 262_145, headers={"User-Agent": ua})
    assert r_big.status_code == 413
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error") == e1 + 1.0

    # 403 missing token -> block
    b0 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="block")
    r_miss = client.post("/api/score", json={}, headers={"x-forwarded-for": "198.51.100.111", "User-Agent": ua})
    assert r_miss.status_code == 403
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="block") == b0 + 1.0

    # 400 expired token -> error
    ip_exp = "198.51.100.112"
    old_ts = int(time.time() * 1000) - 90_000
    tok_exp = _wrap_token(_mint_signed_challenge(tokens.SECRET_KEY, ip=ip_exp, ua=ua, ts_ms=old_ts))
    e2 = _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error")
    r_exp = client.post("/api/score", json={"token": tok_exp}, headers={"x-forwarded-for": ip_exp, "User-Agent": ua})
    assert r_exp.status_code == 400 and r_exp.json()["decision"] == "error"
    assert _hist_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds", outcome="error") == e2 + 1.0

    # Verify bounded label sets (zero PII)
    for fam in metrics.synapse_request_duration_seconds.collect():
        for s in fam.samples:
            if "outcome" in s.labels:
                assert s.labels["outcome"] in metrics.REQUEST_OUTCOMES
    for fam in metrics.synapse_stage_duration_seconds.collect():
        for s in fam.samples:
            if "stage" in s.labels:
                assert s.labels["stage"] in metrics.REQUEST_STAGES


# ---------------------------------------------------------------------------
# P0: Redis circuit breaker metrics
# ---------------------------------------------------------------------------


class _StubRedis:
    def __init__(self, fail: bool = True) -> None:
        self.fail = fail
        self.store: dict[str, str] = {}

    def set(self, key: str, value: str, ex: int | None = None, nx: bool = False):
        if self.fail:
            raise ConnectionError("redis down")
        if nx and key in self.store:
            return False
        self.store[key] = value
        return True

    def exists(self, key: str) -> int:
        if self.fail:
            raise ConnectionError("redis down")
        return 1 if key in self.store else 0

    def delete(self, *keys: str) -> int:
        if self.fail:
            raise ConnectionError("redis down")
        n = 0
        for k in keys:
            if self.store.pop(k, None) is not None:
                n += 1
        return n


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_redis_circuit_breaker_gauge_and_fallback_counter(tmp_path):
    fake_now = [100.0]
    fallback = SQLiteStorageBackend(db_path=str(tmp_path / "cb_metrics.db"))
    client = _StubRedis(fail=False)
    backend = RedisStorageBackend(
        "redis://stub",
        client=client,
        fallback=fallback,
        circuit_breaker_threshold=2,
        circuit_breaker_cooldown_sec=5.0,
    )
    backend._monotonic = lambda: fake_now[0]
    try:
        assert metrics.synapse_redis_circuit_open._value.get() == 0.0

        # Healthy ban/unban mirror to SQLite must NOT count as fallback
        err_before = _counter_value(metrics.synapse_redis_fallback_total, op="ban_ip", reason="error")
        open_before = _counter_value(metrics.synapse_redis_fallback_total, op="ban_ip", reason="circuit_open")
        backend.ban_ip("198.51.100.200", duration_sec=60)
        backend.unban_ip("198.51.100.200")
        assert _counter_value(metrics.synapse_redis_fallback_total, op="ban_ip", reason="error") == err_before
        assert _counter_value(metrics.synapse_redis_fallback_total, op="ban_ip", reason="circuit_open") == open_before

        # Two Redis errors trip circuit open
        client.fail = True
        cn_err0 = _counter_value(metrics.synapse_redis_fallback_total, op="consume_nonce", reason="error")
        cn_open0 = _counter_value(metrics.synapse_redis_fallback_total, op="consume_nonce", reason="circuit_open")
        assert backend.consume_nonce("r1") == NonceResult.FRESH
        assert metrics.synapse_redis_circuit_open._value.get() == 0.0
        assert backend.consume_nonce("r2") == NonceResult.FRESH
        assert metrics.synapse_redis_circuit_open._value.get() == 1.0
        assert _counter_value(metrics.synapse_redis_fallback_total, op="consume_nonce", reason="error") == cn_err0 + 2.0

        # Open circuit bypasses Redis and increments reason="circuit_open"
        assert backend.consume_nonce("r3") == NonceResult.FRESH
        assert _counter_value(metrics.synapse_redis_fallback_total, op="consume_nonce", reason="circuit_open") == cn_open0 + 1.0

        # Recovery probe closes circuit and resets gauge to 0
        client.fail = False
        fake_now[0] = 106.0
        assert backend.consume_nonce("r4") == NonceResult.FRESH
        assert metrics.synapse_redis_circuit_open._value.get() == 0.0
    finally:
        fallback.close()


# ---------------------------------------------------------------------------
# P1: Zero-downtime SYNAPSE_SECRET_KEY_PREVIOUS rotation
# ---------------------------------------------------------------------------


def test_secret_key_previous_rotation_for_tokens_pow_and_replay(tmp_path, monkeypatch):
    old_key = secrets.token_bytes(32)
    wrong_key = secrets.token_bytes(32)
    ip = "203.0.113.50"
    ua = "pytest-rotation/1.0"
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "rot.db"))
    set_storage(backend)

    # Without SYNAPSE_SECRET_KEY_PREVIOUS, old-key token is rejected
    monkeypatch.delenv("SYNAPSE_SECRET_KEY_PREVIOUS", raising=False)
    old_bound_tok = _wrap_token(_mint_signed_challenge(old_key, ip=ip, ua=ua))
    ok, reason, _ = tokens.verify_and_consume_token(old_bound_tok, client_ip=ip, user_agent=ua)
    assert not ok and "Forged" in reason

    # Enable rotation with hex-encoded previous key
    monkeypatch.setenv("SYNAPSE_SECRET_KEY_PREVIOUS", old_key.hex())
    assert tokens.get_previous_secret_key() == old_key

    # 1. Bound token signed under old_key succeeds with matching client binding
    ok, _, _ = tokens.verify_and_consume_token(old_bound_tok, client_ip=ip, user_agent=ua)
    assert ok

    # 2. Unbound token signed under old_key succeeds (non-strict mode)
    old_unbound_tok = _wrap_token(_mint_signed_challenge(old_key))
    ok, _, _ = tokens.verify_and_consume_token(old_unbound_tok, client_ip=ip, user_agent=ua)
    assert ok

    # 3. Client-binding mismatch on old_key token is still rejected (Token Relay)
    old_relay_tok = _wrap_token(_mint_signed_challenge(old_key, ip=ip, ua=ua))
    ok, reason, _ = tokens.verify_and_consume_token(old_relay_tok, client_ip="198.51.100.7", user_agent=ua)
    assert not ok and "Token Relay" in reason

    # 4. Token signed under an unknown third key is rejected
    wrong_tok = _wrap_token(_mint_signed_challenge(wrong_key, ip=ip, ua=ua))
    ok, reason, _ = tokens.verify_and_consume_token(wrong_tok, client_ip=ip, user_agent=ua)
    assert not ok and "Forged" in reason

    # 5. PoW salt signed under old_key verifies during rotation; new salts sign with current SECRET_KEY
    ts = int(time.time() * 1000)
    salt_hex = secrets.token_hex(8)
    old_sig = hmac.HMAC(old_key, f"{salt_hex}:{ts}:4:{ip}".encode(), digestmod=hashlib.sha256).hexdigest()
    assert tokens.verify_pow_salt(f"{salt_hex}.{ts}.4.{old_sig}", client_ip=ip) is True
    new_salt = tokens.generate_pow_salt(client_ip=ip, difficulty=4)
    s_hex, s_ts, s_diff, s_sig = new_salt.split(".")
    expected_new_sig = hmac.HMAC(tokens.SECRET_KEY, f"{s_hex}:{s_ts}:{s_diff}:{ip}".encode(), digestmod=hashlib.sha256).hexdigest()
    assert hmac.compare_digest(s_sig, expected_new_sig)

    # 6. Trajectory replay across rotation: trace accepted under old_key before rotation is blocked after rotation
    trace = _human_telemetry()
    old_fp = trajectory_fingerprint(trace, secret_key=old_key)
    assert old_fp is not None
    assert backend.consume_trajectory_fp(old_fp, ttl_sec=3600) is True  # accepted pre-rotation
    assert core.is_trajectory_replay(backend, trace) is True  # replay caught post-rotation!

    # Fresh trace after rotation is allowed once, then blocked as replay
    fresh_trace = _human_telemetry()
    fresh_trace["mouse_movements"][5]["x"] += 17.0
    assert core.is_trajectory_replay(backend, fresh_trace) is False
    assert core.is_trajectory_replay(backend, fresh_trace) is True

    # 7. Doctor reports dual-key rotation without leaking secret bytes
    doc_res = doctor.check_cryptographic_engine()
    assert doc_res["passed"] is True
    assert "dual-key rotation active" in doc_res["message"]
    assert old_key.hex() not in doc_res["message"]


# ---------------------------------------------------------------------------
# P2: Dockerfile hardening & JS SDK hygiene contracts
# ---------------------------------------------------------------------------


def test_dockerfile_non_root_and_healthcheck():
    df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER synapse" in df
    assert "chown -R synapse:synapse /app" in df
    assert "HEALTHCHECK" in df
    assert "http://127.0.0.1:8000/health" in df


def test_sdk_frequent_digraphs_has_no_duplicates():
    sdk = (REPO_ROOT / "src" / "synapse_shield" / "static" / "synapse-sdk.js").read_text(encoding="utf-8")
    m = re.search(r"const FREQUENT_DIGRAPHS = new Set\(\[(.*?)\]\);", sdk, flags=re.S)
    assert m is not None
    entries = re.findall(r'"([^"]+)"', m.group(1))
    assert len(entries) == len(set(entries)), f"Duplicate digraphs: {entries}"
