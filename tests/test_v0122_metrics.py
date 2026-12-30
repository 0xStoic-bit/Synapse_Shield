"""v0.12.2 observability tests: sub-ms latency buckets, /api/score latency, 503/fallback/proxy counters, zero-PII, and no-prometheus fallback."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from synapse_shield import _native, core, features, fingerprint, main, metrics
from synapse_shield.storage import NonceResult, SQLiteStorageBackend, get_storage, set_storage
from synapse_shield.tokens import generate_challenge, generate_pow_salt

ADMIN = {"X-Admin-Secret": "pytest-secret"}
SUB_MS_BUCKETS = (0.0001, 0.00025, 0.0005, 0.00075, 0.001, 0.0025, 0.005)
MON_DIR = Path(__file__).resolve().parents[1] / "deploy" / "monitoring"


@pytest.fixture(autouse=True)
def _restore_storage():
    orig = get_storage()
    try:
        yield
    finally:
        set_storage(orig)


def _human_telemetry() -> dict:
    t0 = int(time.time() * 1000) - 5000
    moves = [
        {
            "x": 100.0 + i * 4.5 + ((i * 3) % 5),
            "y": 120.0 + i * 2.2 + ((i * 7) % 4),
            "t": t0 + i * 18.0 + (i % 3),
        }
        for i in range(30)
    ]
    return {
        "mouse_movements": moves,
        "clicks": [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 30.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {"webdriver": False, "plugins_length": 3, "screen_width": 1920, "screen_height": 1080},
    }


def _make_token(ip: str, ua: str, telemetry: dict | None = None) -> str:
    chal = generate_challenge(client_ip=ip, user_agent=ua)
    envelope = {
        "challenge": chal["challenge"],
        "telemetry": telemetry if telemetry is not None else _human_telemetry(),
        "created_at": int(time.time() * 1000),
    }
    return base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")


def _solve_pow(salt: str, diff: int = 1) -> str:
    prefix = "0" * diff
    n = 0
    while True:
        if hashlib.sha256(f"{salt}{n}".encode("utf-8")).hexdigest().startswith(prefix):
            return str(n)
        n += 1


def _sample_value(metric, **labels: str) -> float:
    if labels:
        return float(metric.labels(**labels)._value.get())
    return float(metric._value.get())


def _histogram_count(histogram, metric_name: str, labels: dict[str, str] | None = None) -> float:
    total = 0.0
    for fam in histogram.collect():
        for sample in fam.samples:
            if sample.name == f"{metric_name}_count":
                if labels is None or all(sample.labels.get(k) == v for k, v in labels.items()):
                    total += float(sample.value)
    return total


def _latency_count() -> float:
    return _histogram_count(metrics.synapse_inference_latency_seconds, "synapse_inference_latency_seconds")


def _request_duration_count() -> float:
    return _histogram_count(metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds")


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_latency_histogram_has_sub_ms_buckets_and_preserves_existing():
    for hist, metric_name in (
        (metrics.synapse_inference_latency_seconds, "synapse_inference_latency_seconds"),
        (metrics.synapse_request_duration_seconds, "synapse_request_duration_seconds"),
    ):
        upper_bounds = hist._upper_bounds
        for b in SUB_MS_BUCKETS:
            assert b in upper_bounds, f"Missing sub-ms/1ms bucket {b} on {metric_name}"
        for legacy in (0.001, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 1.0):
            assert legacy in upper_bounds, f"Legacy bucket {legacy} removed on {metric_name}"

    assert "analyze_behavior" in metrics.synapse_inference_latency_seconds._documentation

    client = TestClient(main.app, client=("127.0.0.1", 50001))
    resp = client.get("/metrics/prometheus", headers=ADMIN)
    assert resp.status_code == 200
    for b in SUB_MS_BUCKETS:
        assert f'synapse_inference_latency_seconds_bucket{{le="{b}"}}' in resp.text
        assert f'synapse_request_duration_seconds_bucket{{le="{b}",outcome="allow"}}' in resp.text
    for outcome in metrics.REQUEST_OUTCOMES:
        assert f'synapse_request_duration_seconds_bucket{{le="0.001",outcome="{outcome}"}}' in resp.text
    for stage in metrics.REQUEST_STAGES:
        assert f'synapse_stage_duration_seconds_bucket{{le="0.001",stage="{stage}"}}' in resp.text


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_api_score_observes_inference_latency():
    client = TestClient(main.app, client=("127.0.0.1", 50001))
    ip = "198.51.100.21"
    ua = "pytest-latency-score/1.0"
    tok = _make_token(ip=ip, ua=ua)

    inf_before = _latency_count()
    req_before = _request_duration_count()
    resp = client.post("/api/score", json={"token": tok}, headers={"x-forwarded-for": ip, "User-Agent": ua})
    inf_after = _latency_count()
    req_after = _request_duration_count()

    assert resp.status_code == 200
    assert inf_after == inf_before + 1.0
    assert req_after == req_before + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_request_duration_observed_once_across_all_core_outcomes(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "req_dur_core.db"))
    set_storage(backend)

    # 1. allow (200) -> req +1, inf +1
    ip = "198.51.100.41"
    ua = "pytest-req-dur-core/1.0"
    tok = _make_token(ip=ip, ua=ua)
    req_0, inf_0 = _request_duration_count(), _latency_count()
    dec = core.evaluate_synapse_request_sync(client_ip=ip, user_agent=ua, token=tok)
    assert dec.status_code == 200 and dec.action == "allow"
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0

    # 2. challenge (429) -> req +1, inf +1
    ip_chal = "198.51.100.42"
    tok_chal = _make_token(ip=ip_chal, ua=ua)
    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    req_0, inf_0 = _request_duration_count(), _latency_count()
    dec_chal = core.evaluate_synapse_request_sync(client_ip=ip_chal, user_agent=ua, token=tok_chal, enable_pow=True)
    assert dec_chal.status_code == 429 and dec_chal.action == "challenge"
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0

    # 3. block (403, behavioral) -> req +1, inf +1
    ip_blk = "198.51.100.43"
    tok_blk = _make_token(ip=ip_blk, ua=ua)
    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (95.0, "Bot", ["Linear bot"], {"features": {"total_interactive_events": 20, "mouse_points": 20}}),
    )
    req_0, inf_0 = _request_duration_count(), _latency_count()
    dec_blk = core.evaluate_synapse_request_sync(client_ip=ip_blk, user_agent=ua, token=tok_blk)
    assert dec_blk.status_code == 403 and dec_blk.action == "block"
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0

    # 4. missing token (403) -> req +1, inf +0
    req_0, inf_0 = _request_duration_count(), _latency_count()
    dec_miss = core.evaluate_synapse_request_sync(client_ip="198.51.100.44", user_agent=ua, token=None)
    assert dec_miss.status_code == 403
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0

    # 5. 503 token path -> req +1, inf +0
    tok_503 = _make_token(ip="198.51.100.45", ua=ua)
    req_0, inf_0 = _request_duration_count(), _latency_count()
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        dec_503_tok = core.evaluate_synapse_request_sync(client_ip="198.51.100.45", user_agent=ua, token=tok_503)
    assert dec_503_tok.status_code == 503
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0

    # 6. 503 PoW path -> req +1, inf +1
    ip_pow = "198.51.100.46"
    tok_pow = _make_token(ip=ip_pow, ua=ua)
    salt = generate_pow_salt(client_ip=ip_pow, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)
    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    orig_consume = backend.consume_nonce

    def fail_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    req_0, inf_0 = _request_duration_count(), _latency_count()
    with patch.object(backend, "consume_nonce", side_effect=fail_pow):
        dec_503_pow = core.evaluate_synapse_request_sync(
            client_ip=ip_pow,
            user_agent=ua,
            token=tok_pow,
            pow_nonce=pow_nonce,
            pow_salt=salt,
            enable_pow=True,
        )
    assert dec_503_pow.status_code == 503
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_request_duration_observed_once_across_all_api_score_outcomes(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "req_dur_main.db"))
    set_storage(backend)
    client = TestClient(main.app, client=("127.0.0.1", 50001))
    ua = "pytest-req-dur-main/1.0"

    # 1. allow (200) -> req +1, inf +1
    ip_allow = "198.51.100.51"
    tok_allow = _make_token(ip=ip_allow, ua=ua)
    req_0, inf_0 = _request_duration_count(), _latency_count()
    r_allow = client.post("/api/score", json={"token": tok_allow}, headers={"x-forwarded-for": ip_allow, "User-Agent": ua})
    assert r_allow.status_code == 200 and r_allow.json()["decision"] == "allow"
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0

    # 2. challenge (200 challenge_required) -> req +1, inf +1
    ip_chal = "198.51.100.52"
    tok_chal = _make_token(ip=ip_chal, ua=ua)
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    req_0, inf_0 = _request_duration_count(), _latency_count()
    r_chal = client.post("/api/score", json={"token": tok_chal}, headers={"x-forwarded-for": ip_chal, "User-Agent": ua})
    assert r_chal.status_code == 200 and r_chal.json()["decision"] == "challenge"
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0

    # 3. block (200 decision="block") -> req +1, inf +1
    ip_blk = "198.51.100.53"
    tok_blk = _make_token(ip=ip_blk, ua=ua)
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (95.0, "Bot", ["Linear bot"], {"features": {"total_interactive_events": 20, "mouse_points": 20}}),
    )
    req_0, inf_0 = _request_duration_count(), _latency_count()
    r_blk = client.post("/api/score", json={"token": tok_blk}, headers={"x-forwarded-for": ip_blk, "User-Agent": ua})
    assert r_blk.status_code == 200 and r_blk.json()["decision"] == "block"
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0

    # 4. missing token (403 HTTPException) -> req +1, inf +0
    req_0, inf_0 = _request_duration_count(), _latency_count()
    r_miss = client.post("/api/score", json={}, headers={"x-forwarded-for": "198.51.100.54", "User-Agent": ua})
    assert r_miss.status_code == 403
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0

    # 5. 503 token path -> req +1, inf +0
    ip_503 = "198.51.100.55"
    tok_503 = _make_token(ip=ip_503, ua=ua)
    req_0, inf_0 = _request_duration_count(), _latency_count()
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        r_503_tok = client.post("/api/score", json={"token": tok_503}, headers={"x-forwarded-for": ip_503, "User-Agent": ua})
    assert r_503_tok.status_code == 503
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0

    # 6. 503 PoW path -> req +1, inf +1
    ip_pow = "198.51.100.56"
    tok_pow = _make_token(ip=ip_pow, ua=ua)
    salt = generate_pow_salt(client_ip=ip_pow, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    orig_consume = backend.consume_nonce

    def fail_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    req_0, inf_0 = _request_duration_count(), _latency_count()
    with patch.object(backend, "consume_nonce", side_effect=fail_pow):
        r_503_pow = client.post(
            "/api/score",
            json={"token": tok_pow, "pow_salt": salt, "pow_nonce": pow_nonce},
            headers={"x-forwarded-for": ip_pow, "User-Agent": ua},
        )
    assert r_503_pow.status_code == 503
    assert _request_duration_count() == req_0 + 1.0
    assert _latency_count() == inf_0 + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_nonce_store_unavailable_counter_core_token_and_pow(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "core_503.db"))
    set_storage(backend)

    ip = "198.51.100.31"
    ua = "pytest-core-503/1.0"
    tok = _make_token(ip=ip, ua=ua)

    tok_before = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="token")
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        dec = core.evaluate_synapse_request_sync(client_ip=ip, user_agent=ua, token=tok)
    tok_after = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="token")
    assert dec.status_code == 503
    assert tok_after == tok_before + 1.0

    # PoW path
    tok2 = _make_token(ip=ip, ua=ua)
    salt = generate_pow_salt(client_ip=ip, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)
    monkeypatch.setattr(
        core,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    orig_consume = backend.consume_nonce

    def fail_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    pow_before = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="pow")
    with patch.object(backend, "consume_nonce", side_effect=fail_pow):
        dec_pow = core.evaluate_synapse_request_sync(
            client_ip=ip,
            user_agent=ua,
            token=tok2,
            pow_nonce=pow_nonce,
            pow_salt=salt,
            enable_pow=True,
        )
    pow_after = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="pow")
    assert dec_pow.status_code == 503
    assert pow_after == pow_before + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_nonce_store_unavailable_counter_main_token_and_pow(tmp_path, monkeypatch):
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "main_503.db"))
    set_storage(backend)

    client = TestClient(main.app, client=("127.0.0.1", 50001))
    ip = "198.51.100.32"
    ua = "pytest-main-503/1.0"
    tok = _make_token(ip=ip, ua=ua)

    tok_before = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="token")
    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        resp = client.post("/api/score", json={"token": tok}, headers={"x-forwarded-for": ip, "User-Agent": ua})
    tok_after = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="token")
    assert resp.status_code == 503
    assert tok_after == tok_before + 1.0

    # PoW path on /api/score
    tok2 = _make_token(ip=ip, ua=ua)
    salt = generate_pow_salt(client_ip=ip, difficulty=1)
    pow_nonce = _solve_pow(salt, diff=1)
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (40.0, "Unknown", ["Gray area"], {"features": {"total_interactive_events": 10, "mouse_points": 10}}),
    )
    orig_consume = backend.consume_nonce

    def fail_pow(nonce: str, ttl_sec: int = 120) -> NonceResult:
        if nonce.startswith("pow:"):
            return NonceResult.UNAVAILABLE
        return orig_consume(nonce, ttl_sec=ttl_sec)

    pow_before = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="pow")
    with patch.object(backend, "consume_nonce", side_effect=fail_pow):
        resp_pow = client.post(
            "/api/score",
            json={"token": tok2, "pow_salt": salt, "pow_nonce": pow_nonce},
            headers={"x-forwarded-for": ip, "User-Agent": ua},
        )
    pow_after = _sample_value(metrics.synapse_nonce_store_unavailable_total, path="pow")
    assert resp_pow.status_code == 503
    assert pow_after == pow_before + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_native_fallback_counter_increments_across_modules(monkeypatch, tmp_path):
    class _RaisingRust:
        def __getattr__(self, name):
            def boom(*a, **k):
                raise RuntimeError(f"{name} exploded")

            return boom

    raising = _RaisingRust()

    # 1. features.py (extract_features & evaluate_curvature_zerocopy)
    monkeypatch.setattr(features, "HAS_RUST_CORE", True)
    monkeypatch.setattr(features, "synapse_core_rs", raising)

    ef_before = _sample_value(metrics.synapse_native_fallback_total, site="extract_features")
    res_feat = features.extract_features(_human_telemetry())
    ef_after = _sample_value(metrics.synapse_native_fallback_total, site="extract_features")
    assert res_feat["mouse_points"] == 30
    assert ef_after == ef_before + 1.0

    ec_before = _sample_value(metrics.synapse_native_fallback_total, site="evaluate_curvature")
    res_curv = features.evaluate_curvature_zerocopy([0.0, 10.0, 20.0], [0.0, 5.0, 15.0], [0.0, 20.0, 40.0])
    ec_after = _sample_value(metrics.synapse_native_fallback_total, site="evaluate_curvature")
    assert "curvature_score" in res_curv
    assert ec_after == ec_before + 1.0

    # 2. fingerprint.py
    monkeypatch.setattr(fingerprint, "HAS_RUST_CORE", True)
    monkeypatch.setattr(fingerprint, "synapse_core_rs", raising)

    fp_before = _sample_value(metrics.synapse_native_fallback_total, site="trajectory_fingerprint")
    fp = fingerprint.trajectory_fingerprint(_human_telemetry(), secret_key=b"test-secret-key-0123456789abcdef")
    fp_after = _sample_value(metrics.synapse_native_fallback_total, site="trajectory_fingerprint")
    assert fp is not None and fp.startswith("t_")
    assert fp_after == fp_before + 1.0

    # 3. storage.py
    from synapse_shield import storage as storage_mod

    monkeypatch.setattr(storage_mod, "HAS_RUST_CORE", True)
    monkeypatch.setattr(storage_mod, "synapse_core_rs", raising)

    cn_before = _sample_value(metrics.synapse_native_fallback_total, site="consume_nonce")
    ib_before = _sample_value(metrics.synapse_native_fallback_total, site="is_ip_banned")
    bi_before = _sample_value(metrics.synapse_native_fallback_total, site="ban_ip")
    ui_before = _sample_value(metrics.synapse_native_fallback_total, site="unban_ip")
    cs_before = _sample_value(metrics.synapse_native_fallback_total, site="clear_state")

    backend = SQLiteStorageBackend(db_path=str(tmp_path / "native_fb.db"))
    try:
        assert backend.consume_nonce("fb_nonce_1") == NonceResult.FRESH
        backend.ban_ip("198.51.100.99", duration_sec=30)
        backend._ip_ban_cache.clear()
        assert backend.is_ip_banned("198.51.100.99") is True
        backend.unban_ip("198.51.100.99")
        backend.clear_all()
    finally:
        backend.close()

    assert _sample_value(metrics.synapse_native_fallback_total, site="consume_nonce") == cn_before + 1.0
    assert _sample_value(metrics.synapse_native_fallback_total, site="is_ip_banned") == ib_before + 1.0
    assert _sample_value(metrics.synapse_native_fallback_total, site="ban_ip") == bi_before + 1.0
    assert _sample_value(metrics.synapse_native_fallback_total, site="unban_ip") == ui_before + 1.0
    assert _sample_value(metrics.synapse_native_fallback_total, site="clear_state") == cs_before + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_proxy_config_warnings_counter_and_untrusted_isolation(monkeypatch):
    trusted = {"127.0.0.1"}

    # Unknown header on trusted proxy
    unk_before = _sample_value(metrics.synapse_proxy_config_warnings_total, kind="unknown_header")
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "BOGUS_PII_HEADER_VALUE")
    core.resolve_client_ip("127.0.0.1", {"x-forwarded-for": "198.51.100.50"}, trusted_proxies=trusted)
    unk_after = _sample_value(metrics.synapse_proxy_config_warnings_total, kind="unknown_header")
    assert unk_after == unk_before + 1.0

    # Cloudflare hint: untrusted peer must NOT increment either counter
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    cf_before = _sample_value(metrics.synapse_proxy_config_warnings_total, kind="cloudflare_hint")
    unk_before_untrusted = _sample_value(metrics.synapse_proxy_config_warnings_total, kind="unknown_header")
    core.resolve_client_ip("203.0.113.88", {"cf-connecting-ip": "1.2.3.4"}, trusted_proxies=trusted)
    assert _sample_value(metrics.synapse_proxy_config_warnings_total, kind="cloudflare_hint") == cf_before
    assert _sample_value(metrics.synapse_proxy_config_warnings_total, kind="unknown_header") == unk_before_untrusted

    # Trusted proxy with cf-connecting-ip when SYNAPSE_PROXY_HEADER != cf-connecting-ip
    core.resolve_client_ip("127.0.0.1", {"cf-connecting-ip": "1.2.3.4"}, trusted_proxies=trusted)
    cf_after = _sample_value(metrics.synapse_proxy_config_warnings_total, kind="cloudflare_hint")
    assert cf_after == cf_before + 1.0


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_no_pii_in_prometheus_labels_or_exposition(tmp_path, monkeypatch):
    sentinel_ip = "198.51.100.244"
    sentinel_ua = "SensitivePIIUserAgent/42.0"
    sentinel_token = "SENSITIVE_TOKEN_PAYLOAD_ABC123"
    sentinel_header = "BOGUS_PROXY_SECRET_XYZ"

    backend = SQLiteStorageBackend(db_path=str(tmp_path / "pii_check.db"))
    set_storage(backend)

    # Trigger 503 with sentinel IP/UA/token, proxy warning with sentinel header, and native fallback
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", sentinel_header)
    core.resolve_client_ip("127.0.0.1", {"cf-connecting-ip": sentinel_ip}, trusted_proxies={"127.0.0.1"})
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)

    with patch.object(backend, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        core.evaluate_synapse_request_sync(client_ip=sentinel_ip, user_agent=sentinel_ua, token=sentinel_token)

    _native.record_native_fallback("extract_features")

    client = TestClient(main.app, client=("127.0.0.1", 50001))
    expo = client.get("/metrics/prometheus", headers=ADMIN).text

    for forbidden in (sentinel_ip, sentinel_ua, sentinel_token, sentinel_header):
        assert forbidden not in expo

    assert set(metrics.synapse_nonce_store_unavailable_total._labelnames) == {"path"}
    assert set(metrics.synapse_native_fallback_total._labelnames) == {"site"}
    assert set(metrics.synapse_proxy_config_warnings_total._labelnames) == {"kind"}

    # Every emitted sample label value is from the bounded static vocabulary
    for fam in metrics.synapse_nonce_store_unavailable_total.collect():
        for s in fam.samples:
            if "path" in s.labels:
                assert s.labels["path"] in {"token", "pow"}
    for fam in metrics.synapse_proxy_config_warnings_total.collect():
        for s in fam.samples:
            if "kind" in s.labels:
                assert s.labels["kind"] in {"unknown_header", "cloudflare_hint"}


def test_package_imports_and_works_without_prometheus_client(tmp_path):
    """Run in a clean child interpreter with prometheus_client blocked to verify optional dependency contract."""
    db_path = str(tmp_path / "noprom.db")
    dataset_path = str(tmp_path / "noprom_dataset.db")
    script = f"""
import builtins, os, sys
os.environ["SYNAPSE_DB_PATH"] = {db_path!r}
os.environ["SYNAPSE_DATASET_PATH"] = {dataset_path!r}
real_import = builtins.__import__
def blocked_import(name, *args, **kwargs):
    if name == "prometheus_client" or name.startswith("prometheus_client."):
        raise ImportError("prometheus_client disabled for test")
    return real_import(name, *args, **kwargs)
builtins.__import__ = blocked_import
sys.modules["prometheus_client"] = None

import synapse_shield
from synapse_shield import _native, core, features, fingerprint, main, metrics
from synapse_shield.storage import SQLiteStorageBackend, set_storage

assert metrics.METRICS_ENABLED is False
assert metrics.synapse_inference_latency_seconds is None
assert metrics.synapse_request_duration_seconds is None
assert metrics.synapse_stage_duration_seconds is None
assert metrics.synapse_nonce_store_unavailable_total is None
assert metrics.synapse_native_fallback_total is None
assert metrics.synapse_proxy_config_warnings_total is None
assert metrics.synapse_redis_circuit_open is None
assert metrics.synapse_redis_fallback_total is None

_native.record_native_fallback("extract_features")
set_storage(SQLiteStorageBackend(db_path={db_path!r}))
core.resolve_client_ip("127.0.0.1", {{"cf-connecting-ip": "1.2.3.4"}}, trusted_proxies={{"127.0.0.1"}})
dec = core.evaluate_synapse_request_sync(client_ip="127.0.0.1", user_agent="ua", token=None)
assert dec.status_code == 403
assert features.extract_features({{"mouse_movements": []}})["mouse_points"] == 0
assert fingerprint.trajectory_fingerprint({{"mouse_movements": []}}) is None
"""
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    existing_py_path = os.environ.get("PYTHONPATH", "")
    child_env = {
        **os.environ,
        "PYTHONPATH": f"{src_dir}{os.pathsep}{existing_py_path}" if existing_py_path else src_dir,
    }
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        env=child_env,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_monitoring_recording_rules_and_operational_dashboard():
    yaml = pytest.importorskip("yaml")
    rules_path = MON_DIR / "recording-rules.yml"
    assert rules_path.is_file()
    doc = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    rules = [r for g in doc["groups"] for r in g["rules"]]
    exprs = "\n".join(r["expr"] for r in rules)
    assert 'le="0.001"' in exprs
    assert 'outcome!="error"' in exprs
    assert "synapse_request_duration_seconds_bucket" in exprs
    assert "synapse_stage_duration_seconds_bucket" in exprs
    assert "synapse_inference_latency_seconds_bucket" in exprs
    assert "analyze_behavior" in "\n".join(r["record"] for r in rules)
    for metric_name in (
        "synapse_nonce_store_unavailable_total",
        "synapse_native_fallback_total",
        "synapse_proxy_config_warnings_total",
        "synapse_redis_circuit_open",
        "synapse_redis_fallback_total",
    ):
        assert metric_name in exprs

    dash_path = MON_DIR / "grafana-operational-health.json"
    assert dash_path.is_file()
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    assert dash["uid"] and dash["panels"]
    ids = [p["id"] for p in dash["panels"]]
    assert len(ids) == len(set(ids))
    panel_exprs = "\n".join(t["expr"] for p in dash["panels"] for t in p.get("targets", []))
    panel_titles = "\n".join(p["title"] for p in dash["panels"])
    assert 'synapse_request_duration_seconds_bucket{le="0.001"}' in panel_exprs
    assert 'outcome!="error"' in panel_exprs
    assert "synapse_request_duration_seconds_bucket" in panel_exprs
    assert "synapse_stage_duration_seconds_bucket" in panel_exprs
    assert "synapse_inference_latency_seconds_bucket" in panel_exprs
    assert "analyze_behavior" in panel_titles
    for metric_name in (
        "synapse_nonce_store_unavailable_total",
        "synapse_native_fallback_total",
        "synapse_proxy_config_warnings_total",
        "synapse_redis_circuit_open",
        "synapse_redis_fallback_total",
    ):
        assert metric_name in panel_exprs
