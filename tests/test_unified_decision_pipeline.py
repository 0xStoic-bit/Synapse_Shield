"""Contract tests proving main.py (/api/score) delegates cleanly to core.py without drift."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from synapse_shield import core, main, metrics
from synapse_shield.storage import NonceResult, SQLiteStorageBackend, get_storage, set_storage
from synapse_shield.tokens import generate_challenge


@pytest.fixture(autouse=True)
def _isolated_storage(tmp_path):
    orig = get_storage()
    backend = SQLiteStorageBackend(db_path=str(tmp_path / "unified_pipeline.db"))
    set_storage(backend)
    try:
        yield backend
    finally:
        backend.close()
        set_storage(orig)


def _human_trace() -> dict:
    t0 = int(time.time() * 1000) - 4000
    moves = [
        {
            "x": 120.0 + i * 5.0 + ((i * 3) % 7),
            "y": 140.0 + i * 2.5 + ((i * 5) % 6),
            "t": t0 + i * 22.0 + (i % 4),
        }
        for i in range(35)
    ]
    return {
        "mouse_movements": moves,
        "clicks": [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 35.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {"webdriver": False, "plugins_length": 3, "screen_width": 1920, "screen_height": 1080},
    }


def _linear_bot_trace() -> dict:
    t0 = int(time.time() * 1000) - 3000
    return {
        "mouse_movements": [{"x": 50.0 + i * 25.0, "y": 50.0 + i * 15.0, "t": t0 + i * 20.0} for i in range(25)],
        "browser": {"webdriver": False, "plugins_length": 3, "screen_width": 1920, "screen_height": 1080},
    }


def _mint_token(ip: str, ua: str, telemetry: dict, ts_override_ms: int | None = None) -> str:
    chal = generate_challenge(client_ip=ip, user_agent=ua)["challenge"]
    if ts_override_ms is not None:
        import hmac
        from synapse_shield.tokens import SECRET_KEY, compute_client_binding_hash

        nonce = chal.split(".")[0]
        bind = compute_client_binding_hash(ip, ua)
        sig = hmac.HMAC(SECRET_KEY, f"{nonce}:{ts_override_ms}:{bind}".encode(), hashlib.sha256).hexdigest()
        chal = f"{nonce}.{ts_override_ms}.{bind}.{sig}"
    envelope = {"challenge": chal, "telemetry": telemetry, "created_at": int(time.time() * 1000)}
    return base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")


def _solve_pow(salt: str, diff: int) -> str:
    prefix = "0" * diff
    nonce = 0
    while True:
        if hashlib.sha256(f"{salt}{nonce}".encode("utf-8")).hexdigest().startswith(prefix):
            return str(nonce)
        nonce += 1


def test_api_score_and_core_share_verdict_score_and_reasons(_isolated_storage):
    client = TestClient(main.app, client=("127.0.0.1", 50001))
    ua = "UnifiedContract/1.0"

    # 1. Clean human via synapse_token alias in /api/score vs core
    ip_h1, ip_h2 = "198.51.100.10", "198.51.100.11"
    trace_h = _human_trace()
    # Slightly offset second trace so trajectory_fingerprint does not flag cross-IP replay
    trace_h2 = {
        **trace_h,
        "mouse_movements": [
            {**pt, "x": pt["x"] + (i % 2)} for i, pt in enumerate(trace_h["mouse_movements"])
        ],
    }
    tok_api = _mint_token(ip_h1, ua, trace_h)
    tok_core = _mint_token(ip_h2, ua, trace_h2)

    r_api = client.post(
        "/api/score",
        json={"synapse_token": tok_api},
        headers={"x-forwarded-for": ip_h1, "User-Agent": ua},
    )
    d_core = core.evaluate_synapse_request_sync(client_ip=ip_h2, user_agent=ua, token=tok_core, enable_pow=True)

    assert r_api.status_code == 200
    body = r_api.json()
    assert body["decision"] == d_core.action == "allow"
    assert body["classification"] == d_core.classification == "Human"

    # 2. Linear bot produces identical score, classification, threat_type, and strike policy
    ip_b1, ip_b2 = "198.51.100.20", "198.51.100.21"
    bot_trace = _linear_bot_trace()
    r_bot = client.post(
        "/api/score",
        json={"token": _mint_token(ip_b1, ua, bot_trace)},
        headers={"x-forwarded-for": ip_b1, "User-Agent": ua},
    )
    d_bot = core.evaluate_synapse_request_sync(
        client_ip=ip_b2, user_agent=ua, token=_mint_token(ip_b2, ua, bot_trace), enable_pow=True
    )
    b_json = r_bot.json()
    assert b_json["decision"] == d_bot.action == "block"
    assert b_json["bot_score"] == d_bot.bot_score
    assert b_json["threat_type"] == d_bot.threat_type
    assert b_json["reasons"] == d_bot.reasons
    assert _isolated_storage.get_bot_strike_count(ip_b1) == _isolated_storage.get_bot_strike_count(ip_b2) == 1


def test_api_score_gray_area_pow_and_token_errors_preserve_wire_contract(_isolated_storage, monkeypatch):
    client = TestClient(main.app, client=("127.0.0.1", 50001))
    ip = "198.51.100.30"
    ua = "UnifiedGray/1.0"

    # 1. Expired token -> HTTP 400 token_expired without strike
    expired_tok = _mint_token(ip, ua, _human_trace(), ts_override_ms=int(time.time() * 1000) - 65_000)
    r_exp = client.post("/api/score", json={"token": expired_tok}, headers={"x-forwarded-for": ip, "User-Agent": ua})
    assert r_exp.status_code == 400
    assert r_exp.json()["code"] == "EXPIRED"
    assert _isolated_storage.get_bot_strike_count(ip) == 0

    # 2. Relay mismatch -> HTTP 200 status=blocked, threat_type=TOKEN_RELAY_ATTACK, strike=1
    relay_tok = _mint_token("203.0.113.99", ua, _human_trace())
    r_rel = client.post("/api/score", json={"token": relay_tok}, headers={"x-forwarded-for": ip, "User-Agent": ua})
    assert r_rel.status_code == 200
    assert r_rel.json()["status"] == "blocked"
    assert r_rel.json()["threat_type"] == "TOKEN_RELAY_ATTACK"
    assert _isolated_storage.get_bot_strike_count(ip) == 1

    # 3. Gray-area challenge -> solve PoW -> allow (and increments synapse_pow_solved_total once)
    ip_gray = "198.51.100.31"
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda *a, **k: (
            42.0,
            "Human",
            ["Borderline motion"],
            {"features": {"total_interactive_events": 12, "mouse_points": 12}, "threat_type": "CLEAN_HUMAN"},
        ),
    )
    r_chal = client.post(
        "/api/score",
        json={"token": _mint_token(ip_gray, ua, _human_trace())},
        headers={"x-forwarded-for": ip_gray, "User-Agent": ua},
    )
    assert r_chal.status_code == 200
    chal_body = r_chal.json()
    assert chal_body["status"] == "challenge_required"
    assert chal_body["decision"] == "challenge"

    pow_before = float(metrics.synapse_pow_solved_total._value.get()) if metrics.METRICS_ENABLED else 0.0
    nonce = _solve_pow(chal_body["pow_salt"], int(chal_body["pow_difficulty"]))
    # Tweak trace slightly so trajectory fingerprint is fresh
    solved_trace = _human_trace()
    solved_trace["mouse_movements"][0]["x"] += 3.0
    r_ok = client.post(
        "/api/score",
        json={
            "token": _mint_token(ip_gray, ua, solved_trace),
            "pow_salt": chal_body["pow_salt"],
            "pow_nonce": nonce,
        },
        headers={"x-forwarded-for": ip_gray, "User-Agent": ua},
    )
    assert r_ok.status_code == 200
    ok_body = r_ok.json()
    assert ok_body["decision"] == "allow"
    assert ok_body["bot_score"] == 22.0
    assert ok_body["threat_type"] == "CLEAN_HUMAN"
    if metrics.METRICS_ENABLED:
        assert float(metrics.synapse_pow_solved_total._value.get()) == pow_before + 1.0

    # 4. Nonce store outage -> HTTP 503 without double-incrementing counter
    ip_503 = "198.51.100.32"
    unavail_before = (
        float(metrics.synapse_nonce_store_unavailable_total.labels(path="token")._value.get())
        if metrics.METRICS_ENABLED
        else 0.0
    )
    with patch.object(_isolated_storage, "consume_nonce", return_value=NonceResult.UNAVAILABLE):
        r_503 = client.post(
            "/api/score",
            json={"token": _mint_token(ip_503, ua, _human_trace())},
            headers={"x-forwarded-for": ip_503, "User-Agent": ua},
        )
    assert r_503.status_code == 503
    assert r_503.json()["code"] == "NONCE_STORE_UNAVAILABLE"
    if metrics.METRICS_ENABLED:
        assert (
            float(metrics.synapse_nonce_store_unavailable_total.labels(path="token")._value.get())
            == unavail_before + 1.0
        )
