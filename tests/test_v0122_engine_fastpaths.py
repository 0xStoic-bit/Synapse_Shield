"""v0.12.2: invariant, cache-invalidation and native-fallback tests for the analyze_behavior fast paths."""

from __future__ import annotations

import hashlib
import random
from typing import Any

import pytest

from synapse_shield import engine, metrics


def _human_moves(rng: random.Random, n: int, scale: float = 1.0, start_t: float = 1000.0) -> list[dict[str, Any]]:
    x = rng.uniform(50.0, 400.0)
    y = rng.uniform(50.0, 400.0)
    t = start_t
    moves: list[dict[str, Any]] = []
    for i in range(n):
        prog = i / max(1, n - 1)
        decel = 1.0 - 0.55 * (prog ** 2)
        x += (rng.uniform(2.0, 7.0) * decel + rng.uniform(-2.2, 2.2)) * scale
        y += (rng.uniform(1.0, 5.0) * decel + rng.uniform(-2.2, 2.2)) * scale
        t += rng.uniform(11.0, 28.0)
        moves.append({"x": round(x, 3), "y": round(y, 3), "t": round(t, 3)})
    return moves


def test_explicit_inrepo_fastpath_invariants():
    """Verify fast-path invariants for click alignment, synthetic Enter, Brave cap, shape history, and short traces."""
    # 1. Desktop click_to_cursor uses last valid move (aligned vs misaligned)
    moves_ok = [
        {"x": 100.0 + i * 8.0, "y": 100.0 + (i % 3) * 4.0, "t": 1000.0 + i * 20.0}
        for i in range(15)
    ]
    tel_aligned = {
        "mouse_movements": moves_ok,
        "clicks": [{"x": moves_ok[-1]["x"] + 3.0, "y": moves_ok[-1]["y"] - 2.0, "t": 1350.0}],
        "browser": {"screen_width": 1920, "screen_height": 1080, "plugins_length": 3},
    }
    _, _, r_ok, _ = engine.analyze_behavior(tel_aligned)
    assert not any("Click-to-cursor spatial misalignment" in r for r in r_ok)

    tel_misaligned = {
        "mouse_movements": moves_ok,
        "clicks": [{"x": 900.0, "y": 900.0, "t": 1350.0}],
        "browser": {"screen_width": 1920, "screen_height": 1080, "plugins_length": 3},
    }
    _, _, r_bad, _ = engine.analyze_behavior(tel_misaligned)
    assert any("Click-to-cursor spatial misalignment" in r for r in r_bad)

    # 2. Touch click_to_cursor uses nearest touch point (aligned vs misaligned)
    touch_moves = [
        {"x": 100.0 + i * 10.0, "y": 200.0 + (i % 4) * 3.0, "t": 1000.0 + i * 20.0, "source": "touch", "r": 10.0 + (i % 3) * 0.8}
        for i in range(12)
    ]
    tel_touch_ok = {
        "mouse_movements": touch_moves,
        "clicks": [{"x": touch_moves[4]["x"] + 2.0, "y": touch_moves[4]["y"] - 1.0, "t": 1300.0, "source": "touch"}],
        "browser": {"screen_width": 390, "screen_height": 844, "touch_supported": True, "max_touch_points": 5},
    }
    _, _, r_touch, _ = engine.analyze_behavior(tel_touch_ok)
    assert not any("Click-to-cursor spatial misalignment" in r for r in r_touch)

    tel_touch_bad = {
        "mouse_movements": touch_moves,
        "clicks": [{"x": 900.0, "y": 900.0, "t": 1300.0, "source": "touch"}],
        "browser": {"screen_width": 390, "screen_height": 844, "touch_supported": True, "max_touch_points": 5},
    }
    _, _, r_touch_bad, _ = engine.analyze_behavior(tel_touch_bad)
    assert any("Click-to-cursor spatial misalignment" in r for r in r_touch_bad)

    # 3. Synthetic Enter click (0, 0) within 50 ms of keydown is excluded from click-to-cursor
    tel_enter = {
        "mouse_movements": moves_ok,
        "keystrokes": [{"type": "down", "t": 1350.0, "code": "Enter"}],
        "clicks": [{"x": 0.0, "y": 0.0, "t": 1370.0}],
        "input_events": [{"t": 1340.0, "kind": "insert"}],
        "browser": {"screen_width": 1920, "screen_height": 1080, "plugins_length": 3},
    }
    _, _, r_enter, det_enter = engine.analyze_behavior(tel_enter)
    assert det_enter["features"]["synthetic_click_count"] == 1
    assert det_enter["features"]["input_event_count"] == 1
    assert det_enter["features"]["insert_seen"] is True
    assert not any("Click-to-cursor spatial misalignment" in r for r in r_enter)

    # 4. Brave override with organic human motion caps score at 34 unless critical anomaly fires
    human_rng = random.Random(7)
    brave_moves = _human_moves(human_rng, 45)
    tel_brave = {
        "mouse_movements": brave_moves,
        "clicks": [{"x": brave_moves[-1]["x"], "y": brave_moves[-1]["y"], "t": brave_moves[-1]["t"] + 30.0}],
        "browser": {
            "screen_width": 1920,
            "screen_height": 1080,
            "plugins_length": 3,
            "is_webgl_hooked": True,
            "is_canvas_hooked": True,
        },
    }
    sb, clb, rb, detb = engine.analyze_behavior(tel_brave)
    assert clb == "Human" and sb <= 34.0
    assert detb["threat_type"] == "CLEAN_HUMAN"
    assert any("capped at 34.0" in r for r in rb)

    # 5. Session invariance + shape history Hamming + classify_threat standalone compatibility
    sh_val = engine.trajectory_shape_hash(tel_brave)
    assert sh_val is not None
    _, cl_shape, r_shape, det_shape = engine.analyze_behavior(
        tel_brave,
        session_history=[
            {"avg_jerk": 0.1, "straightness": 0.5, "total_distance": 10.0, "sh": sh_val, "ok": True},
            {"avg_jerk": 0.2, "straightness": 0.6, "total_distance": 20.0, "sh": sh_val, "ok": True},
        ],
    )
    assert cl_shape == "Bot"
    assert det_shape["threat_type"] == "SESSION_INVARIANCE_BOT"
    assert any("Same normalized trajectory shape repeated" in r for r in r_shape)
    assert (
        engine.classify_threat(
            det_shape["features"], tel_brave, 1, 0.0, 0.0, "Bot", ["Session Behavioral Invariance: custom"]
        )
        == "SESSION_INVARIANCE_BOT"
    )

    # 6. Short-trace gate preserved (3-10 point fixed-dt trace routes to gray-area challenge)
    short_fixed = {
        "mouse_movements": [
            {"x": 100.0 + i * 6.0 + ((i % 3) * 1.5), "y": 100.0 + ((i % 2) * 2.5), "t": 1000.0 + i * 30.0}
            for i in range(6)
        ],
        "clicks": [],
        "browser": {"screen_width": 1920, "screen_height": 1080, "plugins_length": 3},
    }
    s_short, cl_short, _, det_short = engine.analyze_behavior(short_fixed)
    assert cl_short == "Human"
    assert 35.0 <= s_short < 50.0
    assert det_short["short_trace_gated"] is True


def test_dynamic_threshold_cache_respects_secret_key_changes(monkeypatch):
    """Cached _get_dynamic_threshold must match SHA-256 reference and never return stale values after SECRET_KEY changes."""
    def _uncached(secret_key: bytes, base_value: float, key_tag: str, spread_pct: float = 0.05) -> float:
        digest = hashlib.sha256(secret_key + f":threshold_jitter:{key_tag}".encode()).digest()
        val_int = int.from_bytes(digest[:4], "big") % 10000
        jitter = ((val_int / 10000.0) * 2.0 - 1.0) * spread_pct
        return base_value * (1.0 + jitter)

    key_a = b"x3-secret-key-alpha-0123456789abcdef"
    key_b = b"x3-secret-key-beta--fedcba9876543210"

    monkeypatch.setattr(engine, "SECRET_KEY", key_a)
    t_a1 = engine._get_dynamic_threshold(0.985, "straightness")
    t_a2 = engine._get_dynamic_threshold(0.985, "straightness")
    assert t_a1 == t_a2 == _uncached(key_a, 0.985, "straightness")

    monkeypatch.setattr(engine, "SECRET_KEY", key_b)
    t_b = engine._get_dynamic_threshold(0.985, "straightness")
    assert t_b == _uncached(key_b, 0.985, "straightness")
    assert t_b != t_a1

    assert engine._get_dynamic_threshold(0.65, "spectral_purity", 0.10) == _uncached(key_b, 0.65, "spectral_purity", 0.10)


@pytest.mark.skipif(not metrics.METRICS_ENABLED, reason="prometheus_client not installed")
def test_trajectory_shape_hash_records_native_fallback(monkeypatch):
    """Hook 7: native shape hash error must increment synapse_native_fallback_total{site='trajectory_shape_hash'}."""
    class _BoomCore:
        @staticmethod
        def trajectory_shape_hash_rs(*_args, **_kwargs):
            raise RuntimeError("boom shape hash")

    monkeypatch.setattr(engine, "HAS_RUST_CORE", True)
    monkeypatch.setattr(engine, "synapse_core_rs", _BoomCore())

    before = float(metrics.synapse_native_fallback_total.labels(site="trajectory_shape_hash")._value.get())
    moves = [{"x": 100.0 + i * 10.0, "y": 100.0 + (i % 3) * 5.0, "t": 1000.0 + i * 20.0} for i in range(15)]
    sh = engine.trajectory_shape_hash({"mouse_movements": moves})
    after = float(metrics.synapse_native_fallback_total.labels(site="trajectory_shape_hash")._value.get())

    assert sh is not None and len(sh) == 16
    assert after == before + 1.0
