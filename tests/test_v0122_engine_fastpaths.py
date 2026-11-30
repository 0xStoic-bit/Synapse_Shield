"""v0.12.2: equality, cache-invalidation and native-fallback tests for the analyze_behavior fast paths."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
from typing import Any

import pytest

from synapse_shield import engine, metrics

REPO_ROOT = Path(__file__).resolve().parents[1]
# Frozen pre-optimisation outputs are too large to commit (~6.5 MB); point this variable at a local copy to run
# the full bit-for-bit comparison.
_BASELINE_ENV = os.environ.get("SYNAPSE_ENGINE_BASELINE_FIXTURE", "")
BASELINE_FIXTURE = Path(_BASELINE_ENV) if _BASELINE_ENV else None
BASELINE_SECRET_KEY = b"x3-baseline-fixture-secret-key-0123456789abcdef"  # must match the key the fixture was generated with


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


def _linear_moves(rng: random.Random, n: int, dt: float = 16.0) -> list[dict[str, Any]]:
    x0 = rng.uniform(50.0, 300.0)
    y0 = rng.uniform(50.0, 300.0)
    dx = rng.uniform(3.0, 10.0)
    dy = rng.uniform(1.5, 6.0)
    return [{"x": x0 + i * dx, "y": y0 + i * dy, "t": 1000.0 + i * dt} for i in range(n)]


def _touch_moves(rng: random.Random, n: int, constant_r: bool = False) -> list[dict[str, Any]]:
    x = rng.uniform(40.0, 300.0)
    y = rng.uniform(80.0, 600.0)
    t = 1000.0
    moves: list[dict[str, Any]] = []
    for i in range(n):
        x += rng.uniform(1.5, 5.0)
        y += rng.uniform(-2.0, 4.0)
        t += rng.uniform(14.0, 26.0)
        r = 12.0 if constant_r else round(rng.uniform(8.0, 16.0), 3)
        moves.append({"x": round(x, 2), "y": round(y, 2), "t": round(t, 2), "source": "touch", "r": r})
    return moves


def _keystrokes(rng: random.Random, n: int, robotic: bool = False, superhuman: bool = False) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    t = 500.0
    for i in range(n):
        if robotic:
            flight = 60.0
            hold = 50.0
        elif superhuman:
            flight = 12.0
            hold = 15.0
        else:
            flight = rng.uniform(45.0, 180.0)
            hold = rng.uniform(40.0, 120.0)
        down_t = t
        up_t = down_t + hold
        code = f"Key{chr(65 + (i % 26))}"
        events.append({"type": "down", "t": round(down_t, 2), "code": code})
        events.append({"type": "up", "t": round(up_t, 2), "code": code})
        t = up_t + flight
    return events


def build_seeded_cases(count: int = 3200, seed: int = 20260122) -> list[dict[str, Any]]:
    """Generate deterministic diverse telemetry + kwarg inputs covering all engine.py branches."""
    rng = random.Random(seed)
    cases: list[dict[str, Any]] = []

    for idx in range(count):
        cat = idx % 10
        n_pts = rng.choice([0, 1, 2, 3, 5, 8, 10, 11, 20, 39, 40, 60, 150, 300])
        browser: dict[str, Any] = {
            "screen_width": 1920,
            "screen_height": 1080,
            "plugins_length": 4,
            "device_pixel_ratio": 1.0,
            "touch_supported": False,
        }
        moves: list[dict[str, Any]] = []
        clicks: list[dict[str, Any]] = []
        keys: list[dict[str, Any]] = []
        scrolls: list[dict[str, Any]] = []
        input_events: list[dict[str, Any]] = []
        session_history: list[dict[str, Any]] | None = None
        ip_history: list[dict[str, Any]] | None = None

        if cat == 0:  # Desktop human
            moves = _human_moves(rng, max(3, n_pts))
            clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 35.0}]
            if idx % 20 == 0:
                keys = _keystrokes(rng, rng.randint(4, 15))
                scrolls = [{"t": 900.0 + s * 90.0, "y": s * 50.0} for s in range(4)]
        elif cat == 1:  # Touch human / touch bot / spoofed touch
            browser["touch_supported"] = True
            browser["screen_width"] = 390
            browser["screen_height"] = 844
            browser["max_touch_points"] = 0 if idx % 30 == 1 else 5
            if idx % 30 == 11:  # spoofed desktop touch
                moves = _human_moves(rng, max(3, n_pts))
                clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 20.0}]
            else:
                moves = _touch_moves(rng, max(4, n_pts), constant_r=(idx % 20 == 1))
                c_off = 90.0 if idx % 40 == 1 else 2.0
                clicks = [{"x": moves[-1]["x"] + c_off, "y": moves[-1]["y"], "t": moves[-1]["t"] + 40.0, "source": "touch"}]
                if idx % 20 == 11:
                    browser["motion_variance"] = 0.002
        elif cat == 2:  # Keyboard-only & robotic keystrokes
            n_k = rng.choice([0, 2, 4, 8, 12])
            keys = _keystrokes(rng, n_k, robotic=(idx % 20 == 2), superhuman=(idx % 30 == 2))
            if idx % 20 == 12:
                clicks = [{"x": 0.0, "y": 0.0, "t": keys[-1]["t"] + 15.0}] if keys else [{"x": 100.0, "y": 100.0, "t": 1100.0}]
            elif idx % 50 == 2:
                scrolls = [{"t": 1000.0 + s * 100.0, "y": s * 60.0} for s in range(3)]
        elif cat == 3:  # (0,0) synthetic Enter click + desktop click misalignment
            moves = _human_moves(rng, max(5, n_pts))
            keys = _keystrokes(rng, 5)
            last_kd = max(k["t"] for k in keys if k["type"] == "down")
            if idx % 20 == 3:
                clicks = [{"x": 0.0, "y": 0.0, "t": last_kd + 25.0}]
            elif idx % 20 == 13:
                clicks = [{"x": 0, "y": 0, "t": last_kd + 120.0}]  # outside 50ms window
            else:
                clicks = [{"x": moves[-1]["x"] + 120.0, "y": moves[-1]["y"], "t": moves[-1]["t"] + 30.0}]
            input_events = [{"t": 950.0, "kind": rng.choice(["autofill", "paste", "ime", "insert"])}]
        elif cat == 4:  # Linear / short-trace bots (rules 4.E / 4.F / 4.K)
            st_n = rng.choice([3, 4, 8, 10, 11, 25, 45, 120])
            moves = _linear_moves(rng, st_n, dt=16.0)
            clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 16.0}]
        elif cat == 5:  # Session & IP history (invariance, ok=False, total_distance=0, shape Hamming)
            moves = _human_moves(rng, max(12, n_pts))
            clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 25.0}]
            base_j = rng.uniform(0.0005, 0.01)
            base_s = rng.uniform(0.75, 0.94)
            base_d = rng.uniform(120.0, 500.0)
            if idx % 30 == 5:  # identical jerk/straight/fuzzy bot history
                session_history = [
                    {"avg_jerk": base_j, "straightness": base_s, "total_distance": base_d, "sh": "0123456789abcdef", "ok": True}
                    for _ in range(5)
                ]
            elif idx % 30 == 15:  # mixed ok=False & total_distance=0
                session_history = [
                    {"avg_jerk": base_j, "straightness": base_s, "total_distance": 0.0, "ok": False},
                    {"avg_jerk": base_j * 1.3, "straightness": base_s - 0.03, "total_distance": base_d * 1.2, "sh": "fedcba9876543210", "ok": False},
                    {"avg_jerk": base_j * 1.7, "straightness": base_s - 0.06, "total_distance": base_d * 1.4, "sh": "1111222233334444", "ok": True},
                    {"avg_jerk": base_j * 2.1, "straightness": base_s - 0.09, "total_distance": base_d * 1.6, "sh": "aaaa5555bbbb6666", "ok": True},
                    {"avg_jerk": base_j * 2.5, "straightness": base_s - 0.12, "total_distance": base_d * 1.8, "sh": "badhex", "ok": True},
                ]
            else:
                session_history = [
                    {"avg_jerk": base_j * (1 + 0.4 * k), "straightness": base_s - 0.04 * k, "total_distance": base_d * (1 + 0.3 * k), "sh": f"{k:016x}", "ok": True}
                    for k in range(5)
                ]
            ip_history = [{"sh": h["sh"]} for h in session_history if "sh" in h]
        elif cat == 6:  # Brave-like farbling profiles
            moves = _human_moves(rng, max(15, n_pts))
            clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 30.0}]
            browser["is_webgl_hooked"] = True
            browser["is_canvas_hooked"] = (idx % 20 == 6)
            if idx % 30 == 16:
                keys = _keystrokes(rng, 6, robotic=True)
        elif cat == 7:  # Stealth / headless / missing plugins / webdriver
            moves = _human_moves(rng, max(3, min(n_pts, 40)))
            if idx % 40 == 7:
                browser["webdriver"] = True
            elif idx % 40 == 17:
                browser["is_plugin_array_fake"] = True
            elif idx % 40 == 27:
                browser["plugins_length"] = 0
            else:
                browser["screen_width"] = 0
                browser["screen_height"] = 0
        elif cat == 8:  # Zero-entropy micro-trajectory & malformed clicks/moves
            if idx % 20 == 8:
                moves = [{"x": 100.0 + i * 3.0, "y": 100.0, "t": 1000.0 + i * 20.0} for i in range(6)]
            else:
                moves = _human_moves(rng, max(5, min(n_pts, 30))) + [{"x": "bad"}]
                clicks = [{"x": 100.0, "y": 100.0, "t": 1500.0}, {"x": "bad", "y": 0.0, "t": 1600.0}]
        else:  # High-frequency / penalized / accessibility / short-trace mixes
            moves = _human_moves(rng, max(4, n_pts))
            clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 30.0}]

        telemetry = {
            "mouse_movements": moves,
            "clicks": clicks,
            "keystrokes": keys,
            "scrolls": scrolls,
            "input_events": input_events,
            "browser": browser,
        }
        cases.append({
            "telemetry": telemetry,
            "recent_request_count": 12 if (cat == 9 and idx % 20 == 9) else 1,
            "is_ip_penalized": (idx % 97 == 0),
            "accessibility_mode": (idx % 53 == 0),
            "session_history": session_history,
            "ip_history": ip_history,
        })
    return cases


def test_engine_fastpaths_match_v0122_baseline(monkeypatch):
    """Verify >= 3000 diverse seeded traces match pre-optimization engine.py bit-for-bit."""
    if BASELINE_FIXTURE is None or not BASELINE_FIXTURE.is_file():
        pytest.skip("SYNAPSE_ENGINE_BASELINE_FIXTURE not set; frozen-baseline comparison is a local check.")

    monkeypatch.setattr(engine, "SECRET_KEY", BASELINE_SECRET_KEY)
    monkeypatch.setattr(engine, "_SHAPE_PLANES", None)
    monkeypatch.setattr(engine, "_SHAPE_PLANES_REF", None)
    monkeypatch.setattr(engine, "_SHAPE_PLANES_BYTES", None)

    baseline = json.loads(BASELINE_FIXTURE.read_text(encoding="utf-8"))
    cases = build_seeded_cases(count=len(baseline), seed=20260122)
    assert len(cases) >= 3000

    for idx, (case, expected) in enumerate(zip(cases, baseline, strict=True)):
        score, classification, reasons, details = engine.analyze_behavior(**case)
        assert score == expected["score"], f"case {idx} score mismatch: {score} != {expected['score']}"
        assert classification == expected["classification"], f"case {idx} class mismatch"
        assert reasons == expected["reasons"], f"case {idx} reasons mismatch"
        assert details == expected["details"], f"case {idx} details mismatch"


def test_explicit_inrepo_fastpath_invariants():
    """Explicit in-repo edge cases (no external fixture) covering the fast paths and the short-trace rules."""
    # 1. Desktop click_to_cursor with a click far from the cursor.
    moves_ok = [{"x": 10.0 + i * 2.0, "y": 20.0 + (i % 3) * 1.5, "t": 1000.0 + i * 20.0} for i in range(15)]
    tel_misaligned = {
        "mouse_movements": moves_ok,
        "clicks": [{"x": 500.0, "y": 500.0, "t": 1400.0}],
        "browser": {"screen_width": 1920, "screen_height": 1080, "plugins_length": 3},
    }
    s, _, reasons, _ = engine.analyze_behavior(tel_misaligned)
    assert s >= 65.0
    assert any("Click-to-cursor spatial misalignment" in r for r in reasons)

    # 2. Touch click_to_cursor uses nearest touch point (aligned with middle point -> no penalty)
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

    # 3. Touch click_to_cursor misaligned across all touch points -> triggers misalignment
    tel_touch_bad = {
        "mouse_movements": touch_moves,
        "clicks": [{"x": 900.0, "y": 900.0, "t": 1300.0, "source": "touch"}],
        "browser": {"screen_width": 390, "screen_height": 844, "touch_supported": True, "max_touch_points": 5},
    }
    _, _, r_touch_bad, _ = engine.analyze_behavior(tel_touch_bad)
    assert any("Click-to-cursor spatial misalignment" in r for r in r_touch_bad)

    # 4. Synthetic Enter click (0, 0) within 50 ms of keydown is excluded from click-to-cursor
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

    # 5. Brave override with organic human motion caps score at 34 unless critical anomaly fires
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

    # 6. Session invariance + shape history Hamming + classify_threat standalone compatibility
    sh_val = engine.trajectory_shape_hash(tel_brave)
    assert sh_val is not None
    _, cl_shape, r_shape, det_shape = engine.analyze_behavior(
        tel_brave,
        session_history=[{"avg_jerk": 0.1, "straightness": 0.5, "total_distance": 10.0, "sh": sh_val, "ok": True},
                         {"avg_jerk": 0.2, "straightness": 0.6, "total_distance": 20.0, "sh": sh_val, "ok": True}],
    )
    assert cl_shape == "Bot"
    assert det_shape["threat_type"] == "SESSION_INVARIANCE_BOT"
    assert any("Same normalized trajectory shape repeated" in r for r in r_shape)
    assert engine.classify_threat(det_shape["features"], tel_brave, 1, 0.0, 0.0, "Bot", ["Session Behavioral Invariance: custom"]) == "SESSION_INVARIANCE_BOT"

    # 7. Short-trace gate preserved (3-10 point fixed-dt trace routes to gray-area challenge)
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

    # Also check custom spread_pct and base_value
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
