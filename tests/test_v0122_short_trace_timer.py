"""v0.12.2: short-trace (3-10 pt) constant-timer and Fitts weak_trace_risk routing."""
from __future__ import annotations

import base64
import json
import math
import random

import pytest

from synapse_shield import core, tokens
from synapse_shield.engine import SHORT_TRACE_WEAK_RISK_CAP, analyze_behavior

BROWSER = {
    "webdriver": False,
    "screen_width": 1920,
    "screen_height": 1080,
    "plugins_length": 5,
    "touch_supported": False,
}


def _token(telemetry: dict) -> str:
    c = tokens.generate_challenge()["challenge"]
    return base64.b64encode(json.dumps({"challenge": c, "telemetry": telemetry}).encode()).decode()


def _constant_timer_jitter_bot(pts: int, seed: int = 0, dt: int = 16, step: float = 8.0) -> dict:
    """Short 3-10 pt jitter bot with fixed dt (dt_var == 0) and small per-point XY noise."""
    rnd = random.Random(seed)
    moves = [
        {
            "x": 100.0 + i * step + rnd.uniform(-2.5, 2.5),
            "y": 300.0 + rnd.uniform(-2.5, 2.5),
            "t": 1000.0 + i * dt,
        }
        for i in range(pts)
    ]
    last = moves[-1]
    return {
        "mouse_movements": moves,
        "clicks": [{"x": last["x"], "y": last["y"], "t": last["t"] + 50.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": dict(BROWSER),
    }


def _short_human_jittered_trace(pts: int = 8) -> dict:
    """Realistic short human-like trace with varied dt, curved path, and terminal deceleration."""
    dts = [16.0, 29.0, 18.0, 34.0, 22.0, 15.0, 31.0, 27.0, 42.0, 55.0]
    span_x = 35.0 if pts < 6 else 95.0
    span_y = 14.0 if pts < 6 else 35.0
    moves = []
    t = 1000.0
    for i in range(pts):
        frac = i / max(1, pts - 1)
        # Ease-out deceleration with gentle natural arc and micro-jitter
        ease = 1.0 - (1.0 - frac) ** 2.2
        x = 120.0 + span_x * ease + (1.5 if i % 2 else -1.0)
        y = 220.0 + span_y * math.sin(frac * math.pi) + (1.0 if i % 3 == 0 else -0.5)
        moves.append({"x": round(x, 2), "y": round(y, 2), "t": t})
        t += dts[i % len(dts)]
    last = moves[-1]
    return {
        "mouse_movements": moves,
        "clicks": [{"x": last["x"], "y": last["y"], "t": last["t"] + 60.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": dict(BROWSER),
    }


@pytest.mark.parametrize("pts", list(range(3, 11)))
def test_short_constant_timer_bot_is_not_clean_allow(monkeypatch, pts):
    """Constant-timer 3-10 pt bots (dt_var == 0) must be challenged or blocked, never clean ALLOW."""
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "0")
    # Pick step/seed pairs that fall inside the <=30px / 30-60px gap
    tel = _constant_timer_jitter_bot(pts, seed=pts + 10, dt=30, step=6.0)
    score, _, _, details = analyze_behavior(tel)
    assert score >= 35.0
    if score < 50.0:
        assert details["short_trace_gated"] is True

    d = core.evaluate_synapse_request_sync(
        client_ip=f"198.51.100.{pts}",
        user_agent="Mozilla/5.0 Desktop",
        token=_token(tel),
        enable_pow=False,
    )
    assert not (d.allowed and d.status_code == 200), (pts, d.action, d.status_code, d.bot_score, d.reasons)
    assert d.status_code in (429, 403)


def test_short_constant_timer_with_fitts_routes_to_weak_trace_pool(monkeypatch):
    """Below 11 points, constant-timer + Fitts (4.F) route via weak_trace_risk (cap 45 + PoW), not clean ALLOW."""
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "0")
    # 7-pt trace, distance > 50px, 2 submovement peaks (so 4.I does not fire), fast final segment (4.F), dt_var == 0
    moves = [
        {"x": 100.0, "y": 300.0, "t": 1000.0},
        {"x": 105.0, "y": 302.0, "t": 1030.0},
        {"x": 118.0, "y": 297.0, "t": 1060.0},
        {"x": 122.0, "y": 303.0, "t": 1090.0},
        {"x": 135.0, "y": 296.0, "t": 1120.0},
        {"x": 140.0, "y": 301.0, "t": 1150.0},
        {"x": 165.0, "y": 300.0, "t": 1180.0},
    ]
    tel = {
        "mouse_movements": moves,
        "clicks": [{"x": 165.0, "y": 300.0, "t": 1230.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": dict(BROWSER),
    }
    score, cls, _, details = analyze_behavior(tel)
    assert cls == "Human"
    assert score == pytest.approx(SHORT_TRACE_WEAK_RISK_CAP)
    assert details["short_trace_gated"] is True

    d = core.evaluate_synapse_request_sync(
        client_ip="198.51.100.50",
        user_agent="Mozilla/5.0 Desktop",
        token=_token(tel),
        enable_pow=False,
    )
    assert d.action == "challenge" and d.status_code == 429 and not d.allowed


@pytest.mark.parametrize("pts", [5, 8, 10])
def test_realistic_short_human_jittered_dt_is_allowed(monkeypatch, pts):
    """Realistic short human-like traces with jittered dt keep clean ALLOW."""
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "0")
    tel = _short_human_jittered_trace(pts=pts)
    score, cls, reasons, details = analyze_behavior(tel)
    assert cls == "Human", (score, reasons)
    assert score < 35.0, (score, reasons)
    assert details["short_trace_gated"] is False

    d = core.evaluate_synapse_request_sync(
        client_ip=f"198.51.101.{pts}",
        user_agent="Mozilla/5.0 Desktop",
        token=_token(tel),
        enable_pow=False,
    )
    assert d.allowed and d.status_code == 200


def test_eleven_plus_point_traces_unchanged(monkeypatch):
    """11+ point traces keep pre-change behavior for both constant-timer (+35, ungated) and Fitts+4.C (Bot)."""
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "0")
    # 11-pt organic trace with fixed dt: only 4.E (+35.0), NOT short_trace_gated
    base = _short_human_jittered_trace(pts=11)
    for i, m in enumerate(base["mouse_movements"]):
        m["t"] = 1000.0 + i * 25.0
    base["clicks"][0]["t"] = base["mouse_movements"][-1]["t"] + 50.0
    score, cls, reasons, details = analyze_behavior(base)
    assert cls == "Human"
    assert 35.0 <= score < 50.0, (score, reasons)
    assert details["short_trace_gated"] is False

    d = core.evaluate_synapse_request_sync(
        client_ip="198.51.102.11",
        user_agent="Mozilla/5.0 Desktop",
        token=_token(base),
        enable_pow=False,
    )
    assert d.allowed and d.status_code == 200

    # 11-pt trace with Fitts + 4.C still hard-blocks (not routed into weak_trace_risk)
    tel_11_bot = _constant_timer_jitter_bot(11, seed=1, dt=20, step=10.0)
    score_b, cls_b, _, _ = analyze_behavior(tel_11_bot)
    assert cls_b == "Bot" and score_b >= 50.0


def test_keyboard_only_path_unchanged(monkeypatch):
    """Keyboard-only human sessions still get +40 gray-area challenge (not blocked); autotypers still block."""
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "0")
    # Human-like varied keystroke timing
    gaps = [140, 230, 95, 310, 180, 125, 260, 155, 205, 115]
    holds = [85, 110, 72, 95, 120, 68, 102, 88, 115, 79, 92]
    ks = []
    t = 1000.0
    for i, h in enumerate(holds):
        ks.append({"type": "down", "key": "masked", "t": t})
        ks.append({"type": "up", "key": "masked", "t": t + h, "down": t, "up": t + h, "duration_ms": h})
        if i < len(gaps):
            t += h + gaps[i]
    tel_human_kb = {
        "mouse_movements": [],
        "clicks": [],
        "keystrokes": ks,
        "scrolls": [],
        "browser": dict(BROWSER),
    }
    score, cls, _, details = analyze_behavior(tel_human_kb)
    assert cls == "Human" and score == pytest.approx(40.0)
    assert details["short_trace_gated"] is False

    d = core.evaluate_synapse_request_sync(
        client_ip="198.51.103.1",
        user_agent="Mozilla/5.0 Desktop",
        token=_token(tel_human_kb),
        enable_pow=False,
    )
    assert d.action == "challenge" and d.status_code == 429 and not d.allowed

    # Constant-interval autotyper still blocks
    ks_bot = []
    t = 1000.0
    for _ in range(10):
        ks_bot.append({"type": "down", "key": "masked", "t": t})
        ks_bot.append({"type": "up", "key": "masked", "t": t + 50.0, "down": t, "up": t + 50.0, "duration_ms": 50.0})
        t += 150.0
    tel_bot_kb = {
        "mouse_movements": [],
        "clicks": [],
        "keystrokes": ks_bot,
        "scrolls": [],
        "browser": dict(BROWSER),
    }
    score_b, cls_b, _, _ = analyze_behavior(tel_bot_kb)
    assert cls_b == "Bot" and score_b >= 50.0


def test_brave_farbling_with_short_human_motion_not_blocked(monkeypatch):
    """Brave privacy farbling alone on a short human-motion trace never blocks."""
    monkeypatch.setenv("SYNAPSE_MIN_ELAPSED_MS", "0")
    tel = _short_human_jittered_trace(pts=8)
    tel["browser"] = {**BROWSER, "is_webgl_hooked": True, "is_canvas_hooked": True}
    score, cls, _, _ = analyze_behavior(tel)
    assert cls == "Human" and score <= 34.0
